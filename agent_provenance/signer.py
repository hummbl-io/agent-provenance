"""Git trailer signer and verifier using native SSH / Ed25519 keys."""

from __future__ import annotations

import hashlib
import math
import os
import subprocess
import time
from pathlib import Path
from typing import List, Optional

from agent_provenance.attestation import AgentIdentity, CommitAttestation, is_valid_git_oid


class SigningError(RuntimeError):
    """Raised when cryptographic signing fails or no signing key is configured."""


def _run_git(args: List[str], repo_dir: Optional[Path | str] = None) -> subprocess.CompletedProcess[str]:
    cmd = ["git"]
    if repo_dir is not None:
        cmd.extend(["-C", str(repo_dir)])
    cmd.extend(args)
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise SigningError(f"git unavailable: {exc}") from exc


def resolve_git_commit_context(
    repo_dir: Optional[Path | str] = None,
    *,
    amend: bool = False,
) -> tuple[str, List[str]]:
    """Resolve the staged Git tree OID and parent commit OID(s) for the pending commit.

    Fails closed with ``SigningError`` if Git context cannot be determined.
    """
    git_dir_proc = _run_git(["rev-parse", "--git-dir"], repo_dir=repo_dir)
    if git_dir_proc.returncode != 0:
        stderr = git_dir_proc.stderr.strip() or "not a git repository"
        raise SigningError(f"Failed to resolve Git repository: {stderr}")

    tree_proc = _run_git(["write-tree"], repo_dir=repo_dir)
    if tree_proc.returncode != 0:
        stderr = tree_proc.stderr.strip() or "git write-tree failed"
        raise SigningError(f"Failed to resolve staged Git tree: {stderr}")
    tree_sha = tree_proc.stdout.strip()
    if not is_valid_git_oid(tree_sha):
        raise SigningError(f"git write-tree returned invalid tree OID: {tree_sha!r}")

    if amend:
        rev_list = _run_git(["rev-list", "--parents", "-n", "1", "HEAD"], repo_dir=repo_dir)
        if rev_list.returncode != 0:
            stderr = rev_list.stderr.strip() or "cannot resolve HEAD for --amend"
            raise SigningError(f"Failed to resolve HEAD parents for --amend: {stderr}")
        tokens = rev_list.stdout.strip().split()
        if not tokens or not is_valid_git_oid(tokens[0]):
            raise SigningError("Failed to parse HEAD parents for --amend")
        parents = tokens[1:]
        for parent in parents:
            if not is_valid_git_oid(parent):
                raise SigningError(f"Invalid parent OID from HEAD: {parent!r}")
        return tree_sha, parents

    head_proc = _run_git(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"], repo_dir=repo_dir)
    if head_proc.returncode != 0:
        # Confirm this is genuinely an unborn HEAD (root commit) rather than a broken repo.
        sym_proc = _run_git(["symbolic-ref", "--quiet", "HEAD"], repo_dir=repo_dir)
        if sym_proc.returncode != 0:
            raise SigningError("Failed to resolve HEAD commit or unborn branch")
        return tree_sha, []

    head_sha = head_proc.stdout.strip()
    if not is_valid_git_oid(head_sha):
        raise SigningError(f"Invalid HEAD commit OID: {head_sha!r}")
    parents = [head_sha]

    merge_path_proc = _run_git(["rev-parse", "--git-path", "MERGE_HEAD"], repo_dir=repo_dir)
    if merge_path_proc.returncode == 0 and merge_path_proc.stdout.strip():
        raw_merge_path = Path(merge_path_proc.stdout.strip())
        if repo_dir is not None and not raw_merge_path.is_absolute():
            merge_head_path = Path(repo_dir) / raw_merge_path
        else:
            merge_head_path = raw_merge_path
        if merge_head_path.is_file():
            for raw_line in merge_head_path.read_text(encoding="utf-8").splitlines():
                candidate = raw_line.strip()
                if not candidate:
                    continue
                if not is_valid_git_oid(candidate):
                    raise SigningError(f"Invalid parent OID in MERGE_HEAD: {candidate!r}")
                parents.append(candidate)

    return tree_sha, parents


class ProvenanceSigner:
    """Manages signing of commit attestations (fail-closed by default)."""

    def __init__(
        self,
        key_path: Optional[Path | str] = None,
        *,
        allow_insecure_sim: bool = False,
        namespace: str = "git",
    ) -> None:
        self.key_path = Path(key_path) if key_path else None
        self.allow_insecure_sim = allow_insecure_sim
        self.namespace = namespace

    def sign_digest(self, digest: str) -> str:
        """Produce cryptographic signature of digest.

        Fails closed with ``SigningError`` unless a valid SSH signing key is
        configured and ``ssh-keygen -Y sign`` succeeds, or ``allow_insecure_sim=True``
        is explicitly requested for non-production tests.
        """
        if self.key_path is not None:
            if not self.key_path.exists():
                raise SigningError(f"Signing key not found: {self.key_path}")
            try:
                proc = subprocess.run(
                    [
                        "ssh-keygen",
                        "-Y",
                        "sign",
                        "-f",
                        str(self.key_path),
                        "-n",
                        self.namespace,
                    ],
                    input=digest.encode("utf-8"),
                    capture_output=True,
                    check=False,
                )
            except OSError as exc:
                raise SigningError(f"ssh-keygen unavailable: {exc}") from exc
            if proc.returncode != 0:
                stderr = proc.stderr.decode("utf-8", errors="replace").strip()
                raise SigningError(f"ssh-keygen -Y sign failed (rc={proc.returncode}): {stderr}")
            return proc.stdout.decode("utf-8").strip()

        if self.allow_insecure_sim:
            sig_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()[:16]
            return f"sim-sig:{sig_hash}"

        raise SigningError(
            "No signing key configured; pass key_path for SSH/Ed25519 signing "
            "(or allow_insecure_sim=True for non-production testing only)."
        )

    def sign_commit_message(
        self,
        message: str,
        commit_sha: str = "HEAD",
        repo: str = "local-repo",
        author: str = "agent",
        *,
        tree_sha: Optional[str] = None,
        parents: Optional[List[str]] = None,
    ) -> str:
        """Append verified agent trailers to a commit message.

        Pass ``tree_sha`` and ``parents`` to emit commit-bound v2 trailers required by
        ``agent-provenance verify``.
        """
        if tree_sha is None and parents is not None:
            raise SigningError("parents cannot be specified without tree_sha")

        agent = AgentIdentity.from_env()
        raw_epoch = os.environ.get("SOURCE_DATE_EPOCH")
        if raw_epoch is not None:
            try:
                timestamp = float(raw_epoch)
            except ValueError as exc:
                raise SigningError(f"Invalid SOURCE_DATE_EPOCH: {raw_epoch!r}") from exc
            if not math.isfinite(timestamp) or timestamp < 0:
                raise SigningError(f"Invalid SOURCE_DATE_EPOCH (must be finite non-negative): {raw_epoch!r}")
        else:
            timestamp = time.time()

        attestation = CommitAttestation(
            commit_sha=commit_sha,
            repo=repo,
            author=author,
            agent=agent,
            timestamp=timestamp,
            tree_sha=tree_sha,
            parents=list(parents) if parents is not None else ([] if tree_sha is not None else None),
        )
        try:
            digest = attestation.payload_digest()
            attestation.signature = self.sign_digest(digest)
            trailers = attestation.to_trailers()
        except ValueError as exc:
            raise SigningError(str(exc)) from exc

        # Ensure message has proper trailer separation
        cleaned = message.rstrip()
        return f"{cleaned}\n\n{trailers}\n"
