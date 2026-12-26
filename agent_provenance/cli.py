"""CLI interface for agent-provenance."""

from __future__ import annotations

import argparse
import hmac
import json
import math
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from agent_provenance import __version__
from agent_provenance.attestation import (
    AgentIdentity,
    CommitAttestation,
    _parse_terminal_trailers,
    build_in_toto_statement,
    commit_bound_digest,
    extract_trailers,
    is_valid_git_oid,
    verify_commit_attestation,
)
from agent_provenance.signer import (
    ProvenanceSigner,
    SigningError,
    read_git_commit_headers,
    resolve_git_parents,
    resolve_git_tree,
)

_CANONICAL_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_AGENT_TRAILER_KEYS = ("Agent-Identity", "Agent-Runtime", "Agent-Model", "Agent-Tier")


def _parse_statement_timestamp(raw_att_ts: str, fallback_ts: float) -> tuple[float, Optional[int]]:
    """Parse an attestation timestamp safely for in-toto export.

    Returns ``(statement_ts, canonical_int)`` where:
    - ``statement_ts`` is a finite, ``gmtime``-valid ``float`` suitable for
      RFC3339 ``startedOn`` formatting (falling back to ``fallback_ts`` or ``0.0``).
    - ``canonical_int`` is the exact parsed non-negative integer when
      ``raw_att_ts`` matches ``_CANONICAL_UINT_RE`` within Python's int-string
      digit limit (preserving exact integer digest parity with ``verify`` even
      above ``2**53`` or ``gmtime`` range), or ``None`` otherwise.
    """
    canonical_int: Optional[int] = None
    if _CANONICAL_UINT_RE.fullmatch(raw_att_ts):
        try:
            canonical_int = int(raw_att_ts)
        except ValueError:
            canonical_int = None
    if canonical_int is not None:
        try:
            candidate = float(canonical_int)
            if math.isfinite(candidate) and int(candidate) == canonical_int:
                time.gmtime(candidate)
                return candidate, canonical_int
        except (ValueError, OverflowError, OSError):
            pass
    try:
        if math.isfinite(fallback_ts):
            time.gmtime(fallback_ts)
            return fallback_ts, canonical_int
    except (ValueError, OverflowError, OSError):
        pass
    return 0.0, canonical_int


def _safe_statement_timestamp(raw_att_ts: str, fallback_ts: float) -> float:
    """Parse an attestation timestamp safely for in-toto export, falling back on range errors."""
    ts, _ = _parse_statement_timestamp(raw_att_ts, fallback_ts)
    return ts


def _git_cmd(repo: Optional[str], *args: str) -> list[str]:
    cmd = ["git"]
    if repo:
        cmd.extend(["-C", repo])
    cmd.extend(args)
    return cmd


def _resolve_commit_oid(commit: str, repo: Optional[str] = None) -> tuple[Optional[str], str]:
    """Resolve a commit ref safely without allowing Git option injection."""
    if not commit or commit.startswith("-"):
        return None, f"Invalid commit reference: {commit!r}"
    try:
        proc = subprocess.run(
            _git_cmd(repo, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}"),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        return None, f"git unavailable: {exc}"
    if proc.returncode != 0:
        return None, proc.stderr.strip() or f"unknown commit {commit!r}"
    oid = proc.stdout.strip()
    if not is_valid_git_oid(oid):
        return None, f"resolved non-OID commit value: {oid!r}"
    return oid, ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-provenance",
        description="Sign commit-bound agent provenance digests in Git trailers and export in-toto statements.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: sign
    sign_p = subparsers.add_parser("sign", help="Sign commit message file with commit-bound agent trailers")
    sign_p.add_argument("message_file", help="Path to commit message file (e.g. .git/COMMIT_EDITMSG)")
    sign_p.add_argument("--key", help="Path to private SSH signing key")
    sign_p.add_argument("--repo", help="Path to Git repository (default: current directory)")
    sign_p.add_argument("--tree", help="Explicit Git tree OID to bind (default: git write-tree)")
    sign_p.add_argument(
        "--parent",
        action="append",
        dest="parents",
        help="Explicit parent commit OID to bind (repeatable)",
    )
    sign_p.add_argument(
        "--no-parents",
        action="store_true",
        help="Explicitly bind zero parents (root commit)",
    )
    sign_p.add_argument(
        "--amend",
        action="store_true",
        help="Bind HEAD's parent(s) instead of HEAD (use when amending a commit)",
    )
    sign_p.add_argument(
        "--allow-insecure-sim",
        action="store_true",
        help="Allow unkeyed sim-sig fallback (non-production testing only)",
    )

    # Subcommand: verify
    verify_p = subparsers.add_parser("verify", help="Verify commit-bound provenance digest and signature")
    verify_p.add_argument("-c", "--commit", default="HEAD", help="Commit ref to inspect (default: HEAD)")
    verify_p.add_argument("--repo", help="Path to Git repository (default: current directory)")
    verify_p.add_argument("--allowed-signers", help="Path to an OpenSSH allowed_signers file or inline public key")
    verify_p.add_argument("--principal", default="git", help="Expected signer principal (default: git)")
    verify_p.add_argument(
        "--allow-insecure-sim",
        action="store_true",
        help="Allow unkeyed sim-sig verification (non-production testing only)",
    )

    # Subcommand: export
    export_p = subparsers.add_parser("export", help="Export an unsigned in-toto statement from commit metadata")
    export_p.add_argument("-c", "--commit", default="HEAD", help="Commit ref to inspect (default: HEAD)")
    export_p.add_argument("--repo", help="Path to Git repository (default: current directory)")

    args = parser.parse_args(argv)

    if args.command == "sign":
        msg_path = Path(args.message_file)
        if not msg_path.exists():
            print(f"Error: Commit message file not found: {msg_path}", file=sys.stderr)
            return 1

        if args.parents and args.no_parents:
            print("Error: --parent and --no-parents cannot be used together", file=sys.stderr)
            return 1
        if args.amend and (args.parents or args.no_parents):
            print("Error: --amend cannot be combined with --parent or --no-parents", file=sys.stderr)
            return 1

        try:
            tree_sha = args.tree if args.tree is not None else resolve_git_tree(repo_dir=args.repo)
            if args.no_parents:
                parents = []
            elif args.parents is not None:
                parents = list(args.parents)
            else:
                parents = resolve_git_parents(repo_dir=args.repo, amend=args.amend)

            raw_msg = msg_path.read_text(encoding="utf-8")
            signer = ProvenanceSigner(key_path=args.key, allow_insecure_sim=args.allow_insecure_sim)
            signed_msg = signer.sign_commit_message(raw_msg, tree_sha=tree_sha, parents=parents)
        except SigningError as exc:
            print(f"Error signing commit message: {exc}", file=sys.stderr)
            return 1

        msg_path.write_text(signed_msg, encoding="utf-8")
        print("[+] Agent provenance trailers appended.")
        return 0

    elif args.command == "verify":
        commit_oid, err = _resolve_commit_oid(args.commit, repo=args.repo)
        if commit_oid is None:
            print(f"Error reading commit {args.commit}: {err}", file=sys.stderr)
            return 1

        # Read tree and ordered parents directly from the commit object so
        # shallow checkouts (.git/shallow grafts) cannot hide real parents,
        # and read %b separately so the subject line cannot be parsed as a trailer.
        try:
            tree_sha, parents = read_git_commit_headers(commit_oid, repo_dir=args.repo)
        except SigningError as exc:
            print(f"Error reading commit {args.commit}: {exc}", file=sys.stderr)
            return 1

        try:
            proc = subprocess.run(
                _git_cmd(args.repo, "log", "-1", "--format=%b", commit_oid),
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            print(f"Error reading commit {args.commit}: git unavailable: {exc}", file=sys.stderr)
            return 1
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace")
            print(f"Error reading commit {args.commit}: {stderr}", file=sys.stderr)
            return 1
        try:
            body = proc.stdout.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            print(f"Error reading commit {args.commit}: commit message is not valid UTF-8 ({exc})", file=sys.stderr)
            return 1

        result = verify_commit_attestation(
            body,
            tree_sha=tree_sha,
            parents=parents,
            public_key=args.allowed_signers,
            principal=args.principal,
            allow_insecure_sim=args.allow_insecure_sim,
        )
        if not result.ok:
            print(f"[-] {result.reason} on commit {args.commit}", file=sys.stderr)
            return result.exit_code

        trailers = result.trailers
        sig = trailers.get("Attestation-Signature", "")
        if sig.startswith("sim-sig:"):
            print("[!] Simulation only. No SSH signature was checked.")
        else:
            print(f"[+] SSH signature verified for commit-bound digest on {args.commit}.")
        print(f"  * Tree:      {tree_sha}")
        print(f"  * Parents:   {' '.join(parents) if parents else 'none'}")
        print(f"  * Digest:    {result.expected_digest}")
        if sig.startswith("sim-sig:"):
            print("Reported agent metadata (simulation only)")
        else:
            print("Verified agent metadata")
        print(f"  * Agent:     {trailers.get('Agent-Identity')}")
        print(f"  * Runtime:   {trailers.get('Agent-Runtime')}")
        print(f"  * Model:     {trailers.get('Agent-Model')}")
        print(f"  * Tier:      {trailers.get('Agent-Tier')}")
        if trailers.get("Agent-Session"):
            print(f"  * Session:   {trailers.get('Agent-Session')}")
        return 0

    elif args.command == "export":
        commit_oid, err = _resolve_commit_oid(args.commit, repo=args.repo)
        if commit_oid is None:
            print(f"Error: {err}", file=sys.stderr)
            return 1

        try:
            tree_sha, parents = read_git_commit_headers(commit_oid, repo_dir=args.repo)
        except SigningError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        try:
            proc = subprocess.run(
                _git_cmd(args.repo, "log", "-1", "--format=%H%x00%an%x00%ct%x00%b", commit_oid),
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            print(f"Error: git unavailable: {exc}", file=sys.stderr)
            return 1
        if proc.returncode != 0:
            stderr = (
                proc.stderr.decode("utf-8", errors="replace")
                if isinstance(proc.stderr, bytes)
                else proc.stderr
            )
            print(f"Error: {stderr}", file=sys.stderr)
            return 1

        if isinstance(proc.stdout, bytes):
            try:
                stdout = proc.stdout.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                print(
                    f"Error: commit message is not valid UTF-8 ({exc})",
                    file=sys.stderr,
                )
                return 1
        else:
            stdout = proc.stdout
        parts = stdout.split("\x00", 3)
        if len(parts) < 4:
            print("Error: unexpected git log output format", file=sys.stderr)
            return 1

        commit_sha = parts[0].strip()
        author = parts[1] or "unknown"
        try:
            commit_ts = float(int(parts[2])) if parts[2].isdigit() else 0.0
        except (ValueError, OverflowError):
            commit_ts = 0.0
        msg = parts[3]

        trailers, duplicate_trailers = _parse_terminal_trailers(msg)
        agent = AgentIdentity(
            agent_id=trailers.get("Agent-Identity", "unknown-agent"),
            runtime=trailers.get("Agent-Runtime", "cli"),
            model_name=trailers.get("Agent-Model", "default"),
            tier=trailers.get("Agent-Tier", "standard"),
            session_id=trailers.get("Agent-Session") or None,
        )
        raw_att_ts = trailers.get("Attestation-Timestamp", "")
        att_ts, canonical_att_ts = _parse_statement_timestamp(raw_att_ts, commit_ts)
        use_commit_bound = (
            trailers.get("Attestation-Version") == "2"
            and is_valid_git_oid(tree_sha)
            and all(is_valid_git_oid(parent) for parent in parents)
        )
        att = CommitAttestation(
            commit_sha=commit_sha,
            repo="current-repo",
            author=author,
            agent=agent,
            timestamp=att_ts,
            signature=trailers.get("Attestation-Signature", ""),
            tree_sha=tree_sha if use_commit_bound else None,
            parents=parents if use_commit_bound else None,
        )
        recorded_digest = trailers.get("Attestation-Digest")
        digest_matches_recorded: Optional[bool] = None
        try:
            if use_commit_bound and canonical_att_ts is not None:
                computed_digest = commit_bound_digest(
                    tree_sha=tree_sha,
                    parents=parents,
                    agent=agent,
                    timestamp=canonical_att_ts,
                )
            else:
                computed_digest = att.payload_digest()
            if recorded_digest is not None:
                expected_parents_str = " ".join(parents) if parents else "none"
                recorded_tree = trailers.get("Attestation-Tree", "")
                recorded_parents = trailers.get("Attestation-Parents", "")
                digest_matches_recorded = (
                    use_commit_bound
                    and not duplicate_trailers
                    and canonical_att_ts is not None
                    and all(key in trailers for key in _AGENT_TRAILER_KEYS)
                    and is_valid_git_oid(recorded_tree)
                    and hmac.compare_digest(recorded_tree, tree_sha)
                    and recorded_parents.isascii()
                    and hmac.compare_digest(recorded_parents, expected_parents_str)
                    and recorded_digest.isascii()
                    and hmac.compare_digest(recorded_digest, computed_digest)
                )
            statement = build_in_toto_statement(
                att,
                recorded_digest=recorded_digest,
                digest_matches_recorded=digest_matches_recorded,
                computed_digest=computed_digest,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(statement, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
