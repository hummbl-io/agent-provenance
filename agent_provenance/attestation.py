"""Agent metadata, commit-bound Git trailers, and in-toto statements."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

COMMIT_ATTESTATION_VERSION = "2"
COMMIT_ATTESTATION_SCHEMA = "hummbl.agent-provenance.commit-attestation.v2"

_GIT_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CANONICAL_UINT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_PROVENANCE_TRAILER_NAME_RE = re.compile(r"(Agent|Attestation)-[A-Za-z]+")
_TRAILER_LINE_RE = re.compile(r"([A-Za-z0-9-]+)[ \t]*:(.*)")


def is_valid_git_oid(value: str) -> bool:
    """Return True if value is a lowercase 40-hex (SHA-1) or 64-hex (SHA-256) Git OID."""
    return isinstance(value, str) and bool(_GIT_OID_RE.fullmatch(value))


def _validate_git_oid(value: str, label: str) -> str:
    if not is_valid_git_oid(value):
        raise ValueError(f"Invalid {label}: expected 40- or 64-char lowercase hex Git object ID")
    return value


def _normalize_trailer_value(value: str, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Invalid {label}: expected string")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {label}: control characters CR, LF, and NUL are forbidden")
    normalized = value.strip(" \t")
    if not normalized and not allow_empty:
        raise ValueError(f"Invalid {label}: value must not be empty")
    return normalized


@dataclass
class AgentIdentity:
    agent_id: str
    runtime: str
    model_name: str
    tier: str = "standard"
    session_id: Optional[str] = None

    @classmethod
    def from_env(cls) -> AgentIdentity:
        """Derive agent identity from standard fleet environment variables."""
        raw_session = os.environ.get("AGENT_SESSION_ID")
        session_id = raw_session if raw_session else None
        return cls(
            agent_id=os.environ.get("COMMIT_AGENT") or os.environ.get("AGENT_ID") or "unknown-agent",
            runtime=os.environ.get("AGENT_RUNTIME") or "cli",
            model_name=os.environ.get("AGENT_MODEL") or "default-model",
            tier=os.environ.get("AGENT_TIER") or "standard",
            session_id=session_id,
        )


def commit_bound_digest(
    *,
    tree_sha: str,
    parents: List[str],
    agent: AgentIdentity,
    timestamp: int,
) -> str:
    """Compute canonical SHA-256 bound to Git tree, parent lineage, agent metadata, and timestamp."""
    validated_tree = _validate_git_oid(tree_sha, "tree_sha")
    validated_parents = [_validate_git_oid(parent, "parent") for parent in parents]
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("Invalid timestamp: expected non-negative integer epoch seconds")

    agent_id = _normalize_trailer_value(agent.agent_id, "agent_id")
    runtime = _normalize_trailer_value(agent.runtime, "runtime")
    model_name = _normalize_trailer_value(agent.model_name, "model_name")
    tier = _normalize_trailer_value(agent.tier, "tier")
    if agent.session_id is None:
        session_id: Optional[str] = None
    else:
        normalized_session = _normalize_trailer_value(agent.session_id, "session_id", allow_empty=True)
        session_id = normalized_session or None

    canonical = {
        "schema": COMMIT_ATTESTATION_SCHEMA,
        "tree_sha": validated_tree,
        "parents": validated_parents,
        "agent": {
            "agent_id": agent_id,
            "runtime": runtime,
            "model_name": model_name,
            "tier": tier,
            "session_id": session_id,
        },
        "timestamp": timestamp,
    }
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class CommitAttestation:
    commit_sha: str
    repo: str
    author: str
    agent: AgentIdentity
    timestamp: float
    files_modified: List[Dict[str, str]] = field(default_factory=list)  # path -> sha256
    prompt_context_hash: str = ""
    signature: str = ""
    tree_sha: Optional[str] = None
    parents: Optional[List[str]] = None

    def payload_digest(self) -> str:
        """Compute deterministic canonical SHA256 of the attestation claims."""
        if self.tree_sha is not None:
            return commit_bound_digest(
                tree_sha=self.tree_sha,
                parents=list(self.parents or []),
                agent=self.agent,
                timestamp=int(self.timestamp),
            )
        canonical = {
            "commit_sha": self.commit_sha,
            "repo": self.repo,
            "author": self.author,
            "agent": asdict(self.agent),
            "timestamp": int(self.timestamp),
            "files_modified": sorted(self.files_modified, key=lambda x: x.get("path", "")),
            "prompt_context_hash": self.prompt_context_hash,
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def to_trailers(self) -> str:
        """Generate git commit trailer block."""
        if self.tree_sha is not None:
            digest = self.payload_digest()
            agent_id = _normalize_trailer_value(self.agent.agent_id, "agent_id")
            runtime = _normalize_trailer_value(self.agent.runtime, "runtime")
            model_name = _normalize_trailer_value(self.agent.model_name, "model_name")
            tier = _normalize_trailer_value(self.agent.tier, "tier")
            session_id = (
                _normalize_trailer_value(self.agent.session_id, "session_id", allow_empty=True)
                if self.agent.session_id is not None
                else ""
            )
            parent_list = list(self.parents or [])
            parents_value = " ".join(parent_list) if parent_list else "none"
            lines = [
                f"Agent-Identity: {agent_id}",
                f"Agent-Runtime: {runtime}",
                f"Agent-Model: {model_name}",
                f"Agent-Tier: {tier}",
            ]
            if session_id:
                lines.append(f"Agent-Session: {session_id}")
            lines.extend(
                [
                    f"Attestation-Version: {COMMIT_ATTESTATION_VERSION}",
                    f"Attestation-Tree: {self.tree_sha}",
                    f"Attestation-Parents: {parents_value}",
                    f"Attestation-Timestamp: {int(self.timestamp)}",
                    f"Attestation-Digest: {digest}",
                ]
            )
        else:
            lines = [
                f"Agent-Identity: {self.agent.agent_id}",
                f"Agent-Runtime: {self.agent.runtime}",
                f"Agent-Model: {self.agent.model_name}",
                f"Attestation-Digest: {self.payload_digest()}",
            ]
        if self.signature:
            # Git requires whitespace at the start of each continuation line.
            folded = "\n ".join(self.signature.splitlines())
            lines.append(f"Attestation-Signature: {folded}")
        return "\n".join(lines)


def build_in_toto_statement(
    attestation: CommitAttestation,
    *,
    recorded_digest: Optional[str] = None,
    digest_matches_recorded: Optional[bool] = None,
    computed_digest: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate an in-toto v1 statement with SLSA provenance v1 predicate.

    Uses the in-toto DigestSet ``gitCommit`` key (valid for both 40-hex SHA-1
    and 64-hex SHA-256 Git commit object IDs) for ``subject[0].digest`` so every
    subject digest entry identifies the exact commit artifact. Attestation claim
    digests, tree/parent bindings, and recorded-vs-computed consistency live in
    ``predicate.buildDefinition.internalParameters``.
    """
    digest = computed_digest if computed_digest is not None else attestation.payload_digest()
    subject_digest: Dict[str, str] = {"gitCommit": attestation.commit_sha}
    internal_params: Dict[str, Any] = {
        "host": socket.gethostname(),
        "timestamp": attestation.timestamp,
        "attestationSha256": digest,
    }
    if attestation.tree_sha is not None:
        internal_params["gitTree"] = attestation.tree_sha
    if attestation.parents is not None:
        internal_params["gitParents"] = list(attestation.parents)
    if recorded_digest is not None:
        internal_params["recordedAttestationSha256"] = recorded_digest
    if digest_matches_recorded is not None:
        internal_params["digestMatchesRecorded"] = digest_matches_recorded
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": attestation.repo,
                "digest": subject_digest,
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://hummbl.io/provenance/agent-execution/v1",
                "externalParameters": {
                    "agent": asdict(attestation.agent),
                    "prompt_context_hash": attestation.prompt_context_hash,
                },
                "internalParameters": internal_params,
            },
            "runDetails": {
                "builder": {
                    "id": f"https://hummbl.io/agents/{attestation.agent.agent_id}",
                    "version": {"runtime": attestation.agent.runtime},
                },
                "metadata": {
                    "invocationId": attestation.agent.session_id or digest[:16],
                    "startedOn": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(attestation.timestamp)),
                },
            },
        },
    }


_SSH_BEGIN = "-----BEGIN SSH SIGNATURE-----"
_SSH_END = "-----END SSH SIGNATURE-----"


def _read_ssh_block(lines: list[str], start: int) -> tuple[str, int]:
    """Restore OpenSSH armor from folded trailers or older unindented messages."""
    block = [_SSH_BEGIN]
    for index in range(start, len(lines)):
        line = lines[index].strip(" \t")
        if line == _SSH_END:
            signature = "\n".join([*block, line]) if len(block) > 1 else ""
            return signature, index + 1
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", line):
            return "", index
        block.append(line)
    return "", len(lines)


def _parse_terminal_trailers(commit_message: str) -> tuple[Dict[str, str], List[str]]:
    """Parse terminal trailer paragraph and report duplicate provenance keys."""
    # Git delimits lines with LF. Preserve Unicode separators inside labels.
    text = commit_message.replace("\r\n", "\n").rstrip(" \t\n")
    lines = re.split(r"\n(?:[ \t]*\n)+", text)[-1].split("\n")
    trailers: Dict[str, str] = {}
    duplicates: List[str] = []
    seen_provenance: set[str] = set()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if index > 1 and line.startswith((" ", "\t")):
            continue  # Continuation of another trailer.
        match = _TRAILER_LINE_RE.fullmatch(line)
        if not match:
            return {}, []  # Prose disqualifies the paragraph.
        name, value = match[1], match[2].strip(" \t")
        if not _PROVENANCE_TRAILER_NAME_RE.fullmatch(name):
            continue
        if name in seen_provenance and name not in duplicates:
            duplicates.append(name)
        seen_provenance.add(name)
        if not value:
            continue
        if name == "Attestation-Signature" and value == _SSH_BEGIN:
            # A malformed block must invalidate any earlier signature.
            value, index = _read_ssh_block(lines, index)
        trailers[name] = value
    return trailers, duplicates


def extract_trailers(commit_message: str) -> Dict[str, str]:
    """Read a terminal trailer paragraph or a standalone trailer block."""
    trailers, _ = _parse_terminal_trailers(commit_message)
    return trailers


def verify_attestation_signature(
    digest: str,
    signature: str,
    public_key: Optional[str] = None,
    *,
    principal: str = "git",
    namespace: str = "git",
    allow_insecure_sim: bool = False,
) -> bool:
    """Verify cryptographic signature against digest (fail-closed).

    Args:
        digest: Hex SHA-256 payload digest.
        signature: Detached SSH signature armor (or ``sim-sig:...`` when explicitly opted in).
        public_key: Path to an ``allowed_signers`` file or an inline public key line
            (``<principal> <key-type> <base64-key>`` or ``<key-type> <base64-key>``).
        principal: Signer identity / principal expected by ``ssh-keygen -Y verify``.
        namespace: Signature namespace (default: ``"git"``).
        allow_insecure_sim: Must be explicitly ``True`` to accept unkeyed ``sim-sig:``
            test signatures. Defaults to ``False`` (fail-closed).
    """
    if not digest or not signature:
        return False

    if signature.startswith("sim-sig:"):
        if not allow_insecure_sim or not signature.isascii():
            return False
        expected = f"sim-sig:{hashlib.sha256(digest.encode('utf-8')).hexdigest()[:16]}"
        return hmac.compare_digest(signature, expected)

    if "-----BEGIN SSH SIGNATURE-----" not in signature:
        return False

    if not public_key:
        return False

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        sig_path = tmp / "att.sig"
        sig_path.write_text(signature.strip() + "\n", encoding="utf-8")

        pub_path = Path(public_key)
        if pub_path.is_file():
            allowed_signers_path = pub_path
        else:
            allowed_signers_path = tmp / "allowed_signers"
            line = public_key.strip()
            if line.startswith(("ssh-", "ecdsa-", "sk-")):
                line = f"{principal} {line}"
            allowed_signers_path.write_text(line + "\n", encoding="utf-8")

        try:
            proc = subprocess.run(
                [
                    "ssh-keygen",
                    "-Y",
                    "verify",
                    "-f",
                    str(allowed_signers_path),
                    "-I",
                    principal,
                    "-n",
                    namespace,
                    "-s",
                    str(sig_path),
                ],
                input=digest.encode("utf-8"),
                capture_output=True,
                check=False,
            )
        except OSError:
            return False

        return proc.returncode == 0


@dataclass(frozen=True)
class CommitVerificationResult:
    """Structured result of commit-bound provenance verification."""

    ok: bool
    reason: str
    exit_code: int
    expected_digest: str = ""
    recorded_digest: str = ""
    trailers: Dict[str, str] = field(default_factory=dict)


def verify_commit_attestation(
    commit_message: str,
    *,
    tree_sha: str,
    parents: List[str],
    public_key: Optional[str] = None,
    principal: str = "git",
    namespace: str = "git",
    allow_insecure_sim: bool = False,
) -> CommitVerificationResult:
    """Verify commit-bound trailers by recomputing the digest from Git tree, parents, and metadata."""
    try:
        validated_tree = _validate_git_oid(tree_sha, "tree_sha")
        validated_parents = [_validate_git_oid(parent, "parent") for parent in parents]
    except ValueError as exc:
        return CommitVerificationResult(ok=False, reason=str(exc), exit_code=1)

    trailers, duplicates = _parse_terminal_trailers(commit_message)
    if not trailers.get("Agent-Identity"):
        return CommitVerificationResult(
            ok=False,
            reason="No Agent-Identity trailer found",
            exit_code=2,
            trailers=trailers,
        )

    if duplicates:
        return CommitVerificationResult(
            ok=False,
            reason=f"Duplicate provenance trailer(s): {', '.join(duplicates)}",
            exit_code=3,
            trailers=trailers,
        )

    version = trailers.get("Attestation-Version", "")
    if version != COMMIT_ATTESTATION_VERSION:
        return CommitVerificationResult(
            ok=False,
            reason=(
                f"Missing or unsupported Attestation-Version {version!r} "
                f"(commit-bound v{COMMIT_ATTESTATION_VERSION} trailers required)"
            ),
            exit_code=3,
            trailers=trailers,
        )

    for required_field in ("Agent-Runtime", "Agent-Model", "Agent-Tier"):
        if not trailers.get(required_field):
            return CommitVerificationResult(
                ok=False,
                reason=f"Missing required trailer: {required_field}",
                exit_code=3,
                trailers=trailers,
            )

    recorded_tree = trailers.get("Attestation-Tree", "")
    if not is_valid_git_oid(recorded_tree) or not hmac.compare_digest(recorded_tree, validated_tree):
        return CommitVerificationResult(
            ok=False,
            reason="Attestation-Tree does not match commit tree",
            exit_code=3,
            trailers=trailers,
        )

    expected_parents = " ".join(validated_parents) if validated_parents else "none"
    recorded_parents = trailers.get("Attestation-Parents", "")
    valid_recorded_parents = recorded_parents == "none" or (
        bool(recorded_parents) and all(is_valid_git_oid(p) for p in recorded_parents.split(" "))
    )
    if not valid_recorded_parents or not hmac.compare_digest(recorded_parents, expected_parents):
        return CommitVerificationResult(
            ok=False,
            reason="Attestation-Parents does not match commit parents",
            exit_code=3,
            trailers=trailers,
        )

    raw_timestamp = trailers.get("Attestation-Timestamp", "")
    if not _CANONICAL_UINT_RE.fullmatch(raw_timestamp):
        return CommitVerificationResult(
            ok=False,
            reason="Missing or invalid Attestation-Timestamp trailer",
            exit_code=3,
            trailers=trailers,
        )

    recorded_digest = trailers.get("Attestation-Digest", "")
    if not _SHA256_HEX_RE.fullmatch(recorded_digest):
        return CommitVerificationResult(
            ok=False,
            reason="Missing or invalid Attestation-Digest trailer",
            exit_code=3,
            recorded_digest=recorded_digest,
            trailers=trailers,
        )

    agent = AgentIdentity(
        agent_id=trailers["Agent-Identity"],
        runtime=trailers["Agent-Runtime"],
        model_name=trailers["Agent-Model"],
        tier=trailers["Agent-Tier"],
        session_id=trailers.get("Agent-Session") or None,
    )
    try:
        expected_digest = commit_bound_digest(
            tree_sha=validated_tree,
            parents=validated_parents,
            agent=agent,
            timestamp=int(raw_timestamp),
        )
    except ValueError as exc:
        return CommitVerificationResult(
            ok=False,
            reason=str(exc),
            exit_code=3,
            recorded_digest=recorded_digest,
            trailers=trailers,
        )

    if not hmac.compare_digest(expected_digest, recorded_digest):
        return CommitVerificationResult(
            ok=False,
            reason="Attestation-Digest does not match recomputed commit-bound digest",
            exit_code=3,
            expected_digest=expected_digest,
            recorded_digest=recorded_digest,
            trailers=trailers,
        )

    sig = trailers.get("Attestation-Signature", "")
    if not verify_attestation_signature(
        expected_digest,
        sig,
        public_key=public_key,
        principal=principal,
        namespace=namespace,
        allow_insecure_sim=allow_insecure_sim,
    ):
        return CommitVerificationResult(
            ok=False,
            reason="Invalid attestation signature",
            exit_code=3,
            expected_digest=expected_digest,
            recorded_digest=recorded_digest,
            trailers=trailers,
        )

    return CommitVerificationResult(
        ok=True,
        reason="verified",
        exit_code=0,
        expected_digest=expected_digest,
        recorded_digest=recorded_digest,
        trailers=trailers,
    )
