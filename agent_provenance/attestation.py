"""Agent metadata, Git trailers and in-toto statements."""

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
        return cls(
            agent_id=os.environ.get("COMMIT_AGENT") or os.environ.get("AGENT_ID") or "unknown-agent",
            runtime=os.environ.get("AGENT_RUNTIME") or "cli",
            model_name=os.environ.get("AGENT_MODEL") or "default-model",
            tier=os.environ.get("AGENT_TIER") or "standard",
            session_id=os.environ.get("AGENT_SESSION_ID"),
        )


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

    def payload_digest(self) -> str:
        """Compute deterministic canonical SHA256 of the attestation claims."""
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


def build_in_toto_statement(attestation: CommitAttestation) -> Dict[str, Any]:
    """Generate an in-toto statement using the SLSA provenance v1 predicate type."""
    digest = attestation.payload_digest()
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": attestation.repo,
                "digest": {"sha1": attestation.commit_sha, "attestationSha256": digest},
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
                "internalParameters": {
                    "host": socket.gethostname(),
                    "timestamp": attestation.timestamp,
                },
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


def extract_trailers(commit_message: str) -> Dict[str, str]:
    """Read a terminal trailer paragraph or a standalone trailer block."""
    # Git delimits lines with LF. Preserve Unicode separators inside labels.
    text = commit_message.replace("\r\n", "\n").rstrip(" \t\n")
    lines = re.split(r"\n(?:[ \t]*\n)+", text)[-1].split("\n")
    trailers: Dict[str, str] = {}
    pattern = re.compile(r"([A-Za-z0-9-]+)[ \t]*:(.*)")
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if index > 1 and line.startswith((" ", "\t")):
            continue  # Continuation of another trailer.
        match = pattern.fullmatch(line)
        if not match:
            return {}  # Prose disqualifies the paragraph.
        name, value = match[1], match[2].strip(" \t")
        if not value or not re.fullmatch(r"(Agent|Attestation)-[A-Za-z]+", name):
            continue
        if name == "Attestation-Signature" and value == _SSH_BEGIN:
            # A malformed block must invalidate any earlier signature.
            value, index = _read_ssh_block(lines, index)
        trailers[name] = value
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
        if not allow_insecure_sim:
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
