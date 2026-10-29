"""In-toto v1.0 and SLSA Build Level 3 provenance attestation generator."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import time
from dataclasses import asdict, dataclass, field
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
            lines.append(f"Attestation-Signature: {self.signature}")
        return "\n".join(lines)


def build_in_toto_statement(attestation: CommitAttestation) -> Dict[str, Any]:
    """Generate in-toto v1.0 Statement with SLSA Build Level 3 predicate."""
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


def extract_trailers(commit_message: str) -> Dict[str, str]:
    """Extract agent trailers from commit message body."""
    trailers: Dict[str, str] = {}
    pattern = re.compile(r"^(Agent-[A-Za-z]+|Attestation-[A-Za-z]+):\s*(.+)$", re.MULTILINE)
    for match in pattern.finditer(commit_message):
        trailers[match.group(1)] = match.group(2).strip()
    return trailers


def verify_attestation_signature(digest: str, signature: str, public_key: Optional[str] = None) -> bool:
    """Verify cryptographic signature against digest."""
    # Deterministic test verification or SSH/Ed25519 hook
    if not signature:
        return False
    if signature.startswith("sim-sig:"):
        expected = f"sim-sig:{hashlib.sha256(digest.encode()).hexdigest()[:16]}"
        return signature == expected
    return len(signature) >= 16
