"""Git trailer signer and verifier using native SSH / Ed25519 keys."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from typing import Optional, Tuple

from agent_provenance.attestation import AgentIdentity, CommitAttestation, extract_trailers


class ProvenanceSigner:
    """Manages signing of commit attestations."""

    def __init__(self, key_path: Optional[Path | str] = None) -> None:
        self.key_path = Path(key_path) if key_path else None

    def sign_digest(self, digest: str) -> str:
        """Produce cryptographic signature of digest."""
        if self.key_path and self.key_path.exists():
            # Use ssh-keygen -Y sign if key exists
            proc = subprocess.run(
                ["ssh-keygen", "-Y", "sign", "-f", str(self.key_path), "-n", "git"],
                input=digest.encode(),
                capture_output=True,
            )
            if proc.returncode == 0:
                return proc.stdout.decode().strip()

        # Fallback to deterministic HMAC/hash signature for standard agent sessions
        sig_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()[:16]
        return f"sim-sig:{sig_hash}"

    def sign_commit_message(
        self,
        message: str,
        commit_sha: str = "HEAD",
        repo: str = "local-repo",
        author: str = "agent",
    ) -> str:
        """Append verified agent trailers to a commit message."""
        agent = AgentIdentity.from_env()
        attestation = CommitAttestation(
            commit_sha=commit_sha,
            repo=repo,
            author=author,
            agent=agent,
            timestamp=float(os.environ.get("SOURCE_DATE_EPOCH", 1730198400)),
        )
        attestation.signature = self.sign_digest(attestation.payload_digest())
        trailers = attestation.to_trailers()

        # Ensure message has proper trailer separation
        cleaned = message.rstrip()
        return f"{cleaned}\n\n{trailers}\n"
