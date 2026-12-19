"""Git trailer signer and verifier using native SSH / Ed25519 keys."""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

from agent_provenance.attestation import AgentIdentity, CommitAttestation


class SigningError(RuntimeError):
    """Raised when cryptographic signing fails or no signing key is configured."""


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
    ) -> str:
        """Append verified agent trailers to a commit message."""
        agent = AgentIdentity.from_env()
        raw_epoch = os.environ.get("SOURCE_DATE_EPOCH")
        timestamp = float(raw_epoch) if raw_epoch is not None else time.time()
        attestation = CommitAttestation(
            commit_sha=commit_sha,
            repo=repo,
            author=author,
            agent=agent,
            timestamp=timestamp,
        )
        attestation.signature = self.sign_digest(attestation.payload_digest())
        trailers = attestation.to_trailers()

        # Ensure message has proper trailer separation
        cleaned = message.rstrip()
        return f"{cleaned}\n\n{trailers}\n"
