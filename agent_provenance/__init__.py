"""agent-provenance: SLSA-compliant provenance attestation and git commit signer for AI agents."""

__version__ = "0.1.0"
__all__ = [
    "__version__",
    "AgentIdentity",
    "CommitAttestation",
    "ProvenanceSigner",
    "SigningError",
    "build_in_toto_statement",
    "verify_attestation_signature",
    "extract_trailers",
]

from agent_provenance.attestation import (
    AgentIdentity,
    CommitAttestation,
    build_in_toto_statement,
    extract_trailers,
    verify_attestation_signature,
)
from agent_provenance.signer import ProvenanceSigner, SigningError
