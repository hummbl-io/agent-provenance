"""Sign commit-bound agent provenance digests in Git trailers and export in-toto statements."""

__version__ = "0.2.0"
__all__ = [
    "__version__",
    "COMMIT_ATTESTATION_SCHEMA",
    "COMMIT_ATTESTATION_VERSION",
    "AgentIdentity",
    "CommitAttestation",
    "CommitVerificationResult",
    "ProvenanceSigner",
    "SigningError",
    "build_in_toto_statement",
    "commit_bound_digest",
    "extract_trailers",
    "is_valid_git_oid",
    "resolve_git_commit_context",
    "verify_attestation_signature",
    "verify_commit_attestation",
]

from agent_provenance.attestation import (
    COMMIT_ATTESTATION_SCHEMA,
    COMMIT_ATTESTATION_VERSION,
    AgentIdentity,
    CommitAttestation,
    CommitVerificationResult,
    build_in_toto_statement,
    commit_bound_digest,
    extract_trailers,
    is_valid_git_oid,
    verify_attestation_signature,
    verify_commit_attestation,
)
from agent_provenance.signer import ProvenanceSigner, SigningError, resolve_git_commit_context
