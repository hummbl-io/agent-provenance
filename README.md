# agent-provenance

[![CI](https://github.com/hummbl-dev/agent-provenance/actions/workflows/ci.yml/badge.svg)](https://github.com/hummbl-dev/agent-provenance/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> SLSA-compliant provenance attestation generator and git commit trailer signer for autonomous AI agents.

## Overview

When autonomous agents contribute code to git repositories, organizations require cryptographically signed provenance tracking which agent, model tier, runtime environment, and prompt session produced every commit.

`agent-provenance` provides:
- **Git Commit Trailers**: Automated appending and verification of `Agent-Identity`, `Agent-Runtime`, `Agent-Model`, `Attestation-Digest`, and `Attestation-Signature` trailers.
- **In-toto v1.0 & SLSA v1.0 Statements**: Export machine-readable SLSA Build Level 3 provenance statements for software supply chain security.
- **Zero Third-Party Dependencies**: Pure Python 3.11+ standard library. Compatible with native SSH / Ed25519 commit signing.

## Installation

```bash
pip install agent-provenance
```

Or install from source:

```bash
git clone https://github.com/hummbl-dev/agent-provenance.git
cd agent-provenance
pip install .
```

## Quick Start

### 1. Configure Agent Environment
Set your agent environment variables (automatically set by agent harnesses):
```bash
export COMMIT_AGENT="agy"
export AGENT_RUNTIME="antigravity"
export AGENT_MODEL="claude-3-7-sonnet"
export AGENT_TIER="pro"
```

### 2. Sign Commit in Git Hook
Add to `.git/hooks/commit-msg`:
```bash
#!/bin/sh
python -m agent_provenance.cli sign "$1"
```

### 3. Verify Commit Provenance
Verify the trailers and attestation on any commit:
```bash
agent-provenance verify -c HEAD
```

### 4. Export SLSA In-Toto Statement
Generate the canonical in-toto v1.0 Statement with SLSA Build Level 3 predicate:
```bash
agent-provenance export -c HEAD > provenance.json
```

## License

Apache-2.0
