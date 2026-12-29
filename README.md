# agent-provenance

[![CI](https://github.com/hummbl-io/agent-provenance/actions/workflows/ci.yml/badge.svg)](https://github.com/hummbl-io/agent-provenance/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-blue.svg)](LICENSE)

Record agent metadata in Git commit trailers, sign a provenance digest with
OpenSSH, and export an in-toto statement.

## What the commands establish

| Command | Result |
| --- | --- |
| `sign` | Binds agent metadata and a timestamp to the staged Git tree (`git write-tree`) and parent commit(s), computes a commit-bound v2 SHA-256 digest, and appends an OpenSSH signature over that digest. Pass `--amend` when amending a commit so `HEAD`'s parent(s) are bound. |
| `verify` | Reads the commit object's Git tree and ordered parent headers directly (`git cat-file commit`, consistent across full and shallow clones), checks `Attestation-Version: 2`, `Attestation-Tree`, and `Attestation-Parents`, recomputes the digest from actual Git metadata and trailers, and verifies the SSH signature over that recomputed digest. Fails closed on tree/parent mismatch, tampered metadata, duplicate provenance trailers, or legacy unbound trailers. |
| `export` | Produces unsigned JSON from commit metadata. It can run independently of verification. |

Commit-bound verification prevents cross-commit trailer replay (different tree
or parent lineage) and tampering with verified agent metadata trailers. It does
not authenticate Git's commit author/committer headers or free-form commit
prose outside the provenance trailers. Use Git's own commit signing and
verification separately when full commit-object authentication is required.

Keep the colon-separated trailers together in the final paragraph of the
commit body, separated from prose by a blank line. The reader accepts both
Git continuation lines and older unindented OpenSSH signature blocks.

Export uses the [SLSA provenance v1 predicate type](https://slsa.dev/spec/v1.2/build-provenance).
A build-level claim requires separate evidence about how the artifact was
built, including the [build platform requirements](https://slsa.dev/spec/v1.2/build-requirements).
Review the JSON before sharing it. It includes the exporting host's name and
uses `current-repo` as a placeholder subject name.

## Install from source

Use Python 3.11 or newer in a virtual environment. The package uses the
Python standard library. The CLI also needs Git and an OpenSSH installation
with [`ssh-keygen -Y sign` and `-Y verify`](https://man.openbsd.org/ssh-keygen.1).

```sh
git clone https://github.com/hummbl-io/agent-provenance.git
cd agent-provenance
python -m pip install .
agent-provenance --version
```

## Sign a message and verify the resulting commit

Set the non-secret labels you intend to publish. These values are examples.

```sh
export COMMIT_AGENT="example-agent"
export AGENT_RUNTIME="cli"
export AGENT_MODEL="example-model"
```

For a Git `commit-msg` hook, set `PROVENANCE_KEY_PATH` to the path of an
approved SSH signing key outside the checkout. The variable is used by
the hook below. Integrate the command with any existing hook and preserve
its checks. Keep the CLI on the hook's PATH.

```sh
#!/bin/sh
: "${PROVENANCE_KEY_PATH:?Set the path to your SSH signing key}"
if [ "${AGENT_PROVENANCE_AMEND:-0}" = "1" ]; then
  agent-provenance sign --amend --key "$PROVENANCE_KEY_PATH" "$1" || exit 1
else
  agent-provenance sign --key "$PROVENANCE_KEY_PATH" "$1" || exit 1
fi
```

Regular `git commit` runs the default branch. When amending a commit, pass
`AGENT_PROVENANCE_AMEND=1` so the hook binds `HEAD`'s parent(s) instead of
`HEAD`:

```sh
AGENT_PROVENANCE_AMEND=1 git commit --amend
```

After the commit, verify it against a trusted
[OpenSSH allowed signers file](https://man.openbsd.org/ssh-keygen.1#ALLOWED_SIGNERS).
Set `PROVENANCE_SIGNERS_PATH` to its path and replace `example-agent` with
the principal authorized by that file. The signer policy is separate from
the displayed agent name.

```sh
agent-provenance verify -c HEAD --allowed-signers "$PROVENANCE_SIGNERS_PATH" --principal example-agent
```

Export to standard output for local inspection.

```sh
agent-provenance export -c HEAD
```

## Report a security concern

Use [private reporting](https://github.com/hummbl-io/agent-provenance/security/advisories/new)
or the [HUMMBL security contact](https://github.com/hummbl-io/.github/blob/main/SECURITY.md).
Send synthetic examples and omit private keys, internal hostnames and real
commit messages.

## License

Dual-licensed under MIT OR Apache-2.0. See [LICENSE](LICENSE), [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
