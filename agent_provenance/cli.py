"""CLI interface for agent-provenance."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from agent_provenance import __version__
from agent_provenance.attestation import (
    AgentIdentity,
    CommitAttestation,
    build_in_toto_statement,
    extract_trailers,
    verify_attestation_signature,
)
from agent_provenance.signer import ProvenanceSigner, SigningError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-provenance",
        description="Sign agent provenance digests in Git trailers and export in-toto statements.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: sign
    sign_p = subparsers.add_parser("sign", help="Sign commit message file with agent trailers")
    sign_p.add_argument("message_file", help="Path to commit message file (e.g. .git/COMMIT_EDITMSG)")
    sign_p.add_argument("--key", help="Path to private SSH signing key")
    sign_p.add_argument(
        "--allow-insecure-sim",
        action="store_true",
        help="Allow unkeyed sim-sig fallback (non-production testing only)",
    )

    # Subcommand: verify
    verify_p = subparsers.add_parser("verify", help="Check the signature over the recorded digest")
    verify_p.add_argument("-c", "--commit", default="HEAD", help="Commit ref to inspect (default: HEAD)")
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

    args = parser.parse_args(argv)

    if args.command == "sign":
        msg_path = Path(args.message_file)
        if not msg_path.exists():
            print(f"Error: Commit message file not found: {msg_path}", file=sys.stderr)
            return 1

        raw_msg = msg_path.read_text(encoding="utf-8")
        signer = ProvenanceSigner(key_path=args.key, allow_insecure_sim=args.allow_insecure_sim)
        try:
            signed_msg = signer.sign_commit_message(raw_msg)
        except SigningError as exc:
            print(f"Error signing commit message: {exc}", file=sys.stderr)
            return 1
        msg_path.write_text(signed_msg, encoding="utf-8")
        print("[+] Agent provenance trailers appended.")
        return 0

    elif args.command == "verify":
        # Request only the body so a subject cannot be read as a trailer.
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%b", args.commit],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"Error reading commit {args.commit}: {proc.stderr}", file=sys.stderr)
            return 1

        trailers = extract_trailers(proc.stdout)
        if not trailers.get("Agent-Identity"):
            print(f"[-] No Agent-Identity trailer found on commit {args.commit}", file=sys.stderr)
            return 2

        digest = trailers.get("Attestation-Digest", "")
        sig = trailers.get("Attestation-Signature", "")
        if not verify_attestation_signature(
            digest,
            sig,
            public_key=args.allowed_signers,
            principal=args.principal,
            allow_insecure_sim=args.allow_insecure_sim,
        ):
            print(f"[-] Invalid attestation signature on commit {args.commit}", file=sys.stderr)
            return 3

        if sig.startswith("sim-sig:"):
            print("[!] Simulation only. No SSH signature was checked.")
        else:
            print(f"[+] SSH signature verified for the recorded digest on {args.commit}.")
        print(f"  * Digest:    {digest}")
        print("Reported agent metadata")
        print(f"  * Agent:     {trailers.get('Agent-Identity')}")
        print(f"  * Runtime:   {trailers.get('Agent-Runtime')}")
        print(f"  * Model:     {trailers.get('Agent-Model')}")
        return 0

    elif args.command == "export":
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%H%x09%an%x09%ct%x09%b", args.commit],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            print(f"Error: {proc.stderr}", file=sys.stderr)
            return 1

        parts = proc.stdout.split("\t", 3)
        commit_sha = parts[0]
        author = parts[1] if len(parts) > 1 else "unknown"
        commit_ts = float(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0.0
        msg = parts[3] if len(parts) > 3 else ""

        trailers = extract_trailers(msg)
        agent = AgentIdentity(
            agent_id=trailers.get("Agent-Identity", "unknown-agent"),
            runtime=trailers.get("Agent-Runtime", "cli"),
            model_name=trailers.get("Agent-Model", "default"),
        )
        att = CommitAttestation(
            commit_sha=commit_sha,
            repo="current-repo",
            author=author,
            agent=agent,
            timestamp=commit_ts,
            signature=trailers.get("Attestation-Signature", ""),
        )
        statement = build_in_toto_statement(att)
        print(json.dumps(statement, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
