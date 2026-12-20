"""Unit tests for agent-provenance."""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_provenance.attestation import (
    AgentIdentity,
    CommitAttestation,
    build_in_toto_statement,
    extract_trailers,
    verify_attestation_signature,
)
from agent_provenance.cli import main
from agent_provenance.signer import ProvenanceSigner, SigningError


class TestAgentIdentity(unittest.TestCase):
    def test_from_env_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            identity = AgentIdentity.from_env()
            self.assertEqual(identity.agent_id, "unknown-agent")
            self.assertEqual(identity.runtime, "cli")
            self.assertEqual(identity.tier, "standard")

    def test_from_env_configured(self):
        env = {
            "COMMIT_AGENT": "agy",
            "AGENT_RUNTIME": "antigravity",
            "AGENT_MODEL": "claude-3-7-sonnet",
            "AGENT_TIER": "pro",
            "AGENT_SESSION_ID": "sess-12345",
        }
        with patch.dict(os.environ, env, clear=True):
            identity = AgentIdentity.from_env()
            self.assertEqual(identity.agent_id, "agy")
            self.assertEqual(identity.runtime, "antigravity")
            self.assertEqual(identity.model_name, "claude-3-7-sonnet")
            self.assertEqual(identity.tier, "pro")
            self.assertEqual(identity.session_id, "sess-12345")


class TestCommitAttestation(unittest.TestCase):
    def setUp(self):
        self.agent = AgentIdentity(
            agent_id="test-agent",
            runtime="cli",
            model_name="gemini-2.5-pro",
            tier="frontier",
            session_id="session-xyz",
        )
        self.attestation = CommitAttestation(
            commit_sha="abcdef1234567890",
            repo="hummbl-dev/agent-provenance",
            author="hummbl-dev",
            agent=self.agent,
            timestamp=1730000000.0,
            files_modified=[{"path": "README.md", "sha256": "hash1"}],
            prompt_context_hash="prompt-hash-123",
        )

    def test_payload_digest_deterministic(self):
        d1 = self.attestation.payload_digest()
        d2 = self.attestation.payload_digest()
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), 64)

    def test_to_trailers_and_extraction(self):
        self.attestation.signature = "sim-sig:abcd1234efgh5678"
        trailers_text = self.attestation.to_trailers()
        self.assertIn("Agent-Identity: test-agent", trailers_text)
        self.assertIn("Agent-Runtime: cli", trailers_text)
        self.assertIn("Attestation-Digest: ", trailers_text)
        self.assertIn("Attestation-Signature: sim-sig:abcd1234efgh5678", trailers_text)

        parsed = extract_trailers(f"feat: some commit\n\n{trailers_text}")
        self.assertEqual(parsed.get("Agent-Identity"), "test-agent")
        self.assertEqual(parsed.get("Attestation-Signature"), "sim-sig:abcd1234efgh5678")

    def test_read_legacy_multiline_signature(self):
        signature = "-----BEGIN SSH SIGNATURE-----\nYWJj\n-----END SSH SIGNATURE-----"
        message = f"test: example\n\nAttestation-Signature: {signature}\nAgent-Model: sample\n"
        trailers = extract_trailers(message.replace("\n", "\r\n"))
        self.assertEqual(trailers["Attestation-Signature"], signature)
        self.assertEqual(trailers["Agent-Model"], "sample")

    def test_only_final_trailer_paragraph_supplies_metadata(self):
        example = "test: explain a record\n\nAgent-Identity: example\nAttestation-Digest: example"
        self.assertEqual(extract_trailers(example + "\n\nEnd of example.\n"), {})
        self.assertEqual(extract_trailers(example + "\nEnd of example.\n"), {})
        message = example + "\n \n\nAgent-Identity: actual\nSigned-off-by: contributor\n\n"
        self.assertEqual(extract_trailers(message), {"Agent-Identity": "actual"})

    def test_label_text_and_nonempty_values_are_preserved(self):
        label = "first\u2028second"
        message = (
            f"Agent-Model: {label}\nAgent-Identity: example\nAgent-Identity: \t\n"
            "Attestation-Signature: present\nAttestation-Signature:\n"
        )
        trailers = extract_trailers(message)
        self.assertEqual(trailers["Agent-Model"], label)
        self.assertEqual(trailers["Agent-Identity"], "example")
        self.assertEqual(trailers["Attestation-Signature"], "present")

    def test_incomplete_block_stops_at_next_trailer(self):
        trailers = extract_trailers(
            "Attestation-Signature: earlier\n"
            "Attestation-Signature: -----BEGIN SSH SIGNATURE-----\n YWJj\nAgent-Model: sample\n"
        )
        self.assertFalse(trailers.get("Attestation-Signature"))
        self.assertEqual(trailers["Agent-Model"], "sample")

    def test_build_in_toto_statement(self):
        stmt = build_in_toto_statement(self.attestation)
        self.assertEqual(stmt["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(stmt["predicateType"], "https://slsa.dev/provenance/v1")
        self.assertEqual(stmt["subject"][0]["name"], "hummbl-dev/agent-provenance")
        self.assertEqual(stmt["subject"][0]["digest"]["sha1"], "abcdef1234567890")
        self.assertIn("buildDefinition", stmt["predicate"])
        self.assertEqual(stmt["predicate"]["runDetails"]["builder"]["id"], "https://hummbl.io/agents/test-agent")

    def test_signature_verification_fail_closed_defaults(self):
        digest = self.attestation.payload_digest()
        # Rejects arbitrary strings >= 16 chars (previously accepted by len >= 16 bug)
        self.assertFalse(verify_attestation_signature(digest, "a" * 32))
        self.assertFalse(verify_attestation_signature(digest, "forged-signature-payload"))
        self.assertFalse(verify_attestation_signature(digest, ""))

        # Unkeyed sim-sig is rejected by default
        sim_signer = ProvenanceSigner(allow_insecure_sim=True)
        sim_sig = sim_signer.sign_digest(digest)
        self.assertFalse(verify_attestation_signature(digest, sim_sig))

        # Only accepted when explicitly opted in AND digest matches
        self.assertTrue(verify_attestation_signature(digest, sim_sig, allow_insecure_sim=True))
        self.assertFalse(
            verify_attestation_signature(digest, "sim-sig:wronghash123456", allow_insecure_sim=True)
        )

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_ssh_ed25519_sign_and_verify_roundtrip(self):
        digest = self.attestation.payload_digest()
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "id_ed25519"
            gen = subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key_path), "-q"],
                capture_output=True,
                check=False,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr.decode("utf-8", errors="replace"))
            pub_key = (Path(tmpdir) / "id_ed25519.pub").read_text(encoding="utf-8").strip()

            signer = ProvenanceSigner(key_path=key_path)
            sig = signer.sign_digest(digest)
            self.assertIn("-----BEGIN SSH SIGNATURE-----", sig)

            # Fails closed without public_key
            self.assertFalse(verify_attestation_signature(digest, sig))
            # Verifies with matching public_key
            self.assertTrue(verify_attestation_signature(digest, sig, public_key=pub_key))
            # Rejects tampered digest
            self.assertFalse(verify_attestation_signature(digest[:-1] + "0", sig, public_key=pub_key))


class TestSignerAndCLI(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_cli_signed_message_round_trip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            key = Path(tmpdir) / "test_key"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                check=True, capture_output=True,
            )
            allowed = Path(tmpdir) / "allowed_signers"
            allowed.write_text("example " + key.with_suffix(".pub").read_text(encoding="utf-8"), encoding="utf-8")
            message = Path(tmpdir) / "COMMIT_EDITMSG"
            message.write_text("test: example\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--key", str(key), str(message)]), 0)
            signed = message.read_text(encoding="utf-8")
            parsed = subprocess.run(
                ["git", "-c", "trailer.separators=:", "interpret-trailers", "--only-trailers", "--only-input"],
                input=signed, text=True, capture_output=True, check=True,
            )
            self.assertIn("Attestation-Signature:", parsed.stdout)
            self.assertEqual(extract_trailers(parsed.stdout), extract_trailers(signed))

            # Supply the commit message without creating a Git commit. OpenSSH
            # still signs and verifies through the real subprocess module.
            with patch("agent_provenance.cli.subprocess") as git, patch("sys.stdout", new_callable=io.StringIO) as output:
                git.run.return_value = subprocess.CompletedProcess(["git", "log"], 0, stdout=signed)
                result = main(["verify", "--allowed-signers", str(allowed), "--principal", "example"])
            self.assertEqual(result, 0)
            self.assertIn("SSH signature verified for the recorded digest", output.getvalue())
            self.assertIn("Reported agent metadata", output.getvalue())

    def test_signer_fails_closed_without_key(self):
        signer = ProvenanceSigner()
        with self.assertRaises(SigningError):
            signer.sign_digest("deadbeef")

    def test_signer_fails_closed_with_missing_key_path(self):
        signer = ProvenanceSigner(key_path="/nonexistent/path/id_ed25519")
        with self.assertRaises(SigningError):
            signer.sign_digest("deadbeef")

    def test_sign_commit_message_explicit_sim(self):
        signer = ProvenanceSigner(allow_insecure_sim=True)
        msg = "feat(core): add feature"
        signed = signer.sign_commit_message(msg)
        self.assertTrue(signed.startswith("feat(core): add feature\n\n"))
        self.assertIn("Agent-Identity:", signed)
        self.assertIn("Attestation-Digest:", signed)

    def test_cli_sign_fails_closed_without_key(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            msg_path = Path(tmpdir) / "COMMIT_EDITMSG"
            msg_path.write_text("fix: fix a critical bug\n", encoding="utf-8")
            code = main(["sign", str(msg_path)])
            self.assertEqual(code, 1)

    def test_cli_sign_file_explicit_sim(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            msg_path = Path(tmpdir) / "COMMIT_EDITMSG"
            msg_path.write_text("fix: fix a critical bug\n", encoding="utf-8")
            code = main(["sign", "--allow-insecure-sim", str(msg_path)])
            self.assertEqual(code, 0)

            content = msg_path.read_text(encoding="utf-8")
            self.assertIn("Agent-Identity:", content)
            self.assertIn("Attestation-Digest:", content)


if __name__ == "__main__":
    unittest.main()
