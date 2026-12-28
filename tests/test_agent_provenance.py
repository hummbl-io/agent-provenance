"""Unit tests for agent-provenance."""

from __future__ import annotations

import io
import json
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
    commit_bound_digest,
    extract_trailers,
    is_valid_git_oid,
    verify_attestation_signature,
    verify_commit_attestation,
)
from agent_provenance.cli import main
from agent_provenance.signer import ProvenanceSigner, SigningError, read_git_commit_headers


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "test-author",
            "GIT_AUTHOR_EMAIL": "author@example.com",
            "GIT_COMMITTER_NAME": "test-committer",
            "GIT_COMMITTER_EMAIL": "committer@example.com",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
    )


def _init_ssh_key(tmpdir: Path, principal: str = "example") -> tuple[Path, Path]:
    key = tmpdir / "test_key"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        check=True,
        capture_output=True,
    )
    allowed = tmpdir / "allowed_signers"
    allowed.write_text(
        f"{principal} " + key.with_suffix(".pub").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return key, allowed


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
        self.assertEqual(stmt["subject"][0]["digest"], {"gitCommit": "abcdef1234567890"})
        self.assertIn("buildDefinition", stmt["predicate"])
        internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
        self.assertEqual(internal["attestationSha256"], self.attestation.payload_digest())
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
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="example")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "hello.txt").write_text("hello world\n", encoding="utf-8")
            _run_git(repo, "add", "hello.txt")

            message = tmp / "COMMIT_EDITMSG"
            message.write_text("test: root commit example\n", encoding="utf-8")
            with patch.dict(
                os.environ,
                {
                    "COMMIT_AGENT": "agy",
                    "AGENT_RUNTIME": "cli",
                    "AGENT_MODEL": "test-model",
                    "AGENT_TIER": "frontier",
                    "AGENT_SESSION_ID": "sess-root-1",
                },
                clear=False,
            ):
                self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(message)]), 0)

            signed = message.read_text(encoding="utf-8")
            parsed = subprocess.run(
                ["git", "-c", "trailer.separators=:", "interpret-trailers", "--only-trailers", "--only-input"],
                input=signed,
                text=True,
                encoding="utf-8",
                capture_output=True,
                check=True,
            )
            self.assertIn("Attestation-Signature:", parsed.stdout)
            self.assertIn("Attestation-Tree:", parsed.stdout)
            self.assertIn("Attestation-Parents: none", parsed.stdout)
            self.assertEqual(extract_trailers(parsed.stdout), extract_trailers(signed))

            _run_git(repo, "commit", "-F", str(message))

            with patch("sys.stdout", new_callable=io.StringIO) as output:
                result = main(
                    [
                        "verify",
                        "--repo",
                        str(repo),
                        "-c",
                        "HEAD",
                        "--allowed-signers",
                        str(allowed),
                        "--principal",
                        "example",
                    ]
                )
            self.assertEqual(result, 0)
            out_text = output.getvalue()
            self.assertIn("SSH signature verified for commit-bound digest", out_text)
            self.assertIn("Verified agent metadata", out_text)
            self.assertIn("Parents:   none", out_text)
            self.assertIn("Session:   sess-root-1", out_text)

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_cross_commit_replay_different_tree_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "app.py").write_text("print('safe')\n", encoding="utf-8")
            _run_git(repo, "add", "app.py")

            msg1 = tmp / "m1.txt"
            msg1.write_text("feat: safe change\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg1)]), 0)
            _run_git(repo, "commit", "-F", str(msg1))
            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                0,
            )

            # Copy trailers verbatim onto a second commit with modified file contents.
            trailers_body = _run_git(repo, "log", "-1", "--format=%b", "HEAD").stdout
            (repo / "app.py").write_text("print('backdoor')\n", encoding="utf-8")
            _run_git(repo, "add", "app.py")
            msg2 = tmp / "m2.txt"
            msg2.write_text("fix: replayed commit\n\n" + trailers_body, encoding="utf-8")
            _run_git(repo, "commit", "-F", str(msg2))

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(
                    ["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]
                )
            self.assertEqual(rc, 3)
            self.assertIn("Attestation-Tree does not match commit tree", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_cross_commit_replay_same_tree_different_parent_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _run_git(repo, "add", "a.txt")
            msg1 = tmp / "m1.txt"
            msg1.write_text("feat: initial\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg1)]), 0)
            _run_git(repo, "commit", "-F", str(msg1))
            body1 = _run_git(repo, "log", "-1", "--format=%b", "HEAD").stdout

            # Create a second commit with the EXACT SAME tree (--allow-empty) but a different parent.
            msg2 = tmp / "m2.txt"
            msg2.write_text("chore: replay same tree onto child commit\n\n" + body1, encoding="utf-8")
            _run_git(repo, "commit", "--allow-empty", "-F", str(msg2))

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(
                    ["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]
                )
            self.assertEqual(rc, 3)
            self.assertIn("Attestation-Parents does not match commit parents", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_metadata_tampering_on_same_commit_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("content\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            msg = tmp / "m.txt"
            msg.write_text("feat: original\n", encoding="utf-8")
            with patch.dict(os.environ, {"COMMIT_AGENT": "legit-agent", "AGENT_MODEL": "real-model"}, clear=False):
                self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg)]), 0)

            # Tamper Agent-Identity after signing, keeping tree, parents, digest, and signature intact.
            tampered = msg.read_text(encoding="utf-8").replace("Agent-Identity: legit-agent", "Agent-Identity: spoofed-agent")
            msg.write_text(tampered, encoding="utf-8")
            _run_git(repo, "commit", "-F", str(msg))

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(
                    ["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]
                )
            self.assertEqual(rc, 3)
            self.assertIn("Attestation-Digest does not match recomputed commit-bound digest", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_legacy_v1_unbound_trailers_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("content\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")

            # Construct a genuine legacy v1 unbound signature using the real authorized key.
            signer = ProvenanceSigner(key_path=key)
            legacy_signed = signer.sign_commit_message("feat: legacy unbound\n")
            msg = tmp / "legacy.txt"
            msg.write_text(legacy_signed, encoding="utf-8")
            _run_git(repo, "commit", "-F", str(msg))

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(
                    ["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]
                )
            self.assertEqual(rc, 3)
            self.assertIn("Attestation-Version", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_duplicate_provenance_trailer_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("content\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            msg = tmp / "dup.txt"
            msg.write_text("feat: dup check\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg)]), 0)
            signed = msg.read_text(encoding="utf-8")
            # Prepend a conflicting Agent-Identity line inside the final trailer paragraph.
            poisoned = signed.replace("Agent-Identity:", "Agent-Identity: decoy-agent\nAgent-Identity:", 1)
            msg.write_text(poisoned, encoding="utf-8")
            _run_git(repo, "commit", "-F", str(msg))

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(
                    ["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]
                )
            self.assertEqual(rc, 3)
            self.assertIn("Duplicate provenance trailer", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_merge_and_amend_and_utf8_and_export_round_trip(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")

            # 1. Root commit with non-ASCII UTF-8 body
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            _run_git(repo, "add", "base.txt")
            m_root = tmp / "root.txt"
            m_root.write_text("feat: root commit\n\nUnicode body: café — 日本語 — λ\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(m_root)]), 0)
            _run_git(repo, "commit", "-F", str(m_root))
            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                0,
            )

            # 2. Side branch commit + main branch commit -> merge commit (2 parents)
            _run_git(repo, "checkout", "-b", "side")
            (repo / "side.txt").write_text("side\n", encoding="utf-8")
            _run_git(repo, "add", "side.txt")
            m_side = tmp / "side.txt"
            m_side.write_text("feat: side branch\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(m_side)]), 0)
            _run_git(repo, "commit", "-F", str(m_side))

            _run_git(repo, "checkout", "main")
            (repo / "main.txt").write_text("main\n", encoding="utf-8")
            _run_git(repo, "add", "main.txt")
            m_main = tmp / "main.txt"
            m_main.write_text("feat: main branch\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(m_main)]), 0)
            _run_git(repo, "commit", "-F", str(m_main))

            _run_git(repo, "merge", "--no-commit", "--no-ff", "side")
            m_merge = tmp / "merge.txt"
            m_merge.write_text("merge: bring side into main\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(m_merge)]), 0)
            _run_git(repo, "commit", "-F", str(m_merge))
            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                0,
            )

            # 3. Amend the merge commit (preserves both parents!)
            (repo / "amended.txt").write_text("extra\n", encoding="utf-8")
            _run_git(repo, "add", "amended.txt")
            m_amend = tmp / "amend.txt"
            m_amend.write_text("merge: amended merge commit\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--amend", "--key", str(key), str(m_amend)]), 0)
            _run_git(repo, "commit", "--amend", "-F", str(m_amend))
            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                0,
            )

            # 4. Export uses in-toto gitCommit subject digest and matches gitTree + Attestation-Digest
            with patch("sys.stdout", new_callable=io.StringIO) as exp_out:
                self.assertEqual(main(["export", "--repo", str(repo), "-c", "HEAD"]), 0)
            stmt = json.loads(exp_out.getvalue())
            actual_commit = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            actual_tree = _run_git(repo, "log", "-1", "--format=%T", "HEAD").stdout.strip()
            body = _run_git(repo, "log", "-1", "--format=%b", "HEAD").stdout
            trailers = extract_trailers(body)
            self.assertEqual(stmt["subject"][0]["digest"], {"gitCommit": actual_commit})
            internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
            self.assertEqual(internal["gitTree"], actual_tree)
            self.assertEqual(internal["attestationSha256"], trailers["Attestation-Digest"])
            self.assertEqual(internal["recordedAttestationSha256"], trailers["Attestation-Digest"])
            self.assertTrue(internal["digestMatchesRecorded"])

    def test_verify_rejects_git_option_injection(self):
        with patch("sys.stderr", new_callable=io.StringIO) as err:
            rc = main(["verify", "--commit=--all", "--allow-insecure-sim"])
        self.assertEqual(rc, 1)
        self.assertIn("Invalid commit reference", err.getvalue())

        with patch("sys.stderr", new_callable=io.StringIO) as err_exp:
            rc_exp = main(["export", "--commit=--all"])
        self.assertEqual(rc_exp, 1)
        self.assertIn("Invalid commit reference", err_exp.getvalue())

    def test_verify_fails_closed_on_invalid_utf8_commit_body(self):
        tree = "a" * 40
        commit = "b" * 40
        with patch("agent_provenance.cli._resolve_commit_oid", return_value=(commit, "")), patch(
            "agent_provenance.cli.read_git_commit_headers", return_value=(tree, [])
        ), patch(
            "agent_provenance.cli.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "log"], 0, stdout=b"\xff\xfe", stderr=b""),
        ), patch("sys.stderr", new_callable=io.StringIO) as err:
            rc = main(["verify", "-c", commit, "--allow-insecure-sim"])
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err.getvalue())

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_shallow_clone_verify_export_and_amend_preserve_commit_parents(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            origin = tmp / "origin"
            origin.mkdir()
            _run_git(origin, "init", "-b", "main")

            # Root commit
            (origin / "base.txt").write_text("v1\n", encoding="utf-8")
            _run_git(origin, "add", "base.txt")
            m1 = tmp / "m1.txt"
            m1.write_text("feat: root\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(origin), "--key", str(key), str(m1)]), 0)
            _run_git(origin, "commit", "-F", str(m1))

            # Side branch commit + main branch commit -> 2-parent merge commit at tip
            _run_git(origin, "checkout", "-b", "side")
            (origin / "side.txt").write_text("side\n", encoding="utf-8")
            _run_git(origin, "add", "side.txt")
            m_side = tmp / "m_side.txt"
            m_side.write_text("feat: side\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(origin), "--key", str(key), str(m_side)]), 0)
            _run_git(origin, "commit", "-F", str(m_side))

            _run_git(origin, "checkout", "main")
            (origin / "main.txt").write_text("main\n", encoding="utf-8")
            _run_git(origin, "add", "main.txt")
            m_main = tmp / "m_main.txt"
            m_main.write_text("feat: main\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(origin), "--key", str(key), str(m_main)]), 0)
            _run_git(origin, "commit", "-F", str(m_main))

            _run_git(origin, "merge", "--no-commit", "--no-ff", "side")
            m_merge = tmp / "m_merge.txt"
            m_merge.write_text("merge: tip commit with two parents\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(origin), "--key", str(key), str(m_merge)]), 0)
            _run_git(origin, "commit", "-F", str(m_merge))

            # Full-repo export digest baseline
            with patch("sys.stdout", new_callable=io.StringIO) as full_out:
                self.assertEqual(main(["export", "--repo", str(origin), "-c", "HEAD"]), 0)
            full_stmt = json.loads(full_out.getvalue())

            # Create a --depth=1 shallow clone where git log %P returns empty string
            shallow = tmp / "shallow"
            _run_git(tmp, "clone", "--depth=1", origin.resolve().as_uri(), str(shallow))
            self.assertEqual(_run_git(shallow, "log", "-1", "--format=%P", "HEAD").stdout.strip(), "")

            # 1. Verify succeeds in the shallow clone despite empty %P
            self.assertEqual(
                main(
                    [
                        "verify",
                        "--repo",
                        str(shallow),
                        "-c",
                        "HEAD",
                        "--allowed-signers",
                        str(allowed),
                        "--principal",
                        "agent",
                    ]
                ),
                0,
            )

            # 2. Export in the shallow clone produces the exact same attestationSha256
            with patch("sys.stdout", new_callable=io.StringIO) as shallow_out:
                self.assertEqual(main(["export", "--repo", str(shallow), "-c", "HEAD"]), 0)
            shallow_stmt = json.loads(shallow_out.getvalue())
            self.assertEqual(
                shallow_stmt["predicate"]["buildDefinition"]["internalParameters"]["attestationSha256"],
                full_stmt["predicate"]["buildDefinition"]["internalParameters"]["attestationSha256"],
            )
            self.assertTrue(
                shallow_stmt["predicate"]["buildDefinition"]["internalParameters"]["digestMatchesRecorded"]
            )

            # 3. sign --amend directly on the shallow boundary commit fails closed
            # because `git commit --amend` would drop its commit-object parents.
            (shallow / "amended.txt").write_text("amended in shallow\n", encoding="utf-8")
            _run_git(shallow, "add", "amended.txt")
            m_amend_boundary = tmp / "m_amend_boundary.txt"
            m_amend_boundary.write_text("merge: amend boundary attempt\n", encoding="utf-8")
            with patch("sys.stderr", new_callable=io.StringIO) as amend_err:
                rc_boundary = main(
                    ["sign", "--repo", str(shallow), "--amend", "--key", str(key), str(m_amend_boundary)]
                )
            self.assertEqual(rc_boundary, 1)
            self.assertIn("shallow or grafted boundary", amend_err.getvalue())

            # 4. A new commit built on top of the shallow boundary can be signed,
            # amended with --amend, and verified cleanly with its real parent preserved.
            m_top = tmp / "m_top.txt"
            m_top.write_text("feat: commit on top of shallow tip\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(shallow), "--key", str(key), str(m_top)]), 0)
            _run_git(shallow, "commit", "-F", str(m_top))
            self.assertEqual(
                main(
                    [
                        "verify",
                        "--repo",
                        str(shallow),
                        "-c",
                        "HEAD",
                        "--allowed-signers",
                        str(allowed),
                        "--principal",
                        "agent",
                    ]
                ),
                0,
            )

            (shallow / "amended.txt").write_text("amended child in shallow\n", encoding="utf-8")
            _run_git(shallow, "add", "amended.txt")
            m_amend_child = tmp / "m_amend_child.txt"
            m_amend_child.write_text("feat: amended child on shallow tip\n", encoding="utf-8")
            self.assertEqual(
                main(["sign", "--repo", str(shallow), "--amend", "--key", str(key), str(m_amend_child)]),
                0,
            )
            self.assertNotIn("Attestation-Parents: none", m_amend_child.read_text(encoding="utf-8"))
            _run_git(shallow, "commit", "--amend", "-F", str(m_amend_child))
            self.assertEqual(
                main(
                    [
                        "verify",
                        "--repo",
                        str(shallow),
                        "-c",
                        "HEAD",
                        "--allowed-signers",
                        str(allowed),
                        "--principal",
                        "agent",
                    ]
                ),
                0,
            )

    def test_non_ascii_tree_parents_and_sim_sig_fail_closed_without_type_error(self):
        tree = "a" * 40
        base = (
            "feat: non-ascii check\n\n"
            "Agent-Identity: agy\n"
            "Agent-Runtime: cli\n"
            "Agent-Model: m\n"
            "Agent-Tier: standard\n"
            "Attestation-Version: 2\n"
            f"Attestation-Tree: {tree}\n"
            "Attestation-Parents: none\n"
            "Attestation-Timestamp: 1730000000\n"
            f"Attestation-Digest: {'0' * 64}\n"
            "Attestation-Signature: sim-sig:café\n"
        )
        res_tree = verify_commit_attestation(
            base.replace(f"Attestation-Tree: {tree}", "Attestation-Tree: café"),
            tree_sha=tree,
            parents=[],
            allow_insecure_sim=True,
        )
        self.assertFalse(res_tree.ok)
        self.assertEqual(res_tree.exit_code, 3)

        res_parents = verify_commit_attestation(
            base.replace("Attestation-Parents: none", "Attestation-Parents: 日本語"),
            tree_sha=tree,
            parents=[],
            allow_insecure_sim=True,
        )
        self.assertFalse(res_parents.ok)
        self.assertEqual(res_parents.exit_code, 3)

        self.assertFalse(verify_attestation_signature("0" * 64, "sim-sig:café", allow_insecure_sim=True))

    def test_empty_duplicate_provenance_trailer_rejected_by_verify(self):
        tree = "a" * 40
        agent = AgentIdentity(agent_id="agy", runtime="cli", model_name="m")
        att = CommitAttestation(
            commit_sha="HEAD",
            repo="r",
            author="a",
            agent=agent,
            timestamp=1730000000,
            tree_sha=tree,
            parents=[],
        )
        att.signature = ProvenanceSigner(allow_insecure_sim=True).sign_digest(att.payload_digest())
        msg = f"feat: empty dup\n\nAgent-Identity: \t\n{att.to_trailers()}\n"
        res = verify_commit_attestation(msg, tree_sha=tree, parents=[], allow_insecure_sim=True)
        self.assertFalse(res.ok)
        self.assertEqual(res.exit_code, 3)
        self.assertIn("Duplicate provenance trailer", res.reason)

    def test_export_handles_out_of_range_attestation_timestamp(self):
        commit = "c" * 40
        tree = "a" * 40
        body = (
            "Agent-Identity: agy\n"
            "Agent-Runtime: cli\n"
            "Agent-Model: m\n"
            "Agent-Tier: standard\n"
            "Attestation-Version: 2\n"
            f"Attestation-Tree: {tree}\n"
            "Attestation-Parents: none\n"
            f"Attestation-Timestamp: {'9' * 40}\n"
        )
        log_out = f"{commit}\x00alice\x001730000000\x00{body}"
        with patch("agent_provenance.cli._resolve_commit_oid", return_value=(commit, "")), patch(
            "agent_provenance.cli.read_git_commit_headers", return_value=(tree, [])
        ), patch(
            "agent_provenance.cli.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "log"], 0, stdout=log_out, stderr=""),
        ), patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = main(["export", "-c", commit])
        self.assertEqual(rc, 0)
        stmt = json.loads(out.getvalue())
        self.assertEqual(stmt["predicate"]["buildDefinition"]["internalParameters"]["timestamp"], 1730000000.0)

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_export_sha256_repo_uses_git_commit_digest_key(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo256"
            repo.mkdir()
            _run_git(repo, "init", "--object-format=sha256", "-b", "main")
            (repo / "hello.txt").write_text("sha256 repo\n", encoding="utf-8")
            _run_git(repo, "add", "hello.txt")

            msg = tmp / "m.txt"
            msg.write_text("feat: sha256 object format\n", encoding="utf-8")
            self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg)]), 0)
            _run_git(repo, "commit", "-F", str(msg))
            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                0,
            )

            with patch("sys.stdout", new_callable=io.StringIO) as exp_out:
                self.assertEqual(main(["export", "--repo", str(repo), "-c", "HEAD"]), 0)
            stmt = json.loads(exp_out.getvalue())
            commit_oid = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            tree_oid = _run_git(repo, "log", "-1", "--format=%T", "HEAD").stdout.strip()
            self.assertEqual(len(commit_oid), 64)
            self.assertEqual(stmt["subject"][0]["digest"], {"gitCommit": commit_oid})
            self.assertNotIn("sha1", stmt["subject"][0]["digest"])
            self.assertNotIn("attestationSha256", stmt["subject"][0]["digest"])
            internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
            self.assertEqual(internal["gitTree"], tree_oid)
            self.assertTrue(internal["digestMatchesRecorded"])

    @unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("git"), "requires OpenSSH and Git")
    def test_export_distinguishes_recorded_and_computed_digest_on_tampered_commit(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key, allowed = _init_ssh_key(tmp, principal="agent")
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("content\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            msg = tmp / "m.txt"
            msg.write_text("feat: original\n", encoding="utf-8")
            with patch.dict(os.environ, {"COMMIT_AGENT": "legit-agent"}, clear=False):
                self.assertEqual(main(["sign", "--repo", str(repo), "--key", str(key), str(msg)]), 0)
            recorded_before = extract_trailers(msg.read_text(encoding="utf-8"))["Attestation-Digest"]
            tampered = msg.read_text(encoding="utf-8").replace("Agent-Identity: legit-agent", "Agent-Identity: spoofed-agent")
            msg.write_text(tampered, encoding="utf-8")
            _run_git(repo, "commit", "-F", str(msg))

            self.assertEqual(
                main(["verify", "--repo", str(repo), "-c", "HEAD", "--allowed-signers", str(allowed), "--principal", "agent"]),
                3,
            )
            with patch("sys.stdout", new_callable=io.StringIO) as exp_out:
                self.assertEqual(main(["export", "--repo", str(repo), "-c", "HEAD"]), 0)
            stmt = json.loads(exp_out.getvalue())
            internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
            self.assertEqual(internal["recordedAttestationSha256"], recorded_before)
            self.assertNotEqual(internal["attestationSha256"], recorded_before)
            self.assertFalse(internal["digestMatchesRecorded"])

    def test_sign_rejects_trailer_injection_in_env(self):
        tree = "a" * 40
        with patch.dict(os.environ, {"COMMIT_AGENT": "evil\nAttestation-Tree: " + ("b" * 40)}, clear=False):
            signer = ProvenanceSigner(allow_insecure_sim=True)
            with self.assertRaises(SigningError):
                signer.sign_commit_message("feat: test", tree_sha=tree, parents=[])

    def test_commit_bound_digest_supports_sha256_oids_and_rejects_invalid(self):
        agent = AgentIdentity(agent_id="agy", runtime="cli", model_name="m")
        sha256_tree = "0123456789abcdef" * 4
        sha256_parent = "fedcba9876543210" * 4
        self.assertTrue(is_valid_git_oid(sha256_tree))
        self.assertFalse(is_valid_git_oid("HEAD"))
        self.assertFalse(is_valid_git_oid("A" * 40))

        digest = commit_bound_digest(tree_sha=sha256_tree, parents=[sha256_parent], agent=agent, timestamp=1730000000)
        self.assertEqual(len(digest), 64)
        signer = ProvenanceSigner(allow_insecure_sim=True)
        att = CommitAttestation(
            commit_sha="HEAD",
            repo="r",
            author="a",
            agent=agent,
            timestamp=1730000000,
            tree_sha=sha256_tree,
            parents=[sha256_parent],
        )
        att.signature = signer.sign_digest(att.payload_digest())
        res = verify_commit_attestation(
            f"feat: sha256 repo\n\n{att.to_trailers()}\n",
            tree_sha=sha256_tree,
            parents=[sha256_parent],
            allow_insecure_sim=True,
        )
        self.assertTrue(res.ok, res.reason)

    def test_cli_sign_fails_closed_outside_git_repo_without_explicit_context(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            msg = tmp / "COMMIT_EDITMSG"
            msg.write_text("feat: outside git\n", encoding="utf-8")
            with patch("sys.stderr", new_callable=io.StringIO):
                rc = main(["sign", "--repo", str(tmp), "--allow-insecure-sim", str(msg)])
            self.assertEqual(rc, 1)

            # Succeeds when explicit tree + --no-parents are supplied.
            rc2 = main(
                [
                    "sign",
                    "--tree",
                    "1" * 40,
                    "--no-parents",
                    "--allow-insecure-sim",
                    str(msg),
                ]
            )
            self.assertEqual(rc2, 0)
            self.assertIn("Attestation-Tree: " + ("1" * 40), msg.read_text(encoding="utf-8"))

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
            code = main(["sign", "--tree", "a" * 40, "--no-parents", str(msg_path)])
            self.assertEqual(code, 1)

    def test_cli_sign_file_explicit_sim(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            msg_path = Path(tmpdir) / "COMMIT_EDITMSG"
            msg_path.write_text("fix: fix a critical bug\n", encoding="utf-8")
            code = main(["sign", "--tree", "a" * 40, "--no-parents", "--allow-insecure-sim", str(msg_path)])
            self.assertEqual(code, 0)

            content = msg_path.read_text(encoding="utf-8")
            self.assertIn("Agent-Identity:", content)
            self.assertIn("Attestation-Digest:", content)
            self.assertIn("Attestation-Version: 2", content)
            self.assertIn("Attestation-Tree: " + ("a" * 40), content)
            self.assertIn("Attestation-Parents: none", content)

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_cli_sign_explicit_tree_skips_write_tree_with_corrupt_index(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "hello.txt").write_text("hello\n", encoding="utf-8")
            _run_git(repo, "add", "hello.txt")
            _run_git(repo, "commit", "-m", "init")
            head_oid = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
            tree_oid = _run_git(repo, "log", "-1", "--format=%T", "HEAD").stdout.strip()

            bad_index = tmp / "bad.index"
            bad_index.write_bytes(b"corrupt")
            msg_path = tmp / "COMMIT_EDITMSG"
            msg_path.write_text("feat: explicit tree with corrupt index\n", encoding="utf-8")

            with patch.dict(os.environ, {"GIT_INDEX_FILE": str(bad_index)}, clear=False):
                rc = main(
                    [
                        "sign",
                        "--repo",
                        str(repo),
                        "--tree",
                        tree_oid,
                        "--allow-insecure-sim",
                        str(msg_path),
                    ]
                )
            self.assertEqual(rc, 0)
            signed_text = msg_path.read_text(encoding="utf-8")
            self.assertIn(f"Attestation-Tree: {tree_oid}", signed_text)
            self.assertIn(f"Attestation-Parents: {head_oid}", signed_text)

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_export_handles_5000_digit_attestation_timestamp_with_recorded_digest(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("hello\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            tree_oid = _run_git(repo, "write-tree").stdout.strip()
            recorded_digest = "0" * 64
            msg = tmp / "msg.txt"
            msg.write_text(
                "feat: huge timestamp\n\n"
                "Agent-Identity: agy\n"
                "Agent-Runtime: cli\n"
                "Agent-Model: m\n"
                "Agent-Tier: standard\n"
                "Attestation-Version: 2\n"
                f"Attestation-Tree: {tree_oid}\n"
                "Attestation-Parents: none\n"
                f"Attestation-Timestamp: {'9' * 5000}\n"
                f"Attestation-Digest: {recorded_digest}\n"
                "Attestation-Signature: sim-sig:deadbeef\n",
                encoding="utf-8",
            )
            _run_git(repo, "commit", "-F", str(msg))
            commit_ts = float(int(_run_git(repo, "log", "-1", "--format=%ct", "HEAD").stdout.strip()))

            with patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = main(["export", "--repo", str(repo), "-c", "HEAD"])
            self.assertEqual(rc, 0)
            stmt = json.loads(out.getvalue())
            internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
            self.assertEqual(internal["timestamp"], commit_ts)
            self.assertEqual(internal["recordedAttestationSha256"], recorded_digest)
            self.assertFalse(internal["digestMatchesRecorded"])

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_export_rejects_control_characters_in_agent_trailer_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("hello\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            tree_oid = _run_git(repo, "write-tree").stdout.strip()
            raw_msg = (
                b"feat: cr control char in trailer\n\n"
                b"Agent-Identity: agy\rext\n"
                b"Agent-Runtime: cli\n"
                b"Agent-Model: m\n"
                b"Agent-Tier: standard\n"
                b"Attestation-Version: 2\n"
                + f"Attestation-Tree: {tree_oid}\n".encode("ascii")
                + b"Attestation-Parents: none\n"
                + b"Attestation-Timestamp: 1730000000\n"
                + f"Attestation-Digest: {'0' * 64}\n".encode("ascii")
            )
            env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            proc = subprocess.run(
                ["git", "-C", str(repo), "commit-tree", tree_oid],
                input=raw_msg,
                capture_output=True,
                check=True,
                env=env,
            )
            commit_oid = proc.stdout.decode("ascii").strip()

            with patch("sys.stderr", new_callable=io.StringIO) as err:
                rc = main(["export", "--repo", str(repo), "-c", commit_oid])
            self.assertEqual(rc, 1)
            self.assertIn("Error:", err.getvalue())
            self.assertIn("control characters", err.getvalue())

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_export_marks_missing_agent_trailer_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            repo = tmp / "repo"
            repo.mkdir()
            _run_git(repo, "init", "-b", "main")
            (repo / "f.txt").write_text("hello\n", encoding="utf-8")
            _run_git(repo, "add", "f.txt")
            tree_oid = _run_git(repo, "write-tree").stdout.strip()
            ts = 1730000000
            digest = commit_bound_digest(
                tree_sha=tree_oid,
                parents=[],
                agent=AgentIdentity(agent_id="agy", runtime="cli", model_name="m", tier="standard"),
                timestamp=ts,
            )
            msg = tmp / "msg.txt"
            # Omit Agent-Tier even though digest was computed with default "standard".
            msg.write_text(
                "feat: missing tier trailer\n\n"
                "Agent-Identity: agy\n"
                "Agent-Runtime: cli\n"
                "Agent-Model: m\n"
                "Attestation-Version: 2\n"
                f"Attestation-Tree: {tree_oid}\n"
                "Attestation-Parents: none\n"
                f"Attestation-Timestamp: {ts}\n"
                f"Attestation-Digest: {digest}\n",
                encoding="utf-8",
            )
            _run_git(repo, "commit", "-F", str(msg))

            with patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = main(["export", "--repo", str(repo), "-c", "HEAD"])
            self.assertEqual(rc, 0)
            stmt = json.loads(out.getvalue())
            internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
            self.assertFalse(internal["digestMatchesRecorded"])

    def test_package_version_bumped_for_v2_schema(self):
        from agent_provenance import __version__

        self.assertEqual(__version__, "0.2.0")

    def test_export_rejects_invalid_utf8_bytes(self):
        commit = "c" * 40
        tree = "a" * 40
        raw_out = commit.encode("ascii") + b"\x00alice\x001730000000\x00Agent-Identity: \xff\n"
        with patch("agent_provenance.cli._resolve_commit_oid", return_value=(commit, "")), patch(
            "agent_provenance.cli.read_git_commit_headers", return_value=(tree, [])
        ), patch(
            "agent_provenance.cli.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "log"], 0, stdout=raw_out, stderr=b""),
        ), patch("sys.stderr", new_callable=io.StringIO) as err:
            rc = main(["export", "-c", commit])
        self.assertEqual(rc, 1)
        self.assertIn("not valid UTF-8", err.getvalue())

    def test_export_preserves_exact_large_canonical_timestamp_for_digest_check(self):
        commit = "c" * 40
        tree = "a" * 40
        large_ts = 9007199254740993  # > 2**53 (not exact as IEEE-754 float)
        digest = commit_bound_digest(
            tree_sha=tree,
            parents=[],
            agent=AgentIdentity(agent_id="agy", runtime="cli", model_name="m", tier="standard"),
            timestamp=large_ts,
        )
        body = (
            "Agent-Identity: agy\n"
            "Agent-Runtime: cli\n"
            "Agent-Model: m\n"
            "Agent-Tier: standard\n"
            "Attestation-Version: 2\n"
            f"Attestation-Tree: {tree}\n"
            "Attestation-Parents: none\n"
            f"Attestation-Timestamp: {large_ts}\n"
            f"Attestation-Digest: {digest}\n"
        )
        raw_out = f"{commit}\x00alice\x001730000000\x00{body}".encode("utf-8")
        with patch("agent_provenance.cli._resolve_commit_oid", return_value=(commit, "")), patch(
            "agent_provenance.cli.read_git_commit_headers", return_value=(tree, [])
        ), patch(
            "agent_provenance.cli.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "log"], 0, stdout=raw_out, stderr=b""),
        ), patch("sys.stdout", new_callable=io.StringIO) as out:
            rc = main(["export", "-c", commit])
        self.assertEqual(rc, 0)
        stmt = json.loads(out.getvalue())
        internal = stmt["predicate"]["buildDefinition"]["internalParameters"]
        self.assertEqual(internal["timestamp"], 1730000000.0)
        self.assertEqual(internal["attestationSha256"], digest)
        self.assertEqual(internal["recordedAttestationSha256"], digest)
        self.assertTrue(internal["digestMatchesRecorded"])

    def test_read_git_commit_headers_rejects_out_of_order_parent_after_author(self):
        commit = "c" * 40
        tree = "a" * 40
        real_parent = "1" * 40
        smuggled_parent = "2" * 40
        crafted = (
            f"tree {tree}\n"
            f"parent {real_parent}\n"
            "author Alice <alice@example.com> 1730000000 +0000\n"
            "committer Alice <alice@example.com> 1730000000 +0000\n"
            f"parent {smuggled_parent}\n\n"
            "feat: crafted commit with trailing parent header\n"
        ).encode("utf-8")
        with patch(
            "agent_provenance.signer.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "cat-file"], 0, stdout=crafted, stderr=b""),
        ):
            with self.assertRaises(SigningError) as ctx:
                read_git_commit_headers(commit)
        self.assertIn("out-of-order parent header", str(ctx.exception))

    def test_read_git_commit_headers_rejects_non_leading_tree_header(self):
        commit = "c" * 40
        tree = "a" * 40
        parent = "1" * 40
        crafted = (
            f"parent {parent}\n"
            f"tree {tree}\n"
            "author Alice <alice@example.com> 1730000000 +0000\n"
            "committer Alice <alice@example.com> 1730000000 +0000\n\n"
            "feat: parent before tree\n"
        ).encode("utf-8")
        with patch(
            "agent_provenance.signer.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "cat-file"], 0, stdout=crafted, stderr=b""),
        ):
            with self.assertRaises(SigningError) as ctx:
                read_git_commit_headers(commit)
        self.assertIn("leading tree header", str(ctx.exception))

    def test_read_git_commit_headers_allows_mergetag_continuation_parent_line(self):
        commit = "c" * 40
        tree = "a" * 40
        real_parent = "1" * 40
        fake_parent = "2" * 40
        raw = (
            f"tree {tree}\n"
            f"parent {real_parent}\n"
            "author Alice <alice@example.com> 1730000000 +0000\n"
            "committer Alice <alice@example.com> 1730000000 +0000\n"
            "mergetag object 3333333333333333333333333333333333333333\n"
            f" parent {fake_parent}\n\n"
            "Merge tag with continuation line\n"
        ).encode("utf-8")
        with patch(
            "agent_provenance.signer.subprocess.run",
            return_value=subprocess.CompletedProcess(["git", "cat-file"], 0, stdout=raw, stderr=b""),
        ):
            got_tree, got_parents = read_git_commit_headers(commit)
        self.assertEqual(got_tree, tree)
        self.assertEqual(got_parents, [real_parent])


if __name__ == "__main__":
    unittest.main()
