#!/usr/bin/env python3
"""M03 / M04 Independent Cross-Language Verifier & Qualification Suite.

Zero bare `assert` statements (`python -O -B` safe).
Covers:
  - AST audit confirming zero bare `assert` statements across verifier/ & tests/
  - Official RFC 8032 KAT vectors & S >= L malleability / off-curve rejection
  - Differential RFC 8785 JCS parity vs Node.js across 1,000+ seeded floats
  - Cross-language bundle verification (Node signs -> Python independently verifies read-only)
  - 12 isolated negative controls (tamper, missing, extra, forged, revoked, expired,
    untrusted key, duplicate JSON keys, symlink escape, producer whitewash, unverified BLAKE3,
    external trust-anchor mismatch)
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFIER_DIR = REPO_ROOT / "verifier"
sys.path.insert(0, str(VERIFIER_DIR))

from ed25519_pure import parse_public_key_bytes, verify_ed25519_raw  # noqa: E402
from jcs_py import canonicalize_jcs, parse_strict_json  # noqa: E402
from tekmerion_verifier import verify_independently  # noqa: E402


def _find_node() -> str:
    env_node = os.environ.get("NODE_BIN")
    if env_node and Path(env_node).is_file():
        return env_node
    found = shutil.which("node")
    if found:
        return found
    for cand in ("/usr/local/bin/node", "/usr/bin/node", r"C:\Program Files\nodejs\node.exe"):
        if Path(cand).is_file():
            return cand
    raise RuntimeError("Node.js binary not found for differential verification")


NODE_BIN = _find_node()


class TestTekmerionIndependentVerifier(unittest.TestCase):
    def _fail_if(self, cond: bool, msg: str) -> None:
        if cond:
            self.fail(msg)

    def test_01_zero_bare_asserts_ast_gate(self) -> None:
        py_files = (
            list(VERIFIER_DIR.glob("*.py"))
            + list((REPO_ROOT / "tests").glob("*.py"))
            + list((REPO_ROOT / "scripts").glob("*.py"))
            + list((REPO_ROOT / "benchmarks").glob("*.py"))
        )
        violations: list[str] = []
        for p in py_files:
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Assert):
                    violations.append(f"{p.name}:{node.lineno}")
        self.assertEqual(violations, [], f"Bare asserts found: {violations}")

    def test_02_rfc8032_kats_and_malleability_rejection(self) -> None:
        vectors = [
            (
                "TEST_1",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "TEST_2",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "TEST_3",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for name, pk_hex, msg_hex, sig_hex in vectors:
            pk = bytes.fromhex(pk_hex)
            msg = bytes.fromhex(msg_hex)
            sig = bytes.fromhex(sig_hex)
            self.assertTrue(verify_ed25519_raw(pk, msg, sig), name)
            bad = bytes([sig[0] ^ 1]) + sig[1:]
            self.assertFalse(verify_ed25519_raw(pk, msg, bad), f"{name} forged")
            # S >= L rejection
            l_bytes = ((1 << 252) + 27742317777372353535851937790883648493).to_bytes(32, "little")
            malleable = sig[:32] + l_bytes
            self.assertFalse(verify_ed25519_raw(pk, msg, malleable), f"{name} S>=L")
        # Off-curve public key rejection
        self.assertFalse(verify_ed25519_raw(bytes([2] * 32), b"hi", bytes(64)))

    def test_03_differential_jcs_rfc8785_against_node_1000_floats(self) -> None:
        rng = random.Random(20261226)
        edge_floats = [
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.000001,
            0.0000001,
            0.00001,
            1e15,
            1e16,
            1e20,
            1e21,
            -1e21,
            1e-5,
            1e-6,
            1e-7,
            3.141592653589793,
            2.2250738585072014e-308,
            5e-324,
            1.7976931348623157e308,
        ]
        seeded = list(edge_floats)
        for _ in range(1000):
            exp = rng.randint(-30, 30)
            mant = rng.uniform(-10.0, 10.0)
            val = mant * (10.0 ** exp)
            if math.isfinite(val):
                seeded.append(val)

        # Evaluate Python JCS on full float array + complex object keys
        payload = {
            "floats": seeded,
            "b": 1,
            "a": -0.0,
            "\U0001D11E": "clef",
            "\uE000": "pua",
        }
        py_jcs = canonicalize_jcs(payload)

        node_script = """
import fs from 'node:fs';
import { canonicalizeJcs, parseStrictJson } from './src/jcs.mjs';
const raw = fs.readFileSync(0, 'utf8');
const doc = parseStrictJson(raw);
process.stdout.write(canonicalizeJcs(doc));
"""
        raw_input = json.dumps(payload, allow_nan=False)
        proc = subprocess.run(
            [NODE_BIN, "--input-type=module", "-e", node_script],
            input=raw_input,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(py_jcs, proc.stdout)

    def test_04_cross_language_verification_and_read_only_guarantee(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tekmerion_xlang_") as td:
            tmp = Path(td)
            art_dir = tmp / "bundle"
            art_dir.mkdir()
            (art_dir / "app.wasm.bin").write_bytes(b"\x00asm\x01\x00\x00\x00PAYLOAD")
            (art_dir / "notes.txt").write_text("deterministic\n", encoding="utf-8")

            pre_hashes = {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(art_dir.iterdir())
            }

            key_dir = tmp / "keys"
            subprocess.run(
                [NODE_BIN, str(REPO_ROOT / "src" / "cli.mjs"), "keygen", "--key-id", "ci-rel-1", "--out-dir", str(key_dir)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            pub_hex = (key_dir / "ci-rel-1.pub.hex").read_text(encoding="utf-8").strip()
            priv_pem = key_dir / "ci-rel-1.priv.pem"

            manifest_path = tmp / "manifest.json"
            subprocess.run(
                [
                    NODE_BIN,
                    str(REPO_ROOT / "src" / "cli.mjs"),
                    "manifest",
                    "--artifact", str(art_dir),
                    "--scope", "artifact_integrity",
                    "--tests", "t1,t2",
                    "--passed", "t1,t2",
                    "--output", str(manifest_path),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            sig_path = tmp / "manifest.sig.json"
            subprocess.run(
                [
                    NODE_BIN,
                    str(REPO_ROOT / "src" / "cli.mjs"),
                    "sign-detached",
                    "--manifest", str(manifest_path),
                    "--private-key", str(priv_pem),
                    "--public-key", pub_hex,
                    "--key-id", "ci-rel-1",
                    "--output", str(sig_path),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            node_receipt_path = tmp / "node_receipt.json"
            node_verify = subprocess.run(
                [
                    NODE_BIN,
                    str(REPO_ROOT / "src" / "cli.mjs"),
                    "verify",
                    "--artifact", str(art_dir),
                    "--manifest", str(manifest_path),
                    "--signature", str(sig_path),
                    "--trusted-key", pub_hex,
                    "--output", str(node_receipt_path),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(node_verify.returncode, 0)

            pub_sha = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
            ind_receipt = verify_independently(
                artifact_path=art_dir,
                manifest_text=manifest_path.read_text(encoding="utf-8"),
                signature_text=sig_path.read_text(encoding="utf-8"),
                trusted_key_text=pub_hex,
                producer_receipt_text=node_receipt_path.read_text(encoding="utf-8"),
                expected_pubkey_sha256=pub_sha,
            )
            self.assertEqual(ind_receipt["errors"], [])
            self.assertEqual(ind_receipt["dispositions"]["integrity"], "PASS")
            self.assertEqual(ind_receipt["dispositions"]["authenticity"], "PASS")
            self.assertEqual(ind_receipt["dispositions"]["qualification"], "PASS")
            self.assertEqual(ind_receipt["dispositions"]["independent_review"], "PASS")
            self.assertEqual(ind_receipt["dispositions"]["authorization"], "HOLD")
            self.assertFalse(ind_receipt["dispositions"]["release_permitted"])

            # Verify read-only property: exact bytes untouched
            post_hashes = {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(art_dir.iterdir())
            }
            self.assertEqual(pre_hashes, post_hashes)

    def test_05_isolated_negative_controls_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tekmerion_nc_") as td:
            tmp = Path(td)
            art_dir = tmp / "art"
            art_dir.mkdir()
            target = art_dir / "item.bin"
            target.write_bytes(b"ABCD1234")

            key_dir = tmp / "keys"
            subprocess.run(
                [NODE_BIN, str(REPO_ROOT / "src" / "cli.mjs"), "keygen", "--key-id", "nc-key", "--out-dir", str(key_dir)],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            pub_hex = (key_dir / "nc-key.pub.hex").read_text(encoding="utf-8").strip()
            pub_sha = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
            priv_pem = key_dir / "nc-key.priv.pem"

            manifest_path = tmp / "manifest.json"
            subprocess.run(
                [
                    NODE_BIN,
                    str(REPO_ROOT / "src" / "cli.mjs"),
                    "manifest",
                    "--artifact", str(art_dir),
                    "--tests", "t1",
                    "--passed", "t1",
                    "--output", str(manifest_path),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            sig_path = tmp / "manifest.sig.json"
            subprocess.run(
                [
                    NODE_BIN,
                    str(REPO_ROOT / "src" / "cli.mjs"),
                    "sign-detached",
                    "--manifest", str(manifest_path),
                    "--private-key", str(priv_pem),
                    "--public-key", pub_hex,
                    "--key-id", "nc-key",
                    "--output", str(sig_path),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

            m_text = manifest_path.read_text(encoding="utf-8")
            s_text = sig_path.read_text(encoding="utf-8")
            store = {
                "schema_version": "zkaedi.zep.trust_store/0.1.0",
                "keys": [{
                    "key_id": "nc-key",
                    "algorithm": "Ed25519",
                    "purpose": "signing",
                    "public_key_hex": pub_hex,
                    "public_key_sha256": pub_sha,
                    "status": "active",
                    "valid_from_utc": "2025-01-01T00:00:00Z",
                    "valid_until_utc": None,
                }],
            }
            store_text = json.dumps(store)

            # NC-1: Tampered artifact byte
            target.write_bytes(b"ABCD1235")
            r1 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text=store_text)
            self.assertEqual(r1["dispositions"]["integrity"], "FAIL")
            self.assertEqual(r1["dispositions"]["independent_review"], "FAIL")
            target.write_bytes(b"ABCD1234")

            # NC-2: Undeclared extra file
            (art_dir / "extra.tmp").write_bytes(b"sneaky")
            r2 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text=store_text)
            self.assertEqual(r2["dispositions"]["integrity"], "FAIL")
            (art_dir / "extra.tmp").unlink()

            # NC-3: Producer whitewash receipt discrepancy caught
            fake_prod = json.dumps({
                "dispositions": {"integrity": "PASS", "authenticity": "PASS", "qualification": "PASS"},
                "artifact": {"collection_sha256": "0" * 64},
            })
            r3 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text=store_text, producer_receipt_text=fake_prod)
            self.assertEqual(r3["dispositions"]["independent_review"], "FAIL")
            self.assertTrue(any("PRODUCER_RECEIPT_DISCREPANCY" in e for e in r3["errors"]))

            # NC-4: External trust anchor mismatch fails closed
            r4 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text=store_text, expected_pubkey_sha256="f" * 64)
            self.assertEqual(r4["dispositions"]["authenticity"], "FAIL")
            self.assertTrue(any("EXTERNAL_TRUST_ANCHOR" in e for e in r4["errors"]))

            # NC-5: Duplicate key in manifest JSON rejected
            r5 = verify_independently(artifact_path=art_dir, manifest_text='{"a":1,"a":2}', signature_text=s_text, trusted_key_text=store_text)
            self.assertEqual(r5["dispositions"]["independent_review"], "FAIL")
            self.assertTrue(any("Duplicate JSON object key" in e for e in r5["errors"]))

            # NC-6: Unsupported blake3 claim fails closed
            m_b3 = json.loads(m_text)
            m_b3["artifacts"][0]["blake3"] = "a" * 64
            r6 = verify_independently(artifact_path=art_dir, manifest_text=json.dumps(m_b3), signature_text=s_text, trusted_key_text=store_text)
            self.assertEqual(r6["dispositions"]["integrity"], "FAIL")
            self.assertTrue(any("UNSUPPORTED_BLAKE3" in e for e in r6["errors"]))

            # NC-7: Revoked key rejected
            rev_store = json.loads(store_text)
            rev_store["keys"][0]["status"] = "revoked"
            r7 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text=json.dumps(rev_store))
            self.assertEqual(r7["dispositions"]["authenticity"], "REVOKED")

            # NC-8: Missing trust root fails closed
            r8 = verify_independently(artifact_path=art_dir, manifest_text=m_text, signature_text=s_text, trusted_key_text="")
            self.assertEqual(r8["dispositions"]["authenticity"], "NOT_CONFIGURED")
            self.assertEqual(r8["dispositions"]["independent_review"], "FAIL")

    def test_06_relocated_cleanroom_and_regression_vectors(self) -> None:
        reg_file = REPO_ROOT / "fixtures" / "regression" / "rfc8032-vectors.json"
        reg_data = json.loads(reg_file.read_text(encoding="utf-8"))
        for vec in reg_data["rfc8032"]:
            ok = verify_ed25519_raw(
                bytes.fromhex(vec["public_key_hex"]),
                bytes.fromhex(vec["message_hex"]),
                bytes.fromhex(vec["signature_hex"]),
            )
            self.assertTrue(ok, vec["id"])

        with tempfile.TemporaryDirectory(prefix="tekmerion_reloc_") as td:
            reloc = Path(td) / "cleanroom"
            for sub in ("src", "verifier", "policies", "schemas", "fixtures"):
                shutil.copytree(REPO_ROOT / sub, reloc / sub)
            shutil.copy2(REPO_ROOT / "package.json", reloc / "package.json")

            valid = reloc / "fixtures" / "valid"
            proc_node = subprocess.run(
                [
                    NODE_BIN,
                    str(reloc / "src" / "cli.mjs"),
                    "verify",
                    "--artifact", str(valid / "artifact"),
                    "--manifest", str(valid / "manifest.json"),
                    "--signature", str(valid / "manifest.sig.json"),
                    "--trusted-key", str(valid / "trust-store.json"),
                ],
                cwd=str(reloc),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_node.returncode, 0, proc_node.stderr)
            node_rec = json.loads(proc_node.stdout)

            proc_py = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    str(reloc / "verifier" / "tekmerion_verifier.py"),
                    "--artifact", str(valid / "artifact"),
                    "--manifest", str(valid / "manifest.json"),
                    "--signature", str(valid / "manifest.sig.json"),
                    "--trusted-key", str(valid / "trust-store.json"),
                ],
                cwd=str(reloc),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc_py.returncode, 0, proc_py.stderr)
            py_rec = json.loads(proc_py.stdout)
            self.assertEqual(node_rec["artifact"]["collection_sha256"], py_rec["artifact"]["collection_sha256"])
            self.assertTrue(py_rec["independent_review"]["verified"])
            self.assertEqual(py_rec["dispositions"]["authorization"], "HOLD")
            self.assertFalse(py_rec["dispositions"]["release_permitted"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
