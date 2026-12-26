#!/usr/bin/env python3
"""E01 / E02 / E03 Corrective Regression Suite (MG-F01, MG-F02, MG-F03).

Zero bare `assert` statements (`python -O -B` safe).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "verifier"))

from audit_workflows import audit_workflows  # noqa: E402
from generate_sbom import generate_sboms  # noqa: E402
from tekmerion_verifier import verify_independently  # noqa: E402


def _hash_tree(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(dn)
        for name in sorted(fn):
            fp = Path(dp) / name
            out[fp.relative_to(root).as_posix()] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return out


def _check_baseline_immutability(baseline: dict[str, str], root: Path) -> tuple[bool, list[str]]:
    current = _hash_tree(root)
    drifts: list[str] = []
    for rel, exp_sha in baseline.items():
        if rel not in current:
            drifts.append(f"MISSING:{rel}")
        elif current[rel] != exp_sha:
            drifts.append(f"MODIFIED:{rel}")
    for rel in current:
        if rel not in baseline:
            drifts.append(f"EXTRA:{rel}")
    return len(drifts) == 0, drifts


def _force_writable_rmtree(path: Path) -> None:
    def onerror(func, p, _exc_info):
        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
        func(p)

    shutil.rmtree(path, onerror=onerror)


class TestRc2CorrectiveControls(unittest.TestCase):
    def test_01_deterministic_lf_sbom_and_golden_digests(self) -> None:
        golden = json.loads((REPO_ROOT / "fixtures" / "regression" / "sbom-golden.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="rc2_sbom_") as td:
            out_dir = Path(td)
            res = generate_sboms(out_dir=out_dir, target_root=REPO_ROOT / "fixtures" / "valid")
            cdx_bytes = (out_dir / "sbom.cdx.json").read_bytes()
            spdx_bytes = (out_dir / "sbom.spdx.json").read_bytes()

            self.assertNotIn(b"\r\n", cdx_bytes, "CRLF found in CycloneDX SBOM")
            self.assertNotIn(b"\r\n", spdx_bytes, "CRLF found in SPDX SBOM")
            self.assertEqual(len(cdx_bytes), golden["cyclonedx_bytes"])
            self.assertEqual(len(spdx_bytes), golden["spdx_bytes"])
            self.assertEqual(res["cyclonedx_sha256"], golden["cyclonedx_sha256"])
            self.assertEqual(res["spdx_sha256"], golden["spdx_sha256"])

            # Also verify full-repo SBOM generates zero CRLF and identical double-run digests
            full1 = out_dir / "full1"
            full2 = out_dir / "full2"
            r1 = generate_sboms(out_dir=full1)
            r2 = generate_sboms(out_dir=full2)
            self.assertEqual(r1["cyclonedx_sha256"], r2["cyclonedx_sha256"])
            self.assertEqual(r1["spdx_sha256"], r2["spdx_sha256"])
            self.assertNotIn(b"\r\n", (full1 / "sbom.cdx.json").read_bytes())
            self.assertNotIn(b"\r\n", (full1 / "sbom.spdx.json").read_bytes())

    def test_02_ci_workflow_portability_gate(self) -> None:
        res = audit_workflows()
        self.assertTrue(res["ok"], f"Workflow audit failed: {res['errors']}")
        self.assertEqual(len(res["workflows"]), 5)

    def test_03_immutable_baseline_cleanroom_and_mutation_gate(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="rc2_immut_"))
        try:
            orig_evidence = td / "preserved_evidence"
            shutil.copytree(REPO_ROOT / "fixtures" / "valid", orig_evidence)
            baseline_before = _hash_tree(orig_evidence)

            # Enforce read-only permissions on preserved evidence before running cleanroom execution
            for dp, _, fn in os.walk(orig_evidence):
                for name in fn:
                    os.chmod(Path(dp) / name, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

            # Copy into disposable execution directory; write outputs strictly to a separate dir
            disposable_copy = td / "disposable_exec"
            shutil.copytree(orig_evidence, disposable_copy)
            separate_out = td / "separate_outputs"
            separate_out.mkdir()

            receipt = verify_independently(
                artifact_path=disposable_copy / "artifact",
                manifest_text=(disposable_copy / "manifest.json").read_text(encoding="utf-8"),
                signature_text=(disposable_copy / "manifest.sig.json").read_text(encoding="utf-8"),
                trusted_key_text=(disposable_copy / "trust-store.json").read_text(encoding="utf-8"),
            )
            self.assertTrue(receipt["independent_review"]["verified"])
            (separate_out / "review.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))

            intact, drifts = _check_baseline_immutability(baseline_before, orig_evidence)
            self.assertTrue(intact, f"Preserved evidence modified: {drifts}")

            # Negative control: simulated 1-byte mutation MUST trigger fail-closed drift detection
            mutated_copy = td / "mutated_baseline_probe"
            shutil.copytree(orig_evidence, mutated_copy)
            probe_target = mutated_copy / "manifest.json"
            os.chmod(probe_target, stat.S_IWRITE | stat.S_IREAD)
            raw = probe_target.read_bytes()
            probe_target.write_bytes(raw + b" ")
            mut_ok, mut_drifts = _check_baseline_immutability(baseline_before, mutated_copy)
            self.assertFalse(mut_ok)
            self.assertEqual(mut_drifts, ["MODIFIED:manifest.json"])
        finally:
            _force_writable_rmtree(td)

    def test_04_verifier_output_file_strictly_utf8_lf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc2_lf_out_") as td:
            out_file = Path(td) / "ind_receipt.json"
            valid = REPO_ROOT / "fixtures" / "valid"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    str(REPO_ROOT / "verifier" / "tekmerion_verifier.py"),
                    "--artifact", str(valid / "artifact"),
                    "--manifest", str(valid / "manifest.json"),
                    "--signature", str(valid / "manifest.sig.json"),
                    "--trusted-key", str(valid / "trust-store.json"),
                    "--output", str(out_file),
                ],
                capture_output=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            self.assertNotIn(b"\r\n", out_file.read_bytes(), "CRLF found in Python verifier output file")
            self.assertNotIn(b"\r\n", proc.stdout, "CRLF found in Python verifier stdout")

    def test_05_zero_crlf_in_repository_text_files(self) -> None:
        crlf_hits: list[str] = []
        skip = {".git", "node_modules", "__pycache__", ".tmp", "tmp"}
        for dp, dn, fn in os.walk(REPO_ROOT):
            dn[:] = sorted(d for d in dn if d not in skip)
            for name in sorted(fn):
                fp = Path(dp) / name
                if fp.suffix.lower() in (".zip", ".bin", ".bundle", ".png"):
                    continue
                if b"\r\n" in fp.read_bytes():
                    crlf_hits.append(fp.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(crlf_hits, [], f"CRLF files found: {crlf_hits}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
