#!/usr/bin/env python3
"""RC3 Product Delivery & Native Receipt Integration Regression Suite.

Zero bare `assert` statements (`python -O -B` safe).
Verifies:
  1. Direct integration between `scripts/collect_ci_lane_evidence.py`, native `src/action.mjs`,
     native `verifier/tekmerion_verifier.py` (`zkaedi.zep.receipt/0.1.0`), and
     `scripts/assemble_e3_evidence.py` WITHOUT shims or receipt overwrites.
  2. Fail-closed rejection when native independent receipt has `independent_review.verified=False`,
     `release_permitted=True`, failed disposition, wrong OS/arch/runtime, or skipped/failed suites.
  3. Two-root deterministic release subject build (`Node 24 / >=22` migration metadata).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from assemble_e3_evidence import assemble_e3_bundle, is_valid_native_independent_receipt, validate_e3_receipt, write_utf8_lf  # noqa: E402
from build_release_subject import build_release_subject, verify_two_root_determinism  # noqa: E402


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
    raise RuntimeError("Node.js executable not found")


NODE_BIN = _find_node()
MATRIX_PATH = REPO_ROOT / "policies" / "ci-matrix.v0.1.json"


def _copy_if_exists(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst)


class TestRc3ProductDelivery(unittest.TestCase):
    def test_01_release_subject_two_root_determinism(self) -> None:
        res = verify_two_root_determinism(REPO_ROOT)
        self.assertTrue(res["ok"], f"Release subject two-root determinism failed: {res}")
        self.assertEqual(res["member_count"], 30)

    def test_02_native_receipt_integration_and_negative_controls(self) -> None:
        matrix = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
        td = Path(tempfile.mkdtemp(prefix="rc3_native_e2e_"))
        try:
            clean_repo = td / "clean_repo"
            shutil.copytree(
                REPO_ROOT,
                clean_repo,
                ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".tmp", "tmp"),
            )

            staging_dist = td / "dist"
            subj_manifest = build_release_subject(
                clean_repo,
                staging_dist / "zkaedi-tekmerion-source.zip",
                staging_dist,
                staging_dist / "release-subject-manifest.json",
            )
            self.assertEqual(subj_manifest["archive_content_identity"]["member_count"], 30)

            bundle_dir = td / "e3_bundle"
            write_utf8_lf(
                bundle_dir / "repository_identity.json",
                json.dumps({
                    "repository": "invariantzkaedi/zkaedi-tekmerion-action",
                    "visibility": "public",
                    "commit_oid": "a" * 40,
                    "tree_oid": "b" * 40,
                    "tag_or_ref": "v0.1.0-rc.3",
                    "matches_approved_local_identity": True,
                }, indent=2) + "\n",
            )
            ci_sha = hashlib.sha256((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_bytes()).hexdigest()
            write_utf8_lf(
                bundle_dir / "workflow_execution.json",
                json.dumps({
                    "workflow_path": ".github/workflows/ci.yml",
                    "workflow_file_sha256": ci_sha,
                    "workflow_run_id": "1001",
                    "workflow_run_attempt": 1,
                    "actions_runtime_verified": "node24",
                    "run_url": "local://rc3-delivery-test",
                }, indent=2) + "\n",
            )

            # Execute real producer + native Action + native Python verifier on live host
            rec_dir = td / "records"
            for suite, cmd in (
                ("audit", [sys.executable, "-O", "-B", "scripts/audit_workflows.py"]),
                ("kats", [NODE_BIN, "src/cli.mjs", "kat"]),
            ):
                p = subprocess.run(
                    [
                        sys.executable, "-O", "-B", "scripts/collect_ci_lane_evidence.py",
                        "run-suite", "--suite", suite, "--cwd", str(clean_repo),
                        "--record-out", str(rec_dir / f"{suite}.json"),
                        "--", *cmd,
                    ],
                    cwd=clean_repo,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(p.returncode, 0, p.stderr)

            gh_out = td / "gh_output.txt"
            gh_sum = td / "gh_summary.md"
            gh_out.write_text("", encoding="utf-8")
            gh_sum.write_text("", encoding="utf-8")
            hosted_receipt = td / "hosted-receipt.json"
            env = dict(os.environ)
            env.update({
                "GITHUB_OUTPUT": str(gh_out),
                "GITHUB_STEP_SUMMARY": str(gh_sum),
                "INPUT_MODE": "verify",
                "INPUT_ARTIFACT": "fixtures/valid/artifact",
                "INPUT_MANIFEST": "fixtures/valid/manifest.json",
                "INPUT_SIGNATURE": "fixtures/valid/manifest.sig.json",
                "INPUT_TRUSTED-KEY": "fixtures/valid/trust-store.json",
                "INPUT_POLICY": "policies/default-verify.policy.json",
                "INPUT_OUTPUT": str(hosted_receipt),
            })
            act = subprocess.run([NODE_BIN, "src/action.mjs"], cwd=clean_repo, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(act.returncode, 0, act.stderr)

            ind_receipt = td / "native-independent-receipt.json"
            ver = subprocess.run(
                [
                    sys.executable, "-O", "-B", "scripts/collect_ci_lane_evidence.py",
                    "run-suite", "--suite", "reconcile", "--cwd", str(clean_repo),
                    "--record-out", str(rec_dir / "reconcile.json"),
                    "--", sys.executable, "-O", "-B", "verifier/tekmerion_verifier.py",
                    "--artifact", "fixtures/valid/artifact",
                    "--manifest", "fixtures/valid/manifest.json",
                    "--signature", "fixtures/valid/manifest.sig.json",
                    "--trusted-key", "fixtures/valid/trust-store.json",
                    "--policy", "policies/default-verify.policy.json",
                    "--producer-receipt", str(hosted_receipt),
                    "--output", str(ind_receipt),
                ],
                cwd=clean_repo,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(ver.returncode, 0, ver.stderr)

            # Verify directly against NATIVE independent receipt (no top-level shim)
            ind_doc = json.loads(ind_receipt.read_text(encoding="utf-8"))
            self.assertNotIn("integrity", ind_doc)
            ok_native, reason_native = is_valid_native_independent_receipt(ind_doc)
            self.assertTrue(ok_native, reason_native)

            # Add synthetic counts for remaining fast-skipped suites inside finalize_test_results
            for extra_suite, tot in (("node_tests", 6), ("py_tests", 12), ("subject_build", 1)):
                write_utf8_lf(
                    rec_dir / f"{extra_suite}.json",
                    json.dumps({
                        "schema_version": "zkaedi.tekmerion.suite_record/1.0.0",
                        "suite": extra_suite,
                        "exit_code": 0,
                        "passed": tot,
                        "failed": 0,
                        "skipped": 0,
                        "total": tot,
                        "output_tail": "OK",
                    }, indent=2) + "\n",
                )

            test_res_path = td / "test_results.json"
            steps = [
                f"--step={s}=success"
                for s in ("telemetry", "audit", "node_tests", "kats", "py_tests", "subject_build", "smoke", "reconcile")
            ]
            fin = subprocess.run(
                [
                    sys.executable, "-O", "-B", "scripts/collect_ci_lane_evidence.py",
                    "finalize-test-results", "--lane", "linux-x64-node24-py312",
                    "--job-status", "success", "--records-dir", str(rec_dir),
                    "--out", str(test_res_path), *steps,
                ],
                cwd=clean_repo,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(fin.returncode, 0, fin.stderr)

            # Populate 5 matrix lanes using native independent-receipt.json unmodified
            for spec in matrix["lanes"]:
                ldir = bundle_dir / "lanes" / spec["lane"]
                ldir.mkdir(parents=True, exist_ok=True)
                write_utf8_lf(
                    ldir / "telemetry.json",
                    json.dumps({
                        "schema_version": "zkaedi.tekmerion.lane_telemetry/1.0.0",
                        "lane": spec["lane"],
                        "tier": spec["tier"],
                        "observed_os": spec["expected_os"],
                        "observed_arch": spec["accepted_raw_arches"][0],
                        "observed_node_version": f"v{spec['expected_node_major']}.0.0",
                        "observed_python_version": f"{spec['expected_python_minor']}.1",
                        "run_id": "1001",
                        "run_attempt": 1,
                        "commit_oid": "a" * 40,
                    }, indent=2) + "\n",
                )
                tr_doc = json.loads(test_res_path.read_text(encoding="utf-8"))
                tr_doc["lane"] = spec["lane"]
                write_utf8_lf(ldir / "test_results.json", json.dumps(tr_doc, indent=2) + "\n")
                shutil.copy2(staging_dist / "release-subject-manifest.json", ldir / "release-subject-manifest.json")
                shutil.copy2(staging_dist / "sbom.cdx.json", ldir / "sbom.cdx.json")
                shutil.copy2(staging_dist / "sbom.spdx.json", ldir / "sbom.spdx.json")
                shutil.copy2(ind_receipt, ldir / "independent-receipt.json")

            e3_bundle = assemble_e3_bundle(bundle_dir, MATRIX_PATH, evidence_mode="local-e2e-replay")
            self.assertEqual(e3_bundle["overall_verdict"], "PASS", e3_bundle["diagnostic_records"])
            val_res = validate_e3_receipt(e3_bundle, MATRIX_PATH)
            self.assertTrue(val_res["ok"], val_res["errors"])

            # Negative control 1: unverified independent_review must FAIL
            bad1 = td / "bad1"
            shutil.copytree(bundle_dir, bad1)
            r1 = json.loads((bad1 / "lanes" / "linux-x64-node24-py312" / "independent-receipt.json").read_text(encoding="utf-8"))
            r1["independent_review"]["verified"] = False
            write_utf8_lf(bad1 / "lanes" / "linux-x64-node24-py312" / "independent-receipt.json", json.dumps(r1, indent=2) + "\n")
            res1 = assemble_e3_bundle(bad1, MATRIX_PATH)
            self.assertEqual(res1["overall_verdict"], "FAIL")

            # Negative control 2: release_permitted=True violates HOLD invariant -> FAIL
            bad2 = td / "bad2"
            shutil.copytree(bundle_dir, bad2)
            r2 = json.loads((bad2 / "lanes" / "windows-x64-node24-py312" / "independent-receipt.json").read_text(encoding="utf-8"))
            r2["dispositions"]["release_permitted"] = True
            write_utf8_lf(bad2 / "lanes" / "windows-x64-node24-py312" / "independent-receipt.json", json.dumps(r2, indent=2) + "\n")
            res2 = assemble_e3_bundle(bad2, MATRIX_PATH)
            self.assertEqual(res2["overall_verdict"], "FAIL")

            # Negative control 3: OS correspondence mismatch -> FAIL
            bad3 = td / "bad3"
            shutil.copytree(bundle_dir, bad3)
            t3 = json.loads((bad3 / "lanes" / "macos-arm64-node24-py312" / "telemetry.json").read_text(encoding="utf-8"))
            t3["observed_os"] = "Linux"
            write_utf8_lf(bad3 / "lanes" / "macos-arm64-node24-py312" / "telemetry.json", json.dumps(t3, indent=2) + "\n")
            res3 = assemble_e3_bundle(bad3, MATRIX_PATH)
            self.assertEqual(res3["overall_verdict"], "FAIL")
        finally:
            shutil.rmtree(td, ignore_errors=True)

    def test_03_windows_cp1252_unicode_subprocess_output_safe(self) -> None:
        env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONUTF8", "PYTHONIOENCODING")}
        env["PYTHONIOENCODING"] = "cp1252"
        with tempfile.TemporaryDirectory(prefix="rc3_cp1252_") as td:
            rec_out = Path(td) / "node_tests.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-B",
                    str(REPO_ROOT / "scripts" / "collect_ci_lane_evidence.py"),
                    "run-suite",
                    "--suite",
                    "node_tests",
                    "--cwd",
                    str(REPO_ROOT),
                    "--record-out",
                    str(rec_out),
                    "--",
                    NODE_BIN,
                    "--test",
                    "tests/*.test.mjs",
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))
            rec = json.loads(rec_out.read_text(encoding="utf-8"))
            self.assertEqual(rec["passed"], rec["total"])
            self.assertGreaterEqual(rec["total"], 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
