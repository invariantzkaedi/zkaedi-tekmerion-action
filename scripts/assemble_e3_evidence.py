#!/usr/bin/env python3
"""Deterministic E3 Evidence Assembler & Native ZEP Receipt Reconciler.

Consumes `telemetry.json`, `test_results.json`, `release-subject-manifest.json`, SBOMs,
and the native `independent-receipt.json` emitted directly by `verifier/tekmerion_verifier.py`
(`schema_version == "zkaedi.zep.receipt/0.1.0"`, reading nested `dispositions`,
`independent_review.verified`, and `authorization.release_permitted` without shims).

Zero bare `assert` statements (`python -O -B` safe). UTF-8 LF outputs only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
REQUIRED_TEST_RESULT_KEYS = (
    "lane",
    "job_status",
    "tests_passed_count",
    "tests_skipped_count",
    "tests_total_count",
    "exit_status",
    "steps",
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(norm)


def _read_json_with_prov(path: Path, base_dir: Path) -> tuple[dict[str, Any] | None, dict[str, str]]:
    rel = path.relative_to(base_dir).as_posix()
    if not path.is_file():
        return None, {"source_file": rel, "status": "MISSING", "sha256": ""}
    digest = sha256_file(path)
    return json.loads(path.read_text(encoding="utf-8")), {"source_file": rel, "status": "PRESENT", "sha256": digest}


def is_valid_native_independent_receipt(doc: dict[str, Any] | None) -> tuple[bool, str]:
    """Validates native ZEP receipt directly without synthetic wrapper fields."""
    if not isinstance(doc, dict):
        return False, "independent-receipt.json missing or non-object"
    if doc.get("schema_version") != "zkaedi.zep.receipt/0.1.0":
        return False, f"unexpected schema_version '{doc.get('schema_version')}'"
    disp = doc.get("dispositions")
    ind_rev = doc.get("independent_review")
    auth = doc.get("authorization")
    if not isinstance(disp, dict) or not isinstance(ind_rev, dict) or not isinstance(auth, dict):
        return False, "missing required dispositions/independent_review/authorization blocks"

    if disp.get("integrity") != "PASS":
        return False, f"dispositions.integrity='{disp.get('integrity')}'"
    if disp.get("authenticity") != "PASS":
        return False, f"dispositions.authenticity='{disp.get('authenticity')}'"
    if disp.get("qualification") != "PASS":
        return False, f"dispositions.qualification='{disp.get('qualification')}'"
    if disp.get("independent_review") != "PASS" or ind_rev.get("verified") is not True:
        return False, f"independent_review not verified ({disp.get('independent_review')}, verified={ind_rev.get('verified')})"
    if disp.get("authorization") != "HOLD" or disp.get("release_permitted") is not False or auth.get("release_permitted") is not False:
        return False, "authorization/release_permitted HOLD invariant violated"
    return True, "native zkaedi.zep.receipt/0.1.0 verified"


def assemble_e3_bundle(
    input_dir: Path,
    matrix_path: Path,
    evidence_mode: str = "local-e2e-replay",
    generated_at_utc: str = "2026-12-26T15:00:00Z",
) -> dict[str, Any]:
    in_root = input_dir.resolve()
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    arch_map: dict[str, str] = {k.casefold(): v for k, v in matrix["architecture_normalization_map"].items()}

    provenance: dict[str, Any] = {}
    diagnostic_records: list[dict[str, str]] = []

    repo_doc, repo_prov = _read_json_with_prov(in_root / "repository_identity.json", in_root)
    provenance["repository_identity"] = repo_prov
    if repo_doc is None:
        repo_doc = {
            "repository": "MISSING/MISSING",
            "visibility": "private",
            "commit_oid": "0" * 40,
            "tree_oid": "0" * 40,
            "tag_or_ref": "MISSING",
            "matches_approved_local_identity": False,
        }

    wf_doc, wf_prov = _read_json_with_prov(in_root / "workflow_execution.json", in_root)
    provenance["workflow_execution"] = wf_prov
    if wf_doc is None:
        wf_doc = {
            "workflow_path": ".github/workflows/ci.yml",
            "workflow_file_sha256": "0" * 64,
            "workflow_run_id": "0",
            "workflow_run_attempt": 1,
            "actions_runtime_verified": "node24",
            "run_url": "MISSING",
        }

    runner_lanes: list[dict[str, Any]] = []
    lane_provenance: dict[str, Any] = {}
    subj_hashes: list[str] = []
    cdx_hashes: list[str] = []
    spdx_hashes: list[str] = []
    any_fail = False
    any_incomplete = False

    for spec in matrix["lanes"]:
        lane_name = spec["lane"]
        tier = spec["tier"]
        ldir = in_root / "lanes" / lane_name
        tel_doc, tel_p = _read_json_with_prov(ldir / "telemetry.json", in_root)
        tst_doc, tst_p = _read_json_with_prov(ldir / "test_results.json", in_root)
        man_doc, man_p = _read_json_with_prov(ldir / "release-subject-manifest.json", in_root)
        cdx_doc, cdx_p = _read_json_with_prov(ldir / "sbom.cdx.json", in_root)
        spdx_doc, spdx_p = _read_json_with_prov(ldir / "sbom.spdx.json", in_root)
        ind_doc, ind_p = _read_json_with_prov(ldir / "independent-receipt.json", in_root)

        lane_provenance[lane_name] = {
            "telemetry": tel_p,
            "test_results": tst_p,
            "manifest": man_p,
            "cyclonedx": cdx_p,
            "spdx": spdx_p,
            "independent_receipt": ind_p,
        }

        raw_os = str((tel_doc or {}).get("observed_os", "MISSING"))
        raw_arch = str((tel_doc or {}).get("observed_arch", "MISSING"))
        norm_arch = arch_map.get(raw_arch.casefold(), "UNKNOWN")
        node_ver = str((tel_doc or {}).get("observed_node_version", "MISSING"))
        py_ver = str((tel_doc or {}).get("observed_python_version", "MISSING"))

        if tel_doc is None or tst_doc is None:
            any_incomplete = True
            exec_status = "INCOMPLETE"
            passed_c, skipped_c, total_c, exit_st = 0, 0, 0, 1
            subj_sha = man_doc.get("subject_archive", {}).get("sha256") if man_doc else None
            cdx_sha = cdx_p["sha256"] or None
            spdx_sha = spdx_p["sha256"] or None
            diagnostic_records.append({
                "lane": lane_name,
                "status": "INCOMPLETE",
                "summary": f"Missing telemetry or test_results artifacts in {ldir.relative_to(in_root).as_posix()}",
            })
        else:
            missing_contract = [k for k in REQUIRED_TEST_RESULT_KEYS if k not in tst_doc]
            job_status = str(tst_doc.get("job_status", "failure")).lower()
            passed_c = int(tst_doc.get("tests_passed_count", 0))
            skipped_c = int(tst_doc.get("tests_skipped_count", 0))
            total_c = int(tst_doc.get("tests_total_count", 0))
            exit_st = int(tst_doc.get("exit_status", 1))
            steps = tst_doc.get("steps", {}) if isinstance(tst_doc.get("steps"), dict) else {}
            bad_steps = [k for k, v in steps.items() if v not in ("success", "skipped")]
            skipped_steps = [k for k, v in steps.items() if v == "skipped"]

            subj_sha = man_doc.get("subject_archive", {}).get("sha256") if man_doc else None
            cdx_sha = cdx_p["sha256"] if cdx_doc is not None else None
            spdx_sha = spdx_p["sha256"] if spdx_doc is not None else None
            ind_ok, ind_reason = is_valid_native_independent_receipt(ind_doc)

            correspondence_errs: list[str] = []
            if raw_os != spec["expected_os"]:
                correspondence_errs.append(f"os '{raw_os}' != '{spec['expected_os']}'")
            if norm_arch != spec["expected_arch_norm"]:
                correspondence_errs.append(f"arch '{raw_arch}' (norm '{norm_arch}') != '{spec['expected_arch_norm']}'")
            if not (node_ver.lstrip("v").startswith(f"{spec['expected_node_major']}.")):
                correspondence_errs.append(f"node '{node_ver}' != v{spec['expected_node_major']}.x")
            if not py_ver.startswith(f"{spec['expected_python_minor']}."):
                correspondence_errs.append(f"python '{py_ver}' != {spec['expected_python_minor']}.x")

            if job_status == "cancelled":
                exec_status = "CANCELLED"
                any_fail = True
                diag = str(tst_doc.get("diagnostic_note", "Job cancelled before completion"))
            elif (
                missing_contract
                or job_status != "success"
                or exit_st != 0
                or total_c <= 0
                or passed_c != total_c
                or skipped_c > 0
                or bad_steps
                or skipped_steps
                or not ind_ok
                or not subj_sha
                or not cdx_sha
                or not spdx_sha
                or correspondence_errs
            ):
                exec_status = "FAIL"
                any_fail = True
                parts = []
                if missing_contract:
                    parts.append(f"producer_contract_missing={missing_contract}")
                if bad_steps:
                    parts.append(f"failed_steps={bad_steps}")
                if skipped_steps or skipped_c > 0:
                    parts.append(f"skipped_steps={skipped_steps},skipped_count={skipped_c}")
                if correspondence_errs:
                    parts.append(f"correspondence={correspondence_errs}")
                if not ind_ok:
                    parts.append(f"native_independent_receipt={ind_reason}")
                if exit_st != 0:
                    parts.append(f"exit_status={exit_st}")
                if tst_doc.get("diagnostic_note"):
                    parts.append(str(tst_doc["diagnostic_note"]))
                diag = "; ".join(parts) or "Unsuccessful lane execution"
            else:
                exec_status = "PASS"
                subj_hashes.append(subj_sha)
                cdx_hashes.append(cdx_sha)
                spdx_hashes.append(spdx_sha)
                diag = f"All {passed_c}/{total_c} checks passed; exit=0; native zkaedi.zep.receipt/0.1.0 verified (HOLD)."

            diagnostic_records.append({"lane": lane_name, "status": exec_status, "summary": diag})

        runner_lanes.append({
            "lane": lane_name,
            "tier": tier,
            "execution_status": exec_status,
            "observed_os": raw_os if raw_os in ("Linux", "Windows", "Darwin") else spec["expected_os"],
            "observed_arch": raw_arch,
            "normalized_arch": norm_arch if norm_arch in ("x86_64", "arm64") else spec["expected_arch_norm"],
            "observed_node_version": node_ver,
            "observed_python_version": py_ver,
            "tests_passed_count": passed_c,
            "tests_skipped_count": skipped_c,
            "tests_total_count": total_c,
            "exit_status": exit_st,
            "release_subject_sha256": subj_sha,
            "cyclonedx_sha256": cdx_sha,
            "spdx_sha256": spdx_sha,
        })

    provenance["runner_lanes"] = lane_provenance

    all_passed = (
        not any_fail
        and not any_incomplete
        and len(subj_hashes) == 5
        and len(set(subj_hashes)) == 1
        and len(set(cdx_hashes)) == 1
        and len(set(spdx_hashes)) == 1
        and bool(repo_doc.get("matches_approved_local_identity"))
    )

    if any_fail:
        overall_verdict = "FAIL"
        auth_state = "FAIL"
        ind_verdict = "FAIL"
    elif any_incomplete:
        overall_verdict = "INCOMPLETE"
        auth_state = "INCOMPLETE"
        ind_verdict = "INCOMPLETE"
    elif all_passed:
        overall_verdict = "PASS"
        auth_state = "PASS_HELD"
        ind_verdict = "PASS"
    else:
        overall_verdict = "FAIL"
        auth_state = "FAIL"
        ind_verdict = "FAIL"

    if overall_verdict in ("FAIL", "INCOMPLETE"):
        ev_class = "DIAGNOSTIC_FAILURE_ARCHIVE"
    elif evidence_mode == "hosted-e3":
        ev_class = "AUTHENTIC_HOSTED_E3_OBSERVATION"
    else:
        ev_class = "SYNTHETIC_LOCAL_CONFORMANCE_DRY_RUN"

    recon = {
        "all_lanes_exit_zero": all(l["exit_status"] == 0 and l["execution_status"] == "PASS" for l in runner_lanes),
        "all_subject_sha256_identical": (len(subj_hashes) == 5 and len(set(subj_hashes)) == 1),
        "all_cyclonedx_sha256_identical": (len(cdx_hashes) == 5 and len(set(cdx_hashes)) == 1),
        "all_spdx_sha256_identical": (len(spdx_hashes) == 5 and len(set(spdx_hashes)) == 1),
        "canonical_subject_sha256": subj_hashes[0] if (len(subj_hashes) == 5 and len(set(subj_hashes)) == 1) else None,
    }

    return {
        "schema_version": "zkaedi.tekmerion.e3_evidence_bundle/1.1.0",
        "generated_at_utc": generated_at_utc,
        "evidence_classification": ev_class,
        "repository_identity": repo_doc,
        "workflow_execution": wf_doc,
        "runner_lanes": runner_lanes,
        "cross_platform_reconciliation": recon,
        "independent_reconciliation": {
            "verifier": "verifier/tekmerion_verifier.py + scripts/assemble_e3_evidence.py",
            "verdict": ind_verdict,
        },
        "diagnostic_records": diagnostic_records,
        "field_provenance": provenance,
        "overall_verdict": overall_verdict,
        "authorization": {
            "hosted_qualification": auth_state,
            "oidc_attestation_authorized": False,
            "release_permitted": False,
        },
    }


def validate_e3_receipt(doc: dict[str, Any], matrix_path: Path) -> dict[str, Any]:
    errors: list[str] = []
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    arch_map: dict[str, str] = {k.casefold(): v for k, v in matrix["architecture_normalization_map"].items()}
    expected_specs: dict[str, dict[str, Any]] = {spec["lane"]: spec for spec in matrix["lanes"]}

    if doc.get("schema_version") != "zkaedi.tekmerion.e3_evidence_bundle/1.1.0":
        errors.append("Invalid schema_version")
    repo_id = doc.get("repository_identity", {})
    if "/" not in str(repo_id.get("repository", "")) or not HEX40_RE.fullmatch(str(repo_id.get("commit_oid", ""))) or not HEX40_RE.fullmatch(str(repo_id.get("tree_oid", ""))) or repo_id.get("matches_approved_local_identity") is not True:
        errors.append("Invalid or unverified repository_identity")

    wf_exec = doc.get("workflow_execution", {})
    if wf_exec.get("workflow_path") != ".github/workflows/ci.yml" or not SHA256_RE.fullmatch(str(wf_exec.get("workflow_file_sha256", ""))) or wf_exec.get("actions_runtime_verified") != "node24":
        errors.append("Invalid workflow_execution block")

    lanes = doc.get("runner_lanes", [])
    if not isinstance(lanes, list) or len(lanes) != 5:
        errors.append("Expected 5 runner_lanes")
        lanes = []

    seen: list[str] = []
    subj_shas: set[str] = set()
    cdx_shas: set[str] = set()
    spdx_shas: set[str] = set()

    for lo in lanes:
        lname = str(lo.get("lane", ""))
        if lname in seen:
            errors.append(f"Duplicate lane: {lname}")
            continue
        seen.append(lname)
        if lname not in expected_specs:
            errors.append(f"Unknown lane: {lname}")
            continue
        spec = expected_specs[lname]
        if lo.get("observed_os") != spec["expected_os"]:
            errors.append(f"{lname}: observed_os mismatch")
        raw_arch = str(lo.get("observed_arch", ""))
        norm_from_raw = arch_map.get(raw_arch.casefold(), "")
        if not raw_arch or not norm_from_raw or lo.get("normalized_arch") != norm_from_raw or norm_from_raw != spec["expected_arch_norm"]:
            errors.append(f"{lname}: architecture correspondence mismatch")
        if not re.match(rf"^v?{spec['expected_node_major']}\.", str(lo.get("observed_node_version", ""))):
            errors.append(f"{lname}: Node version mismatch")
        if not re.match(rf"^{re.escape(spec['expected_python_minor'])}\.", str(lo.get("observed_python_version", ""))):
            errors.append(f"{lname}: Python version mismatch")
        if lo.get("execution_status") != "PASS" or lo.get("exit_status") != 0 or lo.get("tests_total_count", 0) <= 0 or lo.get("tests_passed_count") != lo.get("tests_total_count") or lo.get("tests_skipped_count") != 0:
            errors.append(f"{lname}: unsuccessful execution")
        for key, bucket in (("release_subject_sha256", subj_shas), ("cyclonedx_sha256", cdx_shas), ("spdx_sha256", spdx_shas)):
            val = str(lo.get(key, ""))
            if not SHA256_RE.fullmatch(val):
                errors.append(f"{lname}: invalid {key}")
            else:
                bucket.add(val)

    for req in expected_specs:
        if req not in seen:
            errors.append(f"Missing lane: {req}")

    recon = doc.get("cross_platform_reconciliation", {})
    if len(subj_shas) != 1 or len(cdx_shas) != 1 or len(spdx_shas) != 1 or not recon.get("all_lanes_exit_zero"):
        errors.append("Cross-platform artifact/exit parity failure")
    if doc.get("overall_verdict") != "PASS":
        errors.append(f"overall_verdict '{doc.get('overall_verdict')}' != 'PASS'")

    auth = doc.get("authorization", {})
    if auth.get("oidc_attestation_authorized") is not False or auth.get("release_permitted") is not False:
        errors.append("Authorization bounds violated")

    return {"ok": len(errors) == 0, "errors": errors, "lanes_checked": len(lanes)}


def main() -> int:
    parser = argparse.ArgumentParser(description="E3 Evidence Assembler & Native Receipt Reconciler")
    parser.add_argument("--input-dir", default="")
    parser.add_argument("--canonical-matrix", default=str(REPO_ROOT / "policies" / "ci-matrix.v0.1.json"))
    parser.add_argument("--evidence-mode", choices=["local-e2e-replay", "hosted-e3"], default="local-e2e-replay")
    parser.add_argument("--out", default="")
    parser.add_argument("--allow-unsuccessful", action="store_true")
    parser.add_argument("--validate-e3", default="", help="Validate an already-assembled E3 bundle JSON")
    args = parser.parse_args()

    matrix_path = Path(args.canonical_matrix)
    if args.validate_e3:
        doc = json.loads(Path(args.validate_e3).read_text(encoding="utf-8"))
        res = validate_e3_receipt(doc, matrix_path)
        sys.stdout.buffer.write((json.dumps(res, indent=2) + "\n").encode("utf-8"))
        return 0 if res["ok"] else 1

    if not args.input_dir:
        raise SystemExit("--input-dir is required unless --validate-e3 is specified")

    bundle = assemble_e3_bundle(
        input_dir=Path(args.input_dir),
        matrix_path=matrix_path,
        evidence_mode=args.evidence_mode,
    )
    rendered = json.dumps(bundle, indent=2) + "\n"
    if args.out:
        write_utf8_lf(Path(args.out), rendered)
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    sys.stdout.buffer.flush()
    if bundle["overall_verdict"] == "PASS":
        return 0
    return 0 if args.allow_unsuccessful else 1


if __name__ == "__main__":
    raise SystemExit(main())
