#!/usr/bin/env python3
"""Canonical Hosted CI Lane Evidence Producer for @zkaedi/tekmerion-action.

Bridges `.github/workflows/ci.yml` execution directly to `scripts/assemble_e3_evidence.py`
using a strict, fail-closed measurement contract:
  - `emit-telemetry`: Writes real runner OS, arch, Node, Python, run_id, and commit JSON.
  - `run-suite`: Executes a real test/audit command cleanly (expanding globs cross-platform),
    parses actual test pass/fail/skip/total counts from observed stdout/stderr, preserves
    exact process exit code, and emits a per-suite JSON record without masking failures.
  - `finalize-test-results`: Merges suite records and step outcomes (run under `if: always()`)
    into `test_results.json` matching `scripts/assemble_e3_evidence.py`.

Zero bare `assert` statements (`python -O -B` safe). UTF-8 LF outputs only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

EXPECTED_SUITE_STEPS = (
    "telemetry",
    "audit",
    "node_tests",
    "kats",
    "py_tests",
    "subject_build",
    "smoke",
    "reconcile",
)


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(norm)


def _expand_args(raw_args: list[str], cwd: Path) -> list[str]:
    expanded: list[str] = []
    for arg in raw_args:
        if any(ch in arg for ch in ("*", "?")):
            matches = sorted(glob.glob(arg, root_dir=str(cwd)))
            if matches:
                expanded.extend(matches)
                continue
        expanded.append(arg)
    return expanded


def _parse_node_test_output(text: str, returncode: int) -> dict[str, int]:
    def find_count(label: str) -> int | None:
        m = re.findall(rf"^(?:ℹ|#)\s*{label}\s+(\d+)\s*$", text, flags=re.MULTILINE)
        return int(m[-1]) if m else None

    total = find_count("tests")
    passed = find_count("pass")
    failed = find_count("fail")
    skipped = find_count("skipped")
    cancelled = find_count("cancelled")

    if total is None:
        return {
            "total": 0,
            "passed": 0,
            "failed": 1 if returncode != 0 else 0,
            "skipped": 0,
        }
    f_count = (failed or 0) + (cancelled or 0)
    s_count = skipped or 0
    p_count = passed if passed is not None else max(0, total - f_count - s_count)
    return {"total": total, "passed": p_count, "failed": f_count, "skipped": s_count}


def _parse_kat_output(text: str, returncode: int) -> dict[str, int]:
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {"total": 0, "passed": 0, "failed": 1 if returncode != 0 else 0, "skipped": 0}
    try:
        doc = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return {"total": 0, "passed": 0, "failed": 1 if returncode != 0 else 0, "skipped": 0}
    vecs = doc.get("vectors", [])
    if not isinstance(vecs, list):
        return {"total": 0, "passed": 0, "failed": 1, "skipped": 0}
    total = len(vecs)
    passed = sum(1 for v in vecs if isinstance(v, dict) and v.get("ok") is True)
    failed = total - passed
    return {"total": total, "passed": passed, "failed": failed, "skipped": 0}


def _parse_unittest_output(text: str, returncode: int) -> dict[str, int]:
    ran_matches = re.findall(r"^Ran\s+(\d+)\s+tests?\s+in\s+", text, flags=re.MULTILINE)
    if not ran_matches:
        return {"total": 0, "passed": 0, "failed": 1 if returncode != 0 else 0, "skipped": 0}
    total = int(ran_matches[-1])

    failures = 0
    errors = 0
    skipped = 0
    tail_match = re.findall(r"^(OK|FAILED)(?:\s*\(([^)]+)\))?\s*$", text, flags=re.MULTILINE)
    if tail_match:
        status, meta = tail_match[-1]
        if meta:
            m_f = re.search(r"failures=(\d+)", meta)
            m_e = re.search(r"errors=(\d+)", meta)
            m_s = re.search(r"skipped=(\d+)", meta)
            if m_f:
                failures = int(m_f.group(1))
            if m_e:
                errors = int(m_e.group(1))
            if m_s:
                skipped = int(m_s.group(1))
        if status == "FAILED" and failures == 0 and errors == 0:
            failures = 1
    elif returncode != 0:
        failures = 1

    failed = failures + errors
    passed = max(0, total - failed - skipped)
    return {"total": total, "passed": passed, "failed": failed, "skipped": skipped}


def cmd_emit_telemetry(args: argparse.Namespace) -> int:
    node_ver = subprocess.check_output([args.node_bin, "--version"], text=True, timeout=15).strip()
    doc = {
        "schema_version": "zkaedi.tekmerion.lane_telemetry/1.0.0",
        "producer": "scripts/collect_ci_lane_evidence.py",
        "lane": args.lane,
        "tier": args.tier,
        "observed_os": platform.system(),
        "release": platform.release(),
        "observed_arch": platform.machine(),
        "observed_python_version": sys.version.split()[0],
        "observed_node_version": node_ver,
        "run_id": str(args.run_id),
        "run_attempt": int(args.run_attempt),
        "commit_oid": args.commit_oid,
    }
    rendered = json.dumps(doc, indent=2) + "\n"
    write_utf8_lf(Path(args.out), rendered)
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    return 0


def cmd_run_suite(args: argparse.Namespace) -> int:
    cwd = Path(args.cwd).resolve()
    raw_cmd = list(args.cmd)
    if raw_cmd and raw_cmd[0] == "--":
        raw_cmd = raw_cmd[1:]
    if not raw_cmd:
        raise SystemExit("run-suite requires command tokens after '--'")

    argv = _expand_args(raw_cmd, cwd)
    child_env = dict(os.environ)
    child_env["PYTHONUTF8"] = "1"
    t0 = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd, env=child_env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    duration_ms = round((time.monotonic() - t0) * 1000.0, 2)

    if proc.stdout:
        sys.stdout.buffer.write(proc.stdout.encode("utf-8", errors="replace"))
        sys.stdout.buffer.flush()
    if proc.stderr:
        sys.stderr.buffer.write(proc.stderr.encode("utf-8", errors="replace"))
        sys.stderr.buffer.flush()

    combined = f"{proc.stdout}\n{proc.stderr}"
    if args.suite == "node_tests":
        counts = _parse_node_test_output(combined, proc.returncode)
    elif args.suite == "kats":
        counts = _parse_kat_output(combined, proc.returncode)
    elif args.suite == "py_tests":
        counts = _parse_unittest_output(combined, proc.returncode)
    else:
        counts = {
            "total": 1,
            "passed": 1 if proc.returncode == 0 else 0,
            "failed": 0 if proc.returncode == 0 else 1,
            "skipped": 0,
        }

    tail_lines = [ln for ln in combined.strip().splitlines() if ln.strip()][-10:]
    record = {
        "schema_version": "zkaedi.tekmerion.suite_record/1.0.0",
        "suite": args.suite,
        "command": argv,
        "exit_code": proc.returncode,
        "passed": counts["passed"],
        "failed": counts["failed"],
        "skipped": counts["skipped"],
        "total": counts["total"],
        "duration_ms": duration_ms,
        "output_tail": "\n".join(tail_lines),
    }
    write_utf8_lf(Path(args.record_out), json.dumps(record, indent=2) + "\n")
    return proc.returncode


def cmd_finalize_test_results(args: argparse.Namespace) -> int:
    rec_dir = Path(args.records_dir)
    steps: dict[str, str] = {}
    for item in args.step:
        k, _, v = item.partition("=")
        if k:
            steps[k.strip()] = (v.strip() or "skipped").lower()

    suites: dict[str, Any] = {}
    passed_sum = 0
    skipped_sum = 0
    total_sum = 0
    first_nonzero_exit = 0
    diag_parts: list[str] = []

    if rec_dir.is_dir():
        for fp in sorted(rec_dir.glob("*.json")):
            rec = json.loads(fp.read_text(encoding="utf-8"))
            sname = str(rec.get("suite", fp.stem))
            suites[sname] = {
                "exit_code": int(rec.get("exit_code", 1)),
                "passed": int(rec.get("passed", 0)),
                "failed": int(rec.get("failed", 0)),
                "skipped": int(rec.get("skipped", 0)),
                "total": int(rec.get("total", 0)),
            }
            passed_sum += suites[sname]["passed"]
            skipped_sum += suites[sname]["skipped"]
            total_sum += suites[sname]["total"]
            if suites[sname]["exit_code"] != 0:
                if first_nonzero_exit == 0:
                    first_nonzero_exit = suites[sname]["exit_code"]
                diag_parts.append(f"{sname}(exit={suites[sname]['exit_code']}): {rec.get('output_tail', '')}")
            elif suites[sname]["skipped"] > 0:
                diag_parts.append(f"{sname}(skipped={suites[sname]['skipped']})")
            elif suites[sname]["total"] <= 0:
                if first_nonzero_exit == 0:
                    first_nonzero_exit = 1
                diag_parts.append(f"{sname}(total=0)")

    if "smoke" in steps and "smoke" not in suites:
        s_out = steps["smoke"]
        s_ok = s_out == "success"
        suites["smoke"] = {
            "exit_code": 0 if s_ok else 1,
            "passed": 1 if s_ok else 0,
            "failed": 0 if s_ok else 1,
            "skipped": 0,
            "total": 1 if s_out != "skipped" else 0,
        }
        passed_sum += suites["smoke"]["passed"]
        total_sum += suites["smoke"]["total"]
        if not s_ok:
            if first_nonzero_exit == 0:
                first_nonzero_exit = 1
            diag_parts.append(f"smoke_step_outcome={s_out}")

    if "telemetry" in steps and "telemetry" not in suites:
        t_ok = steps["telemetry"] == "success"
        suites["telemetry"] = {"exit_code": 0 if t_ok else 1, "passed": 1 if t_ok else 0, "failed": 0 if t_ok else 1, "skipped": 0, "total": 1}
        passed_sum += suites["telemetry"]["passed"]
        total_sum += 1
        if not t_ok and first_nonzero_exit == 0:
            first_nonzero_exit = 1

    bad_steps = [s for s in EXPECTED_SUITE_STEPS if steps.get(s) != "success"]
    if bad_steps and first_nonzero_exit == 0:
        first_nonzero_exit = 1
    if bad_steps:
        diag_parts.append(f"unsuccessful_or_incomplete_steps={ {s: steps.get(s, 'missing') for s in bad_steps} }")

    job_status = args.job_status.lower()
    if job_status != "success" and first_nonzero_exit == 0:
        first_nonzero_exit = 1

    out_doc = {
        "schema_version": "zkaedi.tekmerion.lane_test_results/1.0.0",
        "producer": "scripts/collect_ci_lane_evidence.py",
        "lane": args.lane,
        "job_status": job_status,
        "tests_passed_count": passed_sum,
        "tests_skipped_count": skipped_sum,
        "tests_total_count": total_sum,
        "exit_status": 0 if (job_status == "success" and first_nonzero_exit == 0 and total_sum > 0 and passed_sum == total_sum and skipped_sum == 0) else (first_nonzero_exit or 1),
        "steps": steps,
        "suites": suites,
        "diagnostic_note": "; ".join(diag_parts) if diag_parts else f"All {passed_sum}/{total_sum} checks passed with exit=0",
    }
    rendered = json.dumps(out_doc, indent=2) + "\n"
    write_utf8_lf(Path(args.out), rendered)
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    return 0


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="ZKAEDI TEKMERION CI Lane Evidence Producer")
    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_tel = sub.add_parser("emit-telemetry")
    p_tel.add_argument("--lane", required=True)
    p_tel.add_argument("--tier", required=True)
    p_tel.add_argument("--run-id", required=True)
    p_tel.add_argument("--run-attempt", default="1")
    p_tel.add_argument("--commit-oid", required=True)
    p_tel.add_argument("--node-bin", default="node")
    p_tel.add_argument("--out", required=True)

    p_run = sub.add_parser("run-suite")
    p_run.add_argument("--suite", required=True)
    p_run.add_argument("--cwd", default=".")
    p_run.add_argument("--record-out", required=True)
    p_run.add_argument("cmd", nargs=argparse.REMAINDER)

    p_fin = sub.add_parser("finalize-test-results")
    p_fin.add_argument("--lane", required=True)
    p_fin.add_argument("--job-status", required=True)
    p_fin.add_argument("--step", action="append", default=[])
    p_fin.add_argument("--records-dir", required=True)
    p_fin.add_argument("--out", required=True)

    args = parser.parse_args()
    if args.subcmd == "emit-telemetry":
        return cmd_emit_telemetry(args)
    if args.subcmd == "run-suite":
        return cmd_run_suite(args)
    return cmd_finalize_test_results(args)


if __name__ == "__main__":
    raise SystemExit(main())
