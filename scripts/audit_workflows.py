#!/usr/bin/env python3
"""Local & CI Workflow, Action Runtime, and Pinning Auditor.

Zero external dependencies. Zero bare `assert` statements (`python -O -B` safe).
Checks:
  1. action.yml runtime (`runs.using == "node24"`, `runs.main`) aligns with package.json `engines.node` (`>=22`).
  2. Every `run:` step across `.github/workflows/*.yml` declares an explicit `shell:`.
  3. No Bash backslash line continuations (`\\`) appear without `shell: bash`.
  4. No `python3` invocation appears in steps targeting Windows (`setup-python` exposes `python`).
  5. Every workflow declares read-only `permissions: contents: read` at root or job level.
  6. External GitHub Actions `uses:` are pinned to verified 40-hex commit SHAs matching `node24` releases.
  7. Deprecated `node20` references do not appear in active workflows.
  8. `.github/workflows/ci.yml` invokes `scripts/collect_ci_lane_evidence.py` and preserves failure artifacts (`if: always()`).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SHA40_RE = re.compile(r"^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+@[0-9a-f]{40}$")

VERIFIED_NODE24_SHAS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-node": "8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "actions/attest": "1e69f48acb82d1966a394da916b4c1698aa569d6",
    "actions/attest-build-provenance": "4d101475d8b20a2381f78447822ac1eab6504dd8",
}

REQUIRED_CI_SUITES = ("audit", "node_tests", "kats", "py_tests", "subject_build", "reconcile")


def audit_action_manifest() -> list[str]:
    errors: list[str] = []
    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))

    if 'using: "node24"' not in action_text and "using: 'node24'" not in action_text:
        errors.append("action.yml: expected runs.using == node24")
    m_main = re.search(r'^\s*main:\s*["\']?([^"\'\r\n]+)["\']?', action_text, flags=re.MULTILINE)
    if not m_main:
        errors.append("action.yml: missing runs.main")
    else:
        main_path = REPO_ROOT / m_main.group(1).strip()
        if not main_path.is_file():
            errors.append(f"action.yml: runs.main file missing: {m_main.group(1)}")

    eng_node = pkg.get("engines", {}).get("node", "")
    if ">=22" not in eng_node and ">=24" not in eng_node:
        errors.append(f"package.json: engines.node '{eng_node}' must target Node >=22 CLI floor / Node 24 runtime")
    if pkg.get("dependencies"):
        errors.append("package.json: expected zero runtime dependencies")
    return errors


def parse_workflow_steps(wf_text: str) -> list[dict[str, Any]]:
    lines = wf_text.splitlines()
    steps: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    in_run_block = False
    run_indent = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" "))

        if in_run_block:
            if stripped == "" or indent > run_indent:
                if current is not None:
                    current["run_lines"].append((idx, line))
                continue
            in_run_block = False

        if re.match(r"^\s*-\s+(name|id|uses|run|shell):", line):
            if current is not None:
                steps.append(current)
            current = {"start_line": idx, "name": "", "shell": None, "uses": None, "run_lines": [], "has_run": False}

        if current is None:
            continue

        if re.match(r"^\s*(?:-\s+)?name:\s*", line):
            current["name"] = re.sub(r"^\s*(?:-\s+)?name:\s*", "", line).strip()
        elif re.match(r"^\s*(?:-\s+)?shell:\s*", line):
            current["shell"] = re.sub(r"^\s*(?:-\s+)?shell:\s*", "", line).strip()
        elif re.match(r"^\s*(?:-\s+)?uses:\s*", line):
            current["uses"] = re.sub(r"^\s*(?:-\s+)?uses:\s*", "", line).strip()
        elif re.match(r"^\s*(?:-\s+)?run:\s*", line):
            current["has_run"] = True
            after = re.sub(r"^\s*(?:-\s+)?run:\s*", "", line).strip()
            if after in ("|", ">", "|-", ">-"):
                in_run_block = True
                run_indent = indent
            else:
                current["run_lines"].append((idx, after))

    if current is not None:
        steps.append(current)
    return steps


def audit_workflows() -> dict[str, Any]:
    errors = audit_action_manifest()
    wf_dir = REPO_ROOT / ".github" / "workflows"
    checked: list[dict[str, Any]] = []

    for wf in sorted(wf_dir.glob("*.yml")):
        raw = wf.read_bytes()
        if b"\r\n" in raw:
            errors.append(f"{wf.name}: contains CRLF line endings")
        text = raw.decode("utf-8")
        if "contents: read" not in text:
            errors.append(f"{wf.name}: missing explicit read-only contents permission")
        if "node20" in text:
            errors.append(f"{wf.name}: contains deprecated node20 reference")

        for idx, line in enumerate(text.splitlines(), start=1):
            m = re.match(r'^\s*(?:-\s+)?uses:\s*["\']?([^"\'\s#]+)["\']?', line)
            if m:
                ref = m.group(1)
                if ref.startswith("./"):
                    continue
                if not SHA40_RE.match(ref):
                    errors.append(f"{wf.name}:{idx}: action reference '{ref}' must be pinned to a 40-hex commit SHA")
                slug, _, sha = ref.partition("@")
                if slug in VERIFIED_NODE24_SHAS and sha != VERIFIED_NODE24_SHAS[slug]:
                    errors.append(f"{wf.name}:{idx}: '{slug}' SHA mismatch vs verified node24 pin")

        if wf.name == "ci.yml":
            if "scripts/collect_ci_lane_evidence.py emit-telemetry" not in text:
                errors.append("ci.yml: missing scripts/collect_ci_lane_evidence.py emit-telemetry")
            if "scripts/collect_ci_lane_evidence.py finalize-test-results" not in text:
                errors.append("ci.yml: missing scripts/collect_ci_lane_evidence.py finalize-test-results")
            for suite in REQUIRED_CI_SUITES:
                if f"--suite {suite}" not in text:
                    errors.append(f"ci.yml: missing run-suite coverage for '--suite {suite}'")
            if "if: always()" not in text or "if-no-files-found: warn" not in text:
                errors.append("ci.yml: missing if: always() diagnostic retention controls")

        steps = parse_workflow_steps(text)
        run_steps = [s for s in steps if s["has_run"]]
        if not run_steps:
            errors.append(f"{wf.name}: no run steps discovered")

        for s in run_steps:
            label = f"{wf.name}:{s['start_line']} ({s['name'] or 'unnamed'})"
            if not s["shell"]:
                errors.append(f"{label}: missing explicit shell declaration (MG-F02)")
            run_body = "\n".join(ln for _, ln in s["run_lines"])
            if s["shell"] and "bash" not in s["shell"] and "\\" in run_body:
                errors.append(f"{label}: backslash continuation in non-bash shell '{s['shell']}'")
            if re.search(r"\bpython3\b", run_body):
                errors.append(f"{label}: uses 'python3' instead of cross-OS 'python' under setup-python")

        checked.append({
            "workflow": wf.name,
            "total_steps": len(steps),
            "run_steps": len(run_steps),
        })

    return {
        "schema_version": "zkaedi.tekmerion.workflow_audit/1.1.0",
        "ok": len(errors) == 0,
        "errors": errors,
        "workflows": checked,
    }


def main() -> int:
    res = audit_workflows()
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
