#!/usr/bin/env python3
"""Deterministic CycloneDX 1.5 and SPDX 2.3 SBOM generator for @zkaedi/tekmerion-action.

Enforces explicit UTF-8 encoding with Unix LF (`\\n`) line endings across Windows, Linux, and macOS
(remediation for MG-F01). Zero external dependencies. Zero bare `assert` statements (`-O -B` safe).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tmp", "tmp"}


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
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(normalized)


def collect_target_files(root: Path) -> list[dict[str, object]]:
    files: list[dict[str, object]] = []
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        for name in sorted(fn):
            fp = Path(dp) / name
            rel = fp.relative_to(root).as_posix()
            files.append({
                "path": rel,
                "size_bytes": fp.stat().st_size,
                "sha256": sha256_file(fp),
            })
    files.sort(key=lambda x: str(x["path"]))
    return files


def generate_sboms(
    out_dir: Path,
    target_root: Path | None = None,
    timestamp_utc: str = "2026-12-26T00:00:00Z",
) -> dict[str, object]:
    root = (target_root or REPO_ROOT).resolve()
    pkg = json.loads((REPO_ROOT / "package.json").read_text(encoding="utf-8"))
    files = collect_target_files(root)
    out_dir.mkdir(parents=True, exist_ok=True)

    comp_name = pkg["name"] if root == REPO_ROOT.resolve() else f"{pkg['name']}:{root.name}"

    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_utc,
            "component": {
                "type": "application",
                "name": comp_name,
                "version": pkg["version"],
                "licenses": [{"license": {"id": pkg["license"]}}],
            },
        },
        "components": [],
        "dependencies": [{"ref": f"{comp_name}@{pkg['version']}", "dependsOn": []}],
        "properties": [
            {"name": "zkaedi:runtime_dependencies", "value": "0 (Node >= 22 built-ins + Python >= 3.11 stdlib)"},
            {"name": "zkaedi:tracked_files_count", "value": str(len(files))},
            {"name": "zkaedi:line_ending_policy", "value": "UTF-8 LF"},
        ],
    }

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{comp_name}-{pkg['version']}",
        "documentNamespace": f"https://zkaedi.org/spdx/{comp_name}/{pkg['version']}",
        "creationInfo": {
            "created": timestamp_utc,
            "creators": [f"Tool: zkaedi-tekmerion-sbom-generator-{pkg['version']}"],
        },
        "packages": [
            {
                "name": comp_name,
                "SPDXID": "SPDXRef-Package-tekmerion",
                "versionInfo": pkg["version"],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": True,
                "licenseConcluded": pkg["license"],
                "licenseDeclared": pkg["license"],
                "externalRefs": [],
            }
        ],
        "files": [
            {
                "fileName": f"./{f['path']}",
                "SPDXID": f"SPDXRef-File-{idx:04d}",
                "checksums": [{"algorithm": "SHA256", "checksumValue": f["sha256"]}],
                "licenseConcluded": pkg["license"],
            }
            for idx, f in enumerate(files, start=1)
        ],
    }

    cdx_path = out_dir / "sbom.cdx.json"
    spdx_path = out_dir / "sbom.spdx.json"
    write_utf8_lf(cdx_path, json.dumps(cdx, indent=2) + "\n")
    write_utf8_lf(spdx_path, json.dumps(spdx, indent=2) + "\n")
    return {
        "cyclonedx_path": str(cdx_path),
        "cyclonedx_sha256": sha256_file(cdx_path),
        "cyclonedx_bytes": cdx_path.stat().st_size,
        "spdx_path": str(spdx_path),
        "spdx_sha256": sha256_file(spdx_path),
        "spdx_bytes": spdx_path.stat().st_size,
        "tracked_files": len(files),
        "runtime_dependencies_count": 0,
        "encoding": "utf-8",
        "newline": "LF",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--root", default="", help="Optional target root directory (defaults to repository root)")
    args = parser.parse_args()
    target = Path(args.root) if args.root else None
    res = generate_sboms(Path(args.out_dir), target_root=target)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
