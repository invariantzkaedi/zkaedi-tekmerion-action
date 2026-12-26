#!/usr/bin/env python3
"""Deterministic Release Subject & Matched SBOM Builder for @zkaedi/tekmerion-action.

Produces cross-OS byte-identical release ZIP archives (`create_system=3`, fixed UTC epoch,
UTF-8 LF text normalization) alongside CycloneDX 1.5 and SPDX 2.3 SBOMs bound to the
subject digest and canonical filename `zkaedi-tekmerion-source.zip`.

Zero bare `assert` statements (`python -O -B` safe). UTF-8 LF outputs only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

CANONICAL_SUBJECT_FILENAME = "zkaedi-tekmerion-source.zip"
FIXED_ZIP_TIME = (2026, 12, 26, 0, 0, 0)
RELEASE_SUBJECT_DIRS = ("src", "verifier", "schemas", "policies")
RELEASE_SUBJECT_FILES = (
    "action.yml",
    "package.json",
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "SUPPORT.md",
    "CHANGELOG.md",
)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".tmp", "tmp"}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def collect_subject_members(source_dir: Path) -> list[tuple[str, bytes]]:
    src = source_dir.resolve()
    members: list[tuple[str, bytes]] = []
    seen: set[str] = set()

    for rel_dir in RELEASE_SUBJECT_DIRS:
        sub = src / rel_dir
        if not sub.is_dir():
            raise FileNotFoundError(f"Required release-subject directory missing: {sub}")
        for dp, dn, fn in os.walk(sub):
            dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
            for name in sorted(fn):
                fp = Path(dp) / name
                rel = fp.relative_to(src).as_posix()
                if rel in seen:
                    continue
                seen.add(rel)
                raw = fp.read_bytes().replace(b"\r\n", b"\n")
                members.append((rel, raw))

    for rel_file in RELEASE_SUBJECT_FILES:
        fp = src / rel_file
        if not fp.is_file():
            raise FileNotFoundError(f"Required release-subject file missing: {fp}")
        if rel_file not in seen:
            seen.add(rel_file)
            raw = fp.read_bytes().replace(b"\r\n", b"\n")
            members.append((rel_file, raw))

    members.sort(key=lambda item: item[0])
    return members


def build_subject_zip(members: list[tuple[str, bytes]], out_zip: Path) -> tuple[str, int]:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for arc_name, raw in members:
            zi = zipfile.ZipInfo(arc_name, date_time=FIXED_ZIP_TIME)
            zi.create_system = 3
            zi.create_version = 20
            zi.extract_version = 20
            zi.flag_bits = 0
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, raw)
    return sha256_file(out_zip), out_zip.stat().st_size


def emit_subject_sboms(
    members: list[tuple[str, bytes]],
    pkg: dict[str, Any],
    sbom_dir: Path,
    subject_filename: str,
    subject_sha256: str,
    timestamp_utc: str = "2026-12-26T00:00:00Z",
) -> dict[str, Any]:
    sbom_dir.mkdir(parents=True, exist_ok=True)
    comp_name = f"{pkg['name']}:release-subject"
    version = str(pkg["version"])
    lic = str(pkg["license"])

    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "version": 1,
        "metadata": {
            "timestamp": timestamp_utc,
            "component": {
                "type": "application",
                "name": comp_name,
                "version": version,
                "licenses": [{"license": {"id": lic}}],
                "hashes": [{"alg": "SHA-256", "content": subject_sha256}],
            },
        },
        "components": [],
        "dependencies": [{"ref": f"{comp_name}@{version}", "dependsOn": []}],
        "properties": [
            {"name": "zkaedi:subject_archive", "value": subject_filename},
            {"name": "zkaedi:subject_sha256", "value": subject_sha256},
            {"name": "zkaedi:tracked_files_count", "value": str(len(members))},
            {"name": "zkaedi:runtime_dependencies", "value": "0 (Node >= 22 built-ins + Python >= 3.11 stdlib)"},
            {"name": "zkaedi:line_ending_policy", "value": "UTF-8 LF"},
            {"name": "zkaedi:zip_determinism", "value": "create_system=3 fixed_epoch=2026-12-26T00:00:00Z"},
        ],
    }

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{comp_name}-{version}",
        "documentNamespace": f"https://zkaedi.org/spdx/{pkg['name']}/release-subject/{version}",
        "creationInfo": {
            "created": timestamp_utc,
            "creators": [f"Tool: zkaedi-tekmerion-release-subject-builder-{version}"],
        },
        "packages": [
            {
                "name": comp_name,
                "SPDXID": "SPDXRef-Package-tekmerion-release-subject",
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": True,
                "licenseConcluded": lic,
                "licenseDeclared": lic,
                "checksums": [{"algorithm": "SHA256", "checksumValue": subject_sha256}],
                "externalRefs": [],
            }
        ],
        "files": [
            {
                "fileName": f"./{rel}",
                "SPDXID": f"SPDXRef-File-{idx:04d}",
                "checksums": [{"algorithm": "SHA256", "checksumValue": sha256_bytes(raw)}],
                "licenseConcluded": lic,
            }
            for idx, (rel, raw) in enumerate(members, start=1)
        ],
    }

    cdx_path = sbom_dir / "sbom.cdx.json"
    spdx_path = sbom_dir / "sbom.spdx.json"
    write_utf8_lf(cdx_path, json.dumps(cdx, indent=2) + "\n")
    write_utf8_lf(spdx_path, json.dumps(spdx, indent=2) + "\n")
    return {
        "cyclonedx_path": str(cdx_path),
        "cyclonedx_sha256": sha256_file(cdx_path),
        "cyclonedx_bytes": cdx_path.stat().st_size,
        "spdx_path": str(spdx_path),
        "spdx_sha256": sha256_file(spdx_path),
        "spdx_bytes": spdx_path.stat().st_size,
    }


def build_release_subject(
    source_dir: Path,
    out_zip: Path,
    sbom_dir: Path,
    manifest_out: Path | None = None,
) -> dict[str, Any]:
    members = collect_subject_members(source_dir)
    pkg = json.loads((source_dir / "package.json").read_text(encoding="utf-8"))
    zip_sha, zip_size = build_subject_zip(members, out_zip)
    sboms = emit_subject_sboms(members, pkg, sbom_dir, out_zip.name, zip_sha)

    manifest = {
        "schema_version": "zkaedi.tekmerion.release_subject_manifest/1.1.0",
        "generated_at_utc": "2026-12-26T00:00:00Z",
        "builder": "scripts/build_release_subject.py",
        "archive_content_identity": {
            "sha256": zip_sha,
            "size_bytes": zip_size,
            "member_count": len(members),
            "filename_independent": True,
        },
        "canonical_release_binding": {
            "canonical_filename": CANONICAL_SUBJECT_FILENAME,
            "observed_filename": out_zip.name,
            "canonical_filename_matched": out_zip.name == CANONICAL_SUBJECT_FILENAME,
            "cyclonedx_binds_filename": True,
            "spdx_binds_filename": False,
        },
        "subject_archive": {
            "filename": out_zip.name,
            "size_bytes": zip_size,
            "sha256": zip_sha,
            "member_count": len(members),
            "zip_normalization": {
                "date_time": list(FIXED_ZIP_TIME),
                "create_system": 3,
                "create_version": 20,
                "extract_version": 20,
                "flag_bits": 0,
                "external_attr_octal": "0o100644_bitshifted",
                "compresslevel": 9,
            },
        },
        "matched_sboms": {
            "cyclonedx": {
                "filename": "sbom.cdx.json",
                "sha256": sboms["cyclonedx_sha256"],
                "size_bytes": sboms["cyclonedx_bytes"],
                "scope": "release_subject_only",
            },
            "spdx": {
                "filename": "sbom.spdx.json",
                "sha256": sboms["spdx_sha256"],
                "size_bytes": sboms["spdx_bytes"],
                "scope": "release_subject_only",
            },
        },
        "members": [
            {"path": rel, "size_bytes": len(raw), "sha256": sha256_bytes(raw)}
            for rel, raw in members
        ],
    }
    if manifest_out is not None:
        write_utf8_lf(manifest_out, json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify_two_root_determinism(source_dir: Path, expected_zip_sha256: str | None = None) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="tekmerion_subj_a_") as td_a, tempfile.TemporaryDirectory(prefix="tekmerion_subj_b_") as td_b:
        ra = Path(td_a) / "alpha_root" / "subject"
        rb = Path(td_b) / "beta_root" / "nested" / "subject"
        shutil.copytree(source_dir, ra, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".tmp", "tmp"))
        shutil.copytree(source_dir, rb, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".tmp", "tmp"))

        out_a = Path(td_a) / "out_alpha"
        out_b = Path(td_b) / "deep" / "out_beta"
        ma = build_release_subject(ra, out_a / CANONICAL_SUBJECT_FILENAME, out_a, out_a / "release-subject-manifest.json")
        mb = build_release_subject(rb, out_b / CANONICAL_SUBJECT_FILENAME, out_b, out_b / "release-subject-manifest.json")

        zip_match = ma["archive_content_identity"]["sha256"] == mb["archive_content_identity"]["sha256"]
        cdx_match = ma["matched_sboms"]["cyclonedx"]["sha256"] == mb["matched_sboms"]["cyclonedx"]["sha256"]
        spdx_match = ma["matched_sboms"]["spdx"]["sha256"] == mb["matched_sboms"]["spdx"]["sha256"]
        manifest_match = sha256_file(out_a / "release-subject-manifest.json") == sha256_file(out_b / "release-subject-manifest.json")
        anchor_match = True if expected_zip_sha256 is None else (ma["archive_content_identity"]["sha256"] == expected_zip_sha256)

        return {
            "two_root_zip_identical": zip_match,
            "two_root_cyclonedx_identical": cdx_match,
            "two_root_spdx_identical": spdx_match,
            "alternate_out_dir_manifest_identical": manifest_match,
            "matches_expected_sha256": anchor_match,
            "subject_sha256": ma["archive_content_identity"]["sha256"],
            "subject_bytes": ma["archive_content_identity"]["size_bytes"],
            "member_count": ma["archive_content_identity"]["member_count"],
            "cyclonedx_sha256": ma["matched_sboms"]["cyclonedx"]["sha256"],
            "spdx_sha256": ma["matched_sboms"]["spdx"]["sha256"],
            "manifest_sha256": sha256_file(out_a / "release-subject-manifest.json"),
            "ok": zip_match and cdx_match and spdx_match and manifest_match and anchor_match,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic Release Subject Builder")
    parser.add_argument("--mode", choices=["build", "verify-two-root"], default="verify-two-root")
    parser.add_argument("--source-dir", required=True)
    parser.add_argument("--out-zip", default="")
    parser.add_argument("--sbom-dir", default="")
    parser.add_argument("--manifest-out", default="")
    parser.add_argument("--expected-sha256", default="")
    args = parser.parse_args()

    src = Path(args.source_dir)
    if args.mode == "build":
        if not args.out_zip or not args.sbom_dir:
            raise SystemExit("--out-zip and --sbom-dir are required for --mode build")
        manifest = build_release_subject(
            src,
            Path(args.out_zip),
            Path(args.sbom_dir),
            Path(args.manifest_out) if args.manifest_out else None,
        )
        out = json.dumps(manifest, indent=2) + "\n"
        sys.stdout.buffer.write(out.encode("utf-8"))
        return 0

    res = verify_two_root_determinism(src, args.expected_sha256 or None)
    out = json.dumps(res, indent=2) + "\n"
    sys.stdout.buffer.write(out.encode("utf-8"))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
