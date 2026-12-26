#!/usr/bin/env python3
"""M03 Independent TEKMERION Evidence Verifier (Pure-Stdlib Python >= 3.11).

Completely independent implementation language, JSON/JCS parser, and RFC 8032 Ed25519
cryptographic verifier. Never trusts producer-declared verdicts; inspects raw bytes
read-only, detects tampering or missing/unsupported claims, and holds release authorization.

Zero bare `assert` statements (`python -O -B` safe).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_VERIFIER_DIR = Path(__file__).resolve().parent
if str(_VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(_VERIFIER_DIR))

from ed25519_pure import parse_public_key_bytes, verify_ed25519_raw  # noqa: E402
from jcs_py import canonicalize_jcs, parse_strict_json  # noqa: E402

VERIFIER_NAME = "zkaedi-tekmerion-independent-verifier"
VERIFIER_VERSION = "0.1.0-rc.3"
ZEP_DOMAIN_TAG = b"ZEP-v0.1.0-SIG\n"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SIG128_RE = re.compile(r"^[0-9a-f]{128}$")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

DEFAULT_POLICY: dict[str, Any] = {
    "schema_version": "zkaedi.zep.policy/0.1.0",
    "policy_id": "default-verify",
    "require_signature": True,
    "allowed_algorithms": ["Ed25519"],
    "trusted_key_ids": [],
    "reject_revoked_keys": True,
    "reject_expired_keys": True,
    "require_non_empty_tests": True,
    "fail_on_failed_tests": True,
    "fail_on_skipped_tests": True,
    "fail_on_unknowns": True,
    "require_independent_review": False,
    "require_authorization_for_release": True,
}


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


def _parse_utc_epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def _check_exact_keys(
    obj: Any,
    required: list[str],
    optional: list[str],
    label: str,
    errors: list[str],
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{label}: expected object")
        return False
    allowed = set(required) | set(optional)
    for req in required:
        if req not in obj:
            errors.append(f"{label}: missing required field '{req}'")
    for key in obj:
        if key not in allowed:
            errors.append(f"{label}: unexpected property '{key}'")
    return True


def validate_manifest_schema(doc: Any) -> list[str]:
    errors: list[str] = []
    if not _check_exact_keys(
        doc,
        ["schema_version", "manifest_id", "created_at_utc", "subject", "artifacts", "collection_sha256", "evaluator", "environment", "qualification"],
        ["lineage", "sbom_refs"],
        "manifest",
        errors,
    ):
        return errors

    if doc.get("schema_version") != "zkaedi.zep.manifest/0.1.0":
        errors.append(f"manifest.schema_version: invalid '{doc.get('schema_version')}'")
    if not isinstance(doc.get("manifest_id"), str) or not (1 <= len(doc["manifest_id"]) <= 128):
        errors.append("manifest.manifest_id: invalid")
    if not isinstance(doc.get("created_at_utc"), str) or not _UTC_RE.match(doc["created_at_utc"]):
        errors.append("manifest.created_at_utc: invalid")

    subj = doc.get("subject")
    if _check_exact_keys(subj, ["name", "kind"], ["version", "source_commit"], "manifest.subject", errors):
        if not isinstance(subj.get("name"), str) or not subj["name"]:
            errors.append("manifest.subject.name: empty")
        if subj.get("kind") not in ("file", "directory", "archive", "build-output", "evidence-pack"):
            errors.append(f"manifest.subject.kind: invalid '{subj.get('kind')}'")

    arts = doc.get("artifacts")
    if not isinstance(arts, list) or len(arts) == 0:
        errors.append("manifest.artifacts: must be non-empty array")
    else:
        for idx, item in enumerate(arts):
            if _check_exact_keys(item, ["path", "size_bytes", "sha256"], ["blake3", "media_type", "role"], f"manifest.artifacts[{idx}]", errors):
                if not isinstance(item.get("path"), str) or not item["path"]:
                    errors.append(f"manifest.artifacts[{idx}].path: empty")
                sz = item.get("size_bytes")
                if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
                    errors.append(f"manifest.artifacts[{idx}].size_bytes: invalid")
                if not isinstance(item.get("sha256"), str) or not _SHA256_RE.match(item["sha256"]):
                    errors.append(f"manifest.artifacts[{idx}].sha256: invalid")
                b3 = item.get("blake3")
                if b3 is not None and (not isinstance(b3, str) or not _SHA256_RE.match(b3)):
                    errors.append(f"manifest.artifacts[{idx}].blake3: invalid")

    if not isinstance(doc.get("collection_sha256"), str) or not _SHA256_RE.match(doc["collection_sha256"]):
        errors.append("manifest.collection_sha256: invalid")

    ev = doc.get("evaluator")
    if _check_exact_keys(ev, ["name", "version", "language", "entrypoint_sha256"], [], "manifest.evaluator", errors):
        for f in ("name", "version", "language"):
            if not isinstance(ev.get(f), str) or not ev[f]:
                errors.append(f"manifest.evaluator.{f}: empty")
        if not isinstance(ev.get("entrypoint_sha256"), str) or not _SHA256_RE.match(ev["entrypoint_sha256"]):
            errors.append("manifest.evaluator.entrypoint_sha256: invalid")

    env = doc.get("environment")
    if _check_exact_keys(env, ["os", "arch", "runtime", "offline"], [], "manifest.environment", errors):
        for f in ("os", "arch", "runtime"):
            if not isinstance(env.get(f), str) or not env[f]:
                errors.append(f"manifest.environment.{f}: empty")
        if not isinstance(env.get("offline"), bool):
            errors.append("manifest.environment.offline: must be boolean")

    qual = doc.get("qualification")
    if _check_exact_keys(qual, ["scope", "tests_executed", "passed", "failed", "skipped", "unknowns", "status"], [], "manifest.qualification", errors):
        if not isinstance(qual.get("scope"), str) or not qual["scope"]:
            errors.append("manifest.qualification.scope: empty")
        for af in ("tests_executed", "passed", "failed", "skipped", "unknowns"):
            arr = qual.get(af)
            if not isinstance(arr, list) or not all(isinstance(x, str) for x in arr):
                errors.append(f"manifest.qualification.{af}: must be string[]")
        if qual.get("status") not in ("PASS", "FAIL", "PARTIAL", "INCONCLUSIVE", "NOT_RUN"):
            errors.append(f"manifest.qualification.status: invalid '{qual.get('status')}'")

    if "lineage" in doc:
        lin = doc["lineage"]
        if _check_exact_keys(lin, ["parent_receipt_sha256", "chain_seq"], [], "manifest.lineage", errors):
            p = lin.get("parent_receipt_sha256")
            if p is not None and (not isinstance(p, str) or not _SHA256_RE.match(p)):
                errors.append("manifest.lineage.parent_receipt_sha256: invalid")
            cs = lin.get("chain_seq")
            if isinstance(cs, bool) or not isinstance(cs, int) or cs < 0:
                errors.append("manifest.lineage.chain_seq: invalid")

    if "sbom_refs" in doc:
        refs = doc["sbom_refs"]
        if not isinstance(refs, list):
            errors.append("manifest.sbom_refs: must be array")
        else:
            for idx, r in enumerate(refs):
                if _check_exact_keys(r, ["format", "path", "sha256"], [], f"manifest.sbom_refs[{idx}]", errors):
                    if r.get("format") not in ("spdx-2.3", "spdx-3.0", "cyclonedx-1.5", "cyclonedx-1.6"):
                        errors.append(f"manifest.sbom_refs[{idx}].format: invalid")
                    if not isinstance(r.get("path"), str) or not r["path"]:
                        errors.append(f"manifest.sbom_refs[{idx}].path: empty")
                    if not isinstance(r.get("sha256"), str) or not _SHA256_RE.match(r["sha256"]):
                        errors.append(f"manifest.sbom_refs[{idx}].sha256: invalid")
    return errors


def validate_signature_schema(doc: Any) -> list[str]:
    errors: list[str] = []
    if not _check_exact_keys(
        doc,
        ["schema_version", "algorithm", "domain_separator", "key_id", "public_key_sha256", "payload_sha256", "signature_hex", "signed_at_utc"],
        [],
        "signature",
        errors,
    ):
        return errors
    if doc.get("schema_version") != "zkaedi.zep.signature/0.1.0":
        errors.append("signature.schema_version: invalid")
    if doc.get("algorithm") != "Ed25519":
        errors.append(f"signature.algorithm: unsupported '{doc.get('algorithm')}'")
    if doc.get("domain_separator") != "ZEP-v0.1.0-SIG\n":
        errors.append("signature.domain_separator: mismatch")
    if not isinstance(doc.get("key_id"), str) or not doc["key_id"]:
        errors.append("signature.key_id: empty")
    if not isinstance(doc.get("public_key_sha256"), str) or not _SHA256_RE.match(doc["public_key_sha256"]):
        errors.append("signature.public_key_sha256: invalid")
    if not isinstance(doc.get("payload_sha256"), str) or not _SHA256_RE.match(doc["payload_sha256"]):
        errors.append("signature.payload_sha256: invalid")
    if not isinstance(doc.get("signature_hex"), str) or not _SIG128_RE.match(doc["signature_hex"]):
        errors.append("signature.signature_hex: invalid")
    if not isinstance(doc.get("signed_at_utc"), str) or not _UTC_RE.match(doc["signed_at_utc"]):
        errors.append("signature.signed_at_utc: invalid")
    return errors


def validate_policy_schema(doc: Any) -> list[str]:
    errors: list[str] = []
    req = [
        "schema_version",
        "policy_id",
        "require_signature",
        "allowed_algorithms",
        "trusted_key_ids",
        "reject_revoked_keys",
        "reject_expired_keys",
        "require_non_empty_tests",
        "fail_on_failed_tests",
        "fail_on_skipped_tests",
        "fail_on_unknowns",
        "require_independent_review",
        "require_authorization_for_release",
    ]
    if not _check_exact_keys(doc, req, ["required_scopes"], "policy", errors):
        return errors
    if doc.get("schema_version") != "zkaedi.zep.policy/0.1.0":
        errors.append("policy.schema_version: invalid")
    if not isinstance(doc.get("policy_id"), str) or not doc["policy_id"]:
        errors.append("policy.policy_id: empty")
    for b in (
        "require_signature",
        "reject_revoked_keys",
        "reject_expired_keys",
        "require_non_empty_tests",
        "fail_on_failed_tests",
        "fail_on_skipped_tests",
        "fail_on_unknowns",
        "require_independent_review",
        "require_authorization_for_release",
    ):
        if not isinstance(doc.get(b), bool):
            errors.append(f"policy.{b}: must be boolean")
    algs = doc.get("allowed_algorithms")
    if not isinstance(algs, list) or len(algs) == 0 or not all(a == "Ed25519" for a in algs):
        errors.append("policy.allowed_algorithms: invalid")
    tk = doc.get("trusted_key_ids")
    if not isinstance(tk, list) or not all(isinstance(x, str) and len(x) > 0 for x in tk):
        errors.append("policy.trusted_key_ids: invalid")
    if "required_scopes" in doc:
        rs = doc["required_scopes"]
        if not isinstance(rs, list) or not all(isinstance(x, str) and len(x) > 0 for x in rs):
            errors.append("policy.required_scopes: invalid")
    return errors


def validate_trust_store_schema(doc: Any) -> list[str]:
    errors: list[str] = []
    if not _check_exact_keys(doc, ["schema_version", "keys"], [], "trust_store", errors):
        return errors
    if doc.get("schema_version") != "zkaedi.zep.trust_store/0.1.0":
        errors.append("trust_store.schema_version: invalid")
    keys = doc.get("keys")
    if not isinstance(keys, list):
        errors.append("trust_store.keys: must be array")
        return errors
    seen: set[str] = set()
    for idx, k in enumerate(keys):
        if _check_exact_keys(
            k,
            ["key_id", "algorithm", "purpose", "public_key_hex", "public_key_sha256", "status", "valid_from_utc"],
            ["valid_until_utc", "revoked_at_utc", "revocation_reason", "superseded_by"],
            f"trust_store.keys[{idx}]",
            errors,
        ):
            kid = k.get("key_id")
            if not isinstance(kid, str) or not kid:
                errors.append(f"trust_store.keys[{idx}].key_id: empty")
            elif kid in seen:
                errors.append(f"trust_store.keys[{idx}].key_id: duplicate '{kid}'")
            else:
                seen.add(kid)
            if k.get("algorithm") != "Ed25519":
                errors.append(f"trust_store.keys[{idx}].algorithm: invalid")
            if k.get("purpose") != "signing":
                errors.append(f"trust_store.keys[{idx}].purpose: must be signing")
            if not isinstance(k.get("public_key_hex"), str) or not _SHA256_RE.match(k["public_key_hex"]):
                errors.append(f"trust_store.keys[{idx}].public_key_hex: invalid")
            if not isinstance(k.get("public_key_sha256"), str) or not _SHA256_RE.match(k["public_key_sha256"]):
                errors.append(f"trust_store.keys[{idx}].public_key_sha256: invalid")
            if k.get("status") not in ("active", "rotated", "revoked"):
                errors.append(f"trust_store.keys[{idx}].status: invalid")
            if not isinstance(k.get("valid_from_utc"), str) or not _UTC_RE.match(k["valid_from_utc"]):
                errors.append(f"trust_store.keys[{idx}].valid_from_utc: invalid")
    return errors


def _normalize_rel_path(rel_str: str) -> str:
    posix = rel_str.replace("\\", "/")
    if not posix or posix.startswith("/") or re.match(r"^[A-Za-z]:", posix) or "\x00" in posix:
        raise ValueError(f"UNSAFE_PATH:{rel_str}")
    parts = posix.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"UNSAFE_PATH_SEGMENT:{rel_str}")
    return "/".join(parts)


def collect_artifacts_readonly(target_path: Path) -> tuple[str, list[dict[str, Any]], str]:
    if not target_path.exists():
        raise FileNotFoundError(f"ARTIFACT_NOT_FOUND:{target_path}")
    items: list[dict[str, Any]] = []
    if target_path.is_symlink():
        real_target = target_path.resolve(strict=True)
        if real_target != target_path.resolve():
            raise ValueError(f"UNSAFE_ROOT_SYMLINK:{target_path}")
    if target_path.is_file():
        kind = "archive" if target_path.name.endswith((".zip", ".tar.gz")) else "file"
        items.append({
            "path": target_path.name,
            "size_bytes": target_path.stat().st_size,
            "sha256": sha256_file(target_path),
            "blake3": None,
        })
    elif target_path.is_dir():
        kind = "directory"
        real_root = target_path.resolve(strict=True)
        for dirpath, dirnames, filenames in os.walk(real_root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            cur = Path(dirpath)
            for dname in dirnames:
                dp = cur / dname
                if dp.is_symlink():
                    dest = dp.resolve(strict=True)
                    try:
                        dest.relative_to(real_root)
                    except ValueError as exc:
                        raise ValueError(f"SYMLINK_ESCAPE:{dp}") from exc
            for fname in filenames:
                fp = cur / fname
                if fp.is_symlink():
                    dest = fp.resolve(strict=True)
                    try:
                        dest.relative_to(real_root)
                    except ValueError as exc:
                        raise ValueError(f"SYMLINK_ESCAPE:{fp}") from exc
                rel = _normalize_rel_path(fp.relative_to(real_root).as_posix())
                items.append({
                    "path": rel,
                    "size_bytes": fp.stat().st_size,
                    "sha256": sha256_file(fp),
                    "blake3": None,
                })
        items.sort(key=lambda x: x["path"])
    else:
        raise ValueError(f"UNSUPPORTED_ARTIFACT_TYPE:{target_path}")

    if not items:
        raise ValueError(f"EMPTY_ARTIFACT_COLLECTION:{target_path}")
    coll_sha = sha256_bytes(canonicalize_jcs(items).encode("utf-8"))
    return kind, items, coll_sha


def verify_independently(
    *,
    artifact_path: Path,
    manifest_text: str,
    signature_text: str = "",
    trusted_key_text: str = "",
    policy_text: str = "",
    producer_receipt_text: str = "",
    expected_pubkey_sha256: str = "",
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []

    # 1. Policy load
    policy: dict[str, Any] | None = DEFAULT_POLICY
    if policy_text.strip():
        try:
            pol_doc = parse_strict_json(policy_text)
        except Exception as exc:
            errors.append(f"POLICY_PARSE_ERROR:{exc}")
            policy = None
        else:
            p_errs = validate_policy_schema(pol_doc)
            if p_errs:
                errors.extend(p_errs)
                policy = None
            else:
                policy = pol_doc

    # 2. Manifest strict parse & schema validation
    manifest_doc: dict[str, Any] | None = None
    manifest_sha256: str | None = None
    if not manifest_text.strip():
        errors.append("MISSING_MANIFEST")
    else:
        manifest_sha256 = sha256_bytes(manifest_text.encode("utf-8"))
        try:
            m_doc = parse_strict_json(manifest_text)
        except Exception as exc:
            errors.append(f"MANIFEST_PARSE_ERROR:{exc}")
        else:
            m_errs = validate_manifest_schema(m_doc)
            if m_errs:
                errors.extend(m_errs)
            else:
                manifest_doc = m_doc

    # 3. Read-only primary-byte artifact recomputation
    observed_kind = "unknown"
    observed_items: list[dict[str, Any]] = []
    observed_coll_sha: str | None = None
    integrity_disp = "NOT_RUN"
    try:
        observed_kind, observed_items, observed_coll_sha = collect_artifacts_readonly(artifact_path)
    except Exception as exc:
        errors.append(f"ARTIFACT_COLLECTION_ERROR:{exc}")
        integrity_disp = "FAIL"

    if observed_items and manifest_doc is not None:
        m_map: dict[str, dict[str, Any]] = {}
        integrity_errs: list[str] = []
        for item in manifest_doc["artifacts"]:
            p = item["path"]
            if p in m_map:
                integrity_errs.append(f"DUPLICATE_MANIFEST_ARTIFACT:{p}")
            if item.get("blake3") is not None:
                integrity_errs.append(f"UNSUPPORTED_BLAKE3_CLAIM_REQUIRES_VERIFIED_PROVIDER:{p}")
            m_map[p] = item
        o_map = {it["path"]: it for it in observed_items}
        for p, m_item in m_map.items():
            obs = o_map.get(p)
            if obs is None:
                integrity_errs.append(f"MISSING_ARTIFACT_ON_DISK:{p}")
            else:
                if obs["size_bytes"] != m_item["size_bytes"]:
                    integrity_errs.append(f"SIZE_MISMATCH:{p}:expected={m_item['size_bytes']},got={obs['size_bytes']}")
                if obs["sha256"] != m_item["sha256"]:
                    integrity_errs.append(f"SHA256_MISMATCH:{p}:expected={m_item['sha256']},got={obs['sha256']}")
        for p in o_map:
            if p not in m_map:
                integrity_errs.append(f"UNDECLARED_EXTRA_ARTIFACT:{p}")
        if observed_coll_sha != manifest_doc["collection_sha256"]:
            integrity_errs.append(f"COLLECTION_SHA256_MISMATCH:expected={manifest_doc['collection_sha256']},got={observed_coll_sha}")
        errors.extend(integrity_errs)
        integrity_disp = "PASS" if not integrity_errs else "FAIL"
    elif observed_items and manifest_doc is None:
        integrity_disp = "FAIL"

    # 4. Detached Ed25519 verification via independent pure-stdlib RFC 8032 verifier
    auth_disp = "UNVERIFIED"
    sig_doc: dict[str, Any] | None = None
    signed = bool(signature_text.strip())
    if manifest_doc is not None and policy is not None:
        if not signed:
            if policy["require_signature"]:
                errors.append("MISSING_REQUIRED_SIGNATURE")
                auth_disp = "FAIL"
        else:
            try:
                parsed_sig = parse_strict_json(signature_text)
            except Exception as exc:
                errors.append(f"SIGNATURE_PARSE_ERROR:{exc}")
                auth_disp = "FAIL"
            else:
                s_errs = validate_signature_schema(parsed_sig)
                sig_doc = parsed_sig
                if s_errs:
                    errors.extend(s_errs)
                    auth_disp = "FAIL"
                elif sig_doc["algorithm"] not in policy["allowed_algorithms"]:
                    errors.append(f"DISALLOWED_SIGNATURE_ALGORITHM:{sig_doc['algorithm']}")
                    auth_disp = "FAIL"
                else:
                    # Trust root resolution
                    key_entry: dict[str, Any] | None = None
                    if not trusted_key_text.strip():
                        if policy["require_signature"]:
                            errors.append("TRUST_ROOT_NOT_CONFIGURED")
                        auth_disp = "NOT_CONFIGURED"
                    elif trusted_key_text.strip().startswith("{"):
                        try:
                            ts_doc = parse_strict_json(trusted_key_text)
                        except Exception as exc:
                            errors.append(f"TRUST_STORE_PARSE_ERROR:{exc}")
                            auth_disp = "FAIL"
                        else:
                            ts_errs = validate_trust_store_schema(ts_doc)
                            if ts_errs:
                                errors.extend(ts_errs)
                                auth_disp = "FAIL"
                            else:
                                by_id = {k["key_id"]: k for k in ts_doc["keys"]}
                                key_entry = by_id.get(sig_doc["key_id"])
                                if key_entry is None:
                                    errors.append(f"UNTRUSTED_KEY_ID:{sig_doc['key_id']}")
                                    auth_disp = "FAIL"
                                else:
                                    calc_pub_sha = sha256_bytes(bytes.fromhex(key_entry["public_key_hex"]))
                                    if calc_pub_sha != key_entry["public_key_sha256"]:
                                        errors.append(f"TRUST_STORE_PUBKEY_SHA_MISMATCH:{sig_doc['key_id']}")
                                        auth_disp = "FAIL"
                                        key_entry = None
                    else:
                        try:
                            raw_pk = parse_public_key_bytes(trusted_key_text)
                        except Exception as exc:
                            errors.append(f"TRUSTED_KEY_INVALID:{exc}")
                            auth_disp = "FAIL"
                        else:
                            key_entry = {
                                "key_id": sig_doc["key_id"],
                                "algorithm": "Ed25519",
                                "purpose": "signing",
                                "public_key_hex": raw_pk.hex(),
                                "public_key_sha256": sha256_bytes(raw_pk),
                                "status": "active",
                                "valid_from_utc": "1970-01-01T00:00:00Z",
                                "valid_until_utc": None,
                            }

                    if key_entry is not None and auth_disp != "FAIL":
                        if expected_pubkey_sha256 and key_entry["public_key_sha256"] != expected_pubkey_sha256.lower():
                            errors.append("EXTERNAL_TRUST_ANCHOR_PUBKEY_SHA256_MISMATCH")
                            auth_disp = "FAIL"
                        elif policy["trusted_key_ids"] and sig_doc["key_id"] not in policy["trusted_key_ids"]:
                            errors.append(f"KEY_ID_NOT_IN_POLICY_ALLOWLIST:{sig_doc['key_id']}")
                            auth_disp = "FAIL"
                        elif key_entry["public_key_sha256"] != sig_doc["public_key_sha256"]:
                            errors.append("SIGNATURE_PUBLIC_KEY_SHA256_MISMATCH")
                            auth_disp = "FAIL"
                        elif key_entry["status"] == "revoked" and policy["reject_revoked_keys"]:
                            errors.append(f"KEY_REVOKED:{sig_doc['key_id']}")
                            auth_disp = "REVOKED"
                        else:
                            eval_epoch = _parse_utc_epoch(ts)
                            from_epoch = _parse_utc_epoch(key_entry["valid_from_utc"])
                            until_str = key_entry.get("valid_until_utc")
                            until_epoch = _parse_utc_epoch(until_str) if until_str else None
                            if eval_epoch < from_epoch or (until_epoch is not None and eval_epoch > until_epoch):
                                if policy["reject_expired_keys"]:
                                    errors.append(f"KEY_OUTSIDE_VALIDITY_WINDOW:{sig_doc['key_id']}")
                                    auth_disp = "EXPIRED"
                            elif key_entry["status"] == "rotated" and policy["reject_expired_keys"] and until_epoch is None:
                                errors.append(f"ROTATED_KEY_WITHOUT_ACTIVE_GRACE_WINDOW:{sig_doc['key_id']}")
                                auth_disp = "EXPIRED"

                            if auth_disp not in ("FAIL", "REVOKED", "EXPIRED"):
                                canon_bytes = canonicalize_jcs(manifest_doc).encode("utf-8")
                                payload_sha = sha256_bytes(canon_bytes)
                                if payload_sha != sig_doc["payload_sha256"]:
                                    errors.append(
                                        f"SIGNED_PAYLOAD_SHA256_MISMATCH:expected={sig_doc['payload_sha256']},got={payload_sha}"
                                    )
                                    auth_disp = "FAIL"
                                else:
                                    sig_ok = verify_ed25519_raw(
                                        bytes.fromhex(key_entry["public_key_hex"]),
                                        ZEP_DOMAIN_TAG + canon_bytes,
                                        bytes.fromhex(sig_doc["signature_hex"]),
                                    )
                                    if not sig_ok:
                                        errors.append("ED25519_SIGNATURE_INVALID")
                                        auth_disp = "FAIL"
                                    else:
                                        auth_disp = "PASS"
    elif policy is not None and policy["require_signature"]:
        errors.append("CANNOT_VERIFY_SIGNATURE_WITHOUT_VALID_MANIFEST")
        auth_disp = "FAIL"

    # 5. Qualification reconciliation (never trust producer status blindly)
    qual_disp = "NOT_RUN"
    if manifest_doc is not None and policy is not None:
        q = manifest_doc["qualification"]
        exec_set = set(q["tests_executed"])
        q_errs: list[str] = []
        if policy.get("required_scopes"):
            if q["scope"] not in policy["required_scopes"]:
                q_errs.append(f"MISSING_REQUIRED_SCOPE:{','.join(policy['required_scopes'])}")
        for t in q["passed"] + q["failed"] + q["skipped"]:
            if t not in exec_set:
                q_errs.append(f"UNDECLARED_TEST_IN_RESULT_LIST:{t}")
        if set(q["passed"]) & set(q["failed"]):
            q_errs.append("CONFLICTING_PASS_AND_FAIL_TEST")
        errors.extend(q_errs)

        if q["failed"] and policy["fail_on_failed_tests"]:
            errors.append(f"FAILED_TESTS_PRESENT:{len(q['failed'])}")
            qual_disp = "FAIL"
        elif not q["tests_executed"]:
            if policy["require_non_empty_tests"]:
                errors.append("NO_TESTS_EXECUTED")
            qual_disp = "NOT_RUN"
        elif q["skipped"] and policy["fail_on_skipped_tests"]:
            errors.append(f"SKIPPED_TESTS_PRESENT:{len(q['skipped'])}")
            qual_disp = "PARTIAL"
        elif q["unknowns"] and policy["fail_on_unknowns"]:
            errors.append(f"UNKNOWNS_PRESENT:{len(q['unknowns'])}")
            qual_disp = "INCONCLUSIVE"
        elif q["status"] != "PASS":
            errors.append(f"DECLARED_QUALIFICATION_STATUS_NOT_PASS:{q['status']}")
            qual_disp = q["status"]
        elif len(q["passed"]) != len(q["tests_executed"]):
            errors.append("NOT_ALL_EXECUTED_TESTS_PASSED")
            qual_disp = "PARTIAL"
        elif q_errs:
            qual_disp = "FAIL"
        else:
            qual_disp = "PASS"
    elif manifest_doc is None:
        qual_disp = "FAIL"

    # 6. Optional reconciliation against a producer-generated receipt (detect whitewashing)
    if producer_receipt_text.strip():
        try:
            prod = parse_strict_json(producer_receipt_text)
        except Exception as exc:
            errors.append(f"PRODUCER_RECEIPT_PARSE_ERROR:{exc}")
        else:
            p_disp = prod.get("dispositions", {})
            if p_disp.get("integrity") != integrity_disp:
                errors.append(f"PRODUCER_RECEIPT_DISCREPANCY:integrity:producer={p_disp.get('integrity')},observed={integrity_disp}")
            if p_disp.get("authenticity") != auth_disp:
                errors.append(f"PRODUCER_RECEIPT_DISCREPANCY:authenticity:producer={p_disp.get('authenticity')},observed={auth_disp}")
            if p_disp.get("qualification") != qual_disp:
                errors.append(f"PRODUCER_RECEIPT_DISCREPANCY:qualification:producer={p_disp.get('qualification')},observed={qual_disp}")
            prod_coll = prod.get("artifact", {}).get("collection_sha256")
            if prod_coll != observed_coll_sha:
                errors.append(f"PRODUCER_RECEIPT_DISCREPANCY:collection_sha256:producer={prod_coll},observed={observed_coll_sha}")

    ind_review_ok = len(errors) == 0 and integrity_disp == "PASS" and qual_disp == "PASS" and (not (policy or DEFAULT_POLICY)["require_signature"] or auth_disp == "PASS")
    ind_review_status = "PASS" if ind_review_ok else "FAIL"

    self_sha = sha256_file(Path(__file__).resolve())
    receipt = {
        "schema_version": "zkaedi.zep.receipt/0.1.0",
        "receipt_id": f"ind-{(manifest_sha256 or sha256_bytes(ts.encode('utf-8')))[:16]}",
        "product": VERIFIER_NAME,
        "timestamp_utc": ts,
        "subject": manifest_doc["subject"] if manifest_doc else {"name": artifact_path.name, "kind": observed_kind},
        "artifact": {
            "manifest_sha256": manifest_sha256,
            "collection_sha256": observed_coll_sha,
            "items": observed_items,
        },
        "evaluator": {
            "name": VERIFIER_NAME,
            "version": VERIFIER_VERSION,
            "language": "Python-3-Stdlib",
            "entrypoint_sha256": self_sha,
        },
        "environment": {
            "os": f"{platform.system()}-{platform.release()}",
            "arch": platform.machine() or "unknown",
            "runtime": f"python-{platform.python_version()}",
            "offline": True,
        },
        "qualification": (
            {**manifest_doc["qualification"], "status": qual_disp}
            if manifest_doc
            else {
                "scope": "unknown",
                "tests_executed": [],
                "passed": [],
                "failed": [],
                "skipped": [],
                "unknowns": ["INVALID_OR_MISSING_MANIFEST"],
                "status": qual_disp,
            }
        ),
        "dispositions": {
            "integrity": integrity_disp,
            "authenticity": auth_disp,
            "qualification": qual_disp,
            "reproducibility": "PENDING",
            "independent_review": ind_review_status,
            "authorization": "HOLD",
            "release_permitted": False,
        },
        "independent_review": {
            "verified": ind_review_ok,
            "status": ind_review_status,
            "verifier": VERIFIER_NAME,
            "recomputed_at_utc": ts,
        },
        "authorization": {
            "status": "HOLD",
            "release_permitted": False,
            "authorizer": None,
            "reason": (
                f"HOLD_DUE_TO_VERIFICATION_ERRORS ({len(errors)})"
                if errors
                else "HOLD_DEFAULT_DENY_REQUIRES_EXPLICIT_HUMAN_AUTHORIZATION"
            ),
        },
        "signature": {
            "signed": signed,
            "algorithm": sig_doc.get("algorithm") if sig_doc else None,
            "key_id": sig_doc.get("key_id") if sig_doc else None,
            "public_key_sha256": sig_doc.get("public_key_sha256") if sig_doc else None,
            "signed_payload_sha256": sig_doc.get("payload_sha256") if sig_doc else None,
            "value": sig_doc.get("signature_hex") if sig_doc else None,
        },
        "lineage": manifest_doc.get("lineage", {"parent_receipt_sha256": None, "chain_seq": 0}) if manifest_doc else {"parent_receipt_sha256": None, "chain_seq": 0},
        "errors": errors,
    }
    return receipt


def _read_arg_text(spec: str) -> str:
    if not spec:
        return ""
    p = Path(spec)
    if p.is_file():
        return p.read_text(encoding="utf-8")
    return spec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZKAEDI TEKMERION Independent Python Verifier (M03)")
    parser.add_argument("--artifact", required=True, help="Artifact file or directory to inspect read-only")
    parser.add_argument("--manifest", required=True, help="Manifest JSON file path")
    parser.add_argument("--signature", default="", help="Detached signature JSON file path")
    parser.add_argument("--trusted-key", default="", help="Trust store JSON or Ed25519 pubkey hex/PEM")
    parser.add_argument("--policy", default="", help="Policy JSON file path")
    parser.add_argument("--producer-receipt", default="", help="Optional producer receipt JSON to reconcile")
    parser.add_argument("--expected-pubkey-sha256", default="", help="Optional pinned trust-anchor public key SHA-256")
    parser.add_argument("--output", default="", help="Optional path to write independent review receipt")
    args = parser.parse_args(argv)

    receipt = verify_independently(
        artifact_path=Path(args.artifact),
        manifest_text=_read_arg_text(args.manifest),
        signature_text=_read_arg_text(args.signature),
        trusted_key_text=_read_arg_text(args.trusted_key),
        policy_text=_read_arg_text(args.policy),
        producer_receipt_text=_read_arg_text(args.producer_receipt),
        expected_pubkey_sha256=args.expected_pubkey_sha256,
    )
    import json

    rendered = (json.dumps(receipt, indent=2) + "\n").replace("\r\n", "\n")
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(rendered.encode("utf-8"))
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0 if receipt["independent_review"]["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
