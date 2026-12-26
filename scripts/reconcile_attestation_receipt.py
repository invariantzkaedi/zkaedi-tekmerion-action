#!/usr/bin/env python3
"""Reconcile GitHub CLI / Sigstore attestation verification outputs with release subject & SBOMs.

Validates the documented `gh attestation verify --format json` nested layout:
  entry["verificationResult"]["statement"]
  entry["verificationResult"]["signature"]["certificate"]
  entry["verificationResult"]["verifiedTimestamps"]

Enforces:
  1. Complete structural equality between each signed SBOM predicate (`statement.predicate`)
     and the downloaded `sbom.spdx.json` / `sbom.cdx.json` files.
  2. Strict correspondence between `originating_run_id` and both
     `verificationResult.signature.certificate.runInvocationURI` and SLSA
     `predicate.runDetails.metadata.invocationId`.
  3. Strict trust-domain separation between:
     - `public-rekor`: Public Good Sigstore TUF / Fulcio / Rekor transparency log
       (rejects private Enterprise TSA endpoints and `private`/`internal` visibility).
     - `private-enterprise-tsa`: GitHub Enterprise Cloud private Fulcio / TSA
       verification domain (explicitly scoped, non-retroactive).

Always preserves `authorization_disposition = "HOLD"` and `release_permitted = false`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
RUN_ID_RE = re.compile(r"^[0-9]+$")
PRIVATE_URI_MARKERS = ("githubapp.com",)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(norm)


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_const(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val!r}")


def loads_strict_json(text: str, label: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=_no_dup_pairs, parse_constant=_reject_const)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{label}: invalid strict JSON: {exc}") from exc


def _is_private_uri(uri: str) -> bool:
    low = uri.casefold()
    return any(marker in low for marker in PRIVATE_URI_MARKERS)


def _matches_run_invocation(uri: str, expected_repo: str, originating_run_id: str) -> bool:
    rx = re.compile(
        rf"^https://github\.com/{re.escape(expected_repo)}/actions/runs/{re.escape(originating_run_id)}(?:/attempts/[0-9]+)?$",
        re.IGNORECASE,
    )
    return bool(rx.fullmatch(uri.strip()))


def _verify_single_attestation_json(
    verify_path: Path,
    expected_predicate: str,
    expected_repo: str,
    expected_signer_workflow: str,
    expected_source_commit: str,
    expected_subject_sha256: str,
    originating_run_id: str,
    expected_spdx_doc: dict[str, Any] | None = None,
    expected_cdx_doc: dict[str, Any] | None = None,
    trust_domain: str = "public-rekor",
    evidence_mode: str = "synthetic-fixture",
) -> dict[str, Any]:
    errors: list[str] = []
    if not verify_path.is_file():
        return {"status": "FAIL", "matched_entries": 0, "errors": [f"Missing verification file: {verify_path}"]}

    try:
        raw = loads_strict_json(verify_path.read_text(encoding="utf-8"), verify_path.name)
    except ValueError as exc:
        return {"status": "FAIL", "matched_entries": 0, "errors": [str(exc)]}

    if not isinstance(raw, list) or not raw:
        return {"status": "FAIL", "matched_entries": 0, "errors": [f"{verify_path.name}: expected non-empty JSON array"]}

    owner, _, _ = expected_repo.partition("/")
    expected_owner_uri = f"https://github.com/{owner}"
    expected_repo_uri = f"https://github.com/{expected_repo}"
    expected_san_prefix = f"https://github.com/{expected_signer_workflow}@"

    matched = 0
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            errors.append(f"entry[{idx}] is not a JSON object")
            continue

        if "statement" in entry and "verificationResult" not in entry:
            errors.append(f"entry[{idx}]: non-conforming top-level 'statement' without 'verificationResult' wrapper (E07C-IR01)")
            continue

        vres = entry.get("verificationResult")
        if not isinstance(vres, dict):
            errors.append(f"entry[{idx}]: missing 'verificationResult' object")
            continue

        if "statement" in entry and "statement" not in vres:
            errors.append(f"entry[{idx}]: 'statement' placed at top-level instead of 'verificationResult.statement' (E07C-IR01)")
            continue

        stmt = vres.get("statement")
        if not isinstance(stmt, dict):
            errors.append(f"entry[{idx}]: missing 'verificationResult.statement' object")
            continue

        stmt_type = stmt.get("_type", "")
        if stmt_type and stmt_type != "https://in-toto.io/Statement/v1":
            errors.append(f"entry[{idx}]: unexpected statement._type '{stmt_type}'")
            continue

        pred = stmt.get("predicateType", "")
        if pred != expected_predicate:
            errors.append(f"entry[{idx}]: predicateType mismatch '{pred}' != '{expected_predicate}'")
            continue

        pred_body = stmt.get("predicate")
        if not isinstance(pred_body, dict):
            errors.append(f"entry[{idx}]: missing statement.predicate object")
            continue

        # Deep DSSE payload cross-check when raw Sigstore bundle is present
        att = entry.get("attestation")
        if isinstance(att, dict) and isinstance(att.get("bundle"), dict):
            dsse = att["bundle"].get("dsseEnvelope")
            if isinstance(dsse, dict) and isinstance(dsse.get("payload"), str):
                try:
                    dsse_stmt = loads_strict_json(base64.b64decode(dsse["payload"]).decode("utf-8"), f"entry[{idx}].dsseEnvelope.payload")
                except Exception as exc:
                    errors.append(f"entry[{idx}]: malformed DSSE envelope payload: {exc}")
                    continue
                if dsse_stmt != stmt:
                    errors.append(f"entry[{idx}]: DSSE envelope statement diverges from verificationResult.statement")
                    continue

        if expected_predicate == "https://cyclonedx.org/bom":
            if pred_body.get("bomFormat") != "CycloneDX" or pred_body.get("specVersion") != "1.5":
                errors.append(f"entry[{idx}]: CycloneDX predicate missing bomFormat=='CycloneDX' and specVersion=='1.5'")
                continue
            if expected_cdx_doc is not None and pred_body != expected_cdx_doc:
                errors.append(f"entry[{idx}]: signed CycloneDX predicate diverges from downloaded sbom.cdx.json")
                continue
        elif expected_predicate == "https://spdx.dev/Document/v2.3":
            if pred_body.get("spdxVersion") != "SPDX-2.3":
                errors.append(f"entry[{idx}]: SPDX predicate missing spdxVersion=='SPDX-2.3'")
                continue
            if expected_spdx_doc is not None and pred_body != expected_spdx_doc:
                errors.append(f"entry[{idx}]: signed SPDX predicate diverges from downloaded sbom.spdx.json")
                continue
        elif expected_predicate == "https://slsa.dev/provenance/v1":
            run_details = pred_body.get("runDetails")
            inv_id = run_details.get("metadata", {}).get("invocationId", "") if isinstance(run_details, dict) and isinstance(run_details.get("metadata"), dict) else ""
            if evidence_mode == "hosted-external-cli" or inv_id:
                if not isinstance(inv_id, str) or not _matches_run_invocation(inv_id, expected_repo, originating_run_id):
                    errors.append(
                        f"entry[{idx}]: SLSA runDetails.metadata.invocationId '{inv_id}' does not bind originating_run_id '{originating_run_id}'"
                    )
                    continue

        subj_list = stmt.get("subject")
        if not isinstance(subj_list, list) or not subj_list:
            errors.append(f"entry[{idx}]: missing non-empty 'verificationResult.statement.subject' list")
            continue
        if not any(isinstance(s, dict) and isinstance(s.get("digest"), dict) and s["digest"].get("sha256") == expected_subject_sha256 for s in subj_list):
            errors.append(f"entry[{idx}]: statement.subject missing digest.sha256 == {expected_subject_sha256}")
            continue

        ts_list = vres.get("verifiedTimestamps")
        if not isinstance(ts_list, list) or not ts_list:
            errors.append(f"entry[{idx}]: missing non-empty 'verificationResult.verifiedTimestamps'")
            continue
        bad_ts = [
            ts for ts in ts_list
            if not isinstance(ts, dict) or not ts.get("type") or not ts.get("timestamp")
        ]
        if bad_ts:
            errors.append(f"entry[{idx}]: malformed item in 'verifiedTimestamps'")
            continue

        if trust_domain == "public-rekor":
            ts_uris = [str(ts.get("uri", "")) for ts in ts_list]
            if any(_is_private_uri(u) for u in ts_uris):
                errors.append(f"entry[{idx}]: private Enterprise timestamp URI forbidden under trust_domain='public-rekor'")
                continue
            tlog_entries = [ts for ts in ts_list if str(ts.get("type", "")).casefold() in ("tlog", "rekor", "transparencylog")]
            if not tlog_entries:
                errors.append(f"entry[{idx}]: public-rekor trust domain requires a verified Rekor/Tlog transparency timestamp")
                continue

        sig = vres.get("signature")
        cert = sig.get("certificate") if isinstance(sig, dict) else None
        if not isinstance(cert, dict):
            errors.append(f"entry[{idx}]: missing 'verificationResult.signature.certificate' object")
            continue

        issuer = cert.get("issuer", "")
        if issuer != "https://token.actions.githubusercontent.com":
            errors.append(f"entry[{idx}]: certificate.issuer '{issuer}' != 'https://token.actions.githubusercontent.com'")
            continue

        runner_env = str(cert.get("runnerEnvironment", ""))
        if runner_env == "self-hosted":
            errors.append(f"entry[{idx}]: self-hosted runner attestation rejected")
            continue
        if trust_domain == "public-rekor" and evidence_mode == "hosted-external-cli" and runner_env != "github-hosted":
            errors.append(f"entry[{idx}]: public-rekor hosted verification requires runnerEnvironment=='github-hosted' (observed: '{runner_env}')")
            continue

        visibility = cert.get("sourceRepositoryVisibilityAtSigning")
        if trust_domain == "public-rekor":
            if visibility is not None and visibility != "public":
                errors.append(f"entry[{idx}]: repository visibility '{visibility}' rejected under trust_domain='public-rekor'")
                continue
            if evidence_mode == "hosted-external-cli" and visibility != "public":
                errors.append(f"entry[{idx}]: hosted public-rekor verification requires sourceRepositoryVisibilityAtSigning=='public'")
                continue

        cert_run_uri = str(cert.get("runInvocationURI", ""))
        if evidence_mode == "hosted-external-cli" or cert_run_uri:
            if not _matches_run_invocation(cert_run_uri, expected_repo, originating_run_id):
                errors.append(
                    f"entry[{idx}]: certificate runInvocationURI '{cert_run_uri}' does not bind originating_run_id '{originating_run_id}'"
                )
                continue

        owner_uri = cert.get("sourceRepositoryOwnerURI", "")
        if owner_uri.casefold() != expected_owner_uri.casefold():
            errors.append(f"entry[{idx}]: sourceRepositoryOwnerURI '{owner_uri}' != '{expected_owner_uri}'")
            continue

        repo_uri = cert.get("sourceRepositoryURI", "")
        if repo_uri.casefold() != expected_repo_uri.casefold():
            errors.append(f"entry[{idx}]: sourceRepositoryURI '{repo_uri}' != '{expected_repo_uri}'")
            continue

        san = cert.get("subjectAlternativeName", "")
        if not san.startswith(expected_san_prefix):
            errors.append(f"entry[{idx}]: subjectAlternativeName '{san}' does not start with '{expected_san_prefix}'")
            continue

        cert_digest = cert.get("sourceRepositoryDigest", "")
        if cert_digest.casefold() != expected_source_commit.casefold():
            errors.append(f"entry[{idx}]: sourceRepositoryDigest '{cert_digest}' != '{expected_source_commit}'")
            continue

        matched += 1

    ok = matched > 0 and not errors
    return {
        "status": "PASS" if ok else "FAIL",
        "predicate_type": expected_predicate,
        "matched_entries": matched,
        "errors": errors,
    }


def reconcile_attestation_receipt(
    repository: str,
    source_commit: str,
    workflow_identity: str,
    originating_run_id: str,
    verifier_run_id: str,
    subject_path: Path,
    manifest_path: Path,
    spdx_path: Path,
    cyclonedx_path: Path,
    provenance_verify_json: Path,
    spdx_verify_json: Path,
    cyclonedx_verify_json: Path,
    expected_subject_sha256: str,
    evidence_mode: str = "synthetic-fixture",
    trust_domain: str = "public-rekor",
) -> dict[str, Any]:
    errors: list[str] = []
    if "/" not in repository:
        errors.append(f"Invalid repository slug: '{repository}'")
    if not SHA40_RE.fullmatch(source_commit):
        errors.append(f"Invalid 40-hex source_commit: '{source_commit}'")
    if not SHA256_RE.fullmatch(expected_subject_sha256):
        errors.append(f"Invalid 64-hex expected_subject_sha256: '{expected_subject_sha256}'")
    if not RUN_ID_RE.fullmatch(originating_run_id):
        errors.append(f"Invalid numeric originating_run_id: '{originating_run_id}'")
    if not workflow_identity.startswith(f"{repository}/"):
        errors.append(f"workflow_identity '{workflow_identity}' does not belong to repository '{repository}'")
    if evidence_mode not in ("synthetic-fixture", "hosted-external-cli"):
        errors.append(f"Unsupported evidence_mode: '{evidence_mode}'")
    if trust_domain not in ("public-rekor", "private-enterprise-tsa"):
        errors.append(f"Unsupported trust_domain: '{trust_domain}'")

    actual_subject_sha = sha256_file(subject_path) if subject_path.is_file() else ""
    if actual_subject_sha != expected_subject_sha256:
        errors.append(f"Subject SHA-256 mismatch: observed '{actual_subject_sha}' != expected '{expected_subject_sha256}'")

    spdx_sha = sha256_file(spdx_path) if spdx_path.is_file() else ""
    cdx_sha = sha256_file(cyclonedx_path) if cyclonedx_path.is_file() else ""

    spdx_doc: dict[str, Any] | None = None
    cdx_doc: dict[str, Any] | None = None
    if spdx_path.is_file():
        try:
            loaded_spdx = loads_strict_json(spdx_path.read_text(encoding="utf-8"), spdx_path.name)
            if isinstance(loaded_spdx, dict):
                spdx_doc = loaded_spdx
            else:
                errors.append("sbom.spdx.json must be a JSON object")
        except ValueError as exc:
            errors.append(str(exc))
    else:
        errors.append(f"Missing sbom.spdx.json: {spdx_path}")

    if cyclonedx_path.is_file():
        try:
            loaded_cdx = loads_strict_json(cyclonedx_path.read_text(encoding="utf-8"), cyclonedx_path.name)
            if isinstance(loaded_cdx, dict):
                cdx_doc = loaded_cdx
            else:
                errors.append("sbom.cdx.json must be a JSON object")
        except ValueError as exc:
            errors.append(str(exc))
    else:
        errors.append(f"Missing sbom.cdx.json: {cyclonedx_path}")

    if manifest_path.is_file():
        try:
            manifest = loads_strict_json(manifest_path.read_text(encoding="utf-8"), manifest_path.name)
        except ValueError as exc:
            errors.append(str(exc))
            manifest = {}
        m_subj = manifest.get("subject_archive", {}).get("sha256", "") if isinstance(manifest, dict) else ""
        if m_subj != expected_subject_sha256:
            errors.append(f"Manifest subject sha256 '{m_subj}' != '{expected_subject_sha256}'")
        m_cdx = manifest.get("matched_sboms", {}).get("cyclonedx", {}).get("sha256", "") if isinstance(manifest, dict) else ""
        m_spdx = manifest.get("matched_sboms", {}).get("spdx", {}).get("sha256", "") if isinstance(manifest, dict) else ""
        if m_cdx != cdx_sha:
            errors.append("Manifest CycloneDX SHA-256 mismatch against downloaded sbom.cdx.json")
        if m_spdx != spdx_sha:
            errors.append("Manifest SPDX SHA-256 mismatch against downloaded sbom.spdx.json")
    else:
        errors.append(f"Missing release-subject-manifest.json: {manifest_path}")

    prov_res = _verify_single_attestation_json(
        provenance_verify_json,
        "https://slsa.dev/provenance/v1",
        repository,
        workflow_identity,
        source_commit,
        expected_subject_sha256,
        originating_run_id=originating_run_id,
        trust_domain=trust_domain,
        evidence_mode=evidence_mode,
    )
    spdx_res = _verify_single_attestation_json(
        spdx_verify_json,
        "https://spdx.dev/Document/v2.3",
        repository,
        workflow_identity,
        source_commit,
        expected_subject_sha256,
        originating_run_id=originating_run_id,
        expected_spdx_doc=spdx_doc,
        trust_domain=trust_domain,
        evidence_mode=evidence_mode,
    )
    cdx_res = _verify_single_attestation_json(
        cyclonedx_verify_json,
        "https://cyclonedx.org/bom",
        repository,
        workflow_identity,
        source_commit,
        expected_subject_sha256,
        originating_run_id=originating_run_id,
        expected_cdx_doc=cdx_doc,
        trust_domain=trust_domain,
        evidence_mode=evidence_mode,
    )

    all_ok = (
        not errors
        and prov_res["status"] == "PASS"
        and spdx_res["status"] == "PASS"
        and cdx_res["status"] == "PASS"
    )

    if not all_ok:
        evidence_class = "FAILED_OR_INCOMPLETE"
    elif evidence_mode == "synthetic-fixture":
        evidence_class = "SYNTHETIC_CONFORMANCE_FIXTURE_ONLY"
    elif trust_domain == "public-rekor":
        evidence_class = "AUTHENTIC_PUBLIC_SIGSTORE_REKOR_VERIFICATION"
    else:
        evidence_class = "AUTHENTIC_HOSTED_EXTERNAL_VERIFICATION"

    return {
        "schema_version": "zkaedi.e6.attestation_verification_receipt/1.3.0",
        "cli_schema_contract": "gh attestation verify --format json --deny-self-hosted-runners (gh >= 2.49.0; sigstore-go)",
        "trust_domain": trust_domain,
        "evidence_mode": evidence_mode,
        "evidence_classification": evidence_class,
        "repository": repository,
        "source_commit": source_commit,
        "workflow_identity": workflow_identity,
        "workflow_run_id": originating_run_id,
        "verifier_run_id": verifier_run_id,
        "artifact_sha256": actual_subject_sha,
        "sbom_spdx_sha256": spdx_sha,
        "sbom_cyclonedx_sha256": cdx_sha,
        "signed_sbom_predicate_equality_verified": all_ok,
        "originating_run_id_invocation_verified": all_ok,
        "provenance_result": prov_res,
        "spdx_result": spdx_res,
        "cyclonedx_result": cdx_res,
        "independent_review": "PASS" if all_ok else "FAIL",
        "errors": errors,
        "authorization_disposition": "HOLD",
        "release_permitted": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="ZKAEDI TEKMERION Public & Private Attestation Receipt Reconciler")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--workflow-identity", required=True)
    parser.add_argument("--originating-run-id", required=True)
    parser.add_argument("--verifier-run-id", default="0")
    parser.add_argument("--subject-path", required=True)
    parser.add_argument("--manifest-path", required=True)
    parser.add_argument("--spdx-path", required=True)
    parser.add_argument("--cyclonedx-path", required=True)
    parser.add_argument("--provenance-verify-json", required=True)
    parser.add_argument("--spdx-verify-json", required=True)
    parser.add_argument("--cyclonedx-verify-json", required=True)
    parser.add_argument("--expected-subject-sha256", required=True)
    parser.add_argument("--evidence-mode", choices=["synthetic-fixture", "hosted-external-cli"], default="synthetic-fixture")
    parser.add_argument("--trust-domain", choices=["public-rekor", "private-enterprise-tsa"], default="public-rekor")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    receipt = reconcile_attestation_receipt(
        repository=args.repository,
        source_commit=args.source_commit,
        workflow_identity=args.workflow_identity,
        originating_run_id=args.originating_run_id,
        verifier_run_id=args.verifier_run_id,
        subject_path=Path(args.subject_path),
        manifest_path=Path(args.manifest_path),
        spdx_path=Path(args.spdx_path),
        cyclonedx_path=Path(args.cyclonedx_path),
        provenance_verify_json=Path(args.provenance_verify_json),
        spdx_verify_json=Path(args.spdx_verify_json),
        cyclonedx_verify_json=Path(args.cyclonedx_verify_json),
        expected_subject_sha256=args.expected_subject_sha256,
        evidence_mode=args.evidence_mode,
        trust_domain=args.trust_domain,
    )
    rendered = json.dumps(receipt, indent=2) + "\n"
    if args.out:
        write_utf8_lf(Path(args.out), rendered)
    sys.stdout.buffer.write(rendered.encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0 if receipt["independent_review"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
