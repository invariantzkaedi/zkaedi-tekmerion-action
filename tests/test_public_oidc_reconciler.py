#!/usr/bin/env python3
"""Public Sigstore TUF/Rekor, Complete SBOM Equality, Run-ID & Trust-Domain Tests (-O -B safe)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from reconcile_attestation_receipt import reconcile_attestation_receipt  # noqa: E402


def _write_lf(path: Path, data: Any) -> str:
    txt = json.dumps(data, indent=2) + "\n" if not isinstance(data, str) else data
    path.write_bytes(txt.replace("\r\n", "\n").encode("utf-8"))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _make_verify_entry(
    predicate_type: str,
    predicate_body: dict[str, Any],
    subject_sha256: str,
    *,
    repo: str = "invariantzkaedi/zkaedi-tekmerion-action",
    commit: str = "a" * 40,
    run_id: str = "9001",
    workflow: str = ".github/workflows/oidc-attestation.yml",
    visibility: str = "public",
    runner_env: str = "github-hosted",
    ts_type: str = "TransparencyLog",
    ts_uri: str = "https://rekor.sigstore.dev",
) -> list[dict[str, Any]]:
    owner = repo.split("/")[0]
    return [{
        "verificationResult": {
            "statement": {
                "_type": "https://in-toto.io/Statement/v1",
                "predicateType": predicate_type,
                "subject": [{"name": "zkaedi-tekmerion-source.zip", "digest": {"sha256": subject_sha256}}],
                "predicate": predicate_body,
            },
            "verifiedTimestamps": [{"type": ts_type, "uri": ts_uri, "timestamp": "2026-12-26T23:00:00Z"}],
            "signature": {
                "certificate": {
                    "issuer": "https://token.actions.githubusercontent.com",
                    "sourceRepositoryOwnerURI": f"https://github.com/{owner}",
                    "sourceRepositoryURI": f"https://github.com/{repo}",
                    "subjectAlternativeName": f"https://github.com/{repo}/{workflow}@refs/heads/main",
                    "sourceRepositoryDigest": commit,
                    "runnerEnvironment": runner_env,
                    "sourceRepositoryVisibilityAtSigning": visibility,
                    "runInvocationURI": f"https://github.com/{repo}/actions/runs/{run_id}/attempts/1",
                }
            },
        }
    }]


class TestPublicOidcReconciler(unittest.TestCase):
    def _build_fixture_tree(
        self,
        td: Path,
        *,
        private_tsa: bool = False,
        runner_env: str = "github-hosted",
        bad_cdx: bool = False,
        tampered_cdx_predicate: bool = False,
        tampered_spdx_predicate: bool = False,
        wrong_invocation_run: str = "",
        wrong_cert_run_uri: str = "",
        top_stmt: bool = False,
    ) -> dict[str, Any]:
        subj = td / "zkaedi-tekmerion-source.zip"
        subj.write_bytes(b"public-release-subject-fixture-bytes\n")
        subj_sha = hashlib.sha256(subj.read_bytes()).hexdigest()
        repo = "invariantzkaedi/zkaedi-tekmerion-action"
        run_id = "9001"
        cdx_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {"component": {"name": "@zkaedi/tekmerion-action:release-subject", "version": "0.1.0-rc.3"}},
            "components": [],
        }
        spdx_doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "@zkaedi/tekmerion-action:release-subject-0.1.0-rc.3",
            "packages": [{"SPDXID": "SPDXRef-Package-tekmerion-release-subject"}],
            "files": [{"fileName": "./action.yml", "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}]}],
        }
        cdx_sha = _write_lf(td / "sbom.cdx.json", cdx_doc)
        spdx_sha = _write_lf(td / "sbom.spdx.json", spdx_doc)
        _write_lf(
            td / "release-subject-manifest.json",
            {
                "subject_archive": {"sha256": subj_sha},
                "matched_sboms": {"cyclonedx": {"sha256": cdx_sha}, "spdx": {"sha256": spdx_sha}},
            },
        )
        vis = "private" if private_tsa else "public"
        ts_type = "TimestampAuthority" if private_tsa else "TransparencyLog"
        ts_uri = "timestamp.githubapp.com" if private_tsa else "https://rekor.sigstore.dev"
        commit = "a" * 40

        inv_run = wrong_invocation_run or run_id
        prov = _make_verify_entry(
            "https://slsa.dev/provenance/v1",
            {
                "buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1"},
                "runDetails": {"metadata": {"invocationId": f"https://github.com/{repo}/actions/runs/{inv_run}/attempts/1"}},
            },
            subj_sha,
            repo=repo,
            commit=commit,
            run_id=wrong_cert_run_uri or run_id,
            visibility=vis,
            runner_env=runner_env,
            ts_type=ts_type,
            ts_uri=ts_uri,
        )
        if top_stmt:
            prov = [{"statement": prov[0]["verificationResult"]["statement"]}]

        signed_spdx = copy.deepcopy(spdx_doc)
        if tampered_spdx_predicate:
            signed_spdx["files"][0]["checksums"][0]["checksumValue"] = "f" * 64
        spdx = _make_verify_entry(
            "https://spdx.dev/Document/v2.3",
            signed_spdx,
            subj_sha,
            repo=repo,
            commit=commit,
            run_id=run_id,
            visibility=vis,
            runner_env=runner_env,
            ts_type=ts_type,
            ts_uri=ts_uri,
        )

        signed_cdx = copy.deepcopy(cdx_doc)
        if bad_cdx:
            signed_cdx["specVersion"] = "1.4"
        if tampered_cdx_predicate:
            signed_cdx["components"] = [{"name": "injected-dep", "version": "0.0.1"}]
        cdx = _make_verify_entry(
            "https://cyclonedx.org/bom",
            signed_cdx,
            subj_sha,
            repo=repo,
            commit=commit,
            run_id=run_id,
            visibility=vis,
            runner_env=runner_env,
            ts_type=ts_type,
            ts_uri=ts_uri,
        )
        _write_lf(td / "prov.json", prov)
        _write_lf(td / "spdx.json", spdx)
        _write_lf(td / "cdx.json", cdx)
        return {"subj": subj, "subj_sha": subj_sha, "repo": repo, "commit": commit}

    def test_01_public_rekor_valid_reconciliation_retains_hold(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pub_rekor_ok_") as td_s:
            td = Path(td_s)
            ctx = self._build_fixture_tree(td)
            res = reconcile_attestation_receipt(
                repository=ctx["repo"],
                source_commit=ctx["commit"],
                workflow_identity=f"{ctx['repo']}/.github/workflows/oidc-attestation.yml",
                originating_run_id="9001",
                verifier_run_id="9002",
                subject_path=ctx["subj"],
                manifest_path=td / "release-subject-manifest.json",
                spdx_path=td / "sbom.spdx.json",
                cyclonedx_path=td / "sbom.cdx.json",
                provenance_verify_json=td / "prov.json",
                spdx_verify_json=td / "spdx.json",
                cyclonedx_verify_json=td / "cdx.json",
                expected_subject_sha256=ctx["subj_sha"],
                evidence_mode="hosted-external-cli",
                trust_domain="public-rekor",
            )
            self.assertEqual(res["independent_review"], "PASS", res.get("errors"))
            self.assertTrue(res["signed_sbom_predicate_equality_verified"])
            self.assertTrue(res["originating_run_id_invocation_verified"])
            self.assertEqual(res["evidence_classification"], "AUTHENTIC_PUBLIC_SIGSTORE_REKOR_VERIFICATION")
            self.assertEqual(res["authorization_disposition"], "HOLD")
            self.assertFalse(res["release_permitted"])

    def test_02_private_enterprise_tsa_rejected_under_public_rekor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pub_rekor_priv_") as td_s:
            td = Path(td_s)
            ctx = self._build_fixture_tree(td, private_tsa=True)
            pub_res = reconcile_attestation_receipt(
                repository=ctx["repo"],
                source_commit=ctx["commit"],
                workflow_identity=f"{ctx['repo']}/.github/workflows/oidc-attestation.yml",
                originating_run_id="9001",
                verifier_run_id="9002",
                subject_path=ctx["subj"],
                manifest_path=td / "release-subject-manifest.json",
                spdx_path=td / "sbom.spdx.json",
                cyclonedx_path=td / "sbom.cdx.json",
                provenance_verify_json=td / "prov.json",
                spdx_verify_json=td / "spdx.json",
                cyclonedx_verify_json=td / "cdx.json",
                expected_subject_sha256=ctx["subj_sha"],
                evidence_mode="hosted-external-cli",
                trust_domain="public-rekor",
            )
            self.assertEqual(pub_res["independent_review"], "FAIL")

            priv_res = reconcile_attestation_receipt(
                repository=ctx["repo"],
                source_commit=ctx["commit"],
                workflow_identity=f"{ctx['repo']}/.github/workflows/oidc-attestation.yml",
                originating_run_id="9001",
                verifier_run_id="9002",
                subject_path=ctx["subj"],
                manifest_path=td / "release-subject-manifest.json",
                spdx_path=td / "sbom.spdx.json",
                cyclonedx_path=td / "sbom.cdx.json",
                provenance_verify_json=td / "prov.json",
                spdx_verify_json=td / "spdx.json",
                cyclonedx_verify_json=td / "cdx.json",
                expected_subject_sha256=ctx["subj_sha"],
                evidence_mode="hosted-external-cli",
                trust_domain="private-enterprise-tsa",
            )
            self.assertEqual(priv_res["independent_review"], "PASS", priv_res.get("errors"))
            self.assertEqual(priv_res["evidence_classification"], "AUTHENTIC_HOSTED_EXTERNAL_VERIFICATION")

    def test_03_rejects_tampered_predicates_wrong_run_ids_and_controls(self) -> None:
        cases = (
            ({"runner_env": "self-hosted"}, "self-hosted"),
            ({"bad_cdx": True}, "bad-cyclonedx"),
            ({"tampered_cdx_predicate": True}, "tampered-cdx-predicate"),
            ({"tampered_spdx_predicate": True}, "tampered-spdx-predicate"),
            ({"wrong_invocation_run": "9999"}, "wrong-slsa-invocation-id"),
            ({"wrong_cert_run_uri": "8888"}, "wrong-cert-run-uri"),
            ({"top_stmt": True}, "top-level-statement"),
        )
        for kwargs, label in cases:
            with tempfile.TemporaryDirectory(prefix=f"pub_rekor_{label}_") as td_s:
                td = Path(td_s)
                ctx = self._build_fixture_tree(td, **kwargs)
                res = reconcile_attestation_receipt(
                    repository=ctx["repo"],
                    source_commit=ctx["commit"],
                    workflow_identity=f"{ctx['repo']}/.github/workflows/oidc-attestation.yml",
                    originating_run_id="9001",
                    verifier_run_id="9002",
                    subject_path=ctx["subj"],
                    manifest_path=td / "release-subject-manifest.json",
                    spdx_path=td / "sbom.spdx.json",
                    cyclonedx_path=td / "sbom.cdx.json",
                    provenance_verify_json=td / "prov.json",
                    spdx_verify_json=td / "spdx.json",
                    cyclonedx_verify_json=td / "cdx.json",
                    expected_subject_sha256=ctx["subj_sha"],
                    evidence_mode="hosted-external-cli",
                    trust_domain="public-rekor",
                )
                self.assertEqual(res["independent_review"], "FAIL", f"Expected failure for {label}")
                self.assertFalse(res["signed_sbom_predicate_equality_verified"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
