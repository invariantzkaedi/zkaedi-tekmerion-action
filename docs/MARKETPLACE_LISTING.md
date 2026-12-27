# GitHub Marketplace Listing Draft (`@zkaedi/tekmerion-action`)

> **Marketplace Submission Status:** `HOLD` — Requires explicit publisher review and manual submission in the GitHub Release / Marketplace UI. External unaffiliated user adoption remains **UNESTABLISHED** until an external developer installs and reports a live run.

---

## 1. Listing Metadata

- **Product Name:** `ZKAEDI TEKMERION — Evidence Verification`
- **Public Repository:** `https://github.com/invariantzkaedi/zkaedi-tekmerion-action`
- **Release Tag / Pinned Commit:** `v0.1.0` (`7af594d580c990805fa4fab28c0a0f93107d0d2c`)
- **Primary Category:** `Security`
- **Secondary Category:** `Continuous integration`
- **License:** `MIT` ([LICENSE](../LICENSE))
- **Icon / Color (`action.yml`):** `shield` / `blue`
- **Standalone Consumer Demo:** `https://github.com/invariantzkaedi/zkaedi-tekmerion-demo` (hosted run `52055722314`)
- **Support & Security Issues:** [GitHub Issues](https://github.com/invariantzkaedi/zkaedi-tekmerion-action/issues) | [SECURITY.md](../SECURITY.md) | [SUPPORT.md](../SUPPORT.md)

## 2. Tagline & Overview

**Tagline (under 125 chars):**
Offline-first SHA-256 + Ed25519 + RFC 8785 JCS artifact verification with decoupled `HOLD` authorization.

**Product Summary:**
Verify release artifact bytes, detached RFC 8032 Ed25519 signatures, and fail-closed test declarations directly inside GitHub Actions (`node24`, zero runtime npm dependencies). TEKMERION emits structured `ZEP v0.1.0` JSON receipts, `$GITHUB_OUTPUT` flags, and human-readable `$GITHUB_STEP_SUMMARY` tables while keeping release authorization explicitly decoupled (`authorization: HOLD`, `release_permitted: false`). Includes an independent pure-stdlib Python (`>=3.11`) cross-verifier (`verifier/tekmerion_verifier.py`).

## 3. Primary Use Cases & Supported Platforms

- **Release artifact tamper detection:** Catch modified, missing, or unexpected build files (`SIZE_MISMATCH`, `SHA256_MISMATCH`, `COLLECTION_SHA256_MISMATCH`, path traversal, symlink escapes).
- **Signature & key-policy enforcement:** Enforce active Ed25519 keys, trust stores, key-ID allowlists, UTC validity windows, and explicit revocation (`ZEP-v0.1.0-SIG\n || JCS(manifest)`).
- **Verification without auto-deploy:** Emit machine-readable PASS/FAIL dispositions while requiring explicit human/policy approval before downstream deployment (`release_permitted: false`).
- **Supported runners:** `ubuntu-latest` (x64), `ubuntu-24.04-arm` (ARM64), `windows-latest` (x64), and `macos-latest` (ARM64) on `Node 24` (`Node >=22` CLI compatibility floor).

## 4. Installation & Copy-Pasteable Workflow

```yaml
name: Verify Release Evidence

on:
  pull_request:
  workflow_dispatch:

permissions: {}

jobs:
  verify:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Verify signed artifact & evidence bundle
        id: tekmerion
        uses: invariantzkaedi/zkaedi-tekmerion-action@7af594d580c990805fa4fab28c0a0f93107d0d2c # v0.1.0
        with:
          mode: verify
          artifact: dist/artifact
          manifest: evidence/manifest.json
          signature: evidence/manifest.sig.json
          trusted-key: evidence/demo-trust-store.json
          policy: policies/demo-verify.policy.json
          output: tekmerion-receipt.json
```

See the full five-minute CLI + Action walkthrough in [README.md](../README.md).

## 5. Observed Verification Receipt Example (From Consumer Demo Run `52055722314`)

```json
{
  "schema_version": "zkaedi.zep.receipt/0.1.0",
  "receipt_id": "zep-6e75773f469f3f62",
  "product": "zkaedi-tekmerion",
  "subject": {
    "name": "demo-calc-widget",
    "kind": "directory",
    "version": "1.0.0"
  },
  "dispositions": {
    "integrity": "PASS",
    "authenticity": "PASS",
    "qualification": "PASS",
    "reproducibility": "PENDING",
    "independent_review": "PENDING",
    "authorization": "HOLD",
    "release_permitted": false
  },
  "errors": []
}
```

## 6. Security & Trust-Model Limitations

- **Verification only — not vulnerability scanning or correctness certification:** Verifying byte hashes and Ed25519 signatures establishes content integrity and key-holder authenticity under the caller's configured trust store; it does **not** guarantee absence of bugs/vulnerabilities or regulatory compliance.
- **Public Action scope:** The Action entrypoint runs `verify` and `manifest-unsigned` modes only; private signing keys must remain in protected offline/isolated signing environments.
- **No external telemetry or billing:** Executes 100% locally inside the caller's runner (`offline: true`); `BLAKE3` (`P1`) fails closed unless backed by a verified provider.
- **Adoption & external audit status:** Standalone consumer integration is demonstrated in `invariantzkaedi/zkaedi-tekmerion-demo`, while independent third-party developer adoption and external third-party security audits remain unestablished.

## 7. Pre-Submission Checklist

- [x] Release `v0.1.0` published (`7af594d580c990805fa4fab28c0a0f93107d0d2c`) with Public Good Sigstore OIDC + Rekor provenance/SBOMs
- [x] Standalone external demo running (`invariantzkaedi/zkaedi-tekmerion-demo`, run `52055722314`)
- [x] Five-minute onboarding guide, observed visuals, and troubleshooting documented (`docs/consumer-onboarding`)
- [ ] **HOLD:** Publisher review, repository hardening sign-off (`Immutable Releases` + `Dependabot`), merge docs to `main`, and manual GitHub Marketplace UI submission
