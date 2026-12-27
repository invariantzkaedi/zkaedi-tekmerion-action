# Changelog

## `0.1.0` (2026-12-27)

### Initial Public Release
- **Final `0.1.0` Version Alignment:** Promoted qualified `0.1.0-rc.3` candidate to `0.1.0` across `package.json`, `src/engine.mjs`, `verifier/tekmerion_verifier.py`, documentation, example workflows, and `fixtures/regression/sbom-golden.json`.
- **Hosted Multi-OS CI & Public Good Sigstore Provenance:** Validated across Linux x64/ARM64, Windows x64, and macOS ARM64 (`Node 24`, plus `Node 22 + Python 3.11` floor), with commit-pinned `actions/attest-build-provenance` / `actions/attest` workflows and deep DSSE/SBOM/Run-ID reconciliation (`scripts/reconcile_attestation_receipt.py`).
- **Release Immutability & Decoupled Authorization:** Retains `authorization: "HOLD"` and `release_permitted: false` at runtime and distributes release source archives, SBOMs, and verification receipts under immutable `v0.1.0` tag rulesets.

## `0.1.0-rc.3` (2026-12-26)

### Product Delivery Consolidation & Node 24 Migration
- **Node 24 Action Runtime & Pinned Workflows:** Updated `action.yml` (`runs.using: "node24"`), `package.json` (`0.1.0-rc.3`, `engines.node: ">=22.0.0"`), `src/engine.mjs`, `verifier/tekmerion_verifier.py`, `scripts/generate_sbom.py`, and golden SBOM digests (`fixtures/regression/sbom-golden.json`). Upgraded `.github/workflows/{ci,conformance,reproducibility}.yml` to verified `node24` 40-char commit SHAs (`actions/checkout@v7.0.1`, `actions/setup-node@v7.2.0`, `actions/setup-python@v7.1.0`, `actions/upload-artifact@v7.0.2`).
- **Native Receipt Integration Fix (`E07D1-IR01`):** Consolidated `scripts/collect_ci_lane_evidence.py`, `scripts/build_release_subject.py`, `scripts/assemble_e3_evidence.py`, `policies/ci-matrix.v0.1.json`, and `schemas/ci-e3-evidence.v0.1.schema.json`. Reconciles `verifier/tekmerion_verifier.py`'s native `zkaedi.zep.receipt/0.1.0` schema (`dispositions.*`, `independent_review.verified`, `authorization.release_permitted`) directly without synthetic wrappers or receipt overwrites.
- **Developer Summary & Failure Diagnostics UX:** Upgraded `src/action.mjs` to emit structured Markdown tables into `$GITHUB_STEP_SUMMARY` and actionable plain-English error explanations on `stderr` and in job summaries when integrity, signature, or policy checks fail.
- **Hosted Windows UTF-8 Fix (`RC3-HOSTED-WIN-CP1252`):** Updated `scripts/collect_ci_lane_evidence.py` to write raw UTF-8 stdout/stderr buffers safely on `cp1252` consoles and enabled `PYTHONUTF8=1` in `.github/workflows/ci.yml`.
- **Self-Contained Sample Demo & Marketplace Preparation:** Added `examples/sample-app/` demonstrating real artifact verification (clean `PASS` with `authorization=HOLD` + 1-byte tamper `FAIL` diagnostics) and `docs/MARKETPLACE_LISTING.md`.

## `0.1.0-rc.2` (2026-12-26)

### Fixed & Hardened (`EPANORTHOSIS` Corrective Cycle)
- **`MG-F01` Deterministic UTF-8/LF Serialization:** Enforced explicit `newline="\n"` UTF-8 output in `scripts/generate_sbom.py`, `verifier/tekmerion_verifier.py`, `src/engine.mjs`, and `src/action.mjs`, added `.gitattributes` `eol=lf` controls, and verified cross-platform golden SBOM SHA-256 digests (`fixtures/regression/sbom-golden.json`).
- **`MG-F02` Windows Hosted CI Portability:** Explicitly declared `shell: bash` on every `run:` step across `.github/workflows/{ci,conformance,reproducibility}.yml`, standardized `python` across `setup-python` matrices, and added `scripts/audit_workflows.py`.
- **`MG-F03` Immutable Baseline Enforcement:** Added read-only disposable cleanroom regression checks (`tests/test_rc2_corrective.py`) guaranteeing zero mutations on preserved baselines and failing closed if baseline drift occurs.
- **`MG-F04` Independent Provenance Packaging:** Preserved committed RC1/RC2 source baselines untouched.

## `0.1.0-rc.1` (2026-12-26)

### Added
- Cleanroom ZEP `v0.1.0` JSON schemas (`manifest`, `receipt`, `policy`, `trust_store`, `signature`).
- Zero-dependency Node.js cryptographic & verification engine (`SHA-256`, `Ed25519`, RFC 8785 `JCS`, RFC 5869 `HKDF`, RFC 7748 `X25519`, trust-store rotation/revocation, `in-toto Statement v1` & `DSSE v1.0 PAE` interop).
- Independent pure-stdlib Python (`>=3.11`) verifier (`verifier/tekmerion_verifier.py`) with pure RFC 8032 Ed25519 verification, strict duplicate-key rejection, and differential JCS parity across 1,000+ floats.
- GitHub Marketplace Action (`action.yml`) prioritizing verification-only `verify` and `manifest-unsigned` modes with decoupled `authorization=HOLD`.
