# ZKAEDI TEKMERION (`v0.1.0`)

**Verify artifact bytes, detached RFC 8032 Ed25519 signatures, and declared test claims offline inside GitHub Actions—without ever allowing verification to auto-authorize a release.**

> **Working Consumer Demo:** See [invariantzkaedi/zkaedi-tekmerion-demo](https://github.com/invariantzkaedi/zkaedi-tekmerion-demo) (hosted workflow run [`52055722314`](https://github.com/invariantzkaedi/zkaedi-tekmerion-demo/actions/runs/52055722314)) for a live standalone repository consuming `v0.1.0` without cloning TEKMERION.  
> **Product Boundary:** `ZKAEDI TEKMERION` handles general software artifact and CI evidence verification (`SHA-256`, `Ed25519`, RFC 8785 JCS, `ZEP v0.1.0`). Ethereum transaction clear-signing (`ERC-7730` / `ERC-8176` / `EIP-712`) remains separate in `@zkaedi/clear-signer`.

---

## What Problem TEKMERION Solves

Standard CI logs state `"tests passed"`, yet downstream release steps rarely verify whether:
1. the exact files on disk still match what was built (`SHA-256` & `size_bytes`),
2. an authorized key actually signed the manifest (`Ed25519` over `ZEP-v0.1.0-SIG\n || JCS(manifest)` with revocation & UTC expiry windows), and
3. verification remains strictly separated from deployment approval (`authorization: HOLD`, `release_permitted: false`).

TEKMERION checks all three fail-closed with **zero third-party runtime dependencies** (`Node >=22` built-ins for the GitHub Action + pure Python `>=3.11` stdlib for optional cross-language verification).

---

## Prerequisites & Supported Environments

| Component | Requirement | Notes |
|---|---|---|
| **GitHub Action (`uses:`)** | GitHub-hosted `ubuntu-latest`, `windows-latest`, `macos-latest`, `ubuntu-24.04-arm` | Uses `node24` runtime; tested down to `Node 22 + Python 3.11`; `permissions: contents: read` only |
| **Manifest Signing CLI (local/CI)** | `Node.js >= 22` + official `v0.1.0` release ZIP (`zkaedi-tekmerion-source.zip`) | Zero `npm install`; optionally verify download via `gh attestation verify` |
| **Independent Python Cross-Verifier (optional)** | `Python >= 3.11` | Pure stdlib (`verifier/tekmerion_verifier.py`), safe under `python -O -B` |
| **Network / Telemetry** | None required | Runs 100% offline (`environment.offline: true`); zero outbound calls |

---

## Five-Minute Quick Start (Your Own Repository)

You do **not** need to clone this repository or copy its test fixtures.

### 1. Download & Verify the `v0.1.0` CLI Tooling Locally
```bash
gh release download v0.1.0 -R invariantzkaedi/zkaedi-tekmerion-action -p zkaedi-tekmerion-source.zip --dir /tmp/tekmerion-v010
gh attestation verify /tmp/tekmerion-v010/zkaedi-tekmerion-source.zip \
  --repo invariantzkaedi/zkaedi-tekmerion-action \
  --signer-workflow invariantzkaedi/zkaedi-tekmerion-action/.github/workflows/oidc-attestation.yml \
  --source-digest 7af594d580c990805fa4fab28c0a0f93107d0d2c \
  --source-ref refs/tags/v0.1.0 \
  --deny-self-hosted-runners
python3 -O -B -m zipfile -e /tmp/tekmerion-v010/zkaedi-tekmerion-source.zip /tmp/tekmerion-v010/cli
```

### 2. Generate an Isolated Ed25519 Keypair (Outside Your Repo)
Never commit private `.priv.pem` keys to Git or pass them into untrusted pull-request workflows.
```bash
node /tmp/tekmerion-v010/cli/src/cli.mjs keygen --key-id release-key-v1 --out-dir ../tekmerion-keys
```

### 3. Build Your Artifact Directory & Create Signed Evidence
```bash
# Example: verify files inside dist/artifact/
node /tmp/tekmerion-v010/cli/src/cli.mjs manifest \
  --artifact dist/artifact \
  --name my-service \
  --version 1.0.0 \
  --scope release_verification \
  --tests unit_test,build_check \
  --passed unit_test,build_check \
  --output evidence/manifest.json

node /tmp/tekmerion-v010/cli/src/cli.mjs sign-detached \
  --manifest evidence/manifest.json \
  --private-key ../tekmerion-keys/release-key-v1.priv.pem \
  --public-key ../tekmerion-keys/release-key-v1.pub.hex \
  --key-id release-key-v1 \
  --output evidence/manifest.sig.json

# Commit public key only (either copy release-key-v1.pub.hex or a trust-store.json):
cp ../tekmerion-keys/release-key-v1.pub.hex evidence/release-key-v1.pub.hex
```

### 4. Add the Copy-Pasteable Workflow (`.github/workflows/verify-evidence.yml`)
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

      # Replace with your deterministic build step if dist/artifact is generated in CI
      - name: Verify signed artifact & evidence bundle
        id: tekmerion
        uses: invariantzkaedi/zkaedi-tekmerion-action@7af594d580c990805fa4fab28c0a0f93107d0d2c # v0.1.0
        with:
          mode: verify
          artifact: dist/artifact
          manifest: evidence/manifest.json
          signature: evidence/manifest.sig.json
          trusted-key: evidence/release-key-v1.pub.hex
          output: tekmerion-receipt.json

      - name: Confirm verification passed while release authorization stays HOLD
        shell: bash
        run: |
          test "${{ steps.tekmerion.outputs.integrity }}" = "PASS"
          test "${{ steps.tekmerion.outputs.authenticity }}" = "PASS"
          test "${{ steps.tekmerion.outputs.qualification }}" = "PASS"
          test "${{ steps.tekmerion.outputs.authorization }}" = "HOLD"
```
(Or use `mode: manifest-unsigned` inside a workflow when you only need a deterministic unsigned `zkaedi.zep.manifest/0.1.0` JSON emitted for offline signing.)

### 5. Local Sanity Check Before Pushing
```bash
node /tmp/tekmerion-v010/cli/src/cli.mjs verify \
  --artifact dist/artifact \
  --manifest evidence/manifest.json \
  --signature evidence/manifest.sig.json \
  --trusted-key evidence/release-key-v1.pub.hex \
  --output /tmp/receipt.json
```

---

## Expected Outputs & Visual Examples (Observed in Demo Run `52055722314`)

### Successful Verification (`Exit 0`, `Authorization: HOLD`)
![Valid consumer verification Job Summary and decoupled HOLD](docs/images/consumer-pass-hold-summary.svg)

Real receipt dispositions emitted by `invariantzkaedi/zkaedi-tekmerion-demo`:
```json
"dispositions": {
  "integrity": "PASS",
  "authenticity": "PASS",
  "qualification": "PASS",
  "reproducibility": "PENDING",
  "independent_review": "PENDING",
  "authorization": "HOLD",
  "release_permitted": false
}
```
Notice `authorization` remains `"HOLD"` and `release_permitted` remains `false` even when all checks pass.

### Tampered Artifact Rejection (`Exit 1`, Fail-Closed)
![Tampered 1-byte rejection diagnostics and three authorization scopes](docs/images/consumer-tamper-fail-and-boundaries.svg)

Real error output observed when appending 26 bytes (`\n// 1-byte tamper control\n`) to `dist/artifact/widget.mjs`:
```text
[TEKMERION FAIL] integrity=FAIL authenticity=PASS qualification=PASS authorization=HOLD
  - SIZE_MISMATCH:widget.mjs:expected=356,got=382: Artifact bytes or sizes changed after the manifest was built. Rebuild or regenerate and re-sign manifest.json.
  - SHA256_MISMATCH:widget.mjs:expected=fd1bdfd7ad885d15730c273c6370ebed1fdf0c7ff1360773c2a24c69561fdaf5,got=718604c80597f81756239e8aee3e4a0f3221d268848a8fe235b4fce77961d4f9: Artifact bytes or sizes changed after the manifest was built. Rebuild or regenerate and re-sign manifest.json.
  - COLLECTION_SHA256_MISMATCH:expected=cc4d3b47e1d2c5a61ce2f39431354bb2fb82463bfc5fe1a54116b52275b5dd33,got=2f0fd91a6182ec9835a4135b71836f5511b09fd21ad92ed7ce3e8316725f2715: Artifact bytes or sizes changed after the manifest was built. Rebuild or regenerate and re-sign manifest.json.
```

---

## Three Separated Authorization Scopes & Explicit Assurance Limits

1. **Runtime verification & authorization (`Action` / `CLI`):** Evaluates artifact bytes, signatures, and declared qualification lists. Always outputs `authorization: "HOLD"` and `release_permitted: false`. Passing verification never authorizes a deployment.
2. **GitHub Release publication (`v0.1.0`):** Maintainer (`invariantzkaedi`) explicitly tagged `7af594d580c990805fa4fab28c0a0f93107d0d2c` as `v0.1.0` and published assets attested via Public Good Sigstore OIDC (`52051109909` / `52051204035`).
3. **GitHub Marketplace submission:** Separately gated (`HOLD`) pending human review of listing readiness and external consumer adoption.

**Important scope limits:** Provenance and signature verification prove that files match what the signing key holder attested to under the configured trust store and workflow identity. They **do not** prove the absence of security vulnerabilities, establish runtime application correctness beyond declared tests, replace human code review, or satisfy regulatory compliance frameworks by themselves.

---

## Troubleshooting

| Observed Error Prefix | Cause | Fix |
|---|---|---|
| `SHA256_MISMATCH`, `SIZE_MISMATCH`, `COLLECTION_SHA256_MISMATCH` | Files inside `artifact:` changed, were built non-deterministically, or have CRLF/LF differences vs signed manifest | Ensure deterministic builds (UTF-8 LF, fixed metadata) or regenerate & re-sign `manifest.json` |
| `NO_TESTS_EXECUTED`, `UNKNOWNS_PRESENT`, `DECLARED_QUALIFICATION_STATUS_NOT_PASS` | Manifest was generated with `mode: manifest-unsigned` (no test results recorded) and passed to default strict policy | Pass `--tests` / `--passed` in `cli.mjs manifest`, or supply a custom policy for integrity-only checks |
| `MISSING_REQUIRED_SIGNATURE`, `TRUST_ROOT_NOT_CONFIGURED` | Default policy requires a signature and trusted key/store | Provide `signature:` and `trusted-key:` (public key `.pub.hex` / PEM or `trust-store.json`) |
| `UNTRUSTED_KEY_ID`, `KEY_REVOKED`, `KEY_OUTSIDE_VALIDITY_WINDOW` | Key ID missing from trust store, revoked, or expired in UTC | Verify active public key `key_id` and `valid_from_utc` / `valid_until_utc`, or re-sign with active key |
| `UNSUPPORTED_BLAKE3_CLAIM_REQUIRES_VERIFIED_PROVIDER` | Manifest includes a non-null `blake3` hash field | Leave `blake3: null` when using the zero-dependency SHA-256 runtime |

---

## Additional Documentation

- [Standalone Consumer Demo Repository](https://github.com/invariantzkaedi/zkaedi-tekmerion-demo)
- [Architecture & Authorization Scopes](./docs/ARCHITECTURE.md)
- [Independent Python Cross-Verification Guide](./docs/INDEPENDENT_VERIFICATION.md)
- [Cryptographic Assurance Scope](./docs/CRYPTO_ASSURANCE.md)
- [Privacy & Data Handling](./docs/PRIVACY_AND_DATA_HANDLING.md)
- [Known Limitations](./docs/LIMITATIONS.md)
- [GitHub Marketplace Listing Draft](./docs/MARKETPLACE_LISTING.md)
- [Sample Project Local Demo](./examples/sample-app/README.md) | [Security Policy](./SECURITY.md) | [Support](./SUPPORT.md)
