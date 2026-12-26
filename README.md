# ZKAEDI TEKMERION — Evidence Verification (`v0.1.0-rc.3`)

**Verify artifact bytes, Ed25519 detached signatures, and scoped qualification claims under ZEP `v0.1.0` — while keeping release authorization explicitly decoupled (`HOLD`).**

> **Product Boundary:** `ZKAEDI TEKMERION` handles general software artifact and CI evidence verification (`SHA-256`, `Ed25519`, RFC 8785 JCS, `ZEP v0.1.0`). Ethereum transaction clear-signing (`ERC-7730` / `ERC-8176` / `EIP-712`) remains separate in `@zkaedi/clear-signer`.

## Core Capabilities

- **Offline-first, zero runtime dependencies:** Pure Node.js (`>=22`, GitHub Actions `node24`) OpenSSL `node:crypto` runtime (`src/`) paired with an independent pure-stdlib Python (`>=3.11`) cross-verifier (`verifier/`).
- **Artifact integrity (`ZEP-01`):** Streaming `SHA-256`, byte-size verification, sorted POSIX path collections, path-traversal and symlink-escape rejection.
- **Canonical serialization (`ZEP-02`):** Strict RFC 8785 JSON Canonicalization Scheme (JCS) parser & serializer rejecting duplicate keys, lone surrogates, and non-finite numbers.
- **Detached Ed25519 authenticity (`ZEP-03` & `ZEP-10`):** Domain-separated (`ZEP-v0.1.0-SIG\n`) signatures, `S < L` malleability rejection, trust-store rotation, validity windows, and key revocation.
- **Actionable CI feedback:** Writes `$GITHUB_OUTPUT` dispositions, a Markdown verification table into `$GITHUB_STEP_SUMMARY`, and plain-English remediation advice on failure.
- **Independent verification (`ZEP-06`):** Separate Python implementation (`verifier/tekmerion_verifier.py`) with pure-stdlib RFC 8032 Ed25519 verification that recomputes primary bytes read-only without trusting producer verdicts.
- **Explicit trust boundaries (`ZEP-08`):** Emits separate `integrity`, `authenticity`, `qualification`, `independent_review`, and `authorization` (`HOLD`, `release_permitted: false`) dispositions.

## Quick Start (GitHub Actions)

See also the ready-to-copy workflows in [examples/verify-release.yml](./examples/verify-release.yml) and [examples/manifest-unsigned.yml](./examples/manifest-unsigned.yml).

```yaml
name: Verify Release Evidence

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Verify evidence bundle
        id: tekmerion
        uses: invariantzkaedi/zkaedi-tekmerion-action@v0.1.0-rc.3 # pin to 40-char commit SHA once published
        with:
          mode: verify
          artifact: fixtures/valid/artifact
          manifest: fixtures/valid/manifest.json
          signature: fixtures/valid/manifest.sig.json
          trusted-key: fixtures/valid/trust-store.json
          policy: policies/default-verify.policy.json
          output: tekmerion-receipt.json
```

## Live Sample Demo, CLI & Independent Verifier

```bash
# Run the self-contained sample project demo (shows PASS + 1-byte tamper FAIL diagnostics)
node examples/sample-app/run-demo.mjs

# Run built-in published cryptographic KAT vectors (FIPS 180-4, RFC 8032, RFC 5869, RFC 7748, RFC 8785)
node src/cli.mjs kat

# Verify an evidence bundle via CLI
node src/cli.mjs verify \
  --artifact fixtures/valid/artifact \
  --manifest fixtures/valid/manifest.json \
  --signature fixtures/valid/manifest.sig.json \
  --trusted-key fixtures/valid/trust-store.json \
  --output tekmerion-receipt.json

# Independently verify read-only using the separate Python stdlib verifier
python -O -B verifier/tekmerion_verifier.py \
  --artifact fixtures/valid/artifact \
  --manifest fixtures/valid/manifest.json \
  --signature fixtures/valid/manifest.sig.json \
  --trusted-key fixtures/valid/trust-store.json \
  --producer-receipt tekmerion-receipt.json
```

## Documentation

- [Architecture & Trust Boundaries](./docs/ARCHITECTURE.md)
- [Cryptographic Assurance Scope](./docs/CRYPTO_ASSURANCE.md)
- [Privacy & Data Handling](./docs/PRIVACY_AND_DATA_HANDLING.md)
- [Independent Verification Guide](./docs/INDEPENDENT_VERIFICATION.md)
- [Known Limitations](./docs/LIMITATIONS.md)
- [GitHub Marketplace Listing Draft](./docs/MARKETPLACE_LISTING.md)
- [Sample Software Project Demo](./examples/sample-app/README.md)
- [Security Policy](./SECURITY.md) | [Support](./SUPPORT.md)
