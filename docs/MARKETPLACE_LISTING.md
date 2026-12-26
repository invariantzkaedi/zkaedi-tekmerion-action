# GitHub Marketplace Listing Readiness (`@zkaedi/tekmerion-action`)

> **Publication Status:** `HOLD` — Requires explicit publisher authorization (`invariantzkaedi`), creation of the public repository (`invariantzkaedi/zkaedi-tekmerion-action`), public CI + Sigstore Rekor provenance verification, and signed `v0.1.0` tag approval.

## 1. Listing Metadata

- **Action Name:** `ZKAEDI TEKMERION — Evidence Verification`
- **Public Repository Target:** `invariantzkaedi/zkaedi-tekmerion-action`
- **Candidate Version:** `0.1.0-rc.3` (target release tag `v0.1.0` upon explicit release authorization)
- **Primary Category:** `Security`
- **Secondary Category:** `Continuous integration`
- **Pricing:** Free Open-Source GitHub Action (`MIT` License, zero external server dependencies)
- **Icon / Color (`action.yml`):** `shield` / `blue`

## 2. Short & Long Description

**Short tagline (under 125 chars):**
Offline-first SHA-256 + Ed25519 + RFC 8785 JCS artifact & evidence verification with decoupled release authorization.

**Overview:**
Don't trust unverified build logs or self-signed claims. **ZKAEDI TEKMERION** runs directly in GitHub Actions (`node24`, zero npm runtime dependencies) to verify software artifact bytes against detached RFC 8032 Ed25519 signatures and fail-closed qualification policies, emitting machine-readable `ZEP v0.1.0` receipts, `$GITHUB_OUTPUT` flags, and actionable `$GITHUB_STEP_SUMMARY` tables.

Crucially, TEKMERION enforces strict trust boundaries: verifying bytes and signatures never auto-authorizes release (`authorization: "HOLD"`, `release_permitted: false`). Independent cross-language verification is included out-of-the-box via pure-stdlib Python (`verifier/tekmerion_verifier.py`).

## 3. Immutable Version Tagging & Rollback Policy

- **Immutable Release Tags:** Production release tags (`v*`) must be protected by repository tag rulesets blocking unauthorized tag creation, force-updates, and deletions.
- **Public Trust Verification:** Public release archives (`zkaedi-tekmerion-source.zip`) and matched SBOMs (`sbom.spdx.json`, `sbom.cdx.json`) must be attested via `.github/workflows/oidc-attestation.yml` against Public Good Sigstore TUF + Rekor and independently verified by `.github/workflows/attestation-verify.yml`.
- **Marketplace Withdrawal / Delisting Plan:** Never force-push or rewrite published tags. To halt distribution immediately, uncheck *"Publish this Action to the GitHub Marketplace"* on the affected GitHub Release, publish a Security Advisory if vulnerable, or cut an additive patch release (`v0.1.1`) documenting affected commit SHAs.

## 4. Pre-Publication Checklist

- [x] `action.yml` uses supported `node24` runtime with `name`, `description`, `branding`, `inputs`, and `outputs`
- [x] Zero third-party npm dependencies (`package.json`); offline-first execution
- [x] `MIT` `LICENSE`, `README.md`, `SECURITY.md`, `SUPPORT.md`, `CHANGELOG.md`, `examples/`, and sample demo validated
- [x] Protected public Sigstore provenance and SBOM attestation workflows staged (`.github/workflows/oidc-attestation.yml`, `attestation-verify.yml`)
- [ ] **HOLD:** Create public repository `invariantzkaedi/zkaedi-tekmerion-action` and enable branch/tag immutability rulesets
- [ ] **HOLD:** Execute public `CI Qualification Matrix`, public `oidc-attestation.yml`, and `attestation-verify.yml` (Public Good TUF + Rekor)
- [ ] **HOLD:** Bump version `0.1.0-rc.3` -> `0.1.0`, tag immutable `v0.1.0`, accept GitHub Marketplace Developer Agreement, and submit listing
