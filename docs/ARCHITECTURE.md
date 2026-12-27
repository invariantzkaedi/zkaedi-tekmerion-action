# ZKAEDI TEKMERION Architecture

## Separation of Duties

| Component | Language / Runtime | Role | Authority Limit |
|---|---|---|---|
| `src/` (`action.mjs`, `cli.mjs`, `engine.mjs`) | Node.js `>=22` ESM / GitHub Action `node24` (zero dependencies) | Artifact digesting, RFC 8785 JCS, Ed25519 signature verification, ZEP receipt & summary emission | Always emits `authorization: "HOLD"` and `release_permitted: false`; cannot self-certify `independent_review` |
| `verifier/` (`tekmerion_verifier.py`) | Python `>=3.11` stdlib (zero dependencies) | Read-only primary-byte verification, independent RFC 8032 Ed25519 check, producer receipt reconciliation | Emits independent review receipt; always preserves `authorization: "HOLD"` |
| Protected Signing Environment (Customer CI) | Offline or protected workflow | Holds private Ed25519 key to emit `manifest.sig.json` | Separated from untrusted `pull_request` Action execution |
| Human Release / Governance Authority | External release & Marketplace owner | Approves GitHub Releases, deployment gates, and Marketplace submissions separately | Sole authority to grant release or publication approval |

## Five Separated Trust Dimensions (Runtime ZEP Receipt)

- `integrity`: Do disk bytes match manifest `size_bytes`, `sha256`, and `collection_sha256`?
- `authenticity`: Does a domain-separated (`ZEP-v0.1.0-SIG\n`) RFC 8032 Ed25519 signature verify under a non-revoked, in-window trusted key?
- `qualification`: Were declared checks executed with zero failures, zero masked skips, and zero blocking unknowns?
- `independent_review`: Did a separate read-only verifier recompute the raw artifacts and reconcile the producer receipt?
- `authorization`: Is release deployment automatically permitted? Always defaults to `HOLD` (`release_permitted: false`).

## Three Separated Authorization Scopes

1. **Runtime verification & authorization (`HOLD` / `release_permitted: false`):** Inside GitHub Actions workflows and CLI receipts, verification only establishes evidence state (`PASS` / `FAIL`) for integrity, authenticity, and declared qualification. It never unlocks deployment by itself.
2. **Human-authorized GitHub Release publication (`v0.1.0`):** Maintainer decision to tag commit `7af594d580c990805fa4fab28c0a0f93107d0d2c` (`v0.1.0`), run Public Good Sigstore OIDC attestations (`52051109909`), and publish release assets. Publishing `v0.1.0` does not override TEKMERION's runtime `HOLD` default for downstream consumers.
3. **Human-authorized GitHub Marketplace submission (`HOLD`):** Separate commercial/product publication decision gated on consumer documentation, hardened repository settings, and explicit publisher review in GitHub UI.
