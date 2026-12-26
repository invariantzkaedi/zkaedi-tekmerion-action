# ZKAEDI TEKMERION Architecture

## Separation of Duties

| Component | Language / Runtime | Role | Authority Limit |
|---|---|---|---|
| `src/` (`action.mjs`, `cli.mjs`, `engine.mjs`) | Node.js `>=22` ESM / GitHub Action `node24` (zero dependencies) | Artifact digesting, RFC 8785 JCS, Ed25519 signature verification, ZEP receipt & summary emission | Cannot set `authorization: "AUTHORIZED"` or `independent_review.verified: true` |
| `verifier/` (`tekmerion_verifier.py`) | Python `>=3.11` stdlib (zero dependencies) | Read-only primary-byte verification, independent RFC 8032 Ed25519 check, producer receipt reconciliation | Emits independent review receipt; always preserves `authorization: "HOLD"` |
| Protected Signing Environment (Customer CI) | Offline or protected branch workflow | Holds private Ed25519 key to emit `manifest.sig.json` | Separated from untrusted `pull_request` Action execution |
| `ZKAEDI COURTROOM` / Human Release Authority | External governance policy | Reviews signed + independently verified evidence to decide release | Sole entity allowed to authorize releases |

## Five Separated Trust Dimensions

- `integrity`: Do disk bytes match manifest `size_bytes`, `sha256`, and `collection_sha256`?
- `authenticity`: Does a domain-separated RFC 8032 Ed25519 signature verify under a non-revoked, in-window trusted key?
- `qualification`: Were required checks run with zero failures, zero masked skips, and zero blocking unknowns?
- `independent_review`: Did a separate verifier recompute the raw artifacts and confirm zero discrepancies?
- `authorization`: Is release explicitly permitted? Always defaults to `HOLD` (`release_permitted: false`).
