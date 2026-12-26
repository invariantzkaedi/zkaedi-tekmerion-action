# Privacy and Data Handling

## Zero Network Telemetry & Local Execution

- `zkaedi-tekmerion-action` (`0.1.0-rc.3`) runs **100% locally** inside the caller's GitHub Actions runner or local workstation.
- It makes **zero outbound HTTP, telemetry, analytics, or external API calls** (`environment.offline: true`).
- No source code, artifacts, manifests, signatures, or public keys are transmitted to ZKAEDI Systems or any third-party endpoint.

## Output & Secret Hygiene

- Emitted receipts (`tekmerion-receipt.json`) record normalized relative artifact paths, SHA-256 digests, OS/runtime metadata, qualification claims, and public-key identifiers (`key_id`, `public_key_sha256`).
- Never pass private keys into `trusted-key`, `manifest`, or `policy` inputs. `trusted-key` accepts public keys (`64`-hex or `SPKI PEM`) or public `trust-store` JSON only.
- The GitHub Action `verify` and `manifest-unsigned` modes do not accept private signing keys.
