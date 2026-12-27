# Security Policy

## Supported Versions

| Version | Status | Notes |
|---|---|---|
| `0.1.0` | Current public release | Node 24 Action runtime, pinned `node24` workflow SHAs, native `zkaedi.zep.receipt/0.1.0` integration, `$GITHUB_STEP_SUMMARY` diagnostics, Public Good Sigstore provenance & SBOM attestations |
| `0.1.0-rc.3` | Historical RC3 pre-release candidate | Qualified on public CI (`a8c4bdca`) prior to final `0.1.0` version alignment |
| `0.1.0-rc.2` | Preserved historical RC2 baseline | Retained untouched (`05afaa3` / `v0.1.0-rc.2`) |
| `0.1.0-rc.1` | Preserved historical RC1 baseline | Retained untouched (`38ba0a1` / `v0.1.0-rc.1`) |

## Threat Model & Security Boundaries

1. **Verification-only public Action:** The GitHub Action supports `verify` and `manifest-unsigned` modes. Private signing keys should never be passed to untrusted pull-request runs or stored inside manifests, trust stores, logs, or test fixtures.
2. **Fail-closed defaults:** Missing manifests, missing signatures (under default policy), revoked or expired keys, duplicate JSON keys, path-traversal segments, symlink escapes, and unverified `blake3` claims fail closed.
3. **Decoupled authorization:** A verified signature establishes byte integrity and key-holder authenticity only — never software correctness or release authorization (`authorization: "HOLD"`).

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, parser, path-traversal, or verification-bypass vulnerabilities.

- Report privately via GitHub Security Advisories (`Security -> Advisories -> New draft security advisory`) once the repository is published, or contact the publisher maintainer (`invariantzkaedi`) through private security channels.
- Include: affected version/commit, minimal reproduction inputs, expected fail-closed behavior, and observed output.
- Target acknowledgment timeline: within 72 hours of receipt.
