# Sample Software Project Demo

This sample project shows `ZKAEDI TEKMERION` verifying a real application bundle (`dist/calc.mjs` and `dist/release-notes.txt`) from start to finish:

1. **Create & sign a release evidence bundle** (`createUnsignedManifest` + `signManifestDetached` with an ephemeral in-memory keypair — zero private keys stored on disk).
2. **Verify via GitHub Action entrypoint (`src/action.mjs`)**: produces `GITHUB_OUTPUT`, human-readable `$GITHUB_STEP_SUMMARY` Markdown, and a `zkaedi.zep.receipt/0.1.0` receipt with `authorization=HOLD`.
3. **Independently verify via pure-stdlib Python (`verifier/tekmerion_verifier.py`)**: recomputes primary bytes read-only and reconciles the producer receipt.
4. **Tamper demonstration**: modifies one file (`dist/calc.mjs`) and re-runs `src/action.mjs` to show fail-closed exit status `1`, `integrity=FAIL`, and plain-English remediation advice.

## Run Locally

From the repository root:

```bash
node examples/sample-app/run-demo.mjs
```
