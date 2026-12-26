# Contributing to ZKAEDI TEKMERION

## Requirements

- Zero third-party runtime dependencies in `src/` (Node.js `>=22`, GitHub Action `node24`) and `verifier/` (Python `>=3.11` stdlib).
- Zero bare Python `assert` statements in `verifier/`, `tests/`, or `scripts/` (must pass under `python -O -B`).
- Never commit private keys, secrets, or unverified test skips.
- Every bug fix or parser edge case must add an isolated negative-control regression test.
- Enforce Unix LF (`\n`) line endings across all text files.

## Local Qualification Commands

```bash
node --test tests/*.test.mjs
node src/cli.mjs kat
node scripts/action_smoke_check.mjs
node examples/sample-app/run-demo.mjs
python -O -B -m unittest discover -s tests -p "test_*.py" -v
```
