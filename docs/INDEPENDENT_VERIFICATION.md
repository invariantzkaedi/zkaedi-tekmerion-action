# Independent Verification Guide (`M03`)

To verify evidence independently without trusting the Action's own reported `dispositions`:

1. Ensure artifacts, `manifest.json`, `manifest.sig.json`, and `trust-store.json` are mounted read-only (or hash them before and after).
2. Run the independent pure-stdlib Python verifier (requires Python `>=3.11`, zero pip installs, `-O -B` safe):

```bash
python3 -O -B verifier/tekmerion_verifier.py \
  --artifact fixtures/valid/artifact \
  --manifest fixtures/valid/manifest.json \
  --signature fixtures/valid/manifest.sig.json \
  --trusted-key fixtures/valid/trust-store.json \
  --policy policies/default-verify.policy.json \
  --producer-receipt tekmerion-receipt.json \
  --expected-pubkey-sha256 <64-char-hex-sha256-of-32-byte-pubkey> \
  --output independent-review-receipt.json
```

3. Verify the resulting `independent-review-receipt.json`:
   - `dispositions.integrity === "PASS"`
   - `dispositions.authenticity === "PASS"`
   - `dispositions.qualification === "PASS"`
   - `dispositions.independent_review === "PASS"`
   - `errors` is `[]`
   - `dispositions.authorization === "HOLD"` and `dispositions.release_permitted === false` (until separate human/governance approval).
