# Support

## Documentation & Self-Check

1. Review [Known Limitations](./docs/LIMITATIONS.md) and [Independent Verification Guide](./docs/INDEPENDENT_VERIFICATION.md).
2. Run built-in self-tests locally:
   - `node src/cli.mjs kat`
   - `node --test tests/m02_core.test.mjs`
   - `python3 -O -B -m unittest discover -s tests -p "test_*.py" -v`

## Support Channels

- **Bug reports & feature requests:** GitHub Issues on the published `zkaedi-tekmerion-action` repository (include receipt JSON with redacted local paths if needed, plus OS/Node/Python versions).
- **Security vulnerabilities:** Follow [SECURITY.md](./SECURITY.md) — never post private keys or exploit payloads publicly.
- **Commercial / SLA support:** Currently not offered for `0.1.0-rc.3` / `v0.1.0` (`Community / Open-Source` `MIT` Action only; no commercial SLA or hosted portal is active).
