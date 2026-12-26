# Cross-Platform Serialization Portability (`E01`)

All generated machine-readable outputs in `zkaedi-tekmerion-action` MUST satisfy byte-level determinism across Windows, Linux, and macOS:

1. **Encoding:** UTF-8 without BOM (`utf-8`).
2. **Line Endings:** Unix LF (`\n`, `0x0A`) exclusively; zero CRLF (`\r\n`).
   - Python generators and CLI writers (`scripts/generate_sbom.py`, `verifier/tekmerion_verifier.py`, `rc2/scripts/build_rc2_pack.py`) explicitly open files with `newline="\n"` or write UTF-8 encoded normalized bytes (`write_bytes(...)`).
   - Node.js writers (`src/engine.mjs`, `src/action.mjs`) normalize line endings before `Buffer.from(..., "utf8")`.
   - Repository `.gitattributes` enforces `eol=lf` on all text, source, schema, policy, workflow, and documentation files.
3. **Canonical Cryptographic Inputs:** All ZEP `v0.1.0` signature and digest inputs use RFC 8785 JSON Canonicalization Scheme (`JCS`) — zero whitespace, sorted UTF-16 code-unit keys, ES6 binary64 numbers — verified identically across `src/jcs.mjs` and `verifier/jcs_py.py`.
