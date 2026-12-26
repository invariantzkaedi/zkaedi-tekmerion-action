# Cryptographic Operations & Exact Assurance Scope

This document defines **what each cryptographic primitive in ZKAEDI TEKMERION establishes** and **what it does not establish**.

| Primitive | Priority | Implementation (`src/` vs `verifier/`) | Exact Assurance Provided | Explicitly NOT Established |
|---|---|---|---|---|
| **SHA-256** (`FIPS 180-4`) | `P0` | OpenSSL (`node:crypto`) & Python `hashlib` | Collision-resistant byte identity for files, `collection_sha256`, and receipt payloads. | Does not identify who produced the bytes or whether software is bug-free. |
| **RFC 8785 JCS** | `P0` | Custom strict duplicate-key-rejecting parsers + UTF-16 sorting + ES6 binary64 formatting in both JS and Python | Unambiguous deterministic byte representation of JSON manifests prior to signing/hashing. | Does not validate semantic correctness of test claims. |
| **Ed25519** (`RFC 8032`) | `P0` | OpenSSL (`node:crypto`) in `src/` & pure-stdlib RFC 8032 (`S < L`, on-curve check) in `verifier/` | Authenticates that `ZEP-v0.1.0-SIG\n \|\| JCS(manifest)` was signed by the holder of the matching private key. | Does not prove code safety, functional correctness, reproducibility, or release approval. |
| **BLAKE3** | `P1` | Optional capability slot (no unverified custom implementation bundled) | Reserved for high-throughput hashing when paired with an independently qualified BLAKE3 provider. Currently fails closed (`UNSUPPORTED_BLAKE3_CLAIM_REQUIRES_VERIFIED_PROVIDER`) if claimed. | Not enabled in `0.1.0-rc.3` zero-dependency runtime. |
| **HKDF-SHA256** (`RFC 5869`) | `P2` | OpenSSL (`crypto.hkdfSync`) tested against RFC 5869 TC1 | Purpose-specific symmetric key derivation from high-entropy shared secrets (`src/crypto.mjs`). | Not exposed in the verification-only public GitHub Action interface. |
| **X25519** (`RFC 7748`) | `P2` | OpenSSL (`crypto.diffieHellman`) tested against RFC 7748 §6.1 | Diffie-Hellman key agreement isolated from Ed25519 signing keys (`purpose: "key_agreement"`). | Not exposed in the verification-only public GitHub Action interface. |
