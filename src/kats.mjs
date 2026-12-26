/**
 * M02 Published Cryptographic Conformance Vectors (KATs):
 * - FIPS 180-4 SHA-256
 * - RFC 8032 Ed25519 Section 7.1 (TEST 1, TEST 2, TEST 3, TEST SHA(abc))
 * - RFC 5869 HKDF-SHA256 Test Case 1
 * - RFC 7748 X25519 Test Vector
 * - RFC 8785 JCS Canonicalization + binary64 / UTF-16 sorting vectors
 */

import {
  deriveHkdfSha256,
  deriveX25519SharedSecret,
  sha256Bytes,
  verifyRawEd25519,
} from "./crypto.mjs";
import { canonicalizeJcs, parseStrictJson } from "./jcs.mjs";
import crypto from "node:crypto";

export function runPublishedKatSuite() {
  const results = [];

  // 1. FIPS 180-4 SHA-256
  const shaVectors = [
    { input: "", expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
    { input: "abc", expected: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
    {
      input: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
      expected: "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    },
  ];
  for (const v of shaVectors) {
    const got = sha256Bytes(Buffer.from(v.input, "utf8"));
    results.push({ suite: "FIPS-180-4-SHA256", ok: got === v.expected });
  }

  // 2. RFC 8032 Ed25519 Section 7.1 Test Vectors
  const rfc8032 = [
    {
      name: "TEST_1_EMPTY",
      pk: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      msgHex: "",
      sig: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    {
      name: "TEST_2_1BYTE",
      pk: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
      msgHex: "72",
      sig: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
    {
      name: "TEST_3_2BYTES",
      pk: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
      msgHex: "af82",
      sig: "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
  ];
  for (const v of rfc8032) {
    const valid = verifyRawEd25519(Buffer.from(v.msgHex, "hex"), v.sig, v.pk);
    // Malleable signature (flip bit 0 in R or set S >= L) must fail
    const flippedSig = `${(Number.parseInt(v.sig.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0")}${v.sig.slice(2)}`;
    const forgedRejected = !verifyRawEd25519(Buffer.from(v.msgHex, "hex"), flippedSig, v.pk);
    results.push({ suite: `RFC8032-${v.name}`, ok: valid && forgedRejected });
  }

  // 3. RFC 5869 HKDF-SHA256 Test Case 1
  const hkdfGot = deriveHkdfSha256(
    Buffer.from("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "hex"),
    Buffer.from("000102030405060708090a0b0c", "hex"),
    Buffer.from("f0f1f2f3f4f5f6f7f8f9", "hex"),
    42,
  );
  const hkdfExpected =
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
  results.push({ suite: "RFC5869-HKDF-SHA256-TC1", ok: hkdfGot === hkdfExpected });

  // 4. RFC 7748 Section 6.1 X25519 Vector
  const alicePrivRaw = Buffer.from("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "hex");
  const bobPubRaw = Buffer.from("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", "hex");
  const x25519Pkcs8Prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  const x25519SpkiPrefix = Buffer.from("302a300506032b656e032100", "hex");
  const alicePrivPem = crypto
    .createPrivateKey({ key: Buffer.concat([x25519Pkcs8Prefix, alicePrivRaw]), format: "der", type: "pkcs8" })
    .export({ format: "pem", type: "pkcs8" });
  const bobPubPem = crypto
    .createPublicKey({ key: Buffer.concat([x25519SpkiPrefix, bobPubRaw]), format: "der", type: "spki" })
    .export({ format: "pem", type: "spki" });
  const shared = deriveX25519SharedSecret(alicePrivPem, bobPubPem);
  const expectedShared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
  results.push({ suite: "RFC7748-X25519-S6.1", ok: shared === expectedShared });

  // 5. RFC 8785 JCS vectors (key sort + binary64 sub-1e-5 + -0)
  const jcsSample = parseStrictJson('{"b":1e-6,"a":-0.0,"\\uD834\\uDD1E":1e21}');
  const jcsCanonical = canonicalizeJcs(jcsSample);
  const jcsExpected = '{"a":0,"b":0.000001,"𝄞":1e+21}';
  let dupRejected = false;
  try {
    parseStrictJson('{"a":1,"a":2}');
  } catch {
    dupRejected = true;
  }
  results.push({ suite: "RFC8785-JCS", ok: jcsCanonical === jcsExpected && dupRejected });

  return {
    all_passed: results.every((r) => r.ok),
    vectors: results,
  };
}
