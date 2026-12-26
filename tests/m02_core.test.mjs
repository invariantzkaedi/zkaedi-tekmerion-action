/**
 * M02 / M04 Qualification Test Suite for ZKAEDI TEKMERION (Node.js native test runner).
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  buildDssePae,
  canonicalizeJcs,
  collectArtifacts,
  createUnsignedManifest,
  generateEd25519Keypair,
  generateX25519Keypair,
  deriveHkdfSha256,
  deriveX25519SharedSecret,
  normalizeSafeRelPath,
  parseStrictJson,
  runPublishedKatSuite,
  sha256Bytes,
  signManifestDetached,
  toInTotoStatement,
  verifyEvidenceBundle,
  verifyRawEd25519,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("Published KAT suite (FIPS 180-4, RFC 8032, RFC 5869, RFC 7748, RFC 8785) passes", () => {
  const kat = runPublishedKatSuite();
  assert.equal(kat.all_passed, true);
});

test("JCS canonicalization enforces RFC 8785 rules and rejects invalid inputs", () => {
  assert.throws(() => parseStrictJson('{"k":1,"k":2}'), /Duplicate JSON object key/);
  assert.throws(() => parseStrictJson('{"__proto__":1}'), /Forbidden/);
  assert.throws(() => parseStrictJson('{"x":NaN}'));
  assert.throws(() => canonicalizeJcs({ a: Number.NaN }), /non-finite/);
  assert.throws(() => canonicalizeJcs({ a: "\uD800" }), /surrogate/);

  const sorted = canonicalizeJcs({ b: 1, "\uE000": 2, "\uD834\uDD1E": 3, a: -0 });
  // UTF-16 code units: "a"(0x61) < "b"(0x62) < "\uD834\uDD1E"(0xD834) < "\uE000"(0xE000)
  assert.equal(sorted, '{"a":0,"b":1,"𝄞":3,"\uE000":2}');
});

test("X25519 key agreement and HKDF key derivation stay isolated from Ed25519 signing", () => {
  const alice = generateX25519Keypair();
  const bob = generateX25519Keypair();
  const s1 = deriveX25519SharedSecret(alice.privateKeyPem, bob.publicKeyPem);
  const s2 = deriveX25519SharedSecret(bob.privateKeyPem, alice.publicKeyPem);
  assert.equal(s1, s2);
  const k1 = deriveHkdfSha256(Buffer.from(s1, "hex"), Buffer.from("salt"), Buffer.from("zep-ctx-1"), 32);
  const k2 = deriveHkdfSha256(Buffer.from(s1, "hex"), Buffer.from("salt"), Buffer.from("zep-ctx-2"), 32);
  assert.notEqual(k1, k2);
  assert.equal(k1.length, 64);

  const ed = generateEd25519Keypair();
  assert.throws(() => deriveX25519SharedSecret(ed.privateKeyPem, bob.publicKeyPem));
});

test("End-to-end signed bundle passes integrity, authenticity, qualification while holding authorization", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-e2e-"));
  try {
    const artDir = path.join(tmp, "artifacts");
    fs.mkdirSync(path.join(artDir, "nested"), { recursive: true });
    fs.writeFileSync(path.join(artDir, "build.bin"), "ZKAEDI-BUILD-BYTES\n", "utf8");
    fs.writeFileSync(path.join(artDir, "nested", "meta.json"), '{"v":1}\n', "utf8");

    const manifest = createUnsignedManifest({
      artifactPath: artDir,
      subjectName: "sample-build",
      version: "1.0.0",
      scope: "artifact_integrity",
      testsExecuted: ["unit-1", "kat-1"],
      passed: ["unit-1", "kat-1"],
      failed: [],
      skipped: [],
      unknowns: [],
      status: "PASS",
    });

    const kp = generateEd25519Keypair();
    const trustStore = {
      schema_version: "zkaedi.zep.trust_store/0.1.0",
      keys: [
        {
          key_id: "ci-signer-1",
          algorithm: "Ed25519",
          purpose: "signing",
          public_key_hex: kp.publicKeyHex,
          public_key_sha256: kp.publicKeySha256,
          status: "active",
          valid_from_utc: "2025-01-01T00:00:00Z",
          valid_until_utc: "2030-01-01T00:00:00Z",
        },
      ],
    };

    const sig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: kp.privateKeyPem,
      publicKeyHexOrPem: kp.publicKeyHex,
      keyId: "ci-signer-1",
    });

    const res = verifyEvidenceBundle({
      artifactPath: artDir,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(sig),
      trustedKeyText: JSON.stringify(trustStore),
    });

    assert.equal(res.ok, true);
    assert.equal(res.receipt.dispositions.integrity, "PASS");
    assert.equal(res.receipt.dispositions.authenticity, "PASS");
    assert.equal(res.receipt.dispositions.qualification, "PASS");
    assert.equal(res.receipt.dispositions.independent_review, "PENDING");
    assert.equal(res.receipt.dispositions.authorization, "HOLD");
    assert.equal(res.receipt.dispositions.release_permitted, false);

    // ZEP-11 Interoperability export preserves HOLD boundary
    const intoto = toInTotoStatement(res.receipt);
    assert.equal(intoto._type, "https://in-toto.io/Statement/v1");
    assert.equal(intoto.subject.length, 2);
    assert.equal(intoto.predicate.authorization.release_permitted, false);
    const pae = buildDssePae("application/vnd.zkaedi.zep.manifest+json", Buffer.from(canonicalizeJcs(manifest), "utf8"));
    assert.ok(pae.toString("utf8").startsWith("DSSEv1 "));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Negative controls: tampering, revocation, expired rotation, malleability, and unknowns fail closed", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-neg-"));
  try {
    const artFile = path.join(tmp, "payload.bin");
    fs.writeFileSync(artFile, "ORIGINAL_BYTES", "utf8");
    const manifest = createUnsignedManifest({
      artifactPath: artFile,
      scope: "artifact_integrity",
      testsExecuted: ["t1"],
      passed: ["t1"],
      unknowns: [],
      status: "PASS",
    });
    const kp = generateEd25519Keypair();
    const sig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: kp.privateKeyPem,
      publicKeyHexOrPem: kp.publicKeyHex,
      keyId: "k1",
    });

    const activeStore = {
      schema_version: "zkaedi.zep.trust_store/0.1.0",
      keys: [
        {
          key_id: "k1",
          algorithm: "Ed25519",
          purpose: "signing",
          public_key_hex: kp.publicKeyHex,
          public_key_sha256: kp.publicKeySha256,
          status: "active",
          valid_from_utc: "2025-01-01T00:00:00Z",
          valid_until_utc: null,
        },
      ],
    };

    // 1. Artifact 1-byte tamper
    fs.writeFileSync(artFile, "ORIGINAL_BYTEZ", "utf8");
    const rTamper = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(sig),
      trustedKeyText: JSON.stringify(activeStore),
    });
    assert.equal(rTamper.ok, false);
    assert.equal(rTamper.receipt.dispositions.integrity, "FAIL");
    fs.writeFileSync(artFile, "ORIGINAL_BYTES", "utf8");

    // 2. Revoked key rejected
    const revokedStore = structuredClone(activeStore);
    revokedStore.keys[0].status = "revoked";
    revokedStore.keys[0].revoked_at_utc = "2026-01-01T00:00:00Z";
    const rRevoked = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(sig),
      trustedKeyText: JSON.stringify(revokedStore),
    });
    assert.equal(rRevoked.ok, false);
    assert.equal(rRevoked.receipt.dispositions.authenticity, "REVOKED");

    // 3. Expired key rejected
    const expiredStore = structuredClone(activeStore);
    expiredStore.keys[0].valid_until_utc = "2025-06-01T00:00:00Z";
    const rExpired = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(sig),
      trustedKeyText: JSON.stringify(expiredStore),
      timestampUtc: "2026-12-26T00:00:00Z",
    });
    assert.equal(rExpired.ok, false);
    assert.equal(rExpired.receipt.dispositions.authenticity, "EXPIRED");

    // 4. Unknowns present blocks PASS
    const unknownManifest = structuredClone(manifest);
    unknownManifest.qualification.unknowns = ["MISSING_MACOS_BENCHMARK"];
    const sigUnk = signManifestDetached({
      manifestDoc: unknownManifest,
      privateKeyPem: kp.privateKeyPem,
      publicKeyHexOrPem: kp.publicKeyHex,
      keyId: "k1",
    });
    const rUnk = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(unknownManifest),
      signatureText: JSON.stringify(sigUnk),
      trustedKeyText: JSON.stringify(activeStore),
    });
    assert.equal(rUnk.ok, false);
    assert.equal(rUnk.receipt.dispositions.qualification, "INCONCLUSIVE");

    // 5. Path traversal rejection
    assert.throws(() => normalizeSafeRelPath("../etc/passwd"), /UNSAFE_PATH_SEGMENT/);
    assert.throws(() => normalizeSafeRelPath("/abs/path"), /UNSAFE_ABSOLUTE_PATH/);

    // 6. Signature malleability S >= L rejection
    const malleableSig = "00".repeat(32) + "ff".repeat(32);
    assert.equal(verifyRawEd25519(Buffer.from("msg"), malleableSig, kp.publicKeyHex), false);

    // 7. Empty collection rejected
    const emptyDir = path.join(tmp, "empty");
    fs.mkdirSync(emptyDir);
    assert.throws(() => collectArtifacts(emptyDir), /EMPTY_ARTIFACT_COLLECTION/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("GitHub Action entrypoint executes cleanly and populates GITHUB_OUTPUT", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-action-"));
  try {
    const artFile = path.join(tmp, "release.txt");
    fs.writeFileSync(artFile, "RELEASE_ARTIFACT_V0_1\n", "utf8");
    const manifest = createUnsignedManifest({
      artifactPath: artFile,
      scope: "artifact_integrity",
      testsExecuted: ["smoke-1"],
      passed: ["smoke-1"],
      unknowns: [],
      status: "PASS",
    });
    const manifestPath = path.join(tmp, "manifest.json");
    fs.writeFileSync(manifestPath, JSON.stringify(manifest), "utf8");

    const kp = generateEd25519Keypair();
    const sig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: kp.privateKeyPem,
      publicKeyHexOrPem: kp.publicKeyHex,
      keyId: "gh-ci-1",
    });
    const sigPath = path.join(tmp, "manifest.sig.json");
    fs.writeFileSync(sigPath, JSON.stringify(sig), "utf8");

    const ghOut = path.join(tmp, "github_output.txt");
    const ghSummary = path.join(tmp, "github_summary.md");
    const receiptOut = path.join(tmp, "out", "receipt.json");
    fs.writeFileSync(ghOut, "", "utf8");
    fs.writeFileSync(ghSummary, "", "utf8");

    const proc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, "src", "action.mjs")],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_OUTPUT: ghOut,
          GITHUB_STEP_SUMMARY: ghSummary,
          INPUT_MODE: "verify",
          INPUT_ARTIFACT: artFile,
          INPUT_MANIFEST: manifestPath,
          INPUT_SIGNATURE: sigPath,
          "INPUT_TRUSTED-KEY": kp.publicKeyHex,
          INPUT_OUTPUT: receiptOut,
        },
      },
    );
    assert.equal(proc.status, 0, proc.stderr);
    const outText = fs.readFileSync(ghOut, "utf8");
    assert.match(outText, /^integrity=PASS$/m);
    assert.match(outText, /^authenticity=PASS$/m);
    assert.match(outText, /^qualification=PASS$/m);
    assert.match(outText, /^authorization=HOLD$/m);
    const summaryPass = fs.readFileSync(ghSummary, "utf8");
    assert.match(summaryPass, /ZKAEDI TEKMERION — PASS/);
    assert.match(summaryPass, /Authorization: `HOLD`/);
    assert.ok(fs.existsSync(receiptOut));
    const parsed = JSON.parse(fs.readFileSync(receiptOut, "utf8"));
    assert.equal(parsed.authorization.release_permitted, false);
    assert.equal(sha256Bytes(Buffer.from(canonicalizeJcs(parsed), "utf8")).length, 64);

    // Negative control: tampered artifact triggers clear human-readable diagnostics
    fs.writeFileSync(artFile, "RELEASE_ARTIFACT_TAMPERED\n", "utf8");
    const failSummary = path.join(tmp, "fail_summary.md");
    fs.writeFileSync(failSummary, "", "utf8");
    const failProc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, "src", "action.mjs")],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_OUTPUT: ghOut,
          GITHUB_STEP_SUMMARY: failSummary,
          INPUT_MODE: "verify",
          INPUT_ARTIFACT: artFile,
          INPUT_MANIFEST: manifestPath,
          INPUT_SIGNATURE: sigPath,
          "INPUT_TRUSTED-KEY": kp.publicKeyHex,
          INPUT_OUTPUT: path.join(tmp, "out", "fail-receipt.json"),
        },
      },
    );
    assert.equal(failProc.status, 1);
    assert.match(failProc.stderr, /\[TEKMERION FAIL\]/);
    assert.match(failProc.stderr, /SHA256_MISMATCH/);
    const summaryFail = fs.readFileSync(failSummary, "utf8");
    assert.match(summaryFail, /ZKAEDI TEKMERION — FAIL/);
    assert.match(summaryFail, /Why Verification Failed/);
    assert.match(summaryFail, /SHA256_MISMATCH/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
