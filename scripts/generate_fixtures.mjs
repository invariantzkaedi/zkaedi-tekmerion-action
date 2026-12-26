#!/usr/bin/env node
/**
 * Generates clean public-key-only conformance fixtures and preserved GENESIS XXI
 * regression vectors (zero private keys persisted in fixtures!).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createUnsignedManifest,
  generateEd25519Keypair,
  signManifestDetached,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function main() {
  const validDir = path.join(REPO_ROOT, "fixtures", "valid");
  const artDir = path.join(validDir, "artifact");
  fs.mkdirSync(artDir, { recursive: true });

  fs.writeFileSync(path.join(artDir, "hello.txt"), "ZKAEDI TEKMERION conformance artifact v0.1.0-rc.1\n", "utf8");
  fs.writeFileSync(path.join(artDir, "metadata.json"), '{"component":"tekmerion-conformance","version":"0.1.0-rc.1"}\n', "utf8");

  const manifest = createUnsignedManifest({
    artifactPath: artDir,
    subjectName: "tekmerion-conformance-bundle",
    version: "0.1.0-rc.1",
    scope: "artifact_integrity",
    testsExecuted: ["zep-01-digest", "zep-02-jcs", "zep-03-ed25519"],
    passed: ["zep-01-digest", "zep-02-jcs", "zep-03-ed25519"],
    failed: [],
    skipped: [],
    unknowns: [],
    status: "PASS",
    createdAtUtc: "2026-12-26T00:00:00Z",
    manifestId: "conformance-valid-001",
  });

  // Ephemeral keypair in memory ONLY — private key is discarded immediately after signing!
  const kp = generateEd25519Keypair();
  const sig = signManifestDetached({
    manifestDoc: manifest,
    privateKeyPem: kp.privateKeyPem,
    publicKeyHexOrPem: kp.publicKeyHex,
    keyId: "tekmerion-fixture-pub-01",
    signedAtUtc: "2026-12-26T00:00:00Z",
  });

  const trustStore = {
    schema_version: "zkaedi.zep.trust_store/0.1.0",
    keys: [
      {
        key_id: "tekmerion-fixture-pub-01",
        algorithm: "Ed25519",
        purpose: "signing",
        public_key_hex: kp.publicKeyHex,
        public_key_sha256: kp.publicKeySha256,
        status: "active",
        valid_from_utc: "2025-01-01T00:00:00Z",
        valid_until_utc: "2035-01-01T00:00:00Z",
      },
    ],
  };

  fs.writeFileSync(path.join(validDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(validDir, "manifest.sig.json"), `${JSON.stringify(sig, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(validDir, "trust-store.json"), `${JSON.stringify(trustStore, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(validDir, "trusted-key.pub.hex"), `${kp.publicKeyHex}\n`, "utf8");

  // Also stage read-only regression copy of RFC 8032 & G1.2 public-key verification vectors
  const regDir = path.join(REPO_ROOT, "fixtures", "regression");
  fs.mkdirSync(regDir, { recursive: true });
  const rfc8032Vectors = {
    schema_version: "zkaedi.tekmerion.regression_vectors/0.1.0",
    rfc8032: [
      {
        id: "RFC8032_TEST_1_EMPTY",
        public_key_hex: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        message_hex: "",
        signature_hex: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
      },
      {
        id: "RFC8032_TEST_2_1BYTE",
        public_key_hex: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        message_hex: "72",
        signature_hex: "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
      },
    ],
  };
  fs.writeFileSync(path.join(regDir, "rfc8032-vectors.json"), `${JSON.stringify(rfc8032Vectors, null, 2)}\n`, "utf8");
  console.log(`Generated public-only conformance fixtures in ${validDir} and ${regDir}`);
}

main();
