/**
 * Staged v0.2 Integrations Suite (feat/v02-integrations):
 *   1. Offline Sigstore Bundle (.sigstore.json) + Fulcio X.509 OIDC claims + RFC 6962 Merkle proofs
 *   2. Fail-closed Custom Deployment Protection Rule gate & two-way key purpose separation
 *   3. Action (`mode=verify-sigstore`) & CLI (`verify-sigstore`, `sign-approval`, `evaluate-gate`) round-trips
 */

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  buildDssePae,
  canonicalizeJcs,
  createUnsignedManifest,
  evaluateDeploymentGate,
  extractX509FulcioClaims,
  generateEd25519Keypair,
  sha256Bytes,
  signHumanApproval,
  signManifestDetached,
  verifyEvidenceBundle,
  verifyRfc6962Inclusion,
  verifySigstoreBundle,
} from "../src/index.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// ---------- Minimal Standards-Compliant DER X.509 v3 Builder (Test Fixture Only) ----------

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

function derInt(numOrBuf) {
  let b = Buffer.isBuffer(numOrBuf) ? numOrBuf : Buffer.from([numOrBuf]);
  while (b.length > 1 && b[0] === 0 && (b[1] & 0x80) === 0) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return derTlv(0x02, b);
}

function derOid(oidStr) {
  const arcs = oidStr.split(".").map(Number);
  const out = [arcs[0] * 40 + arcs[1]];
  for (let i = 2; i < arcs.length; i += 1) {
    let v = arcs[i];
    const tmp = [v & 0x7f];
    v >>= 7;
    while (v > 0) {
      tmp.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...tmp);
  }
  return derTlv(0x06, Buffer.from(out));
}

function derUtcTime(iso) {
  const d = new Date(iso);
  const p2 = (x) => String(x).padStart(2, "0");
  const yy = String(d.getUTCFullYear()).slice(-2);
  const s = `${yy}${p2(d.getUTCMonth() + 1)}${p2(d.getUTCDate())}${p2(d.getUTCHours())}${p2(d.getUTCMinutes())}${p2(d.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(s, "ascii"));
}

function derCommonName(cn) {
  // AttributeTypeAndValue (CN = 2.5.4.3)
  return derTlv(0x30, derTlv(0x31, derTlv(0x30, derOid("2.5.4.3"), derTlv(0x0c, Buffer.from(cn, "utf8")))));
}

function buildX509CertPem({
  serialNum,
  subjectCn,
  issuerCn,
  notBeforeIso,
  notAfterIso,
  subjectSpkiDer,
  issuerPrivKey,
  isCa = false,
  sanUri = "",
  fulcioOids = {},
}) {
  // Ed25519 signature AlgorithmIdentifier (1.3.101.112)
  const algId = derTlv(0x30, derOid("1.3.101.112"));
  const exts = [];

  // BasicConstraints (2.5.29.19)
  exts.push(
    derTlv(
      0x30,
      derOid("2.5.29.19"),
      Buffer.from([0x01, 0x01, 0xff]),
      derTlv(0x04, isCa ? derTlv(0x30, Buffer.from([0x01, 0x01, 0xff])) : derTlv(0x30)),
    ),
  );
  if (isCa) {
    // KeyUsage (2.5.29.15): keyCertSign (bit 5) + cRLSign (bit 6)
    exts.push(derTlv(0x30, derOid("2.5.29.15"), Buffer.from([0x01, 0x01, 0xff]), derTlv(0x04, derTlv(0x03, Buffer.from([0x01, 0x06])))));
  } else {
    // KeyUsage: digitalSignature (bit 0 = 0x80)
    exts.push(derTlv(0x30, derOid("2.5.29.15"), Buffer.from([0x01, 0x01, 0xff]), derTlv(0x04, derTlv(0x03, Buffer.from([0x07, 0x80])))));
  }
  if (sanUri) {
    exts.push(derTlv(0x30, derOid("2.5.29.17"), derTlv(0x04, derTlv(0x30, derTlv(0x86, Buffer.from(sanUri, "utf8"))))));
  }
  for (const [oid, val] of Object.entries(fulcioOids)) {
    exts.push(derTlv(0x30, derOid(oid), derTlv(0x04, derTlv(0x0c, Buffer.from(val, "utf8")))));
  }

  const tbs = derTlv(
    0x30,
    derTlv(0xa0, derInt(2)), // v3
    derInt(serialNum),
    algId,
    derCommonName(issuerCn),
    derTlv(0x30, derUtcTime(notBeforeIso), derUtcTime(notAfterIso)),
    derCommonName(subjectCn),
    subjectSpkiDer,
    derTlv(0xa3, derTlv(0x30, ...exts)),
  );
  const sig = crypto.sign(null, tbs, issuerPrivKey);
  const fullDer = derTlv(0x30, tbs, algId, derTlv(0x03, Buffer.concat([Buffer.from([0x00]), sig])));
  const b64 = fullDer.toString("base64").match(/.{1,64}/g).join("\n");
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

// Reference RFC 6962 tree builder for testing odd/even tree sizes cleanly
function buildTestMerkleTree(leaves) {
  const hashLeaf = (b) => crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), b])).digest();
  const hashNode = (l, r) => crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), l, r])).digest();

  function treeRoot(start, end) {
    const count = end - start;
    if (count === 1) return hashLeaf(leaves[start]);
    let k = 1;
    while (k * 2 < count) k *= 2;
    return hashNode(treeRoot(start, start + k), treeRoot(start + k, end));
  }

  function auditProof(m, start, end) {
    const count = end - start;
    if (count <= 1) return [];
    let k = 1;
    while (k * 2 < count) k *= 2;
    if (m - start < k) {
      return [...auditProof(m, start, start + k), treeRoot(start + k, end)];
    }
    return [...auditProof(m, start + k, end), treeRoot(start, start + k)];
  }

  return {
    root: treeRoot(0, leaves.length),
    proofFor: (idx) => auditProof(idx, 0, leaves.length),
  };
}

test("RFC 6962 Merkle inclusion verification passes across even/odd tree sizes and rejects tampering", () => {
  for (const treeSize of [1, 2, 3, 5, 6, 7, 8]) {
    const leaves = Array.from({ length: treeSize }, (_, i) => Buffer.from(`tlog-entry-${i}`, "utf8"));
    const tree = buildTestMerkleTree(leaves);
    for (let idx = 0; idx < treeSize; idx += 1) {
      const hashes = tree.proofFor(idx).map((h) => h.toString("base64"));
      const ok = verifyRfc6962Inclusion({
        leafBytes: leaves[idx],
        logIndex: idx,
        treeSize,
        hashes,
        expectedRootHash: tree.root.toString("base64"),
      });
      assert.equal(ok.ok, true, `Failed treeSize=${treeSize}, idx=${idx}: ${ok.reason}`);
    }
    // Mutation negative control on last index
    const lastProof = tree.proofFor(treeSize - 1).map((h) => h.toString("base64"));
    const badLeaf = verifyRfc6962Inclusion({
      leafBytes: Buffer.from("tlog-entry-tampered", "utf8"),
      logIndex: treeSize - 1,
      treeSize,
      hashes: lastProof,
      expectedRootHash: tree.root.toString("base64"),
    });
    assert.equal(badLeaf.ok, false);
  }
});

test("Offline Sigstore bundle bridge verifies DSSE, Fulcio X.509 claims, and Merkle inclusion while holding release", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-sigstore-"));
  try {
    const artFile = path.join(tmp, "release-widget.tgz");
    const artBytes = Buffer.from("VERIFIED_SIGSTORE_ARTIFACT_PAYLOAD\n", "utf8");
    fs.writeFileSync(artFile, artBytes);
    const artSha = sha256Bytes(artBytes);

    // Generate Root CA + ephemeral leaf signing key
    const caKeys = crypto.generateKeyPairSync("ed25519");
    const leafKeys = crypto.generateKeyPairSync("ed25519");
    const caSpki = caKeys.publicKey.export({ format: "der", type: "spki" });
    const leafSpki = leafKeys.publicKey.export({ format: "der", type: "spki" });

    const rootCaPem = buildX509CertPem({
      serialNum: 1,
      subjectCn: "Fulcio Test Root CA",
      issuerCn: "Fulcio Test Root CA",
      notBeforeIso: "2026-01-01T00:00:00Z",
      notAfterIso: "2027-01-01T00:00:00Z",
      subjectSpkiDer: caSpki,
      issuerPrivKey: caKeys.privateKey,
      isCa: true,
    });

    const sanUri = "https://github.com/invariantzkaedi/zkaedi-tekmerion-action/.github/workflows/oidc-attestation.yml@refs/tags/v0.1.0";
    const leafPem = buildX509CertPem({
      serialNum: 2,
      subjectCn: "sigstore-ephemeral",
      issuerCn: "Fulcio Test Root CA",
      notBeforeIso: "2026-12-26T22:55:00Z",
      notAfterIso: "2026-12-26T23:05:00Z",
      subjectSpkiDer: leafSpki,
      issuerPrivKey: caKeys.privateKey,
      isCa: false,
      sanUri,
      fulcioOids: {
        "1.3.6.1.4.1.57264.1.8": "https://token.actions.githubusercontent.com",
        "1.3.6.1.4.1.57264.1.11": "github-hosted",
        "1.3.6.1.4.1.57264.1.12": "https://github.com/invariantzkaedi/zkaedi-tekmerion-action",
        "1.3.6.1.4.1.57264.1.13": "7af594d580c990805fa4fab28c0a0f93107d0d2c",
        "1.3.6.1.4.1.57264.1.22": "public",
      },
    });

    const leafCert = new crypto.X509Certificate(leafPem);
    const parsedClaims = extractX509FulcioClaims(leafCert);
    assert.deepEqual(parsedClaims.san_uris, [sanUri]);
    assert.equal(parsedClaims.runner_environment, "github-hosted");
    assert.equal(parsedClaims.source_repository_visibility_at_signing, "public");

    const statement = {
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: "release-widget.tgz", digest: { sha256: artSha } }],
      predicateType: "https://slsa.dev/provenance/v1",
      predicate: { buildType: "https://actions.github.io/buildtypes/workflow/v1" },
    };
    const payloadBuf = Buffer.from(JSON.stringify(statement), "utf8");
    const payloadB64 = payloadBuf.toString("base64");
    const pae = buildDssePae("application/vnd.in-toto+json", payloadBuf);
    const dsseSigB64 = crypto.sign(null, pae, leafKeys.privateKey).toString("base64");

    const tlogEntryBody = Buffer.from(
      JSON.stringify({
        apiVersion: "0.0.1",
        kind: "dsse",
        spec: {
          payloadHash: { algorithm: "sha256", value: sha256Bytes(payloadBuf) },
          signatures: [{ signature: dsseSigB64 }],
        },
      }),
      "utf8",
    );
    const leaves = [
      Buffer.from("prior-entry-0", "utf8"),
      Buffer.from("prior-entry-1", "utf8"),
      tlogEntryBody,
      Buffer.from("later-entry-3", "utf8"),
      Buffer.from("later-entry-4", "utf8"),
    ];
    const tree = buildTestMerkleTree(leaves);
    const proofB64 = tree.proofFor(2).map((h) => h.toString("base64"));
    const rootB64 = tree.root.toString("base64");

    const integratedSec = Math.floor(Date.parse("2026-12-26T23:00:00Z") / 1000);
    const bundle = {
      mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
      verificationMaterial: {
        certificate: { rawBytes: leafCert.raw.toString("base64") },
        tlogEntries: [
          {
            logIndex: "2",
            integratedTime: String(integratedSec),
            canonicalizedBody: tlogEntryBody.toString("base64"),
            inclusionProof: {
              logIndex: "2",
              treeSize: "5",
              rootHash: rootB64,
              hashes: proofB64,
              checkpoint: {
                envelope: `rekor.sigstore.dev - 2605736670972794746\n5\n${rootB64}\n\n— rekor.sigstore.dev stubsig\n`,
              },
            },
          },
        ],
      },
      dsseEnvelope: {
        payloadType: "application/vnd.in-toto+json",
        payload: payloadB64,
        signatures: [{ sig: dsseSigB64 }],
      },
    };

    const res = verifySigstoreBundle({
      artifactPath: artFile,
      bundleDocOrText: JSON.stringify(bundle),
      trustedCaPem: rootCaPem,
      expectedRepo: "invariantzkaedi/zkaedi-tekmerion-action",
      expectedWorkflow: ".github/workflows/oidc-attestation.yml",
      expectedDigest: "7af594d580c990805fa4fab28c0a0f93107d0d2c",
      requireGithubHosted: true,
      requirePublicVisibility: true,
    });
    assert.equal(res.ok, true, `Expected sigstore verification pass: ${JSON.stringify(res.receipt.errors)}`);
    assert.equal(res.receipt.schema_version, "zkaedi.zep.receipt/0.1.0");
    assert.equal(res.receipt.dispositions.integrity, "PASS");
    assert.equal(res.receipt.dispositions.authenticity, "PASS");
    assert.equal(res.receipt.dispositions.qualification, "PASS");
    assert.equal(res.receipt.dispositions.authorization, "HOLD");
    assert.equal(res.receipt.authorization.release_permitted, false);

    // Negative 1: Omitting trusted CA PEM stays UNVERIFIED & fail-closed
    const noCa = verifySigstoreBundle({ artifactPath: artFile, bundleDocOrText: JSON.stringify(bundle) });
    assert.equal(noCa.ok, false);
    assert.equal(noCa.receipt.dispositions.authenticity, "UNVERIFIED");
    assert.ok(noCa.receipt.errors.includes("TRUST_CA_NOT_CONFIGURED"));

    // Negative 2: Wrong expected repo rejected
    const badRepo = verifySigstoreBundle({
      artifactPath: artFile,
      bundleDocOrText: JSON.stringify(bundle),
      trustedCaPem: rootCaPem,
      expectedRepo: "other-org/wrong-repo",
    });
    assert.equal(badRepo.ok, false);
    assert.ok(badRepo.receipt.errors.some((e) => e.startsWith("OIDC_REPO_MISMATCH")));

    // Negative 3: Action mode=verify-sigstore round-trip via GITHUB_OUTPUT
    const bundlePath = path.join(tmp, "widget.sigstore.json");
    const caPath = path.join(tmp, "fulcio-ca.pem");
    const ghOut = path.join(tmp, "gh_out.txt");
    const ghSummary = path.join(tmp, "gh_sum.md");
    const receiptPath = path.join(tmp, "sigstore-receipt.json");
    fs.writeFileSync(bundlePath, JSON.stringify(bundle), "utf8");
    fs.writeFileSync(caPath, rootCaPem, "utf8");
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
          INPUT_MODE: "verify-sigstore",
          INPUT_ARTIFACT: artFile,
          INPUT_BUNDLE: bundlePath,
          "INPUT_TRUSTED-CA": caPath,
          "INPUT_EXPECTED-REPO": "invariantzkaedi/zkaedi-tekmerion-action",
          INPUT_OUTPUT: receiptPath,
        },
      },
    );
    assert.equal(proc.status, 0, proc.stderr);
    const outText = fs.readFileSync(ghOut, "utf8");
    assert.match(outText, /^integrity=PASS$/m);
    assert.match(outText, /^authenticity=PASS$/m);
    assert.match(outText, /^authorization=HOLD$/m);

    // Negative 4: 1-byte tamper in artifact fails closed on CLI
    fs.writeFileSync(artFile, Buffer.concat([artBytes, Buffer.from("X")]));
    const failCli = spawnSync(
      process.execPath,
      [
        path.join(REPO_ROOT, "src", "cli.mjs"),
        "verify-sigstore",
        "--artifact", artFile,
        "--bundle", bundlePath,
        "--trusted-ca", caPath,
      ],
      { encoding: "utf8" },
    );
    assert.equal(failCli.status, 1);
    const failReceipt = JSON.parse(failCli.stdout);
    assert.equal(failReceipt.dispositions.integrity, "FAIL");
    assert.equal(failReceipt.authorization.release_permitted, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Custom Deployment Protection Rule gate enforces signed human review and two-way key purpose separation", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-gate-"));
  try {
    const artFile = path.join(tmp, "app.bin");
    fs.writeFileSync(artFile, "PRODUCTION_CANDIDATE_v0_2\n", "utf8");

    const buildKp = generateEd25519Keypair();
    const authKp = generateEd25519Keypair();
    const manifest = createUnsignedManifest({
      artifactPath: artFile,
      subjectName: "prod-service",
      version: "0.2.0",
      scope: "release_verification",
      testsExecuted: ["unit"],
      passed: ["unit"],
      unknowns: [],
      status: "PASS",
    });
    const sig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: buildKp.privateKeyPem,
      publicKeyHexOrPem: buildKp.publicKeyHex,
      keyId: "ci-build-key",
    });

    const trustStore = {
      schema_version: "zkaedi.zep.trust_store/0.1.0",
      keys: [
        {
          key_id: "ci-build-key",
          algorithm: "Ed25519",
          purpose: "signing",
          public_key_hex: buildKp.publicKeyHex,
          public_key_sha256: buildKp.publicKeySha256,
          status: "active",
          valid_from_utc: "2026-01-01T00:00:00Z",
          valid_until_utc: "2030-01-01T00:00:00Z",
        },
        {
          key_id: "human-authorizer-1",
          algorithm: "Ed25519",
          purpose: "release_authorization",
          public_key_hex: authKp.publicKeyHex,
          public_key_sha256: authKp.publicKeySha256,
          status: "active",
          valid_from_utc: "2026-01-01T00:00:00Z",
          valid_until_utc: "2030-01-01T00:00:00Z",
        },
      ],
    };

    const trustStoreText = JSON.stringify(trustStore);
    const verified = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(sig),
      trustedKeyText: trustStoreText,
    });
    assert.equal(verified.ok, true);
    assert.equal(verified.receipt.authorization.release_permitted, false);

    // Duty separation check 1: release_authorization key MUST NOT sign build manifests
    const forgedBuildSig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: authKp.privateKeyPem,
      publicKeyHexOrPem: authKp.publicKeyHex,
      keyId: "human-authorizer-1",
    });
    const badManifestVerify = verifyEvidenceBundle({
      artifactPath: artFile,
      manifestText: JSON.stringify(manifest),
      signatureText: JSON.stringify(forgedBuildSig),
      trustedKeyText: trustStoreText,
    });
    assert.equal(badManifestVerify.ok, false);
    assert.ok(badManifestVerify.receipt.errors.some((e) => e.startsWith("KEY_PURPOSE_MISMATCH")));

    // Gate check 1: Receipt alone (no human approval) MUST reject
    const noApproval = evaluateDeploymentGate({
      receiptDocOrText: verified.receipt,
      environmentName: "production",
    });
    assert.equal(noApproval.approved, false);
    assert.equal(noApproval.decision.state, "rejected");

    // Duty separation check 2: signing key CANNOT approve production deployment
    const wrongKeyApproval = signHumanApproval({
      receiptDocOrText: verified.receipt,
      environmentName: "production",
      authorizer: "ci-bot",
      signedAtUtc: "2026-12-27T01:00:00Z",
      expiresAtUtc: "2026-12-28T01:00:00Z",
      privateKeyPem: buildKp.privateKeyPem,
      publicKeyHexOrPem: buildKp.publicKeyHex,
      keyId: "ci-build-key",
    });
    const rejectedWrongPurpose = evaluateDeploymentGate({
      receiptDocOrText: verified.receipt,
      approvalDocOrText: JSON.stringify(wrongKeyApproval.approval),
      approvalSignatureDocOrText: JSON.stringify(wrongKeyApproval.approvalSignature),
      approvalTrustKeyText: trustStoreText,
      environmentName: "production",
      nowUtc: "2026-12-27T02:00:00Z",
    });
    assert.equal(rejectedWrongPurpose.approved, false);
    assert.ok(rejectedWrongPurpose.decision.reasons.some((r) => r.startsWith("KEY_PURPOSE_SEPARATION_VIOLATION")));

    // Happy path: dedicated release_authorization key approves bound production receipt
    const validApproval = signHumanApproval({
      receiptDocOrText: verified.receipt,
      environmentName: "production",
      authorizer: "invariantzkaedi",
      rationale: "Reviewed SHA-256 and E2E test evidence",
      signedAtUtc: "2026-12-27T01:00:00Z",
      expiresAtUtc: "2026-12-28T01:00:00Z",
      privateKeyPem: authKp.privateKeyPem,
      publicKeyHexOrPem: authKp.publicKeyHex,
      keyId: "human-authorizer-1",
    });
    const approvedGate = evaluateDeploymentGate({
      receiptDocOrText: verified.receipt,
      approvalDocOrText: JSON.stringify(validApproval.approval),
      approvalSignatureDocOrText: JSON.stringify(validApproval.approvalSignature),
      approvalTrustKeyText: trustStoreText,
      environmentName: "production",
      expectedSubjectDigest: verified.receipt.artifact.collection_sha256,
      nowUtc: "2026-12-27T02:00:00Z",
    });
    assert.equal(approvedGate.approved, true, JSON.stringify(approvedGate.decision.reasons));
    assert.equal(approvedGate.decision.state, "approved");
    assert.equal(approvedGate.decision.authorizer, "invariantzkaedi");

    // Environment mismatch & expired window negative controls
    const wrongEnv = evaluateDeploymentGate({
      receiptDocOrText: verified.receipt,
      approvalDocOrText: JSON.stringify(validApproval.approval),
      approvalSignatureDocOrText: JSON.stringify(validApproval.approvalSignature),
      approvalTrustKeyText: trustStoreText,
      environmentName: "staging",
      nowUtc: "2026-12-27T02:00:00Z",
    });
    assert.equal(wrongEnv.approved, false);
    assert.ok(wrongEnv.decision.reasons.some((r) => r.startsWith("APPROVAL_ENVIRONMENT_MISMATCH")));

    const expiredGate = evaluateDeploymentGate({
      receiptDocOrText: verified.receipt,
      approvalDocOrText: JSON.stringify(validApproval.approval),
      approvalSignatureDocOrText: JSON.stringify(validApproval.approvalSignature),
      approvalTrustKeyText: trustStoreText,
      environmentName: "production",
      nowUtc: "2026-12-29T00:00:00Z",
    });
    assert.equal(expiredGate.approved, false);
    assert.ok(expiredGate.decision.reasons.some((r) => r.startsWith("APPROVAL_EXPIRED_OR_INVALID")));

    // CLI evaluate-gate round-trip (exit 0 approved, exit 1 rejected)
    const rPath = path.join(tmp, "receipt.json");
    const aPath = path.join(tmp, "approval.json");
    const sPath = path.join(tmp, "approval.sig.json");
    const tPath = path.join(tmp, "trust.json");
    fs.writeFileSync(rPath, JSON.stringify(verified.receipt), "utf8");
    fs.writeFileSync(tPath, trustStoreText, "utf8");
    fs.writeFileSync(aPath, JSON.stringify(validApproval.approval), "utf8");
    fs.writeFileSync(sPath, JSON.stringify(validApproval.approvalSignature), "utf8");

    // Note: signHumanApproval above had expiresAtUtc=2026-12-28; mint fresh live-valid approval for wall-clock CLI test
    const authPrivPemPath = path.join(tmp, "auth.priv.pem");
    const authPubHexPath = path.join(tmp, "auth.pub.hex");
    fs.writeFileSync(authPrivPemPath, authKp.privateKeyPem, "utf8");
    fs.writeFileSync(authPubHexPath, authKp.publicKeyHex, "utf8");
    const cliSign = spawnSync(
      process.execPath,
      [
        path.join(REPO_ROOT, "src", "cli.mjs"),
        "sign-approval",
        "--receipt", rPath,
        "--environment", "production",
        "--authorizer", "invariantzkaedi",
        "--private-key", authPrivPemPath,
        "--public-key", authPubHexPath,
        "--key-id", "human-authorizer-1",
        "--out-approval", aPath,
        "--out-sig", sPath,
      ],
      { encoding: "utf8" },
    );
    assert.equal(cliSign.status, 0, cliSign.stderr);

    const cliOk = spawnSync(
      process.execPath,
      [
        path.join(REPO_ROOT, "src", "cli.mjs"),
        "evaluate-gate",
        "--receipt", rPath,
        "--approval", aPath,
        "--approval-sig", sPath,
        "--authorizer-key", tPath,
        "--environment", "production",
      ],
      { encoding: "utf8" },
    );
    assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
    assert.equal(JSON.parse(cliOk.stdout).state, "approved");

    const cliReject = spawnSync(
      process.execPath,
      [
        path.join(REPO_ROOT, "src", "cli.mjs"),
        "evaluate-gate",
        "--receipt", rPath,
        "--environment", "production",
      ],
      { encoding: "utf8" },
    );
    assert.equal(cliReject.status, 1);
    assert.equal(JSON.parse(cliReject.stdout).state, "rejected");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Sigstore trusted_root.json parses Rekor SET + checkpoint signatures and blocks Enterprise CAs by default", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-troot-"));
  try {
    const artFile = path.join(tmp, "bundle.bin");
    const artBytes = Buffer.from("TRUSTED_ROOT_JSONL_TEST\n", "utf8");
    fs.writeFileSync(artFile, artBytes);
    const artSha = sha256Bytes(artBytes);

    const caKeys = crypto.generateKeyPairSync("ed25519");
    const leafKeys = crypto.generateKeyPairSync("ed25519");
    const rekorKeys = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });

    const rootCaPem = buildX509CertPem({
      serialNum: 10,
      subjectCn: "Fulcio Public Root",
      issuerCn: "Fulcio Public Root",
      notBeforeIso: "2026-01-01T00:00:00Z",
      notAfterIso: "2027-01-01T00:00:00Z",
      subjectSpkiDer: caKeys.publicKey.export({ format: "der", type: "spki" }),
      issuerPrivKey: caKeys.privateKey,
      isCa: true,
    });
    const caDerB64 = rootCaPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, "");

    const leafPem = buildX509CertPem({
      serialNum: 11,
      subjectCn: "ephemeral-leaf",
      issuerCn: "Fulcio Public Root",
      notBeforeIso: "2026-12-26T22:55:00Z",
      notAfterIso: "2026-12-26T23:05:00Z",
      subjectSpkiDer: leafKeys.publicKey.export({ format: "der", type: "spki" }),
      issuerPrivKey: caKeys.privateKey,
      isCa: false,
      sanUri: "https://github.com/invariantzkaedi/zkaedi-tekmerion-action/.github/workflows/ci.yml@refs/heads/main",
      fulcioOids: { "1.3.6.1.4.1.57264.1.12": "https://github.com/invariantzkaedi/zkaedi-tekmerion-action" },
    });
    const leafCert = new crypto.X509Certificate(leafPem);

    const statement = {
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: "bundle.bin", digest: { sha256: artSha } }],
      predicateType: "https://slsa.dev/provenance/v1",
      predicate: {},
    };
    const payloadBuf = Buffer.from(JSON.stringify(statement), "utf8");
    const dsseSigB64 = crypto.sign(null, buildDssePae("application/vnd.in-toto+json", payloadBuf), leafKeys.privateKey).toString("base64");

    const tlogEntryBody = Buffer.from(
      JSON.stringify({ apiVersion: "0.0.1", kind: "dsse", spec: { payloadHash: { algorithm: "sha256", value: sha256Bytes(payloadBuf) }, signatures: [{ signature: dsseSigB64 }] } }),
      "utf8",
    );
    const bodyB64 = tlogEntryBody.toString("base64");
    const tree = buildTestMerkleTree([tlogEntryBody]);
    const rootB64 = tree.root.toString("base64");

    const rekorSpki = rekorKeys.publicKey.export({ format: "der", type: "spki" });
    const logIdBuf = crypto.createHash("sha256").update(rekorSpki).digest();
    const logIdHex = logIdBuf.toString("hex");
    const integratedSec = Math.floor(Date.parse("2026-12-26T23:00:00Z") / 1000);

    const setPayload = Buffer.from(
      canonicalizeJcs({ body: bodyB64, integratedTime: integratedSec, logID: logIdHex, logIndex: 0 }),
      "utf8",
    );
    const setB64 = crypto.sign("sha256", setPayload, rekorKeys.privateKey).toString("base64");

    const noteBody = `rekor.sigstore.dev - 1\n1\n${rootB64}\n`;
    const noteSigRaw = crypto.sign("sha256", Buffer.from(noteBody, "utf8"), rekorKeys.privateKey);
    const noteSigLine = `\u2014 rekor.sigstore.dev ${Buffer.concat([logIdBuf.subarray(0, 4), noteSigRaw]).toString("base64")}`;

    const bundle = {
      mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
      verificationMaterial: {
        certificate: { rawBytes: leafCert.raw.toString("base64") },
        tlogEntries: [
          {
            logIndex: "0",
            logId: { keyId: logIdBuf.toString("base64") },
            integratedTime: String(integratedSec),
            canonicalizedBody: bodyB64,
            inclusionPromise: { signedEntryTimestamp: setB64 },
            inclusionProof: {
              logIndex: "0",
              treeSize: "1",
              rootHash: rootB64,
              hashes: [],
              checkpoint: { envelope: `${noteBody}\n${noteSigLine}\n` },
            },
          },
        ],
      },
      dsseEnvelope: {
        payloadType: "application/vnd.in-toto+json",
        payload: payloadBuf.toString("base64"),
        signatures: [{ sig: dsseSigB64 }],
      },
    };

    const trustedRootPublic = {
      certificateAuthorities: [{ uri: "https://fulcio.sigstore.dev", validFor: { start: "2025-01-01T00:00:00Z" }, certChain: { certificates: [{ rawBytes: caDerB64 }] } }],
      tlogs: [{ baseUrl: "https://rekor.sigstore.dev", hashAlgorithm: "SHA2_256", logId: { keyId: logIdBuf.toString("base64") }, publicKey: { rawBytes: rekorSpki.toString("base64") } }],
    };
    const trustedRootEnterprise = {
      certificateAuthorities: [{ uri: "https://fulcio.githubapp.com", validFor: { start: "2025-01-01T00:00:00Z" }, certChain: { certificates: [{ rawBytes: caDerB64 }] } }],
    };

    const okRes = verifySigstoreBundle({
      artifactPath: artFile,
      bundleDocOrText: JSON.stringify(bundle),
      trustedCaPem: JSON.stringify(trustedRootPublic),
    });
    assert.equal(okRes.ok, true, JSON.stringify(okRes.receipt.errors));

    const blockedEnt = verifySigstoreBundle({
      artifactPath: artFile,
      bundleDocOrText: JSON.stringify(bundle),
      trustedCaPem: JSON.stringify(trustedRootEnterprise),
    });
    assert.equal(blockedEnt.ok, false);
    assert.ok(blockedEnt.receipt.errors.includes("TRUSTED_CA_NONE_MATCHED_DOMAIN"));

    // Corrupt Rekor SET signature must fail closed
    const badSetBundle = JSON.parse(JSON.stringify(bundle));
    badSetBundle.verificationMaterial.tlogEntries[0].inclusionPromise.signedEntryTimestamp = "AAAA";
    const badSet = verifySigstoreBundle({
      artifactPath: artFile,
      bundleDocOrText: JSON.stringify(badSetBundle),
      trustedCaPem: JSON.stringify(trustedRootPublic),
    });
    assert.equal(badSet.ok, false);
    assert.ok(badSet.receipt.errors.includes("TLOG_SET_SIGNATURE_INVALID"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
