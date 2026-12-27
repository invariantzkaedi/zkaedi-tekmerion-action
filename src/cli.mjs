#!/usr/bin/env node
/**
 * ZKAEDI TEKMERION CLI (M02 / M05).
 */

import fs from "node:fs";
import path from "node:path";
import { generateEd25519Keypair } from "./crypto.mjs";
import {
  createUnsignedManifest,
  signManifestDetached,
  verifyEvidenceBundle,
  writeReceiptFile,
} from "./engine.mjs";
import { evaluateDeploymentGate, signHumanApproval } from "./deployment-gate.mjs";
import { toInTotoStatement } from "./interop.mjs";
import { parseStrictJson } from "./jcs.mjs";
import { runPublishedKatSuite } from "./kats.mjs";
import { verifySigstoreBundle } from "./sigstore.mjs";

function parseArgs(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const k = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[k] = next;
        i += 1;
      } else {
        flags[k] = "true";
      }
    } else {
      pos.push(tok);
    }
  }
  return { cmd: pos[0] || "help", flags };
}

function readOptionalFileOrValue(spec) {
  if (!spec) return "";
  if (fs.existsSync(spec) && fs.statSync(spec).isFile()) {
    return fs.readFileSync(spec, "utf8");
  }
  return spec;
}

function main() {
  const { cmd, flags } = parseArgs(process.argv.slice(2));

  if (cmd === "kat") {
    const res = runPublishedKatSuite();
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.all_passed ? 0 : 1);
  }

  if (cmd === "keygen") {
    const keyId = flags["key-id"] || "tekmerion-key-1";
    const kp = generateEd25519Keypair();
    if (flags["out-dir"]) {
      const outDir = path.resolve(flags["out-dir"]);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, `${keyId}.pub.hex`), `${kp.publicKeyHex}\n`, "utf8");
      fs.writeFileSync(path.join(outDir, `${keyId}.priv.pem`), kp.privateKeyPem, "utf8");
      console.log(JSON.stringify({ key_id: keyId, public_key_hex: kp.publicKeyHex, public_key_sha256: kp.publicKeySha256, out_dir: outDir }, null, 2));
    } else {
      console.log(JSON.stringify({ key_id: keyId, ...kp }, null, 2));
    }
    process.exit(0);
  }

  if (cmd === "manifest") {
    const artifact = flags.artifact || "";
    const manifest = createUnsignedManifest({
      artifactPath: artifact,
      subjectName: flags.name || null,
      version: flags.version || "0.1.0",
      sourceCommit: flags.commit || "",
      scope: flags.scope || "artifact_integrity",
      testsExecuted: flags.tests ? flags.tests.split(",").filter(Boolean) : [],
      passed: flags.passed ? flags.passed.split(",").filter(Boolean) : [],
      failed: flags.failed ? flags.failed.split(",").filter(Boolean) : [],
      skipped: flags.skipped ? flags.skipped.split(",").filter(Boolean) : [],
      unknowns: flags.unknowns ? flags.unknowns.split(",").filter(Boolean) : [],
      ...(flags.status ? { status: flags.status } : {}),
    });
    const out = `${JSON.stringify(manifest, null, 2)}\n`;
    if (flags.output) {
      fs.mkdirSync(path.dirname(path.resolve(flags.output)), { recursive: true });
      fs.writeFileSync(path.resolve(flags.output), out, "utf8");
    } else {
      process.stdout.write(out);
    }
    process.exit(0);
  }

  if (cmd === "sign-detached") {
    const manifestText = fs.readFileSync(path.resolve(flags.manifest), "utf8");
    const manifestDoc = parseStrictJson(manifestText);
    const privPem = fs.readFileSync(path.resolve(flags["private-key"]), "utf8");
    const pubSpec = readOptionalFileOrValue(flags["public-key"]);
    const sigDoc = signManifestDetached({
      manifestDoc,
      privateKeyPem: privPem,
      publicKeyHexOrPem: pubSpec,
      keyId: flags["key-id"] || "tekmerion-key-1",
    });
    const out = `${JSON.stringify(sigDoc, null, 2)}\n`;
    if (flags.output) {
      fs.mkdirSync(path.dirname(path.resolve(flags.output)), { recursive: true });
      fs.writeFileSync(path.resolve(flags.output), out, "utf8");
    } else {
      process.stdout.write(out);
    }
    process.exit(0);
  }

  if (cmd === "verify") {
    const manifestText = flags.manifest ? readOptionalFileOrValue(flags.manifest) : "";
    const sigText = flags.signature ? readOptionalFileOrValue(flags.signature) : "";
    const trustedKeyText = flags["trusted-key"] ? readOptionalFileOrValue(flags["trusted-key"]) : "";
    const policyText = flags.policy ? readOptionalFileOrValue(flags.policy) : "";
    const res = verifyEvidenceBundle({
      artifactPath: flags.artifact || "",
      manifestText,
      signatureText: sigText,
      trustedKeyText,
      policyText,
    });
    if (flags.output) {
      writeReceiptFile(flags.output, res.receipt);
    }
    console.log(JSON.stringify(res.receipt, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "verify-sigstore") {
    const bundleText = flags.bundle ? readOptionalFileOrValue(flags.bundle) : "";
    const caSpec = flags["trusted-ca"] || flags["trusted-root"] || "";
    const trustedCaPem = caSpec ? readOptionalFileOrValue(caSpec) : "";
    const res = verifySigstoreBundle({
      artifactPath: flags.artifact || "",
      bundleDocOrText: bundleText,
      trustedCaPem,
      allowEnterpriseCa: flags["allow-enterprise-ca"] === "true",
      expectedRepo: flags["expected-repo"] || "",
      expectedWorkflow: flags["expected-workflow"] || "",
      expectedDigest: flags["expected-digest"] || "",
      requireGithubHosted: flags["require-github-hosted"] === "true",
      requirePublicVisibility: flags["require-public-visibility"] === "true",
    });
    if (flags.output) {
      writeReceiptFile(flags.output, res.receipt);
    }
    console.log(JSON.stringify(res.receipt, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (cmd === "sign-approval") {
    const receiptText = fs.readFileSync(path.resolve(flags.receipt), "utf8");
    const privPem = fs.readFileSync(path.resolve(flags["private-key"]), "utf8");
    const pubSpec = readOptionalFileOrValue(flags["public-key"]);
    const signed = signHumanApproval({
      receiptDocOrText: receiptText,
      environmentName: flags.environment || "production",
      authorizer: flags.authorizer || "",
      rationale: flags.rationale || "Independent human review completed",
      expiresAtUtc: flags["expires-at-utc"] || null,
      privateKeyPem: privPem,
      publicKeyHexOrPem: pubSpec,
      keyId: flags["key-id"] || "release-authorizer-v1",
    });
    if (flags["out-approval"]) {
      const p = path.resolve(flags["out-approval"]);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, `${JSON.stringify(signed.approval, null, 2)}\n`, "utf8");
    }
    if (flags["out-sig"]) {
      const p = path.resolve(flags["out-sig"]);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, `${JSON.stringify(signed.approvalSignature, null, 2)}\n`, "utf8");
    }
    console.log(JSON.stringify(signed, null, 2));
    process.exit(0);
  }

  if (cmd === "evaluate-gate") {
    const receiptText = flags.receipt ? readOptionalFileOrValue(flags.receipt) : "";
    const approvalText = flags.approval ? readOptionalFileOrValue(flags.approval) : "";
    const approvalSigText = flags["approval-sig"] ? readOptionalFileOrValue(flags["approval-sig"]) : "";
    const authorizerKeyText = flags["authorizer-key"] ? readOptionalFileOrValue(flags["authorizer-key"]) : "";
    const res = evaluateDeploymentGate({
      receiptDocOrText: receiptText,
      approvalDocOrText: approvalText,
      approvalSignatureDocOrText: approvalSigText,
      approvalTrustKeyText: authorizerKeyText,
      environmentName: flags.environment || "production",
      expectedSubjectDigest: flags["expected-digest"] || "",
      requireDedicatedAuthorizerPurpose: flags["allow-signing-key-purpose"] !== "true",
    });
    if (flags.output) {
      const p = path.resolve(flags.output);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, `${JSON.stringify(res.decision, null, 2)}\n`, "utf8");
    }
    console.log(JSON.stringify(res.decision, null, 2));
    process.exit(res.approved ? 0 : 1);
  }

  if (cmd === "export-intoto") {
    const receipt = parseStrictJson(fs.readFileSync(path.resolve(flags.receipt), "utf8"));
    const stmt = toInTotoStatement(receipt);
    console.log(JSON.stringify(stmt, null, 2));
    process.exit(0);
  }

  console.error("Usage: zkaedi-tekmerion <verify|verify-sigstore|evaluate-gate|sign-approval|manifest|sign-detached|keygen|export-intoto|kat> [flags]");
  process.exit(cmd === "help" || cmd === "--help" ? 0 : 2);
}

main();
