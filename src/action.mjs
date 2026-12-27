/**
 * GitHub Marketplace Action Entrypoint (`action.yml` -> `runs.main`).
 * Verification-only prioritized (`mode`: verify | manifest-unsigned).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createUnsignedManifest,
  verifyEvidenceBundle,
  writeReceiptFile,
} from "./engine.mjs";
import { sha256Bytes } from "./crypto.mjs";
import { canonicalizeJcs } from "./jcs.mjs";
import { verifySigstoreBundle } from "./sigstore.mjs";

function getInput(name, fallback = "") {
  const envHyphen = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const envUnder = `INPUT_${name.replace(/[ -]/g, "_").toUpperCase()}`;
  const val = process.env[envHyphen] ?? process.env[envUnder];
  return typeof val === "string" ? val.trim() : fallback;
}

function readOptionalPathOrInline(val) {
  if (!val) return "";
  const resolved = path.resolve(val);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
    return fs.readFileSync(resolved, "utf8");
  }
  return val;
}

function writeGithubOutput(outputs) {
  const outFile = process.env.GITHUB_OUTPUT;
  const lines = Object.entries(outputs).map(([k, v]) => `${k}=${String(v)}`);
  if (outFile) {
    fs.appendFileSync(outFile, `${lines.join("\n")}\n`, "utf8");
  }
}

function writeGithubSummary(markdown) {
  const summaryFile = process.env.GITHUB_STEP_SUMMARY;
  if (summaryFile) {
    const clean = `${markdown.replace(/\r\n/g, "\n")}\n`;
    fs.appendFileSync(summaryFile, clean, "utf8");
  }
}

export function explainVerificationError(code) {
  const s = String(code || "");
  if (s.startsWith("SHA256_MISMATCH") || s.startsWith("SIZE_MISMATCH") || s.startsWith("COLLECTION_SHA256_MISMATCH")) {
    return "Artifact bytes or sizes changed after the manifest was built. Rebuild or regenerate and re-sign manifest.json.";
  }
  if (s.startsWith("MISSING_ARTIFACT_ON_DISK") || s.startsWith("UNDECLARED_EXTRA_ARTIFACT") || s.startsWith("MISSING_ARTIFACT_PATH") || s.startsWith("ARTIFACT_COLLECTION_ERROR")) {
    return "The artifact directory/file on disk does not match the files declared in manifest.json.";
  }
  if (s.startsWith("MISSING_REQUIRED_SIGNATURE") || s.startsWith("TRUST_ROOT_NOT_CONFIGURED")) {
    return "Policy requires a detached Ed25519 signature and trusted public key or trust-store.json.";
  }
  if (s.startsWith("UNTRUSTED_KEY_ID") || s.startsWith("KEY_ID_NOT_IN_POLICY_ALLOWLIST") || s.startsWith("SIGNATURE_PUBLIC_KEY_SHA256_MISMATCH")) {
    return "The signing key_id or public key digest does not match any allowed entry in trusted-key.";
  }
  if (s.startsWith("KEY_REVOKED")) {
    return "The signing key has been marked revoked in the trust store. Re-sign with an active key.";
  }
  if (s.startsWith("KEY_OUTSIDE_VALIDITY_WINDOW") || s.startsWith("ROTATED_KEY_WITHOUT_ACTIVE_GRACE_WINDOW")) {
    return "The signing key is outside its UTC validity window or rotated without an active grace period.";
  }
  if (s.startsWith("ED25519_SIGNATURE_INVALID") || s.startsWith("SIGNED_PAYLOAD_SHA256_MISMATCH")) {
    return "Signature check failed: manifest.json was modified after signing or signed by a different private key.";
  }
  if (s.startsWith("FAILED_TESTS_PRESENT") || s.startsWith("NO_TESTS_EXECUTED") || s.startsWith("SKIPPED_TESTS_PRESENT") || s.startsWith("UNKNOWNS_PRESENT") || s.startsWith("DECLARED_QUALIFICATION_STATUS_NOT_PASS") || s.startsWith("NOT_ALL_EXECUTED_TESTS_PASSED")) {
    return "Policy qualification gate blocked PASS due to failed, skipped, missing tests, or unresolved unknowns.";
  }
  if (s.startsWith("UNSAFE_PATH") || s.startsWith("SYMLINK_ESCAPE_REJECTED")) {
    return "Security gate rejected path traversal or symlink escaping outside the artifact root.";
  }
  if (s.startsWith("UNSUPPORTED_BLAKE3_CLAIM")) {
    return "Manifest declares a blake3 field which is not supported by the zero-dependency runtime.";
  }
  if (s.includes("PARSE_ERROR") || s.includes("DUPLICATE")) {
    return "Strict JSON/JCS validation rejected malformed JSON or duplicate keys.";
  }
  return "See exact ZEP receipt errors array and policy rules for remediation.";
}

function formatVerifySummary({ ok, receipt, written }) {
  const d = receipt.dispositions;
  const badge = ok ? "PASS" : "FAIL";
  const subj = receipt.subject?.name ? `${receipt.subject.name}${receipt.subject.version ? ` v${receipt.subject.version}` : ""}` : "unknown";
  const lines = [
    `### ZKAEDI TEKMERION — ${badge} (Authorization: \`${d.authorization}\`)`,
    "",
    `- **Subject:** \`${subj}\``,
    `- **Receipt SHA-256:** \`${written.receiptSha256}\``,
    `- **Receipt File:** \`${written.outputPath}\``,
    "",
    "| Trust Dimension | Disposition |",
    "|---|---|",
    `| Integrity | \`${d.integrity}\` |`,
    `| Authenticity | \`${d.authenticity}\` |`,
    `| Qualification | \`${d.qualification}\` |`,
    `| Independent Review | \`${d.independent_review}\` |`,
    `| Authorization | \`${d.authorization}\` (\`release_permitted=${d.release_permitted}\`) |`,
  ];
  if (receipt.errors.length > 0) {
    lines.push("", "#### Why Verification Failed", "");
    for (const err of receipt.errors) {
      lines.push(`- \`${err}\`: ${explainVerificationError(err)}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}

export function runAction() {
  const mode = getInput("mode", "verify");
  const artifact = getInput("artifact");
  const manifestInput = getInput("manifest");
  const signatureInput = getInput("signature");
  const trustedKeyInput = getInput("trusted-key");
  const policyInput = getInput("policy");
  const outputPath = getInput("output", "tekmerion-receipt.json");

  if (mode === "manifest-unsigned") {
    const manifest = createUnsignedManifest({
      artifactPath: artifact,
      scope: "artifact_integrity",
      unknowns: ["UNSIGNED_MANIFEST_MODE_ONLY"],
    });
    const resolvedOut = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    const body = `${JSON.stringify(manifest, null, 2)}\n`.replace(/\r\n/g, "\n");
    fs.writeFileSync(resolvedOut, Buffer.from(body, "utf8"));
    const manifestSha = sha256Bytes(Buffer.from(canonicalizeJcs(manifest), "utf8"));
    writeGithubOutput({
      integrity: "PASS",
      authenticity: "UNVERIFIED",
      qualification: "NOT_RUN",
      "receipt-path": resolvedOut,
      "receipt-sha256": manifestSha,
      authorization: "HOLD",
    });
    writeGithubSummary([
      "### ZKAEDI TEKMERION — Unsigned Manifest Emitted (Authorization: `HOLD`)",
      "",
      `- **Manifest File:** \`${resolvedOut}\``,
      `- **Canonical JCS SHA-256:** \`${manifestSha}\``,
      "- **Next Step:** Sign this manifest with your offline or protected Ed25519 key (`cli.mjs sign-detached`) before running `mode: verify`.",
      "",
    ].join("\n"));
    console.log(JSON.stringify({ mode, manifest_path: resolvedOut, manifest_sha256: manifestSha, authorization: "HOLD" }, null, 2));
    return 0;
  }

  if (mode === "verify-sigstore") {
    const res = verifySigstoreBundle({
      artifactPath: artifact,
      bundleDocOrText: readOptionalPathOrInline(getInput("bundle")),
      trustedCaPem: readOptionalPathOrInline(getInput("trusted-ca")),
      expectedRepo: getInput("expected-repo"),
      expectedWorkflow: getInput("expected-workflow"),
      expectedDigest: getInput("expected-digest"),
      requireGithubHosted: getInput("require-github-hosted") === "true",
      requirePublicVisibility: getInput("require-public-visibility") === "true",
    });
    const written = writeReceiptFile(outputPath, res.receipt);
    writeGithubOutput({
      integrity: res.receipt.dispositions.integrity,
      authenticity: res.receipt.dispositions.authenticity,
      qualification: res.receipt.dispositions.qualification,
      "receipt-path": written.outputPath,
      "receipt-sha256": written.receiptSha256,
      authorization: res.receipt.dispositions.authorization,
    });
    writeGithubSummary(formatVerifySummary({ ok: res.ok, receipt: res.receipt, written }));
    if (!res.ok) {
      console.error(`[TEKMERION FAIL] verify-sigstore integrity=${res.receipt.dispositions.integrity} authenticity=${res.receipt.dispositions.authenticity} qualification=${res.receipt.dispositions.qualification} authorization=${res.receipt.dispositions.authorization}`);
      for (const err of res.receipt.errors) {
        console.error(`  - ${err}: ${explainVerificationError(err)}`);
      }
    }
    console.log(JSON.stringify(res.receipt, null, 2));
    return res.ok ? 0 : 1;
  }

  if (mode !== "verify") {
    console.error(`Unsupported Action mode '${mode}'. Supported modes: 'verify', 'verify-sigstore', or 'manifest-unsigned'.`);
    writeGithubOutput({
      integrity: "FAIL",
      authenticity: "FAIL",
      qualification: "NOT_RUN",
      "receipt-path": "",
      "receipt-sha256": "",
      authorization: "HOLD",
    });
    writeGithubSummary(`### ZKAEDI TEKMERION — FAIL\n\nUnsupported Action mode \`${mode}\`. Use \`verify\`, \`verify-sigstore\`, or \`manifest-unsigned\`.\n`);
    return 1;
  }

  const res = verifyEvidenceBundle({
    artifactPath: artifact,
    manifestText: readOptionalPathOrInline(manifestInput),
    signatureText: readOptionalPathOrInline(signatureInput),
    trustedKeyText: readOptionalPathOrInline(trustedKeyInput),
    policyText: readOptionalPathOrInline(policyInput),
  });

  const written = writeReceiptFile(outputPath, res.receipt);
  writeGithubOutput({
    integrity: res.receipt.dispositions.integrity,
    authenticity: res.receipt.dispositions.authenticity,
    qualification: res.receipt.dispositions.qualification,
    "receipt-path": written.outputPath,
    "receipt-sha256": written.receiptSha256,
    authorization: res.receipt.dispositions.authorization,
  });

  writeGithubSummary(formatVerifySummary({ ok: res.ok, receipt: res.receipt, written }));

  if (!res.ok) {
    console.error(`[TEKMERION FAIL] integrity=${res.receipt.dispositions.integrity} authenticity=${res.receipt.dispositions.authenticity} qualification=${res.receipt.dispositions.qualification} authorization=${res.receipt.dispositions.authorization}`);
    for (const err of res.receipt.errors) {
      console.error(`  - ${err}: ${explainVerificationError(err)}`);
    }
  }

  console.log(JSON.stringify(res.receipt, null, 2));
  return res.ok ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  process.exit(runAction());
}
