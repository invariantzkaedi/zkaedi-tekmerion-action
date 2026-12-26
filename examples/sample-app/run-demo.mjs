#!/usr/bin/env node
/**
 * Self-contained live demonstration of ZKAEDI TEKMERION verifying a sample project's
 * release artifacts — showing both a clean PASS result (authorization: HOLD) and a
 * real 1-byte tamper FAIL result with clear developer diagnostics.
 *
 * Uses an ephemeral in-memory Ed25519 keypair (never stores private keys on disk).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  createUnsignedManifest,
  generateEd25519Keypair,
  signManifestDetached,
} from "../../src/index.mjs";

const DEMO_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(DEMO_DIR, "..", "..");

function runCommand(bin, args, envExtra = {}) {
  return spawnSync(bin, args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env: { ...process.env, ...envExtra },
  });
}

function main() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-sample-demo-"));
  try {
    const distCopy = path.join(workDir, "dist");
    fs.cpSync(path.join(DEMO_DIR, "dist"), distCopy, { recursive: true });

    // Step 1: Produce signed evidence bundle using an ephemeral CI signing keypair
    const manifest = createUnsignedManifest({
      artifactPath: distCopy,
      subjectName: "sample-calc-app",
      version: "1.2.0",
      scope: "artifact_integrity",
      testsExecuted: ["unit-calc-add", "unit-calc-multiply"],
      passed: ["unit-calc-add", "unit-calc-multiply"],
      failed: [],
      skipped: [],
      unknowns: [],
      status: "PASS",
    });

    const kp = generateEd25519Keypair();
    const sig = signManifestDetached({
      manifestDoc: manifest,
      privateKeyPem: kp.privateKeyPem,
      publicKeyHexOrPem: kp.publicKeyHex,
      keyId: "sample-app-ci-key-1",
    });
    const trustStore = {
      schema_version: "zkaedi.zep.trust_store/0.1.0",
      keys: [
        {
          key_id: "sample-app-ci-key-1",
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

    const manifestPath = path.join(workDir, "manifest.json");
    const sigPath = path.join(workDir, "manifest.sig.json");
    const trustPath = path.join(workDir, "trust-store.json");
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    fs.writeFileSync(sigPath, `${JSON.stringify(sig, null, 2)}\n`, "utf8");
    fs.writeFileSync(trustPath, `${JSON.stringify(trustStore, null, 2)}\n`, "utf8");

    // Step 2: Run GitHub Action entrypoint cleanly (PASS case)
    const ghOutPass = path.join(workDir, "pass.outputs");
    const ghSumPass = path.join(workDir, "pass.summary.md");
    const receiptPass = path.join(workDir, "pass.receipt.json");
    fs.writeFileSync(ghOutPass, "", "utf8");
    fs.writeFileSync(ghSumPass, "", "utf8");

    const passProc = runCommand(process.execPath, ["src/action.mjs"], {
      GITHUB_OUTPUT: ghOutPass,
      GITHUB_STEP_SUMMARY: ghSumPass,
      INPUT_MODE: "verify",
      INPUT_ARTIFACT: distCopy,
      INPUT_MANIFEST: manifestPath,
      INPUT_SIGNATURE: sigPath,
      "INPUT_TRUSTED-KEY": trustPath,
      INPUT_POLICY: path.join(REPO_ROOT, "policies", "default-verify.policy.json"),
      INPUT_OUTPUT: receiptPass,
    });
    if (passProc.status !== 0) {
      throw new Error(`Expected sample PASS run to succeed: ${passProc.stderr}`);
    }

    // Step 3: Independently verify read-only via separate Python verifier
    const pyCandidates = process.platform === "win32"
      ? ["D:\\hyperion_phase8_env\\py312\\python.exe", "python", "python3"]
      : ["python3", "python"];
    const pyBin = pyCandidates.find((cand) => {
      const probe = spawnSync(cand, ["--version"], { encoding: "utf8" });
      return probe.status === 0;
    });
    if (!pyBin) {
      throw new Error("Python >= 3.11 interpreter not found for independent verification");
    }
    const indReceiptPath = path.join(workDir, "independent-receipt.json");
    const pyProc = runCommand(pyBin, [
      "-O",
      "-B",
      "verifier/tekmerion_verifier.py",
      "--artifact", distCopy,
      "--manifest", manifestPath,
      "--signature", sigPath,
      "--trusted-key", trustPath,
      "--policy", "policies/default-verify.policy.json",
      "--producer-receipt", receiptPass,
      "--output", indReceiptPath,
    ]);
    if (pyProc.status !== 0) {
      throw new Error(`Expected independent Python verifier to succeed: ${pyProc.stderr}`);
    }
    const indDoc = JSON.parse(fs.readFileSync(indReceiptPath, "utf8"));
    if (indDoc.independent_review?.verified !== true || indDoc.dispositions?.authorization !== "HOLD") {
      throw new Error("Independent verifier receipt did not confirm verified=true & authorization=HOLD");
    }

    // Step 4: Simulate 1-byte tamper in sample artifact to show clear developer diagnostics
    const calcPath = path.join(distCopy, "calc.mjs");
    fs.writeFileSync(calcPath, `${fs.readFileSync(calcPath, "utf8")}// tampered\n`, "utf8");
    const ghOutFail = path.join(workDir, "fail.outputs");
    const ghSumFail = path.join(workDir, "fail.summary.md");
    const receiptFail = path.join(workDir, "fail.receipt.json");
    fs.writeFileSync(ghOutFail, "", "utf8");
    fs.writeFileSync(ghSumFail, "", "utf8");

    const failProc = runCommand(process.execPath, ["src/action.mjs"], {
      GITHUB_OUTPUT: ghOutFail,
      GITHUB_STEP_SUMMARY: ghSumFail,
      INPUT_MODE: "verify",
      INPUT_ARTIFACT: distCopy,
      INPUT_MANIFEST: manifestPath,
      INPUT_SIGNATURE: sigPath,
      "INPUT_TRUSTED-KEY": trustPath,
      INPUT_POLICY: path.join(REPO_ROOT, "policies", "default-verify.policy.json"),
      INPUT_OUTPUT: receiptFail,
    });
    if (failProc.status !== 1 || !failProc.stderr.includes("SHA256_MISMATCH")) {
      throw new Error(`Expected tamper run to fail closed with SHA256_MISMATCH:\n${failProc.stderr}`);
    }

    const demoReport = {
      demo_ok: true,
      pass_run: {
        exit_code: passProc.status,
        outputs: fs.readFileSync(ghOutPass, "utf8").trim().split(/\r?\n/),
        independent_verified: indDoc.independent_review.verified,
        release_permitted: indDoc.authorization.release_permitted,
      },
      tamper_fail_run: {
        exit_code: failProc.status,
        outputs: fs.readFileSync(ghOutFail, "utf8").trim().split(/\r?\n/),
        developer_stderr_diagnostic: failProc.stderr.trim(),
        markdown_summary_excerpt: fs.readFileSync(ghSumFail, "utf8").trim(),
      },
    };
    console.log(JSON.stringify(demoReport, null, 2));
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main();
