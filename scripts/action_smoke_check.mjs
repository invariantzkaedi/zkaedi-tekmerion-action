#!/usr/bin/env node
/**
 * Local smoke check simulating GitHub Action invocation against fixtures/valid/.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function main() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-smoke-"));
  try {
    const ghOut = path.join(tmp, "github_output.txt");
    const ghSummary = path.join(tmp, "github_summary.md");
    const receiptPath = path.join(tmp, "receipt.json");
    fs.writeFileSync(ghOut, "", "utf8");
    fs.writeFileSync(ghSummary, "", "utf8");

    const proc = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, "src", "action.mjs")],
      {
        cwd: REPO_ROOT,
        encoding: "utf8",
        env: {
          ...process.env,
          GITHUB_OUTPUT: ghOut,
          GITHUB_STEP_SUMMARY: ghSummary,
          INPUT_MODE: "verify",
          INPUT_ARTIFACT: "fixtures/valid/artifact",
          INPUT_MANIFEST: "fixtures/valid/manifest.json",
          INPUT_SIGNATURE: "fixtures/valid/manifest.sig.json",
          "INPUT_TRUSTED-KEY": "fixtures/valid/trust-store.json",
          INPUT_POLICY: "policies/default-verify.policy.json",
          INPUT_OUTPUT: receiptPath,
        },
      },
    );
    if (proc.status !== 0) {
      throw new Error(`Action smoke failed (${proc.status}): ${proc.stderr}\n${proc.stdout}`);
    }
    const out = fs.readFileSync(ghOut, "utf8");
    for (const expected of ["integrity=PASS", "authenticity=PASS", "qualification=PASS", "authorization=HOLD"]) {
      if (!out.includes(expected)) {
        throw new Error(`Missing output '${expected}' in GITHUB_OUTPUT:\n${out}`);
      }
    }
    const summary = fs.readFileSync(ghSummary, "utf8");
    if (!summary.includes("ZKAEDI TEKMERION — PASS")) {
      throw new Error(`Missing PASS header in GITHUB_STEP_SUMMARY:\n${summary}`);
    }
    console.log(JSON.stringify({ smoke_ok: true, outputs: out.trim().split(/\r?\n/), summary_bytes: summary.length }, null, 2));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main();
