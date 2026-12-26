#!/usr/bin/env node
/**
 * M04 Resource & Large-Artifact Benchmark Suite (deterministic streaming SHA-256 + Ed25519).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createUnsignedManifest,
  generateEd25519Keypair,
  signManifestDetached,
  verifyEvidenceBundle,
} from "../src/index.mjs";

function runBench() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tekmerion-bench-"));
  try {
    const sizesMb = [1, 16, 64];
    const kp = generateEd25519Keypair();
    const results = [];

    for (const mb of sizesMb) {
      const target = path.join(tmp, `artifact_${mb}mb.bin`);
      const block = Buffer.alloc(1024 * 1024, 0x5a);
      const fd = fs.openSync(target, "w");
      try {
        for (let i = 0; i < mb; i += 1) {
          fs.writeSync(fd, block, 0, block.length, null);
        }
      } finally {
        fs.closeSync(fd);
      }

      const manifest = createUnsignedManifest({
        artifactPath: target,
        scope: "artifact_integrity",
        testsExecuted: ["bench-integrity"],
        passed: ["bench-integrity"],
        unknowns: [],
        status: "PASS",
      });
      const sig = signManifestDetached({
        manifestDoc: manifest,
        privateKeyPem: kp.privateKeyPem,
        publicKeyHexOrPem: kp.publicKeyHex,
        keyId: "bench-k1",
      });
      const mText = JSON.stringify(manifest);
      const sText = JSON.stringify(sig);

      const memBefore = process.memoryUsage().rss;
      const t0 = performance.now();
      const res = verifyEvidenceBundle({
        artifactPath: target,
        manifestText: mText,
        signatureText: sText,
        trustedKeyText: kp.publicKeyHex,
      });
      const dtMs = performance.now() - t0;
      const memAfter = process.memoryUsage().rss;

      if (!res.ok) {
        throw new Error(`Benchmark verification failed for ${mb}MB: ${res.receipt.errors.join(",")}`);
      }
      results.push({
        size_mb: mb,
        elapsed_ms: Number(dtMs.toFixed(2)),
        throughput_mb_s: Number((mb / (dtMs / 1000)).toFixed(2)),
        rss_mb_after: Number((memAfter / (1024 * 1024)).toFixed(2)),
        rss_delta_mb: Number(((memAfter - memBefore) / (1024 * 1024)).toFixed(2)),
        sha256: res.receipt.artifact.items[0].sha256,
      });
      fs.unlinkSync(target);
    }

    const out = {
      schema_version: "zkaedi.tekmerion.benchmark/0.1.0",
      runtime: `node-${process.version}`,
      platform: `${os.platform()}-${os.arch()}`,
      results,
    };
    console.log(JSON.stringify(out, null, 2));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

runBench();
