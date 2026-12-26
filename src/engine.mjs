/**
 * ZKAEDI TEKMERION Evidence Manifest Builder, Signer (CLI/trusted flow),
 * and Fail-Closed Verification Engine.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { collectArtifacts } from "./artifacts.mjs";
import {
  parseEd25519PublicKeyHex,
  sha256Bytes,
  sha256File,
  signZepPayload,
} from "./crypto.mjs";
import { canonicalizeJcs, parseStrictJson } from "./jcs.mjs";
import { validateManifestSchema } from "./schema.mjs";
import { loadAndValidatePolicy, verifyDetachedSignature } from "./trust.mjs";

export const PRODUCT_NAME = "zkaedi-tekmerion";
export const ENGINE_VERSION = "0.1.0-rc.3";

function currentUtcIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function getEngineEntrypointSha256() {
  const selfPath = fileURLToPath(import.meta.url);
  return sha256File(selfPath);
}

export function createUnsignedManifest({
  artifactPath,
  subjectName = null,
  version = "0.0.0-unreleased",
  sourceCommit = "",
  scope = "artifact_integrity",
  testsExecuted = [],
  passed = [],
  failed = [],
  skipped = [],
  unknowns = ["NO_QUALIFICATION_TESTS_RECORDED"],
  status = "AUTO",
  parentReceiptSha256 = null,
  chainSeq = 0,
  createdAtUtc = null,
  manifestId = null,
}) {
  const collected = collectArtifacts(artifactPath);
  const ts = createdAtUtc || currentUtcIso();
  const baseName = subjectName || path.basename(collected.rootPath);
  const derivedId = manifestId || `m-${collected.collectionSha256.slice(0, 16)}`;

  const cleanUnknowns = [...unknowns];
  if (testsExecuted.length === 0 && !cleanUnknowns.includes("NO_QUALIFICATION_TESTS_RECORDED")) {
    cleanUnknowns.push("NO_QUALIFICATION_TESTS_RECORDED");
  }

  let derivedStatus = status;
  if (status === "AUTO") {
    if (failed.length > 0) {
      derivedStatus = "FAIL";
    } else if (testsExecuted.length === 0) {
      derivedStatus = "NOT_RUN";
    } else if (cleanUnknowns.length > 0 || skipped.length > 0) {
      derivedStatus = "PARTIAL";
    } else if (passed.length === testsExecuted.length) {
      derivedStatus = "PASS";
    } else {
      derivedStatus = "PARTIAL";
    }
  } else {
    if (failed.length > 0) {
      derivedStatus = "FAIL";
    } else if (testsExecuted.length === 0) {
      derivedStatus = "NOT_RUN";
    } else if (cleanUnknowns.length > 0 || skipped.length > 0) {
      derivedStatus = "PARTIAL";
    }
  }

  const manifest = {
    schema_version: "zkaedi.zep.manifest/0.1.0",
    manifest_id: derivedId,
    created_at_utc: ts,
    subject: {
      name: baseName,
      kind: collected.kind,
      ...(version ? { version } : {}),
      ...(sourceCommit ? { source_commit: sourceCommit } : {}),
    },
    artifacts: collected.items,
    collection_sha256: collected.collectionSha256,
    evaluator: {
      name: PRODUCT_NAME,
      version: ENGINE_VERSION,
      language: "JavaScript-ESM",
      entrypoint_sha256: getEngineEntrypointSha256(),
    },
    environment: {
      os: `${os.platform()}-${os.release()}`,
      arch: os.arch(),
      runtime: `node-${process.version}`,
      offline: true,
    },
    qualification: {
      scope,
      tests_executed: testsExecuted,
      passed,
      failed,
      skipped,
      unknowns: cleanUnknowns,
      status: derivedStatus,
    },
    lineage: {
      parent_receipt_sha256: parentReceiptSha256,
      chain_seq: chainSeq,
    },
  };

  return manifest;
}

export function signManifestDetached({
  manifestDoc,
  privateKeyPem,
  publicKeyHexOrPem,
  keyId,
  signedAtUtc = null,
}) {
  const errs = validateManifestSchema(manifestDoc);
  if (errs.length > 0) {
    throw new Error(`Cannot sign invalid manifest: ${errs.join("; ")}`);
  }
  const canonicalPayload = Buffer.from(canonicalizeJcs(manifestDoc), "utf8");
  const payloadSha = sha256Bytes(canonicalPayload);
  const pubHex = parseEd25519PublicKeyHex(publicKeyHexOrPem);
  const pubSha = sha256Bytes(Buffer.from(pubHex, "hex"));
  const sigHex = signZepPayload(canonicalPayload, privateKeyPem);
  return {
    schema_version: "zkaedi.zep.signature/0.1.0",
    algorithm: "Ed25519",
    domain_separator: "ZEP-v0.1.0-SIG\n",
    key_id: keyId,
    public_key_sha256: pubSha,
    payload_sha256: payloadSha,
    signature_hex: sigHex,
    signed_at_utc: signedAtUtc || currentUtcIso(),
  };
}

function evaluateQualification(manifestDoc, policy, errors) {
  const q = manifestDoc.qualification;
  const declaredStatus = q.status;

  if (policy.required_scopes && policy.required_scopes.length > 0) {
    if (!policy.required_scopes.includes(q.scope)) {
      errors.push(`MISSING_REQUIRED_SCOPE:${policy.required_scopes.join(",")}`);
    }
  }

  // Reconcile declared lists internally: no overlap or phantom passes
  const executedSet = new Set(q.tests_executed);
  for (const t of [...q.passed, ...q.failed, ...q.skipped]) {
    if (!executedSet.has(t)) {
      errors.push(`UNDECLARED_TEST_IN_RESULT_LIST:${t}`);
    }
  }
  const passedSet = new Set(q.passed);
  for (const f of q.failed) {
    if (passedSet.has(f)) {
      errors.push(`CONFLICTING_PASS_AND_FAIL_TEST:${f}`);
    }
  }

  if (q.failed.length > 0 && policy.fail_on_failed_tests) {
    errors.push(`FAILED_TESTS_PRESENT:${q.failed.length}`);
    return "FAIL";
  }
  if (q.tests_executed.length === 0) {
    if (policy.require_non_empty_tests) {
      errors.push("NO_TESTS_EXECUTED");
      return "NOT_RUN";
    }
    return "NOT_RUN";
  }
  if (q.skipped.length > 0 && policy.fail_on_skipped_tests) {
    errors.push(`SKIPPED_TESTS_PRESENT:${q.skipped.length}`);
    return "PARTIAL";
  }
  if (q.unknowns.length > 0 && policy.fail_on_unknowns) {
    errors.push(`UNKNOWNS_PRESENT:${q.unknowns.length}`);
    return "INCONCLUSIVE";
  }
  if (declaredStatus !== "PASS") {
    errors.push(`DECLARED_QUALIFICATION_STATUS_NOT_PASS:${declaredStatus}`);
    return declaredStatus;
  }
  if (q.passed.length !== q.tests_executed.length) {
    errors.push("NOT_ALL_EXECUTED_TESTS_PASSED");
    return "PARTIAL";
  }
  return errors.some((e) => e.startsWith("UNDECLARED_TEST") || e.startsWith("CONFLICTING_PASS") || e.startsWith("MISSING_REQUIRED_SCOPE"))
    ? "FAIL"
    : "PASS";
}

export function verifyEvidenceBundle({
  artifactPath,
  manifestText,
  signatureText = "",
  trustedKeyText = "",
  policyText = "",
  timestampUtc = null,
}) {
  const ts = timestampUtc || currentUtcIso();
  const errors = [];

  const { policy, errors: policyErrs } = loadAndValidatePolicy(policyText);
  if (policyErrs.length > 0) {
    errors.push(...policyErrs);
  }

  let manifestDoc = null;
  let manifestSha256 = null;
  if (!manifestText || manifestText.trim().length === 0) {
    errors.push("MISSING_MANIFEST");
  } else {
    manifestSha256 = sha256Bytes(Buffer.from(manifestText, "utf8"));
    try {
      manifestDoc = parseStrictJson(manifestText);
    } catch (err) {
      errors.push(`MANIFEST_PARSE_ERROR:${err.message}`);
    }
    if (manifestDoc !== null) {
      const mErrs = validateManifestSchema(manifestDoc);
      if (mErrs.length > 0) {
        errors.push(...mErrs);
        manifestDoc = null;
      }
    }
  }

  // Always compute observed artifact digests independently (fail closed if missing)
  let observed = null;
  let integrityDisposition = "NOT_RUN";
  if (!artifactPath || artifactPath.trim().length === 0) {
    errors.push("MISSING_ARTIFACT_PATH");
  } else {
    try {
      observed = collectArtifacts(artifactPath);
    } catch (err) {
      errors.push(`ARTIFACT_COLLECTION_ERROR:${err.message}`);
      integrityDisposition = "FAIL";
    }
  }

  if (observed && manifestDoc) {
    const manifestMap = new Map();
    let dup = false;
    for (const mItem of manifestDoc.artifacts) {
      if (manifestMap.has(mItem.path)) {
        errors.push(`DUPLICATE_MANIFEST_ARTIFACT:${mItem.path}`);
        dup = true;
      }
      if (mItem.blake3 !== undefined && mItem.blake3 !== null) {
        errors.push(`UNSUPPORTED_BLAKE3_CLAIM_REQUIRES_VERIFIED_PROVIDER:${mItem.path}`);
      }
      manifestMap.set(mItem.path, mItem);
    }
    const observedMap = new Map(observed.items.map((o) => [o.path, o]));

    for (const [mPath, mItem] of manifestMap.entries()) {
      const obs = observedMap.get(mPath);
      if (!obs) {
        errors.push(`MISSING_ARTIFACT_ON_DISK:${mPath}`);
      } else {
        if (obs.size_bytes !== mItem.size_bytes) {
          errors.push(`SIZE_MISMATCH:${mPath}:expected=${mItem.size_bytes},got=${obs.size_bytes}`);
        }
        if (obs.sha256 !== mItem.sha256) {
          errors.push(`SHA256_MISMATCH:${mPath}:expected=${mItem.sha256},got=${obs.sha256}`);
        }
      }
    }
    for (const oPath of observedMap.keys()) {
      if (!manifestMap.has(oPath)) {
        errors.push(`UNDECLARED_EXTRA_ARTIFACT:${oPath}`);
      }
    }
    if (observed.collectionSha256 !== manifestDoc.collection_sha256) {
      errors.push(`COLLECTION_SHA256_MISMATCH:expected=${manifestDoc.collection_sha256},got=${observed.collectionSha256}`);
    }

    const integrityErrors = errors.filter((e) =>
      e.startsWith("DUPLICATE_MANIFEST_ARTIFACT") ||
      e.startsWith("UNSUPPORTED_BLAKE3") ||
      e.startsWith("MISSING_ARTIFACT_ON_DISK") ||
      e.startsWith("SIZE_MISMATCH") ||
      e.startsWith("SHA256_MISMATCH") ||
      e.startsWith("UNDECLARED_EXTRA_ARTIFACT") ||
      e.startsWith("COLLECTION_SHA256_MISMATCH") ||
      e.startsWith("ARTIFACT_COLLECTION_ERROR")
    );
    integrityDisposition = !dup && integrityErrors.length === 0 ? "PASS" : "FAIL";
  } else if (observed && !manifestDoc) {
    integrityDisposition = "FAIL";
  }

  let sigRes = {
    disposition: "UNVERIFIED",
    signed: false,
    keyEntry: null,
    sigDoc: null,
    errors: [],
  };
  if (manifestDoc && policy) {
    sigRes = verifyDetachedSignature({
      manifestDoc,
      signatureText,
      trustedKeyText,
      policy,
      evaluationTimeIso: ts,
    });
    errors.push(...sigRes.errors);
  } else if (policy?.require_signature) {
    sigRes = {
      disposition: "FAIL",
      signed: Boolean(signatureText && signatureText.trim().length > 0),
      keyEntry: null,
      sigDoc: null,
      errors: ["CANNOT_VERIFY_SIGNATURE_WITHOUT_VALID_MANIFEST"],
    };
    errors.push("CANNOT_VERIFY_SIGNATURE_WITHOUT_VALID_MANIFEST");
  }

  let qualDisposition = "NOT_RUN";
  if (manifestDoc && policy) {
    qualDisposition = evaluateQualification(manifestDoc, policy, errors);
  } else if (manifestDoc === null) {
    qualDisposition = "FAIL";
  }

  const receipt = {
    schema_version: "zkaedi.zep.receipt/0.1.0",
    receipt_id: `zep-${(manifestSha256 || sha256Bytes(Buffer.from(ts, "utf8"))).slice(0, 16)}`,
    product: PRODUCT_NAME,
    timestamp_utc: ts,
    subject: manifestDoc
      ? manifestDoc.subject
      : {
          name: artifactPath ? path.basename(path.resolve(artifactPath)) : "unknown",
          kind: observed?.kind || "unknown",
        },
    artifact: {
      manifest_sha256: manifestSha256,
      collection_sha256: observed?.collectionSha256 || null,
      items: observed?.items || [],
    },
    evaluator: {
      name: PRODUCT_NAME,
      version: ENGINE_VERSION,
      language: "JavaScript-ESM",
      entrypoint_sha256: getEngineEntrypointSha256(),
    },
    environment: {
      os: `${os.platform()}-${os.release()}`,
      arch: os.arch(),
      runtime: `node-${process.version}`,
      offline: true,
    },
    qualification: manifestDoc
      ? { ...manifestDoc.qualification, status: qualDisposition }
      : {
          scope: "unknown",
          tests_executed: [],
          passed: [],
          failed: [],
          skipped: [],
          unknowns: ["INVALID_OR_MISSING_MANIFEST"],
          status: qualDisposition,
        },
    dispositions: {
      integrity: integrityDisposition,
      authenticity: sigRes.disposition,
      qualification: qualDisposition,
      reproducibility: "PENDING",
      independent_review: "PENDING",
      authorization: "HOLD",
      release_permitted: false,
    },
    independent_review: {
      verified: false,
      status: "PENDING",
      verifier: null,
      recomputed_at_utc: null,
    },
    authorization: {
      status: "HOLD",
      release_permitted: false,
      authorizer: null,
      reason:
        errors.length > 0
          ? `HOLD_DUE_TO_VERIFICATION_ERRORS (${errors.length})`
          : "HOLD_DEFAULT_DENY_REQUIRES_INDEPENDENT_REVIEW_AND_HUMAN_AUTHORIZATION",
    },
    signature: {
      signed: sigRes.signed,
      algorithm: sigRes.sigDoc?.algorithm || null,
      key_id: sigRes.sigDoc?.key_id || null,
      public_key_sha256: sigRes.sigDoc?.public_key_sha256 || null,
      signed_payload_sha256: sigRes.sigDoc?.payload_sha256 || null,
      value: sigRes.sigDoc?.signature_hex || null,
    },
    lineage: manifestDoc?.lineage || {
      parent_receipt_sha256: null,
      chain_seq: 0,
    },
    errors,
  };

  return {
    ok:
      errors.length === 0 &&
      integrityDisposition === "PASS" &&
      (!policy?.require_signature || sigRes.disposition === "PASS") &&
      qualDisposition === "PASS",
    receipt,
    receiptSha256: sha256Bytes(Buffer.from(canonicalizeJcs(receipt), "utf8")),
  };
}

export function writeReceiptFile(outputPath, receipt) {
  const resolved = path.resolve(outputPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const body = `${JSON.stringify(receipt, null, 2)}\n`.replace(/\r\n/g, "\n");
  fs.writeFileSync(resolved, Buffer.from(body, "utf8"));
  return {
    outputPath: resolved,
    receiptSha256: sha256Bytes(Buffer.from(canonicalizeJcs(receipt), "utf8")),
    fileSha256: sha256File(resolved),
  };
}
