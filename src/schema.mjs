/**
 * Strict fail-closed validators for ZEP v0.1.0 JSON schemas.
 * Zero external JSON Schema dependencies.
 */

const SHA256_RE = /^[0-9a-f]{64}$/;
const SIG128_RE = /^[0-9a-f]{128}$/;
const UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

function checkExactKeys(obj, required, optional, label, errors) {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    errors.push(`${label}: expected object`);
    return false;
  }
  const allowed = new Set([...required, ...optional]);
  for (const req of required) {
    if (!Object.prototype.hasOwnProperty.call(obj, req)) {
      errors.push(`${label}: missing required field '${req}'`);
    }
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      errors.push(`${label}: unexpected property '${key}'`);
    }
  }
  return true;
}

function isNonEmptyStr(v) {
  return typeof v === "string" && v.length > 0;
}

export function validateManifestSchema(doc) {
  const errors = [];
  if (!checkExactKeys(
    doc,
    ["schema_version", "manifest_id", "created_at_utc", "subject", "artifacts", "collection_sha256", "evaluator", "environment", "qualification"],
    ["lineage", "sbom_refs"],
    "manifest",
    errors,
  )) {
    return errors;
  }
  if (doc.schema_version !== "zkaedi.zep.manifest/0.1.0") {
    errors.push(`manifest.schema_version: expected 'zkaedi.zep.manifest/0.1.0', got '${doc.schema_version}'`);
  }
  if (!isNonEmptyStr(doc.manifest_id) || doc.manifest_id.length > 128) {
    errors.push("manifest.manifest_id: invalid");
  }
  if (!isNonEmptyStr(doc.created_at_utc) || !UTC_RE.test(doc.created_at_utc)) {
    errors.push("manifest.created_at_utc: invalid ISO-8601 UTC timestamp");
  }
  if (checkExactKeys(doc.subject, ["name", "kind"], ["version", "source_commit"], "manifest.subject", errors)) {
    if (!isNonEmptyStr(doc.subject.name)) errors.push("manifest.subject.name: empty");
    if (!["file", "directory", "archive", "build-output", "evidence-pack"].includes(doc.subject.kind)) {
      errors.push(`manifest.subject.kind: invalid '${doc.subject.kind}'`);
    }
  }
  if (!Array.isArray(doc.artifacts) || doc.artifacts.length === 0) {
    errors.push("manifest.artifacts: must be a non-empty array");
  } else {
    doc.artifacts.forEach((item, idx) => {
      if (checkExactKeys(item, ["path", "size_bytes", "sha256"], ["blake3", "media_type", "role"], `manifest.artifacts[${idx}]`, errors)) {
        if (!isNonEmptyStr(item.path)) errors.push(`manifest.artifacts[${idx}].path: empty`);
        if (!Number.isInteger(item.size_bytes) || item.size_bytes < 0) {
          errors.push(`manifest.artifacts[${idx}].size_bytes: invalid`);
        }
        if (typeof item.sha256 !== "string" || !SHA256_RE.test(item.sha256)) {
          errors.push(`manifest.artifacts[${idx}].sha256: invalid hex digest`);
        }
        if (item.blake3 !== undefined && item.blake3 !== null && (typeof item.blake3 !== "string" || !SHA256_RE.test(item.blake3))) {
          errors.push(`manifest.artifacts[${idx}].blake3: invalid hex digest`);
        }
      }
    });
  }
  if (typeof doc.collection_sha256 !== "string" || !SHA256_RE.test(doc.collection_sha256)) {
    errors.push("manifest.collection_sha256: invalid");
  }
  if (checkExactKeys(doc.evaluator, ["name", "version", "language", "entrypoint_sha256"], [], "manifest.evaluator", errors)) {
    for (const f of ["name", "version", "language"]) {
      if (!isNonEmptyStr(doc.evaluator[f])) errors.push(`manifest.evaluator.${f}: empty`);
    }
    if (typeof doc.evaluator.entrypoint_sha256 !== "string" || !SHA256_RE.test(doc.evaluator.entrypoint_sha256)) {
      errors.push("manifest.evaluator.entrypoint_sha256: invalid");
    }
  }
  if (checkExactKeys(doc.environment, ["os", "arch", "runtime", "offline"], [], "manifest.environment", errors)) {
    for (const f of ["os", "arch", "runtime"]) {
      if (!isNonEmptyStr(doc.environment[f])) errors.push(`manifest.environment.${f}: empty`);
    }
    if (typeof doc.environment.offline !== "boolean") errors.push("manifest.environment.offline: must be boolean");
  }
  if (checkExactKeys(
    doc.qualification,
    ["scope", "tests_executed", "passed", "failed", "skipped", "unknowns", "status"],
    [],
    "manifest.qualification",
    errors,
  )) {
    if (!isNonEmptyStr(doc.qualification.scope)) errors.push("manifest.qualification.scope: empty");
    for (const arrField of ["tests_executed", "passed", "failed", "skipped", "unknowns"]) {
      if (!Array.isArray(doc.qualification[arrField]) || !doc.qualification[arrField].every((x) => typeof x === "string")) {
        errors.push(`manifest.qualification.${arrField}: must be string[]`);
      }
    }
    if (!["PASS", "FAIL", "PARTIAL", "INCONCLUSIVE", "NOT_RUN"].includes(doc.qualification.status)) {
      errors.push(`manifest.qualification.status: invalid '${doc.qualification.status}'`);
    }
  }
  if (doc.lineage !== undefined) {
    if (checkExactKeys(doc.lineage, ["parent_receipt_sha256", "chain_seq"], [], "manifest.lineage", errors)) {
      if (doc.lineage.parent_receipt_sha256 !== null && (typeof doc.lineage.parent_receipt_sha256 !== "string" || !SHA256_RE.test(doc.lineage.parent_receipt_sha256))) {
        errors.push("manifest.lineage.parent_receipt_sha256: invalid");
      }
      if (!Number.isInteger(doc.lineage.chain_seq) || doc.lineage.chain_seq < 0) {
        errors.push("manifest.lineage.chain_seq: invalid");
      }
    }
  }
  if (doc.sbom_refs !== undefined) {
    if (!Array.isArray(doc.sbom_refs)) {
      errors.push("manifest.sbom_refs: must be array");
    } else {
      doc.sbom_refs.forEach((s, idx) => {
        if (checkExactKeys(s, ["format", "path", "sha256"], [], `manifest.sbom_refs[${idx}]`, errors)) {
          if (!["spdx-2.3", "spdx-3.0", "cyclonedx-1.5", "cyclonedx-1.6"].includes(s.format)) {
            errors.push(`manifest.sbom_refs[${idx}].format: invalid`);
          }
          if (!isNonEmptyStr(s.path)) errors.push(`manifest.sbom_refs[${idx}].path: empty`);
          if (typeof s.sha256 !== "string" || !SHA256_RE.test(s.sha256)) {
            errors.push(`manifest.sbom_refs[${idx}].sha256: invalid`);
          }
        }
      });
    }
  }
  return errors;
}

export function validateDetachedSignatureSchema(doc) {
  const errors = [];
  if (!checkExactKeys(
    doc,
    ["schema_version", "algorithm", "domain_separator", "key_id", "public_key_sha256", "payload_sha256", "signature_hex", "signed_at_utc"],
    [],
    "signature",
    errors,
  )) {
    return errors;
  }
  if (doc.schema_version !== "zkaedi.zep.signature/0.1.0") errors.push("signature.schema_version: invalid");
  if (doc.algorithm !== "Ed25519") errors.push(`signature.algorithm: unsupported '${doc.algorithm}'`);
  if (doc.domain_separator !== "ZEP-v0.1.0-SIG\n") errors.push("signature.domain_separator: mismatch");
  if (!isNonEmptyStr(doc.key_id)) errors.push("signature.key_id: empty");
  if (typeof doc.public_key_sha256 !== "string" || !SHA256_RE.test(doc.public_key_sha256)) errors.push("signature.public_key_sha256: invalid");
  if (typeof doc.payload_sha256 !== "string" || !SHA256_RE.test(doc.payload_sha256)) errors.push("signature.payload_sha256: invalid");
  if (typeof doc.signature_hex !== "string" || !SIG128_RE.test(doc.signature_hex)) errors.push("signature.signature_hex: invalid");
  if (!isNonEmptyStr(doc.signed_at_utc) || !UTC_RE.test(doc.signed_at_utc)) errors.push("signature.signed_at_utc: invalid");
  return errors;
}

export function validatePolicySchema(doc) {
  const errors = [];
  if (!checkExactKeys(
    doc,
    [
      "schema_version",
      "policy_id",
      "require_signature",
      "allowed_algorithms",
      "trusted_key_ids",
      "reject_revoked_keys",
      "reject_expired_keys",
      "require_non_empty_tests",
      "fail_on_failed_tests",
      "fail_on_skipped_tests",
      "fail_on_unknowns",
      "require_independent_review",
      "require_authorization_for_release",
    ],
    ["required_scopes"],
    "policy",
    errors,
  )) {
    return errors;
  }
  if (doc.schema_version !== "zkaedi.zep.policy/0.1.0") errors.push("policy.schema_version: invalid");
  if (!isNonEmptyStr(doc.policy_id)) errors.push("policy.policy_id: empty");
  for (const b of [
    "require_signature",
    "reject_revoked_keys",
    "reject_expired_keys",
    "require_non_empty_tests",
    "fail_on_failed_tests",
    "fail_on_skipped_tests",
    "fail_on_unknowns",
    "require_independent_review",
    "require_authorization_for_release",
  ]) {
    if (typeof doc[b] !== "boolean") errors.push(`policy.${b}: must be boolean`);
  }
  if (!Array.isArray(doc.allowed_algorithms) || doc.allowed_algorithms.length === 0 || !doc.allowed_algorithms.every((a) => a === "Ed25519")) {
    errors.push("policy.allowed_algorithms: must be non-empty array of supported algorithms");
  }
  if (!Array.isArray(doc.trusted_key_ids) || !doc.trusted_key_ids.every(isNonEmptyStr)) {
    errors.push("policy.trusted_key_ids: must be string[]");
  }
  if (doc.required_scopes !== undefined && (!Array.isArray(doc.required_scopes) || !doc.required_scopes.every(isNonEmptyStr))) {
    errors.push("policy.required_scopes: must be string[]");
  }
  return errors;
}

export function validateTrustStoreSchema(doc) {
  const errors = [];
  if (!checkExactKeys(doc, ["schema_version", "keys"], [], "trust_store", errors)) {
    return errors;
  }
  if (doc.schema_version !== "zkaedi.zep.trust_store/0.1.0") errors.push("trust_store.schema_version: invalid");
  if (!Array.isArray(doc.keys)) {
    errors.push("trust_store.keys: must be array");
    return errors;
  }
  const seenIds = new Set();
  doc.keys.forEach((k, idx) => {
    if (checkExactKeys(
      k,
      ["key_id", "algorithm", "purpose", "public_key_hex", "public_key_sha256", "status", "valid_from_utc"],
      ["valid_until_utc", "revoked_at_utc", "revocation_reason", "superseded_by"],
      `trust_store.keys[${idx}]`,
      errors,
    )) {
      if (!isNonEmptyStr(k.key_id)) errors.push(`trust_store.keys[${idx}].key_id: empty`);
      if (seenIds.has(k.key_id)) errors.push(`trust_store.keys[${idx}].key_id: duplicate '${k.key_id}'`);
      seenIds.add(k.key_id);
      if (k.algorithm !== "Ed25519") errors.push(`trust_store.keys[${idx}].algorithm: invalid`);
      if (!["signing", "release_authorization"].includes(k.purpose)) errors.push(`trust_store.keys[${idx}].purpose: invalid`);
      if (typeof k.public_key_hex !== "string" || !SHA256_RE.test(k.public_key_hex)) errors.push(`trust_store.keys[${idx}].public_key_hex: invalid`);
      if (typeof k.public_key_sha256 !== "string" || !SHA256_RE.test(k.public_key_sha256)) errors.push(`trust_store.keys[${idx}].public_key_sha256: invalid`);
      if (!["active", "rotated", "revoked"].includes(k.status)) errors.push(`trust_store.keys[${idx}].status: invalid`);
      if (!isNonEmptyStr(k.valid_from_utc) || !UTC_RE.test(k.valid_from_utc)) errors.push(`trust_store.keys[${idx}].valid_from_utc: invalid`);
    }
  });
  return errors;
}
