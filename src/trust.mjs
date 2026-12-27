/**
 * ZEP-03 / ZEP-07 / ZEP-10: Trust store loading, key rotation/revocation checks,
 * and fail-closed policy evaluation.
 */

import { parseEd25519PublicKeyHex, sha256Bytes, verifyZepPayload } from "./crypto.mjs";
import { canonicalizeJcs, parseStrictJson } from "./jcs.mjs";
import { validateDetachedSignatureSchema, validatePolicySchema, validateTrustStoreSchema } from "./schema.mjs";

export const DEFAULT_POLICY = {
  schema_version: "zkaedi.zep.policy/0.1.0",
  policy_id: "default-verify",
  require_signature: true,
  allowed_algorithms: ["Ed25519"],
  trusted_key_ids: [],
  reject_revoked_keys: true,
  reject_expired_keys: true,
  require_non_empty_tests: true,
  fail_on_failed_tests: true,
  fail_on_skipped_tests: true,
  fail_on_unknowns: true,
  require_independent_review: false,
  require_authorization_for_release: true,
};

/**
 * Resolves either a standalone public key (hex/PEM) or a ZEP trust store JSON string.
 */
export function resolveTrustRoot(trustedKeyInput, expectedKeyId = null) {
  if (typeof trustedKeyInput !== "string" || trustedKeyInput.trim().length === 0) {
    return { configured: false, mode: "none", keysById: new Map(), errors: [] };
  }
  const trimmed = trustedKeyInput.trim();
  if (trimmed.startsWith("{")) {
    let store;
    try {
      store = parseStrictJson(trimmed);
    } catch (err) {
      return { configured: false, mode: "trust_store", keysById: new Map(), errors: [`TRUST_STORE_PARSE_ERROR:${err.message}`] };
    }
    const schemaErrs = validateTrustStoreSchema(store);
    if (schemaErrs.length > 0) {
      return { configured: false, mode: "trust_store", keysById: new Map(), errors: schemaErrs };
    }
    const keysById = new Map();
    for (const entry of store.keys) {
      const computedSha = sha256Bytes(Buffer.from(entry.public_key_hex, "hex"));
      if (computedSha !== entry.public_key_sha256) {
        return {
          configured: false,
          mode: "trust_store",
          keysById: new Map(),
          errors: [`TRUST_STORE_PUBKEY_SHA_MISMATCH:${entry.key_id}`],
        };
      }
      keysById.set(entry.key_id, entry);
    }
    return { configured: true, mode: "trust_store", keysById, errors: [] };
  }

  let rawHex;
  try {
    rawHex = parseEd25519PublicKeyHex(trimmed);
  } catch (err) {
    return { configured: false, mode: "single_key", keysById: new Map(), errors: [`TRUSTED_KEY_INVALID:${err.message}`] };
  }
  const pubSha = sha256Bytes(Buffer.from(rawHex, "hex"));
  const kid = expectedKeyId || `inline:${pubSha.slice(0, 16)}`;
  const keysById = new Map();
  keysById.set(kid, {
    key_id: kid,
    algorithm: "Ed25519",
    purpose: "signing",
    public_key_hex: rawHex,
    public_key_sha256: pubSha,
    status: "active",
    valid_from_utc: "1970-01-01T00:00:00Z",
    valid_until_utc: null,
    revoked_at_utc: null,
    revocation_reason: null,
    superseded_by: null,
    _inlineKey: true,
  });
  return { configured: true, mode: "single_key", keysById, errors: [] };
}

export function loadAndValidatePolicy(policyJsonText) {
  if (!policyJsonText || policyJsonText.trim().length === 0) {
    return { policy: DEFAULT_POLICY, errors: [] };
  }
  let doc;
  try {
    doc = parseStrictJson(policyJsonText);
  } catch (err) {
    return { policy: null, errors: [`POLICY_PARSE_ERROR:${err.message}`] };
  }
  const errs = validatePolicySchema(doc);
  if (errs.length > 0) {
    return { policy: null, errors: errs };
  }
  return { policy: doc, errors: [] };
}

export function verifyDetachedSignature({
  manifestDoc,
  signatureText,
  trustedKeyText,
  policy,
  evaluationTimeIso,
}) {
  const errors = [];
  if (!signatureText || signatureText.trim().length === 0) {
    if (policy.require_signature) {
      errors.push("MISSING_REQUIRED_SIGNATURE");
      return {
        disposition: "FAIL",
        signed: false,
        keyEntry: null,
        sigDoc: null,
        errors,
      };
    }
    return {
      disposition: "UNVERIFIED",
      signed: false,
      keyEntry: null,
      sigDoc: null,
      errors: [],
    };
  }

  let sigDoc;
  try {
    sigDoc = parseStrictJson(signatureText);
  } catch (err) {
    errors.push(`SIGNATURE_PARSE_ERROR:${err.message}`);
    return { disposition: "FAIL", signed: true, keyEntry: null, sigDoc: null, errors };
  }
  const sigSchemaErrs = validateDetachedSignatureSchema(sigDoc);
  if (sigSchemaErrs.length > 0) {
    errors.push(...sigSchemaErrs);
    return { disposition: "FAIL", signed: true, keyEntry: null, sigDoc, errors };
  }
  if (!policy.allowed_algorithms.includes(sigDoc.algorithm)) {
    errors.push(`DISALLOWED_SIGNATURE_ALGORITHM:${sigDoc.algorithm}`);
    return { disposition: "FAIL", signed: true, keyEntry: null, sigDoc, errors };
  }

  const trust = resolveTrustRoot(trustedKeyText, sigDoc.key_id);
  if (trust.errors.length > 0) {
    errors.push(...trust.errors);
    return { disposition: "FAIL", signed: true, keyEntry: null, sigDoc, errors };
  }
  if (!trust.configured) {
    if (policy.require_signature) {
      errors.push("TRUST_ROOT_NOT_CONFIGURED");
      return { disposition: "NOT_CONFIGURED", signed: true, keyEntry: null, sigDoc, errors };
    }
    return { disposition: "NOT_CONFIGURED", signed: true, keyEntry: null, sigDoc, errors: [] };
  }

  const keyEntry = trust.keysById.get(sigDoc.key_id);
  if (!keyEntry) {
    errors.push(`UNTRUSTED_KEY_ID:${sigDoc.key_id}`);
    return { disposition: "FAIL", signed: true, keyEntry: null, sigDoc, errors };
  }
  if (keyEntry.purpose !== "signing") {
    errors.push(`KEY_PURPOSE_MISMATCH:${sigDoc.key_id}:expected=signing,got=${keyEntry.purpose}`);
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }
  if (
    policy.trusted_key_ids.length > 0 &&
    !policy.trusted_key_ids.includes(sigDoc.key_id)
  ) {
    errors.push(`KEY_ID_NOT_IN_POLICY_ALLOWLIST:${sigDoc.key_id}`);
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }

  if (keyEntry.public_key_sha256 !== sigDoc.public_key_sha256) {
    errors.push("SIGNATURE_PUBLIC_KEY_SHA256_MISMATCH");
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }

  if (keyEntry.status === "revoked" && policy.reject_revoked_keys) {
    errors.push(`KEY_REVOKED:${sigDoc.key_id}`);
    return { disposition: "REVOKED", signed: true, keyEntry, sigDoc, errors };
  }

  const evalMs = Date.parse(evaluationTimeIso);
  const fromMs = Date.parse(keyEntry.valid_from_utc);
  const untilMs = keyEntry.valid_until_utc ? Date.parse(keyEntry.valid_until_utc) : null;
  if (Number.isNaN(evalMs) || Number.isNaN(fromMs) || (untilMs !== null && Number.isNaN(untilMs))) {
    errors.push("INVALID_KEY_VALIDITY_TIMESTAMP");
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }
  if (evalMs < fromMs || (untilMs !== null && evalMs > untilMs)) {
    if (policy.reject_expired_keys) {
      errors.push(`KEY_OUTSIDE_VALIDITY_WINDOW:${sigDoc.key_id}`);
      return { disposition: "EXPIRED", signed: true, keyEntry, sigDoc, errors };
    }
  }
  if (keyEntry.status === "rotated" && policy.reject_expired_keys && untilMs === null) {
    // A rotated key without explicit grace valid_until_utc fails closed under strict policy
    errors.push(`ROTATED_KEY_WITHOUT_ACTIVE_GRACE_WINDOW:${sigDoc.key_id}`);
    return { disposition: "EXPIRED", signed: true, keyEntry, sigDoc, errors };
  }

  const canonicalPayload = Buffer.from(canonicalizeJcs(manifestDoc), "utf8");
  const payloadSha = sha256Bytes(canonicalPayload);
  if (payloadSha !== sigDoc.payload_sha256) {
    errors.push(`SIGNED_PAYLOAD_SHA256_MISMATCH:expected=${sigDoc.payload_sha256},got=${payloadSha}`);
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }

  const sigOk = verifyZepPayload(canonicalPayload, sigDoc.signature_hex, keyEntry.public_key_hex);
  if (!sigOk) {
    errors.push("ED25519_SIGNATURE_INVALID");
    return { disposition: "FAIL", signed: true, keyEntry, sigDoc, errors };
  }

  return {
    disposition: "PASS",
    signed: true,
    keyEntry,
    sigDoc,
    errors: [],
  };
}
