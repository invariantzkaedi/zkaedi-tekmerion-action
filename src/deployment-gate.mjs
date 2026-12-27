/**
 * Fail-Closed GitHub Custom Deployment Protection Rule Evaluator & Signed Human Approval Helper.
 * Enforces explicit separation between build verification (`authorization: HOLD`) and
 * signed release authorization (`purpose: "release_authorization"`).
 */

import { parseEd25519PublicKeyHex, sha256Bytes, signRawEd25519, verifyRawEd25519 } from "./crypto.mjs";
import { canonicalizeJcs, parseStrictJson } from "./jcs.mjs";
import { resolveTrustRoot } from "./trust.mjs";

export const HUMAN_APPROVAL_SCHEMA = "zkaedi.zep.human_approval/0.1.0";
export const APPROVAL_SIGNATURE_DOMAIN = "ZEP-v0.1.0-APPROVAL\n";
export const GATE_DECISION_SCHEMA = "zkaedi.zep.deployment_gate_decision/0.1.0";

function isIsoUtc(val) {
  return typeof val === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(val) && Number.isFinite(Date.parse(val));
}

function parseDocInput(docOrText, label, reasons) {
  if (!docOrText || (typeof docOrText === "string" && docOrText.trim().length === 0)) {
    reasons.push(`MISSING_${label}`);
    return null;
  }
  if (typeof docOrText === "object") return docOrText;
  try {
    return parseStrictJson(docOrText);
  } catch (err) {
    reasons.push(`${label}_PARSE_ERROR:${err.message}`);
    return null;
  }
}

/**
 * Signs an explicit human release authorization bound to canonical ZEP receipt_sha256 and target environment.
 */
export function signHumanApproval({
  receiptDocOrText,
  environmentName = "production",
  authorizer,
  rationale = "Independent human review completed",
  expiresAtUtc = null,
  signedAtUtc = null,
  privateKeyPem,
  publicKeyHexOrPem,
  keyId = "release-authorizer-v1",
}) {
  if (!authorizer || typeof authorizer !== "string" || !authorizer.trim()) {
    throw new Error("signHumanApproval requires non-empty authorizer");
  }
  const receiptDoc = typeof receiptDocOrText === "string" ? parseStrictJson(receiptDocOrText) : receiptDocOrText;
  const receiptSha256 = sha256Bytes(Buffer.from(canonicalizeJcs(receiptDoc), "utf8"));
  const nowStr = signedAtUtc || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const expStr =
    expiresAtUtc ||
    new Date(Date.parse(nowStr) + 24 * 3600 * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

  const approval = {
    schema_version: HUMAN_APPROVAL_SCHEMA,
    receipt_sha256: receiptSha256,
    collection_sha256: receiptDoc?.artifact?.collection_sha256 || null,
    environment_name: environmentName,
    independent_review: "PASS",
    decision: "APPROVED",
    authorizer: authorizer.trim(),
    rationale,
    reviewed_at_utc: nowStr,
    expires_at_utc: expStr,
  };

  const payloadBytes = Buffer.from(canonicalizeJcs(approval), "utf8");
  const signingInput = Buffer.concat([Buffer.from(APPROVAL_SIGNATURE_DOMAIN, "utf8"), payloadBytes]);
  const pubHex = parseEd25519PublicKeyHex(publicKeyHexOrPem);
  const sigDoc = {
    schema_version: "zkaedi.zep.signature/0.1.0",
    algorithm: "Ed25519",
    domain_separator: APPROVAL_SIGNATURE_DOMAIN,
    key_id: keyId,
    public_key_sha256: sha256Bytes(Buffer.from(pubHex, "hex")),
    payload_sha256: sha256Bytes(payloadBytes),
    signature_hex: signRawEd25519(signingInput, privateKeyPem),
    signed_at_utc: nowStr,
  };
  return { approval, approvalSignature: sigDoc, receiptSha256 };
}

/**
 * Evaluates whether a Deployment Protection Rule may allow deployment (`approved` vs `rejected`).
 * Always fails closed (`rejected`) unless every technical check AND signed human approval verify.
 */
export function evaluateDeploymentGate({
  receiptDocOrText,
  approvalDocOrText = "",
  approvalSignatureDocOrText = "",
  approvalTrustKeyText = "",
  environmentName = "production",
  expectedSubjectDigest = "",
  requireDedicatedAuthorizerPurpose = true,
  nowUtc = null,
}) {
  const evalIso = nowUtc || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const evalMs = Date.parse(evalIso);
  const reasons = [];

  const receipt = parseDocInput(receiptDocOrText, "RECEIPT", reasons);
  let receiptSha256 = null;
  if (receipt) {
    if (receipt.schema_version !== "zkaedi.zep.receipt/0.1.0") {
      reasons.push(`UNSUPPORTED_RECEIPT_SCHEMA:${receipt.schema_version}`);
    }
    try {
      receiptSha256 = sha256Bytes(Buffer.from(canonicalizeJcs(receipt), "utf8"));
    } catch (err) {
      reasons.push(`RECEIPT_CANONICALIZATION_ERROR:${err.message}`);
    }
    const d = receipt.dispositions || {};
    if (d.integrity !== "PASS") reasons.push(`RECEIPT_INTEGRITY_NOT_PASS:${d.integrity || "missing"}`);
    if (d.authenticity !== "PASS") reasons.push(`RECEIPT_AUTHENTICITY_NOT_PASS:${d.authenticity || "missing"}`);
    if (d.qualification !== "PASS") reasons.push(`RECEIPT_QUALIFICATION_NOT_PASS:${d.qualification || "missing"}`);
    if (Array.isArray(receipt.errors) && receipt.errors.length > 0) {
      reasons.push(`RECEIPT_HAS_ERRORS:${receipt.errors.length}`);
    }
    if (expectedSubjectDigest) {
      const colSha = receipt?.artifact?.collection_sha256 || "";
      const itemMatch = Array.isArray(receipt?.artifact?.items) && receipt.artifact.items.some((x) => x.sha256 === expectedSubjectDigest);
      if (colSha !== expectedSubjectDigest && !itemMatch) {
        reasons.push(`SUBJECT_DIGEST_MISMATCH:expected=${expectedSubjectDigest}`);
      }
    }
  }

  const approval = parseDocInput(approvalDocOrText, "HUMAN_APPROVAL", reasons);
  const approvalSig = parseDocInput(approvalSignatureDocOrText, "APPROVAL_SIGNATURE", reasons);

  let authorizer = null;
  let reviewStatus = "PENDING";
  if (approval) {
    if (approval.schema_version !== HUMAN_APPROVAL_SCHEMA) {
      reasons.push(`INVALID_APPROVAL_SCHEMA:${approval.schema_version}`);
    }
    if (receiptSha256 && approval.receipt_sha256 !== receiptSha256) {
      reasons.push("APPROVAL_RECEIPT_SHA256_MISMATCH");
    }
    if (approval.environment_name !== environmentName) {
      reasons.push(`APPROVAL_ENVIRONMENT_MISMATCH:expected=${environmentName},got=${approval.environment_name || "missing"}`);
    }
    if (approval.decision !== "APPROVED") {
      reasons.push(`APPROVAL_DECISION_NOT_APPROVED:${approval.decision || "missing"}`);
    }
    if (approval.independent_review !== "PASS") {
      reviewStatus = approval.independent_review || "FAIL";
      reasons.push(`INDEPENDENT_REVIEW_NOT_PASS:${reviewStatus}`);
    } else {
      reviewStatus = "PASS";
    }
    if (typeof approval.authorizer !== "string" || !approval.authorizer.trim()) {
      reasons.push("MISSING_APPROVAL_AUTHORIZER");
    } else {
      authorizer = approval.authorizer.trim();
    }
    if (!isIsoUtc(approval.expires_at_utc) || Date.parse(approval.expires_at_utc) <= evalMs) {
      reasons.push(`APPROVAL_EXPIRED_OR_INVALID:${approval.expires_at_utc || "missing"}`);
    }
  }

  const root = resolveTrustRoot(approvalTrustKeyText, approvalSig?.key_id || null);
  if (root.errors.length > 0) {
    reasons.push(...root.errors);
  } else if (!root.configured) {
    reasons.push("AUTHORIZER_TRUST_ROOT_NOT_CONFIGURED");
  }

  if (approval && approvalSig && root.configured) {
    const keyEntry = root.keysById.get(approvalSig.key_id);
    if (!keyEntry) {
      reasons.push(`UNTRUSTED_AUTHORIZER_KEY_ID:${approvalSig.key_id}`);
    } else {
      if (requireDedicatedAuthorizerPurpose && root.mode === "trust_store" && keyEntry.purpose !== "release_authorization") {
        reasons.push(`KEY_PURPOSE_SEPARATION_VIOLATION:expected=release_authorization,got=${keyEntry.purpose}`);
      }
      if (keyEntry.status === "revoked") {
        reasons.push(`AUTHORIZER_KEY_REVOKED:${keyEntry.key_id}`);
      }
      if (keyEntry.valid_until_utc && Date.parse(keyEntry.valid_until_utc) <= evalMs) {
        reasons.push(`AUTHORIZER_KEY_EXPIRED:${keyEntry.key_id}`);
      }
      if (keyEntry.public_key_sha256 !== approvalSig.public_key_sha256) {
        reasons.push("AUTHORIZER_PUBKEY_SHA256_MISMATCH");
      }
      const canonBytes = Buffer.from(canonicalizeJcs(approval), "utf8");
      if (sha256Bytes(canonBytes) !== approvalSig.payload_sha256) {
        reasons.push("APPROVAL_PAYLOAD_SHA256_MISMATCH");
      } else {
        const signingInput = Buffer.concat([Buffer.from(APPROVAL_SIGNATURE_DOMAIN, "utf8"), canonBytes]);
        if (!verifyRawEd25519(signingInput, approvalSig.signature_hex, keyEntry.public_key_hex)) {
          reasons.push("APPROVAL_ED25519_SIGNATURE_INVALID");
        }
      }
    }
  }

  const approved = reasons.length === 0;
  return {
    approved,
    decision: {
      schema_version: GATE_DECISION_SCHEMA,
      timestamp_utc: evalIso,
      environment_name: environmentName,
      state: approved ? "approved" : "rejected",
      comment: approved
        ? `APPROVED for '${environmentName}' by '${authorizer}' under verified ZEP receipt ${receiptSha256}`
        : `HOLD/REJECTED for '${environmentName}': ${reasons.join("; ")}`,
      receipt_sha256: receiptSha256,
      independent_review: reviewStatus,
      authorizer: approved ? authorizer : null,
      reasons,
    },
  };
}
