/**
 * Public exports for @zkaedi/tekmerion-action.
 */

export { collectArtifacts, normalizeSafeRelPath } from "./artifacts.mjs";
export {
  buildZepSigningInput,
  deriveHkdfSha256,
  deriveX25519SharedSecret,
  generateEd25519Keypair,
  generateX25519Keypair,
  parseEd25519PublicKeyHex,
  sha256Bytes,
  sha256File,
  signRawEd25519,
  signZepPayload,
  verifyRawEd25519,
  verifyZepPayload,
} from "./crypto.mjs";
export {
  createUnsignedManifest,
  signManifestDetached,
  verifyEvidenceBundle,
  writeReceiptFile,
} from "./engine.mjs";
export { buildDssePae, toInTotoStatement } from "./interop.mjs";
export { assertWellFormedString, canonicalizeJcs, parseStrictJson } from "./jcs.mjs";
export { runPublishedKatSuite } from "./kats.mjs";
export {
  validateDetachedSignatureSchema,
  validateManifestSchema,
  validatePolicySchema,
  validateTrustStoreSchema,
} from "./schema.mjs";
export {
  DEFAULT_POLICY,
  loadAndValidatePolicy,
  resolveTrustRoot,
  verifyDetachedSignature,
} from "./trust.mjs";
export {
  extractX509FulcioClaims,
  verifyRfc6962Inclusion,
  verifySigstoreBundle,
} from "./sigstore.mjs";
export {
  APPROVAL_SIGNATURE_DOMAIN,
  GATE_DECISION_SCHEMA,
  HUMAN_APPROVAL_SCHEMA,
  evaluateDeploymentGate,
  signHumanApproval,
} from "./deployment-gate.mjs";
