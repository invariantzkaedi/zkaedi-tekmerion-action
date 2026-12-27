/**
 * Offline Sigstore Bundle (.sigstore.json) & DSSEv1 + Fulcio X.509 + RFC 6962 Verifier Bridge.
 * Emits strict `zkaedi.zep.receipt/0.1.0` receipts with decoupled `authorization: HOLD`.
 *
 * Zero external dependencies (`node:crypto` only).
 */

import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { collectArtifacts } from "./artifacts.mjs";
import { sha256Bytes, sha256File } from "./crypto.mjs";
import { ENGINE_VERSION, PRODUCT_NAME } from "./engine.mjs";
import { buildDssePae, INTOTO_STATEMENT_TYPE } from "./interop.mjs";
import { canonicalizeJcs, parseStrictJson } from "./jcs.mjs";

const FULCIO_OID_PREFIX = "1.3.6.1.4.1.57264.1.";

const FULCIO_OID_NAMES = new Map([
  ["1.3.6.1.4.1.57264.1.1", "issuer_v1"],
  ["1.3.6.1.4.1.57264.1.2", "github_workflow_trigger"],
  ["1.3.6.1.4.1.57264.1.3", "github_workflow_sha"],
  ["1.3.6.1.4.1.57264.1.4", "github_workflow_name"],
  ["1.3.6.1.4.1.57264.1.5", "github_workflow_repository"],
  ["1.3.6.1.4.1.57264.1.6", "github_workflow_ref"],
  ["1.3.6.1.4.1.57264.1.8", "issuer_v2"],
  ["1.3.6.1.4.1.57264.1.9", "build_signer_uri"],
  ["1.3.6.1.4.1.57264.1.10", "build_signer_digest"],
  ["1.3.6.1.4.1.57264.1.11", "runner_environment"],
  ["1.3.6.1.4.1.57264.1.12", "source_repository_uri"],
  ["1.3.6.1.4.1.57264.1.13", "source_repository_digest"],
  ["1.3.6.1.4.1.57264.1.14", "source_repository_ref"],
  ["1.3.6.1.4.1.57264.1.15", "source_repository_identifier"],
  ["1.3.6.1.4.1.57264.1.16", "source_repository_owner_uri"],
  ["1.3.6.1.4.1.57264.1.17", "source_repository_owner_identifier"],
  ["1.3.6.1.4.1.57264.1.18", "build_config_uri"],
  ["1.3.6.1.4.1.57264.1.19", "build_config_digest"],
  ["1.3.6.1.4.1.57264.1.20", "build_trigger"],
  ["1.3.6.1.4.1.57264.1.21", "run_invocation_uri"],
  ["1.3.6.1.4.1.57264.1.22", "source_repository_visibility_at_signing"],
]);

function readDerTlv(buf, offset, limit = buf.length) {
  if (offset >= limit) throw new Error("DER_TRUNCATED");
  const tag = buf[offset];
  let idx = offset + 1;
  if (idx >= limit) throw new Error("DER_MISSING_LENGTH");
  let len = buf[idx];
  idx += 1;
  if (len & 0x80) {
    const octets = len & 0x7f;
    if (octets === 0 || octets > 4 || idx + octets > limit) {
      throw new Error("DER_INVALID_LENGTH");
    }
    len = 0;
    for (let i = 0; i < octets; i += 1) {
      len = (len << 8) | buf[idx + i];
    }
    idx += octets;
  }
  const end = idx + len;
  if (end > limit) throw new Error("DER_LENGTH_OUT_OF_BOUNDS");
  return { tag, headerStart: offset, contentStart: idx, end, content: buf.subarray(idx, end) };
}

function decodeOidBytes(bytes) {
  if (!bytes.length) throw new Error("EMPTY_OID");
  const first = bytes[0];
  const arcs = [Math.floor(first / 40), first % 40];
  let val = 0n;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i];
    val = (val << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(Number(val));
      val = 0n;
    }
  }
  return arcs.join(".");
}

function decodeDerString(bytes) {
  if (!bytes.length) return "";
  const firstTag = bytes[0];
  if (firstTag === 0x0c || firstTag === 0x16 || firstTag === 0x13) {
    try {
      const inner = readDerTlv(bytes, 0, bytes.length);
      if (inner.end === bytes.length) {
        return inner.content.toString("utf8");
      }
    } catch {
      // Fallback to raw UTF-8 string encoding used in Fulcio v1 extensions.
    }
  }
  return bytes.toString("utf8");
}

function decodeSanUris(bytes) {
  const uris = [];
  const seq = readDerTlv(bytes, 0, bytes.length);
  if (seq.tag !== 0x30) return uris;
  let pos = seq.contentStart;
  while (pos < seq.end) {
    const item = readDerTlv(bytes, pos, seq.end);
    if (item.tag === 0x86) {
      uris.push(item.content.toString("utf8"));
    }
    pos = item.end;
  }
  return uris;
}

/**
 * Extracts SubjectAltName URIs and Fulcio OIDC X.509 v3 extensions without OpenSSL subprocesses.
 */
export function extractX509FulcioClaims(x509Cert) {
  const der = x509Cert.raw;
  const certSeq = readDerTlv(der, 0, der.length);
  const tbs = readDerTlv(der, certSeq.contentStart, certSeq.end);
  const claims = { san_uris: [], oids: {} };

  let pos = tbs.contentStart;
  while (pos < tbs.end) {
    const field = readDerTlv(der, pos, tbs.end);
    if (field.tag === 0xa3) {
      const extSeq = readDerTlv(der, field.contentStart, field.end);
      let ePos = extSeq.contentStart;
      while (ePos < extSeq.end) {
        const ext = readDerTlv(der, ePos, extSeq.end);
        const oidTlv = readDerTlv(der, ext.contentStart, ext.end);
        const oid = decodeOidBytes(oidTlv.content);
        let nextTlv = readDerTlv(der, oidTlv.end, ext.end);
        if (nextTlv.tag === 0x01) {
          nextTlv = readDerTlv(der, nextTlv.end, ext.end);
        }
        if (oid === "2.5.29.17") {
          claims.san_uris.push(...decodeSanUris(nextTlv.content));
        } else if (oid.startsWith(FULCIO_OID_PREFIX)) {
          const val = decodeDerString(nextTlv.content);
          claims.oids[oid] = val;
          const alias = FULCIO_OID_NAMES.get(oid);
          if (alias) claims[alias] = val;
        }
        ePos = ext.end;
      }
      break;
    }
    pos = field.end;
  }
  return claims;
}

function hashMerkleLeaf(leafBytes) {
  return crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), leafBytes])).digest();
}

function hashMerkleChildren(left, right) {
  return crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), left, right])).digest();
}

function bitLength(n) {
  let bits = 0;
  let v = n;
  while (v > 0) {
    v >>= 1;
    bits += 1;
  }
  return bits;
}

function popCount(n) {
  let c = 0;
  let v = n;
  while (v > 0) {
    c += v & 1;
    v >>= 1;
  }
  return c;
}

function normalizeDigestBuffer(hashSpec) {
  if (typeof hashSpec !== "string" || hashSpec.length === 0) {
    throw new Error("EMPTY_MERKLE_HASH");
  }
  if (/^[0-9a-fA-F]{64}$/.test(hashSpec)) {
    return Buffer.from(hashSpec, "hex");
  }
  const b = Buffer.from(hashSpec, "base64");
  if (b.length !== 32) {
    throw new Error("INVALID_MERKLE_HASH_LENGTH");
  }
  return b;
}

/**
 * Verifies an RFC 6962 / Trillian inclusion proof mathematically against expected rootHash.
 */
export function verifyRfc6962Inclusion({ leafBytes, logIndex, treeSize, hashes, expectedRootHash }) {
  if (!Number.isInteger(logIndex) || !Number.isInteger(treeSize) || logIndex < 0 || treeSize <= 0 || logIndex >= treeSize) {
    return { ok: false, reason: "INVALID_LOG_INDEX_OR_TREE_SIZE", computedRootHex: null };
  }
  if (!Array.isArray(hashes)) {
    return { ok: false, reason: "MISSING_INCLUSION_HASHES", computedRootHex: null };
  }

  let expectedRoot;
  let proofBufs;
  try {
    expectedRoot = normalizeDigestBuffer(expectedRootHash);
    proofBufs = hashes.map(normalizeDigestBuffer);
  } catch (err) {
    return { ok: false, reason: `MALFORMED_MERKLE_HASH:${err.message}`, computedRootHex: null };
  }

  const inner = bitLength(logIndex ^ (treeSize - 1));
  const border = popCount(logIndex >> inner);
  if (proofBufs.length !== inner + border) {
    return {
      ok: false,
      reason: `MERKLE_PROOF_LENGTH_MISMATCH:expected=${inner + border},got=${proofBufs.length}`,
      computedRootHex: null,
    };
  }

  let root = hashMerkleLeaf(leafBytes);
  let idx = 0;
  for (let i = 0; i < inner; i += 1) {
    const sibling = proofBufs[idx];
    idx += 1;
    if (((logIndex >> i) & 1) === 1) {
      root = hashMerkleChildren(sibling, root);
    } else {
      root = hashMerkleChildren(root, sibling);
    }
  }
  let rem = logIndex >> inner;
  while (rem > 0) {
    if ((rem & 1) === 1) {
      const sibling = proofBufs[idx];
      idx += 1;
      root = hashMerkleChildren(sibling, root);
    }
    rem >>= 1;
  }

  const computedRootHex = root.toString("hex");
  const expectedRootHex = expectedRoot.toString("hex");
  return {
    ok: computedRootHex === expectedRootHex,
    reason: computedRootHex === expectedRootHex ? null : `MERKLE_ROOT_MISMATCH:expected=${expectedRootHex},got=${computedRootHex}`,
    computedRootHex,
  };
}

function parseTrustedRootMaterial(inputText, allowEnterpriseCa = false, evalTimeMs = Date.now()) {
  const trimmed = (inputText || "").trim();
  if (!trimmed) {
    return { configured: false, rootCerts: [], tlogKeys: new Map(), filteredEnterpriseCount: 0, errors: [] };
  }
  if (trimmed.includes("-----BEGIN CERTIFICATE-----")) {
    const matches = trimmed.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [];
    return {
      configured: matches.length > 0,
      rootCerts: matches.map((pem) => new crypto.X509Certificate(pem)),
      tlogKeys: new Map(),
      filteredEnterpriseCount: 0,
      errors: matches.length > 0 ? [] : ["TRUSTED_CA_PEM_EMPTY"],
    };
  }

  const rootCerts = [];
  const tlogKeys = new Map();
  let filteredEnterpriseCount = 0;
  try {
    const lines = trimmed.startsWith("[")
      ? parseStrictJson(trimmed)
      : trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).map((l) => parseStrictJson(l));
    const docs = Array.isArray(lines) ? lines : [lines];
    for (const doc of docs) {
      if (Array.isArray(doc?.certificateAuthorities)) {
        for (const ca of doc.certificateAuthorities) {
          const uri = String(ca?.uri || "");
          const isPublicFulcio = uri === "https://fulcio.sigstore.dev";
          if (!isPublicFulcio && !allowEnterpriseCa) {
            if (uri) filteredEnterpriseCount += 1;
            continue;
          }
          const vfStart = ca?.validFor?.start ? Date.parse(ca.validFor.start) : null;
          const vfEnd = ca?.validFor?.end ? Date.parse(ca.validFor.end) : null;
          if (vfStart !== null && Number.isFinite(vfStart) && evalTimeMs < vfStart) continue;
          if (vfEnd !== null && Number.isFinite(vfEnd) && evalTimeMs > vfEnd) continue;
          for (const c of ca?.certChain?.certificates || []) {
            if (typeof c?.rawBytes === "string") {
              rootCerts.push(new crypto.X509Certificate(Buffer.from(c.rawBytes, "base64")));
            }
          }
        }
      }
      if (Array.isArray(doc?.tlogs)) {
        for (const tl of doc.tlogs) {
          const baseUrl = String(tl?.baseUrl || "");
          if (!allowEnterpriseCa && !baseUrl.includes("rekor.sigstore.dev")) continue;
          const rawPubB64 = tl?.publicKey?.rawBytes;
          const keyIdB64 = tl?.logId?.keyId;
          if (typeof rawPubB64 === "string" && typeof keyIdB64 === "string") {
            const logIdHex = Buffer.from(keyIdB64, "base64").toString("hex");
            const pubKey = crypto.createPublicKey({
              key: Buffer.from(rawPubB64, "base64"),
              format: "der",
              type: "spki",
            });
            tlogKeys.set(logIdHex, { baseUrl, logIdHex, pubKey });
          }
        }
      }
    }
  } catch (err) {
    return { configured: false, rootCerts: [], tlogKeys: new Map(), filteredEnterpriseCount: 0, errors: [`TRUSTED_ROOT_PARSE_ERROR:${err.message}`] };
  }
  return {
    configured: rootCerts.length > 0 || tlogKeys.size > 0,
    rootCerts,
    tlogKeys,
    filteredEnterpriseCount,
    errors: rootCerts.length === 0 ? ["TRUSTED_CA_NONE_MATCHED_DOMAIN"] : [],
  };
}

function selectDsseVerifyAlgorithm(publicKey) {
  if (publicKey.asymmetricKeyType === "ed25519") return null;
  if (publicKey.asymmetricKeyType === "ec") {
    const curve = publicKey.asymmetricKeyDetails?.namedCurve;
    if (curve === "secp384r1" || curve === "P-384") return "sha384";
    if (curve === "secp521r1" || curve === "P-521") return "sha512";
    return "sha256";
  }
  return "sha256";
}

function verifyX509ChainAgainstRoots(chainCerts, rootCerts, evalTimeMs) {
  if (chainCerts.length === 0) return { ok: false, reason: "EMPTY_CERT_CHAIN" };
  for (let i = 0; i < chainCerts.length; i += 1) {
    const c = chainCerts[i];
    const notBefore = Date.parse(c.validFrom);
    const notAfter = Date.parse(c.validTo);
    if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || evalTimeMs < notBefore || evalTimeMs > notAfter) {
      return { ok: false, reason: `CERT_OUTSIDE_VALIDITY_WINDOW:${c.subject}` };
    }
    const candidates = i + 1 < chainCerts.length ? [chainCerts[i + 1], ...rootCerts] : rootCerts;
    let verifiedByParent = false;
    for (const parent of candidates) {
      try {
        const pNb = Date.parse(parent.validFrom);
        const pNa = Date.parse(parent.validTo);
        if (evalTimeMs >= pNb && evalTimeMs <= pNa && c.checkIssued(parent) && c.verify(parent.publicKey)) {
          verifiedByParent = true;
          break;
        }
      } catch {
        // Continue checking candidate parents.
      }
    }
    if (!verifiedByParent) {
      return { ok: false, reason: `CERT_CHAIN_UNTRUSTED:${c.subject}` };
    }
  }
  const top = chainCerts[chainCerts.length - 1];
  const anchored = rootCerts.some((r) => {
    try {
      return (top.fingerprint256 === r.fingerprint256) || (top.checkIssued(r) && top.verify(r.publicKey));
    } catch {
      return false;
    }
  });
  return anchored ? { ok: true, reason: null } : { ok: false, reason: "CERT_NOT_ANCHORED_TO_TRUSTED_CA" };
}

function parseCheckpointNote(envelopeText) {
  if (typeof envelopeText !== "string" || !envelopeText.trim()) return null;
  const norm = envelopeText.replace(/\r\n/g, "\n");
  const splitIdx = norm.indexOf("\n\n");
  const bodyPart = splitIdx >= 0 ? norm.slice(0, splitIdx) : norm;
  const sigPart = splitIdx >= 0 ? norm.slice(splitIdx + 2) : "";
  const lines = bodyPart.split("\n");
  if (lines.length < 3) return null;
  const sigs = [];
  for (const sLine of sigPart.split("\n")) {
    const trimmed = sLine.trim();
    if (trimmed.startsWith("\u2014 ")) {
      const rest = trimmed.slice(2).trim();
      const sp = rest.lastIndexOf(" ");
      if (sp > 0) {
        sigs.push({ name: rest.slice(0, sp), b64: rest.slice(sp + 1) });
      }
    }
  }
  return {
    origin: lines[0],
    treeSize: Number(lines[1]),
    rootB64: lines[2],
    signedBodyBytes: Buffer.from(`${bodyPart}\n`, "utf8"),
    signatures: sigs,
  };
}

/**
 * Verifies an offline GitHub / Sigstore bundle against local artifact bytes, optional CA PEM roots,
 * repository/workflow constraints, and RFC 6962 Rekor inclusion proofs.
 */
export function verifySigstoreBundle({
  artifactPath,
  bundleDocOrText,
  trustedCaPem = "",
  allowEnterpriseCa = false,
  expectedRepo = "",
  expectedWorkflow = "",
  expectedDigest = "",
  requireGithubHosted = false,
  requirePublicVisibility = false,
  evaluationTimeUtc = null,
}) {
  const ts = evaluationTimeUtc || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const errors = [];
  const checksExecuted = [
    "artifact_digest_match",
    "dsse_pae_signature",
    "oidc_certificate_claims",
    "tlog_rfc6962_inclusion",
    "x509_ca_chain",
  ];
  const passedChecks = [];
  const failedChecks = [];

  let observed = null;
  try {
    observed = collectArtifacts(artifactPath);
  } catch (err) {
    errors.push(`ARTIFACT_COLLECTION_ERROR:${err.message}`);
  }

  let bundle = null;
  let bundleSha256 = null;
  try {
    if (typeof bundleDocOrText === "string") {
      bundleSha256 = sha256Bytes(Buffer.from(bundleDocOrText, "utf8"));
      bundle = parseStrictJson(bundleDocOrText);
    } else if (bundleDocOrText && typeof bundleDocOrText === "object") {
      bundle = bundleDocOrText;
      bundleSha256 = sha256Bytes(Buffer.from(canonicalizeJcs(bundle), "utf8"));
    } else {
      errors.push("MISSING_SIGSTORE_BUNDLE");
    }
  } catch (err) {
    errors.push(`SIGSTORE_BUNDLE_PARSE_ERROR:${err.message}`);
  }

  let statement = null;
  let payloadBytes = null;
  let sigBytes = null;
  let leafCert = null;
  let chainCerts = [];
  let claims = null;
  let tlogEntry = null;
  let dsseOk = false;
  let digestMatchOk = false;
  let claimsOk = false;
  let merkleOk = false;
  let caChainOk = false;
  let integratedTimeIso = ts;
  let integratedTimeMs = Date.parse(ts);

  // 1. Parse DSSE envelope & in-toto Statement
  const dsse = bundle?.dsseEnvelope;
  if (bundle && (!dsse || typeof dsse.payload !== "string" || !Array.isArray(dsse.signatures) || dsse.signatures.length === 0)) {
    errors.push("MISSING_OR_INVALID_DSSE_ENVELOPE");
  } else if (dsse) {
    try {
      payloadBytes = Buffer.from(dsse.payload, "base64");
      statement = parseStrictJson(payloadBytes.toString("utf8"));
      if (statement?._type !== INTOTO_STATEMENT_TYPE) {
        errors.push(`UNSUPPORTED_INTOTO_STATEMENT_TYPE:${statement?._type || "missing"}`);
      }
      sigBytes = Buffer.from(dsse.signatures[0].sig || "", "base64");
      if (!sigBytes.length) {
        errors.push("EMPTY_DSSE_SIGNATURE");
      }
    } catch (err) {
      errors.push(`DSSE_PAYLOAD_PARSE_ERROR:${err.message}`);
    }
  }

  // 2. Match local artifact SHA-256 against statement.subject[]
  if (observed && statement && Array.isArray(statement.subject)) {
    const subjBySha = new Map();
    for (const s of statement.subject) {
      const sha = s?.digest?.sha256;
      if (typeof sha === "string") subjBySha.set(sha.toLowerCase(), s.name || "");
    }
    const unmatched = observed.items.filter((item) => !subjBySha.has(item.sha256));
    if (observed.items.length === 0 || unmatched.length > 0) {
      errors.push(`SIGSTORE_SUBJECT_DIGEST_MISMATCH:${unmatched.map((u) => u.path).join(",") || "no_artifacts"}`);
      failedChecks.push("artifact_digest_match");
    } else {
      digestMatchOk = true;
      passedChecks.push("artifact_digest_match");
    }
  } else {
    if (!errors.some((e) => e.startsWith("ARTIFACT_"))) {
      errors.push("SIGSTORE_SUBJECT_MISSING");
    }
    failedChecks.push("artifact_digest_match");
  }

  // 3. Extract signing leaf X.509 certificate & chain
  const vm = bundle?.verificationMaterial;
  const certB64List = [];
  if (typeof vm?.certificate?.rawBytes === "string") {
    certB64List.push(vm.certificate.rawBytes);
  }
  if (Array.isArray(vm?.x509CertificateChain?.certificates)) {
    for (const c of vm.x509CertificateChain.certificates) {
      if (typeof c?.rawBytes === "string") certB64List.push(c.rawBytes);
    }
  }
  if (certB64List.length === 0) {
    errors.push("MISSING_SIGNING_CERTIFICATE");
  } else {
    try {
      chainCerts = certB64List.map((b64) => new crypto.X509Certificate(Buffer.from(b64, "base64")));
      leafCert = chainCerts[0];
      claims = extractX509FulcioClaims(leafCert);
    } catch (err) {
      errors.push(`INVALID_X509_CERTIFICATE:${err.message}`);
    }
  }

  // 4. Verify DSSEv1 PAE signature using leaf certificate public key
  if (dsse && payloadBytes && sigBytes?.length && leafCert) {
    try {
      const pae = buildDssePae(dsse.payloadType || "application/vnd.in-toto+json", payloadBytes);
      const hashAlg = selectDsseVerifyAlgorithm(leafCert.publicKey);
      dsseOk = crypto.verify(hashAlg, pae, leafCert.publicKey, sigBytes);
      if (dsseOk) {
        passedChecks.push("dsse_pae_signature");
      } else {
        errors.push("DSSE_SIGNATURE_INVALID");
        failedChecks.push("dsse_pae_signature");
      }
    } catch (err) {
      errors.push(`DSSE_VERIFY_ERROR:${err.message}`);
      failedChecks.push("dsse_pae_signature");
    }
  } else {
    failedChecks.push("dsse_pae_signature");
  }

  // 5. Verify RFC 6962 Rekor inclusion proof, checkpoint, SET signature, and entry timestamp
  const parsedTrustEarly = parseTrustedRootMaterial(
    trustedCaPem,
    allowEnterpriseCa,
    Array.isArray(vm?.tlogEntries) && vm.tlogEntries[0]?.integratedTime
      ? Number(vm.tlogEntries[0].integratedTime) * 1000
      : integratedTimeMs,
  );
  if (Array.isArray(vm?.tlogEntries) && vm.tlogEntries.length > 0) {
    tlogEntry = vm.tlogEntries[0];
    const integSec = Number(tlogEntry.integratedTime);
    if (Number.isFinite(integSec) && integSec > 0) {
      integratedTimeMs = integSec * 1000;
      integratedTimeIso = new Date(integratedTimeMs).toISOString().replace(/\.\d{3}Z$/, "Z");
    }
    const proof = tlogEntry.inclusionProof;
    if (!proof || typeof tlogEntry.canonicalizedBody !== "string") {
      errors.push("TLOG_MISSING_INCLUSION_PROOF");
      failedChecks.push("tlog_rfc6962_inclusion");
    } else {
      const leafBytes = Buffer.from(tlogEntry.canonicalizedBody, "base64");
      const merkleRes = verifyRfc6962Inclusion({
        leafBytes,
        logIndex: Number(proof.logIndex),
        treeSize: Number(proof.treeSize),
        hashes: proof.hashes || [],
        expectedRootHash: proof.rootHash || "",
      });
      let checkpointConsistent = true;
      let tlogSigValid = true;
      const entryLogIdHex = typeof tlogEntry?.logId?.keyId === "string"
        ? (/^[0-9a-fA-F]{64}$/.test(tlogEntry.logId.keyId)
          ? tlogEntry.logId.keyId.toLowerCase()
          : Buffer.from(tlogEntry.logId.keyId, "base64").toString("hex"))
        : "";
      const matchedTlogKey = entryLogIdHex ? parsedTrustEarly.tlogKeys.get(entryLogIdHex) : null;

      if (proof.checkpoint?.envelope) {
        const note = parseCheckpointNote(proof.checkpoint.envelope);
        if (!note || note.treeSize !== Number(proof.treeSize)) {
          checkpointConsistent = false;
          errors.push("TLOG_CHECKPOINT_TREESIZE_MISMATCH");
        } else {
          const noteRootHex = normalizeDigestBuffer(note.rootB64).toString("hex");
          if (noteRootHex !== merkleRes.computedRootHex) {
            checkpointConsistent = false;
            errors.push("TLOG_CHECKPOINT_ROOT_MISMATCH");
          }
          if (matchedTlogKey && note.signatures.length > 0) {
            const keyHint = Buffer.from(entryLogIdHex.slice(0, 8), "hex");
            let verifiedCheckpointSig = false;
            for (const s of note.signatures) {
              const rawSig = Buffer.from(s.b64, "base64");
              if (rawSig.length > 4 && rawSig.subarray(0, 4).equals(keyHint)) {
                const alg = selectDsseVerifyAlgorithm(matchedTlogKey.pubKey);
                if (crypto.verify(alg, note.signedBodyBytes, matchedTlogKey.pubKey, rawSig.subarray(4))) {
                  verifiedCheckpointSig = true;
                  break;
                }
              }
            }
            if (!verifiedCheckpointSig) {
              tlogSigValid = false;
              errors.push("TLOG_CHECKPOINT_SIGNATURE_INVALID");
            }
          }
        }
      }
      if (matchedTlogKey && typeof tlogEntry?.inclusionPromise?.signedEntryTimestamp === "string") {
        const setPayload = Buffer.from(
          canonicalizeJcs({
            body: tlogEntry.canonicalizedBody,
            integratedTime: Number(tlogEntry.integratedTime),
            logID: entryLogIdHex,
            logIndex: Number(tlogEntry.logIndex),
          }),
          "utf8",
        );
        const setSigBuf = Buffer.from(tlogEntry.inclusionPromise.signedEntryTimestamp, "base64");
        const setAlg = selectDsseVerifyAlgorithm(matchedTlogKey.pubKey);
        if (!crypto.verify(setAlg, setPayload, matchedTlogKey.pubKey, setSigBuf)) {
          tlogSigValid = false;
          errors.push("TLOG_SET_SIGNATURE_INVALID");
        }
      }
      if (!merkleRes.ok) {
        errors.push(`TLOG_INCLUSION_INVALID:${merkleRes.reason}`);
      }
      // Cross-bind entry body DSSE signature against bundle's dsseEnvelope when hashedrekord/dsse body is JSON
      let entrySigBound = true;
      try {
        const entryJson = parseStrictJson(leafBytes.toString("utf8"));
        const b64Sig = entryJson?.spec?.signature?.content || entryJson?.spec?.signatures?.[0]?.signature;
        const envB64Sig = dsse?.signatures?.[0]?.sig;
        const envPayloadHash = payloadBytes ? sha256Bytes(payloadBytes) : null;
        const entryPayloadHash = entryJson?.spec?.payloadHash?.value;
        if (b64Sig && envB64Sig && b64Sig !== envB64Sig && Buffer.from(b64Sig, "base64").toString("base64") !== envB64Sig) {
          entrySigBound = false;
          errors.push("TLOG_ENTRY_SIGNATURE_MISMATCH");
        }
        if (entryPayloadHash && envPayloadHash && entryPayloadHash.toLowerCase() !== envPayloadHash.toLowerCase()) {
          entrySigBound = false;
          errors.push("TLOG_ENTRY_PAYLOAD_HASH_MISMATCH");
        }
      } catch {
        // Accept non-JSON leaf format only if Merkle proof matched directly.
      }
      merkleOk = merkleRes.ok && checkpointConsistent && tlogSigValid && entrySigBound;
      if (merkleOk) passedChecks.push("tlog_rfc6962_inclusion");
      else failedChecks.push("tlog_rfc6962_inclusion");
    }
  } else {
    errors.push("TLOG_ENTRY_MISSING");
    failedChecks.push("tlog_rfc6962_inclusion");
  }

  // 6. Verify Fulcio OIDC claims against expected policy constraints
  if (claims) {
    const claimErrs = [];
    const repoUri = claims.source_repository_uri || (claims.github_workflow_repository ? `https://github.com/${claims.github_workflow_repository}` : "");
    if (expectedRepo) {
      const expFull = expectedRepo.startsWith("https://") ? expectedRepo : `https://github.com/${expectedRepo}`;
      if (repoUri !== expFull) {
        claimErrs.push(`OIDC_REPO_MISMATCH:expected=${expFull},got=${repoUri || "missing"}`);
      }
    }
    if (expectedWorkflow) {
      const signerText = claims.san_uris.join(" ") + " " + (claims.build_signer_uri || "");
      if (!signerText.includes(expectedWorkflow)) {
        claimErrs.push(`OIDC_WORKFLOW_MISMATCH:expected=${expectedWorkflow}`);
      }
    }
    if (expectedDigest) {
      const certDigest = claims.source_repository_digest || claims.github_workflow_sha || "";
      if (certDigest !== expectedDigest) {
        claimErrs.push(`OIDC_DIGEST_MISMATCH:expected=${expectedDigest},got=${certDigest || "missing"}`);
      }
    }
    if (requireGithubHosted && claims.runner_environment !== "github-hosted") {
      claimErrs.push(`OIDC_NON_GITHUB_HOSTED_RUNNER:${claims.runner_environment || "missing"}`);
    }
    if (requirePublicVisibility && claims.source_repository_visibility_at_signing !== "public") {
      claimErrs.push(`OIDC_VISIBILITY_NOT_PUBLIC:${claims.source_repository_visibility_at_signing || "missing"}`);
    }
    errors.push(...claimErrs);
    claimsOk = claimErrs.length === 0;
    if (claimsOk) passedChecks.push("oidc_certificate_claims");
    else failedChecks.push("oidc_certificate_claims");
  } else {
    failedChecks.push("oidc_certificate_claims");
  }

  // 7. Verify X.509 certificate chain against explicitly supplied trusted CA roots / trusted_root.json
  let authenticityDisp = "UNVERIFIED";
  if (typeof trustedCaPem === "string" && trustedCaPem.trim().length > 0 && chainCerts.length > 0) {
    const trustMat = parseTrustedRootMaterial(trustedCaPem, allowEnterpriseCa, integratedTimeMs);
    if (trustMat.errors.length > 0 || trustMat.rootCerts.length === 0) {
      errors.push(...(trustMat.errors.length > 0 ? trustMat.errors : ["TRUSTED_CA_PEM_EMPTY"]));
      failedChecks.push("x509_ca_chain");
      authenticityDisp = "FAIL";
    } else {
      const chainRes = verifyX509ChainAgainstRoots(chainCerts, trustMat.rootCerts, integratedTimeMs);
      if (chainRes.ok) {
        caChainOk = true;
        passedChecks.push("x509_ca_chain");
        authenticityDisp = dsseOk && merkleOk ? "PASS" : "FAIL";
      } else {
        errors.push(chainRes.reason);
        failedChecks.push("x509_ca_chain");
        authenticityDisp = chainRes.reason.startsWith("CERT_OUTSIDE") ? "EXPIRED" : "FAIL";
      }
    }
  } else {
    errors.push("TRUST_CA_NOT_CONFIGURED");
    failedChecks.push("x509_ca_chain");
    authenticityDisp = dsseOk ? "UNVERIFIED" : "FAIL";
  }

  const qualDisp = failedChecks.length === 0 ? "PASS" : "FAIL";
  const integrityDisp = digestMatchOk ? "PASS" : "FAIL";

  const receipt = {
    schema_version: "zkaedi.zep.receipt/0.1.0",
    receipt_id: `zep-${(bundleSha256 || sha256Bytes(Buffer.from(ts, "utf8"))).slice(0, 16)}`,
    product: PRODUCT_NAME,
    timestamp_utc: ts,
    subject: {
      name: observed?.items?.[0]?.path || (artifactPath ? path.basename(path.resolve(artifactPath)) : "unknown"),
      kind: observed?.kind || "file",
      ...(claims?.source_repository_digest ? { source_commit: claims.source_repository_digest } : {}),
    },
    artifact: {
      manifest_sha256: bundleSha256,
      collection_sha256: observed?.collectionSha256 || null,
      items: observed?.items || [],
    },
    evaluator: {
      name: PRODUCT_NAME,
      version: ENGINE_VERSION,
      language: "JavaScript-ESM",
      entrypoint_sha256: sha256File(fileURLToPath(import.meta.url)),
    },
    environment: {
      os: `${os.platform()}-${os.release()}`,
      arch: os.arch(),
      runtime: `node-${process.version}`,
      offline: true,
    },
    qualification: {
      scope: "sigstore_bundle_offline_verification",
      tests_executed: checksExecuted,
      passed: passedChecks,
      failed: failedChecks,
      skipped: [],
      unknowns: caChainOk ? [] : ["TRUST_CA_ROOT_NOT_VERIFIED"],
      status: qualDisp,
    },
    dispositions: {
      integrity: integrityDisp,
      authenticity: authenticityDisp,
      qualification: qualDisp,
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
      signed: Boolean(dsse && sigBytes?.length),
      algorithm: leafCert ? leafCert.publicKey.asymmetricKeyType : null,
      key_id: claims?.san_uris?.[0] || leafCert?.fingerprint256 || null,
      public_key_sha256: leafCert ? sha256Bytes(leafCert.publicKey.export({ format: "der", type: "spki" })) : null,
      signed_payload_sha256: payloadBytes ? sha256Bytes(payloadBytes) : null,
      value: sigBytes ? sigBytes.toString("hex") : null,
    },
    lineage: {
      parent_receipt_sha256: null,
      chain_seq: 0,
    },
    errors,
  };

  return {
    ok: errors.length === 0 && integrityDisp === "PASS" && authenticityDisp === "PASS" && qualDisp === "PASS",
    receipt,
    receiptSha256: sha256Bytes(Buffer.from(canonicalizeJcs(receipt), "utf8")),
    sigstore: {
      predicateType: statement?.predicateType || null,
      claims,
      tlog_integrated_time_utc: tlogEntry ? integratedTimeIso : null,
      tlog_log_index: tlogEntry?.logIndex ?? null,
    },
  };
}
