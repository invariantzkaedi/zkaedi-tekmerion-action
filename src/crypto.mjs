/**
 * M02 Cryptographic Foundation using Node.js OpenSSL primitives (`node:crypto`).
 *
 * P0: SHA-256 (artifact identity), Ed25519 (detached evidence authenticity).
 * P1: BLAKE3 optional adapter slot (fails closed unless verified provider loaded).
 * P2: HKDF-SHA256 & X25519 key agreement (strictly isolated from Ed25519 signing).
 */

import crypto from "node:crypto";
import fs from "node:fs";

export const ZEP_SIGNATURE_DOMAIN = "ZEP-v0.1.0-SIG\n";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

export function sha256Bytes(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const chunk = Buffer.allocUnsafe(65536);
    while (true) {
      const n = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (n === 0) break;
      hash.update(chunk.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spkiDer.subarray(ED25519_SPKI_PREFIX.length);
  if (rawPub.length !== 32) {
    throw new Error("Unexpected Ed25519 SPKI public key length");
  }
  const publicKeyHex = rawPub.toString("hex");
  return {
    algorithm: "Ed25519",
    purpose: "signing",
    publicKeyHex,
    publicKeySha256: sha256Bytes(rawPub),
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }),
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

export function parseEd25519PublicKeyHex(hexOrPem) {
  if (typeof hexOrPem !== "string" || hexOrPem.trim().length === 0) {
    throw new Error("EMPTY_PUBLIC_KEY");
  }
  const trimmed = hexOrPem.trim();
  if (trimmed.includes("BEGIN PUBLIC KEY")) {
    const keyObj = crypto.createPublicKey(trimmed);
    if (keyObj.asymmetricKeyType !== "ed25519") {
      throw new Error("UNSUPPORTED_KEY_TYPE");
    }
    const der = keyObj.export({ format: "der", type: "spki" });
    return der.subarray(ED25519_SPKI_PREFIX.length).toString("hex");
  }
  if (!/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error("INVALID_ED25519_PUBLIC_KEY_HEX");
  }
  return trimmed.toLowerCase();
}

export function signRawEd25519(messageBytes, privateKeyPem) {
  const priv = crypto.createPrivateKey(privateKeyPem);
  if (priv.asymmetricKeyType !== "ed25519") {
    throw new Error("Signing requires an Ed25519 private key");
  }
  const sig = crypto.sign(null, Buffer.from(messageBytes), priv);
  return sig.toString("hex");
}

export function verifyRawEd25519(messageBytes, signatureHex, publicKeyHexOrPem) {
  if (typeof signatureHex !== "string" || !/^[0-9a-fA-F]{128}$/.test(signatureHex)) {
    return false;
  }
  const sigBuf = Buffer.from(signatureHex, "hex");
  // Strict RFC 8032 canonical scalar check: S < L (reject signature malleability)
  let sInt = 0n;
  for (let i = 63; i >= 32; i -= 1) {
    sInt = (sInt << 8n) | BigInt(sigBuf[i]);
  }
  if (sInt >= ED25519_L) {
    return false;
  }

  let rawHex;
  try {
    rawHex = parseEd25519PublicKeyHex(publicKeyHexOrPem);
  } catch {
    return false;
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rawHex, "hex")]);
  try {
    const pub = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
    return crypto.verify(null, Buffer.from(messageBytes), pub, sigBuf);
  } catch {
    return false;
  }
}

export function buildZepSigningInput(canonicalPayloadBytes) {
  return Buffer.concat([
    Buffer.from(ZEP_SIGNATURE_DOMAIN, "utf8"),
    Buffer.from(canonicalPayloadBytes),
  ]);
}

export function signZepPayload(canonicalPayloadBytes, privateKeyPem) {
  return signRawEd25519(buildZepSigningInput(canonicalPayloadBytes), privateKeyPem);
}

export function verifyZepPayload(canonicalPayloadBytes, signatureHex, publicKeyHexOrPem) {
  return verifyRawEd25519(buildZepSigningInput(canonicalPayloadBytes), signatureHex, publicKeyHexOrPem);
}

/**
 * P2: RFC 5869 HKDF-SHA256 for purpose-specific symmetric key derivation.
 */
export function deriveHkdfSha256(ikm, salt, info, keyLen) {
  if (!Number.isInteger(keyLen) || keyLen <= 0 || keyLen > 255 * 32) {
    throw new RangeError("Invalid HKDF output key length");
  }
  const out = crypto.hkdfSync("sha256", Buffer.from(ikm), Buffer.from(salt), Buffer.from(info), keyLen);
  return Buffer.from(out).toString("hex");
}

/**
 * P2: RFC 7748 X25519 key agreement (never reused for Ed25519 signing).
 */
export function generateX25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  return {
    algorithm: "X25519",
    purpose: "key_agreement",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }),
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

export function deriveX25519SharedSecret(privateKeyPem, peerPublicKeyPem) {
  const priv = crypto.createPrivateKey(privateKeyPem);
  const pub = crypto.createPublicKey(peerPublicKeyPem);
  if (priv.asymmetricKeyType !== "x25519" || pub.asymmetricKeyType !== "x25519") {
    throw new Error("X25519 key agreement requires x25519 keys");
  }
  return crypto.diffieHellman({ privateKey: priv, publicKey: pub }).toString("hex");
}
