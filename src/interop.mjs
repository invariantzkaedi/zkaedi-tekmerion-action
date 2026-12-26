/**
 * ZEP-11: Standards interoperability helpers for in-toto Statement v1 and DSSE v1.0 PAE.
 */

export const INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const ZEP_PREDICATE_TYPE = "https://zkaedi.org/zep/receipt/v0.1";
export const DSSE_PAYLOAD_TYPE = "application/vnd.zkaedi.zep.manifest+json";

export function toInTotoStatement(zepReceipt) {
  const items = Array.isArray(zepReceipt?.artifact?.items) ? zepReceipt.artifact.items : [];
  return {
    _type: INTOTO_STATEMENT_TYPE,
    subject: items.map((item) => ({
      name: item.path,
      digest: {
        sha256: item.sha256,
        ...(item.blake3 ? { blake3: item.blake3 } : {}),
      },
    })),
    predicateType: ZEP_PREDICATE_TYPE,
    predicate: {
      schema_version: zepReceipt.schema_version,
      receipt_id: zepReceipt.receipt_id,
      product: zepReceipt.product,
      timestamp_utc: zepReceipt.timestamp_utc,
      evaluator: zepReceipt.evaluator,
      environment: zepReceipt.environment,
      qualification: zepReceipt.qualification,
      dispositions: zepReceipt.dispositions,
      independent_review: zepReceipt.independent_review,
      authorization: zepReceipt.authorization,
      signature: zepReceipt.signature,
      lineage: zepReceipt.lineage,
    },
  };
}

/**
 * Computes DSSE v1.0 Pre-Authentication Encoding (PAE):
 * "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
 */
export function buildDssePae(payloadType, payloadBytes) {
  const typeBuf = Buffer.from(payloadType, "utf8");
  const bodyBuf = Buffer.isBuffer(payloadBytes) ? payloadBytes : Buffer.from(payloadBytes);
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBuf.length} `, "utf8"),
    typeBuf,
    Buffer.from(` ${bodyBuf.length} `, "utf8"),
    bodyBuf,
  ]);
}
