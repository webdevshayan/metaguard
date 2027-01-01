/**
 * Verifiable receipts: compact JWT-like tokens.
 *   header  = b64url({"alg":"HS256","typ":"MGVR"})
 *   payload = b64url({receipt_id, site_id, event_id, verdict, confidence,
 *                     content_hash, iat, exp})
 *   sig     = b64url(HMAC-SHA256(per-site secret, header.payload))
 *
 * Site owners verify offline with their own signing secret (SDK in
 * packages/middleware-js), or online via GET /verify/receipt.
 */
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";

const HEADER = b64url(JSON.stringify({ alg: "HS256", typ: "MGVR" }));

export interface ReceiptPayload {
  receipt_id: string;
  site_id: string;
  event_id: string;
  verdict: "human" | "bot" | "unknown";
  confidence: number;
  content_hash: string;
  iat: number;
  exp: number;
}

function b64url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

export function createReceipt(
  signingSecret: string,
  data: {
    siteId: string;
    eventId: string;
    verdict: "human" | "bot" | "unknown";
    confidence: number;
    contentHash: string;
  },
  ttlSeconds = 90 * 24 * 3600,
): { receiptId: string; token: string; payload: ReceiptPayload } {
  const payload: ReceiptPayload = {
    receipt_id: randomUUID(),
    site_id: data.siteId,
    event_id: data.eventId,
    verdict: data.verdict,
    confidence: data.confidence,
    content_hash: data.contentHash,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + ttlSeconds,
  };
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(createHmac("sha256", signingSecret).update(`${HEADER}.${body}`).digest());
  return { receiptId: payload.receipt_id, token: `${HEADER}.${body}.${sig}`, payload };
}

/** Offline verification: returns the payload or null when invalid/expired. */
export function verifyReceipt(token: string, signingSecret: string): ReceiptPayload | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = createHmac("sha256", signingSecret).update(`${header}.${body}`).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as ReceiptPayload;
    if (typeof payload.exp !== "number" || payload.exp * 1000 < Date.now()) return null;
    if (typeof payload.receipt_id !== "string" || typeof payload.site_id !== "string") return null;
    return payload;
  } catch {
    return null;
  }
}

/** SHA-256 content hash of the canonical verification content. */
export function contentHash(parts: Record<string, unknown>): string {
  return b64url(createHmac("sha256", "mg-content-v1").update(JSON.stringify(parts)).digest());
}
