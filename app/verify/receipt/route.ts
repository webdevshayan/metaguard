import { NextRequest, NextResponse } from "next/server";
import { makeEngineDb } from "@/lib/engine-db";
import { verifyReceipt } from "@/lib/receipts";
import { decryptSecret } from "@/lib/crypto";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/**
 * GET /verify/receipt?receipt=<token>&api_key=mg_… — online receipt check.
 * (Offline verification with the site's own signing secret is preferred; this
 * endpoint exists for clients that cannot hold the secret, e.g. browsers.)
 */
export async function GET(req: NextRequest) {
  const token = req.nextUrl.searchParams.get("receipt") ?? "";
  const apiKey = ((req.headers.get("authorization") ?? "").replace(/^Bearer /, "")) ||
    (req.nextUrl.searchParams.get("api_key") ?? "");
  if (!token || !apiKey.startsWith("mg_")) {
    return NextResponse.json({ error: { message: "receipt and api_key are required", type: "auth_error" } }, { status: 401 });
  }
  const db = makeEngineDb();
  const site = await resolveSiteByApiKeySafe(db, apiKey);
  if (!site) return NextResponse.json({ error: { message: "invalid API key", type: "auth_error" } }, { status: 401 });

  let signingSecret: string;
  try {
    signingSecret = decryptSecret(site.signingSecretEnc);
  } catch {
    return NextResponse.json({ error: { message: "server key material unavailable", type: "gateway_error" } }, { status: 500 });
  }
  const payload = verifyReceipt(token, signingSecret);
  if (!payload) {
    return NextResponse.json({ valid: false, reason: "invalid signature, malformed token, or expired" }, { status: 400 });
  }
  if (payload.site_id !== site.id) {
    return NextResponse.json({ valid: false, reason: "receipt belongs to a different site" }, { status: 400 });
  }
  return NextResponse.json({
    valid: true,
    receipt_id: payload.receipt_id,
    site_id: payload.site_id,
    event_id: payload.event_id,
    verdict: payload.verdict,
    confidence: payload.confidence,
    issued_at: payload.iat,
    expires_at: payload.exp,
  });
}

async function resolveSiteByApiKeySafe(db: ReturnType<typeof makeEngineDb>, apiKey: string) {
  try {
    const { resolveSiteByApiKey } = await import("@/lib/sites");
    return await resolveSiteByApiKey(db, apiKey);
  } catch {
    return null;
  }
}
