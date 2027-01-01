import { NextRequest, NextResponse } from "next/server";
import { randomUUID } from "node:crypto";
import { makeEngineDb } from "@/lib/engine-db";
import { checkQuota, resolveSiteByApiKey } from "@/lib/sites";
import { apiKeyRateOk } from "@/lib/auth";
import { detect, type VerifySignals } from "@/lib/detect";
import { contentHash, createReceipt } from "@/lib/receipts";
import { decryptSecret } from "@/lib/crypto";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/**
 * POST /verify — API-key authenticated. Body (all optional except none —
 * signals enrich the verdict): { behavioral?: {pointerMoves, keyEvents,
 * dwellMs}, intervalMs?, tlsFingerprintHash? } Headers + IP are taken from
 * the request itself.
 *
 * Response: { verdict, confidence, receipt_id, receipt, site_id }
 * Also emits a verifiable receipt token (site owners verify offline with
 * their signing secret).
 */
export async function POST(req: NextRequest) {
  const started = Date.now();
  const auth = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "") ||
    req.headers.get("x-api-key") || "";
  if (!auth.startsWith("mg_")) {
    return NextResponse.json({ error: { message: "missing API key", type: "auth_error" } }, { status: 401 });
  }
  const db = makeEngineDb();
  const site = await resolveSiteByApiKey(db, auth);
  if (!site) {
    return NextResponse.json({ error: { message: "invalid API key", type: "auth_error" } }, { status: 401 });
  }
  if (!apiKeyRateOk(site.apiKeyHash)) {
    return NextResponse.json({ error: { message: "rate limited", type: "rate_limit_error" } }, { status: 429 });
  }
  const quota = await checkQuota(db, site);
  // Persist the incremented counter + (possibly) the reset window.
  await db.updateSite(site.id, { verificationsToday: quota.usedToday });

  let body: VerifySignals & { event_id?: string } = {};
  try {
    body = await req.json();
  } catch {
    body = {};
  }

  const signals: VerifySignals = {
    userAgent: req.headers.get("user-agent") ?? undefined,
    headerNames: [...req.headers.keys()],
    tlsFingerprintHash: req.headers.get("x-mg-tls-hash") ?? body.tlsFingerprintHash,
    behavioral: body.behavioral,
    intervalMs: body.intervalMs,
  };
  const verdict = detect(signals);

  const eventId = body.event_id ?? randomUUID();
  const cHash = contentHash({ site: site.id, event: eventId, verdict: verdict.verdict, conf: verdict.confidence });
  let signingSecret = "";
  try {
    signingSecret = decryptSecret(site.signingSecretEnc);
  } catch {
    return NextResponse.json({ error: { message: "server key material unavailable", type: "gateway_error" } }, { status: 500 });
  }
  const receipt = createReceipt(signingSecret, {
    siteId: site.id,
    eventId,
    verdict: verdict.verdict,
    confidence: verdict.confidence,
    contentHash: cHash,
  });

  const requestId = randomUUID();
  await db.insertVerification({
    id: requestId,
    siteId: site.id,
    receivedAt: Date.now(),
    verdict: verdict.verdict,
    confidence: Math.round(verdict.confidence * 1000),
    receiptId: receipt.receiptId,
    signalsJson: JSON.stringify({ reasons: verdict.reasons, intervalMs: signals.intervalMs, behavioral: signals.behavioral ?? null }).slice(0, 1000),
  });
  await db.insertReceipt({
    id: receipt.receiptId,
    siteId: site.id,
    eventId,
    contentHash: cHash,
    signature: receipt.token.split(".")[2],
    createdAt: Date.now(),
  });
  // Overage accounting: free 10k/day, then $0.001/verification (v0 records
  // the overage count for the dashboard; billing integration is v1).
  const billedOverage = Math.max(0, quota.usedToday - 10_000);

  const res = NextResponse.json({
    verdict: verdict.verdict,
    confidence: verdict.confidence,
    receipt_id: receipt.receiptId,
    receipt: receipt.token,
    site_id: site.id,
    quota: { used_today: quota.usedToday, overage_billed: billedOverage },
    latency_ms: Date.now() - started,
  });
  res.headers.set("x-request-id", requestId);
  return res;
}
