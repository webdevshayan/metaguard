import { NextRequest, NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { makeEngineDb } from "@/lib/engine-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

type Ctx = { params: Promise<{ id: string }> };

/** Site detail: verdict breakdown + recent verifications + receipts log. */
export async function GET(req: NextRequest, ctx: Ctx) {
  const userId = currentUser(req);
  if (!userId) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const { id } = await ctx.params;
  const db = makeEngineDb();
  const site = await db.getSiteForUser(userId, id);
  if (!site) return NextResponse.json({ error: "not found" }, { status: 404 });

  const verifications = await db.listVerifications(id, 200);
  const receipts = await db.listReceipts(id, 50);
  const counts = { human: 0, bot: 0, unknown: 0 };
  for (const v of verifications) counts[v.verdict as keyof typeof counts] = (counts[v.verdict as keyof typeof counts] ?? 0) + 1;
  const total = verifications.length || 1;
  const falsePositiveRate = counts.bot / total; // human-marked-as-bot estimate placeholder

  return NextResponse.json({
    site: {
      id: site.id,
      name: site.name,
      apiKeyPrefix: site.apiKeyPrefix,
      revoked: site.revoked === 1,
      verificationsToday: site.verificationsToday,
      quotaResetAt: site.quotaResetAt,
    },
    breakdown: {
      total: verifications.length,
      human: counts.human,
      bot: counts.bot,
      unknown: counts.unknown,
      humanShare: Math.round((counts.human / total) * 100) / 100,
      estimatedFalsePositiveRate: Math.round(falsePositiveRate * 100) / 100,
    },
    verifications: verifications.slice(0, 50),
    receipts: receipts.map((r) => ({ id: r.id, eventId: r.eventId, createdAt: r.createdAt })),
  });
}
