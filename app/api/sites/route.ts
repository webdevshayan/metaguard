import { NextRequest, NextResponse } from "next/server";
import { currentUser, rateLimit, clientIp } from "@/lib/auth";
import { createSite } from "@/lib/sites";
import { makeEngineDb } from "@/lib/engine-db";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

/** List the user's sites with traffic stats (IDOR-safe: userId-scoped). */
export async function GET(req: NextRequest) {
  const userId = currentUser(req);
  if (!userId) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const sites = await makeEngineDb().listSites(userId);
  return NextResponse.json({
    sites: sites.map((s) => ({
      id: s.id,
      name: s.name,
      apiKeyPrefix: s.apiKeyPrefix,
      revoked: s.revoked === 1,
      verificationsToday: s.verificationsToday,
      quotaResetAt: s.quotaResetAt,
      createdAt: s.createdAt,
    })),
  });
}

/** Create a site. Returns the API key + signing secret ONCE. */
export async function POST(req: NextRequest) {
  const userId = currentUser(req);
  if (!userId) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  if (!rateLimit(`mg-site:${clientIp(req)}`, 20, 60_000)) {
    return NextResponse.json({ error: "rate limited" }, { status: 429 });
  }
  let body: { name?: string };
  try {
    body = await req.json();
  } catch {
    body = {};
  }
  const name = (body.name ?? "").trim();
  if (!name) return NextResponse.json({ error: "name is required" }, { status: 400 });
  const result = await createSite(makeEngineDb(), userId, name);
  return NextResponse.json(
    {
      ok: true,
      site_id: result.siteId,
      api_key: result.apiKey,
      signing_secret: result.signingSecret,
      warning: "These are shown once. Store them now — they cannot be retrieved again.",
    },
    { status: 201 },
  );
}

/** Revoke or delete a site. */
export async function PATCH(req: NextRequest) {
  const userId = currentUser(req);
  if (!userId) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const body = (await req.json().catch(() => ({}))) as { site_id?: string; revoked?: boolean };
  if (!body.site_id) return NextResponse.json({ error: "site_id required" }, { status: 400 });
  const site = await makeEngineDb().getSiteForUser(userId, body.site_id);
  if (!site) return NextResponse.json({ error: "not found" }, { status: 404 });
  await makeEngineDb().updateSite(site.id, { revoked: body.revoked ? 1 : 0 });
  return NextResponse.json({ ok: true });
}

export async function DELETE(req: NextRequest) {
  const userId = currentUser(req);
  if (!userId) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const id = req.nextUrl.searchParams.get("id") ?? "";
  if (!id) return NextResponse.json({ error: "id required" }, { status: 400 });
  const ok = await makeEngineDb().deleteSite(userId, id);
  if (!ok) return NextResponse.json({ error: "not found" }, { status: 404 });
  return NextResponse.json({ ok: true });
}

