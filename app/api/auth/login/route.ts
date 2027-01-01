import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb, schema } from "@/db";
import {
  USER_COOKIE,
  clientIp,
  cookieSecure,
  makeSessionCookie,
  rateLimit,
  verifyPassword,
} from "@/lib/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  if (!rateLimit(`mg-login:${clientIp(req)}`, 10, 5 * 60_000)) {
    return NextResponse.json({ error: "too many attempts" }, { status: 429 });
  }
  let body: { email?: string; password?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const email = (body.email ?? "").trim().toLowerCase();
  const rows = await getDb().select().from(schema.users).where(eq(schema.users.email, email));
  const user = rows[0];
  if (!user || !verifyPassword(body.password ?? "", user.passwordHash)) {
    return NextResponse.json({ error: "invalid email or password" }, { status: 401 });
  }
  const res = NextResponse.json({ ok: true, userId: user.id });
  res.cookies.set(USER_COOKIE, makeSessionCookie(user.id), {
    httpOnly: true,
    secure: cookieSecure(req),
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 24 * 30,
  });
  return res;
}

export async function DELETE(req: NextRequest) {
  const res = NextResponse.json({ ok: true });
  res.cookies.set(USER_COOKIE, "", { httpOnly: true, path: "/", maxAge: 0 });
  return res;
}
