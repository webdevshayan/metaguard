import { NextRequest, NextResponse } from "next/server";
import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import { getDb, schema } from "@/db";
import {
  USER_COOKIE,
  clientIp,
  cookieSecure,
  hashPassword,
  makeSessionCookie,
  rateLimit,
} from "@/lib/auth";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function POST(req: NextRequest) {
  if (!rateLimit(`mg-signup:${clientIp(req)}`, 10, 10 * 60_000)) {
    return NextResponse.json({ error: "too many attempts" }, { status: 429 });
  }
  let body: { email?: string; password?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const email = (body.email ?? "").trim().toLowerCase();
  const password = body.password ?? "";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || password.length < 10 || password.length > 200) {
    return NextResponse.json({ error: "valid email + password (10-200 chars) required" }, { status: 400 });
  }
  const existing = await getDb().select().from(schema.users).where(eq(schema.users.email, email));
  if (existing.length > 0) {
    return NextResponse.json({ error: "email already registered" }, { status: 409 });
  }
  const id = randomUUID();
  await getDb().insert(schema.users).values({ id, email, passwordHash: hashPassword(password), createdAt: Date.now() });
  const res = NextResponse.json({ ok: true, userId: id }, { status: 201 });
  res.cookies.set(USER_COOKIE, makeSessionCookie(id), {
    httpOnly: true,
    secure: cookieSecure(req),
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60 * 24 * 30,
  });
  return res;
}
