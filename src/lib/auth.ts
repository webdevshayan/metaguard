import type { NextRequest } from "next/server";
import { createHmac, timingSafeEqual } from "node:crypto";
import { hashPassword, verifyPassword } from "./crypto";

export const USER_COOKIE = "mg_session";
export const FREE_DAILY_QUOTA = 10_000;

/** Session cookie: "<userId>:<hmac(userId)>" keyed by ENCRYPTION_KEY. */
function sessionKey(): Buffer {
  const raw = process.env.ENCRYPTION_KEY;
  if (!raw) throw new Error("ENCRYPTION_KEY is not configured");
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) throw new Error("ENCRYPTION_KEY must decode to 32 bytes");
  return key;
}

function sessionToken(userId: string): string {
  return createHmac("sha256", sessionKey()).update(`metaguard-session-v1:${userId}`).digest("hex");
}

export function makeSessionCookie(userId: string): string {
  return `${userId}:${sessionToken(userId)}`;
}

export function currentUser(req: NextRequest): string | null {
  const value = req.cookies.get(USER_COOKIE)?.value;
  if (!value) return null;
  const idx = value.lastIndexOf(":");
  if (idx <= 0) return null;
  const userId = value.slice(0, idx);
  const sig = value.slice(idx + 1);
  const expected = sessionToken(userId);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  return /^[0-9a-f-]{36}$/.test(userId) ? userId : null;
}

export function cookieSecure(req: NextRequest): boolean {
  return req.headers.get("x-forwarded-proto") === "https";
}

const buckets = new Map<string, number[]>();

export function rateLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const arr = (buckets.get(key) ?? []).filter((t) => now - t < windowMs);
  if (arr.length >= limit) {
    buckets.set(key, arr);
    return false;
  }
  arr.push(now);
  buckets.set(key, arr);
  if (buckets.size > 10_000) buckets.clear();
  return true;
}

export function clientIp(req: NextRequest): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
}

export function apiKeyRateOk(apiKeyHash: string): boolean {
  return rateLimit(`verify:${apiKeyHash.slice(0, 24)}`, 300, 60_000);
}

export { hashPassword, verifyPassword };
