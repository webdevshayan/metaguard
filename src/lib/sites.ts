/**
 * Site + API key service — user-scoped (IDOR wall) and storage-agnostic.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { encryptSecret, hashApiKey } from "./crypto";
import { FREE_DAILY_QUOTA } from "./auth";

export interface SiteRow {
  id: string;
  userId: string;
  name: string;
  apiKeyHash: string;
  apiKeyPrefix: string;
  signingSecretEnc: string;
  verificationsToday: number;
  quotaResetAt: string;
  revoked: number;
  createdAt: number;
}

export interface EngineDb {
  getUserByEmail(email: string): Promise<{ id: string; email: string; passwordHash: string } | null>;
  insertUser(u: { id: string; email: string; passwordHash: string }): Promise<void>;
  listSites(userId: string): Promise<SiteRow[]>;
  getSiteByApiKeyPrefix(prefix: string): Promise<SiteRow | null>;
  getSiteForUser(userId: string, siteId: string): Promise<SiteRow | null>;
  insertSite(site: SiteRow): Promise<void>;
  updateSite(siteId: string, patch: { revoked?: number; verificationsToday?: number; quotaResetAt?: string }): Promise<void>;
  /** Atomically bumps the daily verification counter; returns the new value. */
  consumeQuota(siteId: string, nextResetAt: string): Promise<number>;
  deleteSite(userId: string, siteId: string): Promise<boolean>;
  insertVerification(v: { id: string; siteId: string; receivedAt: number; verdict: string; confidence: number; receiptId: string; signalsJson: string }): Promise<void>;
  insertReceipt(r: { id: string; siteId: string; eventId: string; contentHash: string; signature: string; createdAt: number }): Promise<void>;
  listVerifications(siteId: string, limit: number): Promise<{ verdict: string; confidence: number; receivedAt: number; receiptId: string; signalsJson: string }[]>;
  listReceipts(siteId: string, limit: number): Promise<{ id: string; eventId: string; contentHash: string; signature: string; createdAt: number }[]>;
}

export interface CreateSiteResult {
  ok: true;
  siteId: string;
  /** Shown exactly once. */
  apiKey: string;
  /** Shown exactly once (offline receipt verification). */
  signingSecret: string;
}

function randomPrefix(): string {
  return randomUUID().replace(/-/g, "").slice(0, 8);
}

function randomSecret(bytes = 32): string {
  const b = randomBytes(bytes).toString("base64url");
  return b;
}

export async function createSite(db: EngineDb, userId: string, name: string): Promise<CreateSiteResult> {
  const siteId = randomUUID();
  const prefix = `mg_${randomPrefix()}`;
  const apiKey = `${prefix}_${randomSecret(24)}`;
  const signingSecret = randomSecret(32);
  const now = Date.now();
  await db.insertSite({
    id: siteId,
    userId,
    name: name.slice(0, 80),
    apiKeyHash: hashApiKey(apiKey), // scrypt (memory-hard KDF family, ADR-0001)
    apiKeyPrefix: prefix,
    signingSecretEnc: encryptSecret(signingSecret),
    verificationsToday: 0,
    quotaResetAt: nextMidnight(now),
    revoked: 0,
    createdAt: now,
  });
  return { ok: true, siteId, apiKey, signingSecret };
}

export function nextMidnight(now: number): string {
  const d = new Date(now);
  d.setUTCHours(0, 0, 0, 0);
  d.setUTCDate(d.getUTCDate() + 1);
  return d.toISOString();
}

/**
 * Resolve an API key to its site. Lookup by prefix (non-secret), then
 * constant-time verification of the full key against the stored blob.
 * Returns null for revoked/unknown keys.
 */
export async function resolveSiteByApiKey(db: EngineDb, apiKey: string): Promise<SiteRow | null> {
  const prefix = apiKey.split("_").slice(0, 2).join("_");
  const site = await db.getSiteByApiKeyPrefix(prefix);
  if (!site || site.revoked) return null;
  const { verifyApiKey } = await import("./crypto");
  if (!verifyApiKey(apiKey, site.apiKeyHash)) return null;
  return site;
}

export interface QuotaState {
  ok: boolean;
  usedToday: number;
  overage: number;
}

export async function checkQuota(db: EngineDb, site: SiteRow): Promise<QuotaState> {
  // The increment happens atomically inside the DB layer (consumeQuota);
  // there is no check-then-act window between read and write.
  const usedToday = await db.consumeQuota(site.id, nextMidnight(Date.now()));
  const overage = Math.max(0, usedToday - FREE_DAILY_QUOTA);
  return { ok: usedToday <= FREE_DAILY_QUOTA || overage > 0, usedToday, overage };
}
