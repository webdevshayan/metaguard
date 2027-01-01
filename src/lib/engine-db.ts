import { and, desc, eq } from "drizzle-orm";
import { getDb, schema } from "@/db";

import type { EngineDb, SiteRow } from "./sites";

function toRow(s: typeof schema.sites.$inferSelect): SiteRow {
  return {
    id: s.id,
    userId: s.userId,
    name: s.name,
    apiKeyHash: s.apiKeyHash,
    apiKeyPrefix: s.apiKeyPrefix,
    signingSecretEnc: s.signingSecretEnc,
    verificationsToday: s.verificationsToday,
    quotaResetAt: s.quotaResetAt,
    revoked: s.revoked,
    createdAt: s.createdAt,
  };
}

/** Drizzle/Turso-backed EngineDb. */
export function makeEngineDb(): EngineDb {
  const db = getDb();
  return {
    async getUserByEmail(email) {
      const rows = await db.select().from(schema.users).where(eq(schema.users.email, email));
      return rows[0] ?? null;
    },
    async insertUser(u) {
      await db.insert(schema.users).values({ ...u, createdAt: Date.now() });
    },
    async listSites(userId) {
      const rows = await db.select().from(schema.sites).where(eq(schema.sites.userId, userId));
      return rows.map(toRow);
    },
    async getSiteByApiKeyPrefix(prefix) {
      const rows = await db.select().from(schema.sites).where(eq(schema.sites.apiKeyPrefix, prefix));
      return rows[0] ? toRow(rows[0]) : null;
    },
    async getSiteForUser(userId, siteId) {
      const rows = await db
        .select()
        .from(schema.sites)
        .where(and(eq(schema.sites.userId, userId), eq(schema.sites.id, siteId)));
      return rows[0] ? toRow(rows[0]) : null;
    },
    async insertSite(site) {
      await db.insert(schema.sites).values(site);
    },
    async updateSite(siteId, patch) {
      await db.update(schema.sites).set(patch).where(eq(schema.sites.id, siteId));
    },
    async deleteSite(userId, siteId) {
      const site = await db
        .select()
        .from(schema.sites)
        .where(and(eq(schema.sites.userId, userId), eq(schema.sites.id, siteId)));
      if (!site[0]) return false;
      await db.delete(schema.sites).where(eq(schema.sites.id, siteId));
      await db.delete(schema.verifications).where(eq(schema.verifications.siteId, siteId));
      await db.delete(schema.receipts).where(eq(schema.receipts.siteId, siteId));
      return true;
    },
    async insertVerification(v) {
      await db.insert(schema.verifications).values(v);
    },
    async insertReceipt(r) {
      await db.insert(schema.receipts).values(r);
    },
    async listVerifications(siteId, limit) {
      const rows = await db
        .select()
        .from(schema.verifications)
        .where(eq(schema.verifications.siteId, siteId))
        .orderBy(desc(schema.verifications.receivedAt))
        .limit(limit);
      return rows.map((r) => ({
        verdict: r.verdict,
        confidence: r.confidence / 1000,
        receivedAt: r.receivedAt,
        receiptId: r.receiptId,
        signalsJson: r.signalsJson,
      }));
    },
    async listReceipts(siteId, limit) {
      const rows = (await db.select().from(schema.receipts).where(eq(schema.receipts.siteId, siteId)))
        .sort((a, b) => b.createdAt - a.createdAt)
        .slice(0, limit);
      return rows.map((r) => ({ id: r.id, eventId: r.eventId, contentHash: r.contentHash, signature: r.signature, createdAt: r.createdAt }));
    },
  };
}
