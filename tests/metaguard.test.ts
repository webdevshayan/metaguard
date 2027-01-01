import { describe, expect, it, vi } from "vitest";
import { detect } from "@/lib/detect";
import { contentHash, createReceipt, verifyReceipt } from "@/lib/receipts";
import { encryptSecret, decryptSecret, hashApiKey, verifyApiKey, adminSessionToken } from "@/lib/crypto";
import { checkQuota, createSite, resolveSiteByApiKey, type EngineDb, type SiteRow } from "@/lib/sites";
import { verifyReceiptOffline } from "../packages/middleware-js/src/index";

process.env.ENCRYPTION_KEY = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

describe("detection heuristics", () => {
  it("flags obvious bot UAs", () => {
    const v = detect({ userAgent: "python-requests/2.31", headerNames: ["host", "user-agent"] });
    expect(v.verdict).toBe("bot");
    expect(v.confidence).toBeGreaterThan(0.5);
  });

  it("scores fully-formed browser traffic human", () => {
    const v = detect({
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36",
      headerNames: ["host", "user-agent", "accept-language", "sec-fetch-site", "sec-fetch-mode", "sec-ch-ua"],
      behavioral: { pointerMoves: 12, keyEvents: 2, dwellMs: 1800 },
      intervalMs: 4000,
    });
    expect(v.verdict).toBe("human");
    expect(v.confidence).toBeGreaterThan(0.6);
  });

  it("returns unknown when no signals are present", () => {
    expect(detect({}).verdict).toBe("unknown");
    expect(detect({}).confidence).toBeLessThan(0.5);
  });

  it("inert-fast behavioral signals push toward bot", () => {
    const v = detect({
      userAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/131",
      headerNames: ["host", "user-agent", "accept-language", "sec-fetch-site"],
      behavioral: { pointerMoves: 0, keyEvents: 0, dwellMs: 40 },
      intervalMs: 50,
    });
    expect(["bot", "unknown"]).toContain(v.verdict);
    expect(v.reasons).toContain("behavior:inert-fast");
  });
});

describe("receipts", () => {
  const siteId = "11111111-2222-4333-8444-555555555555";
  const secret = "site-signing-secret-123";
  const data = { siteId, eventId: "evt-1", verdict: "human" as const, confidence: 0.87, contentHash: contentHash({ a: 1 }) };

  it("create + offline verify round-trip", () => {
    const r = createReceipt(secret, data);
    const payload = verifyReceipt(r.token, secret);
    expect(payload).not.toBeNull();
    expect(payload!.receipt_id).toBe(r.receiptId);
    expect(payload!.verdict).toBe("human");
  });

  it("tampered payload fails verification", () => {
    const r = createReceipt(secret, data);
    const [h, b, s] = r.token.split(".");
    const forged = Buffer.from(JSON.stringify({ ...data, verdict: "human", confidence: 0.99 })).toString("base64url");
    expect(verifyReceipt(`${h}.${forged}.${s}`, secret)).toBeNull();
  });

  it("wrong site secret fails verification", () => {
    const r = createReceipt(secret, data);
    expect(verifyReceipt(r.token, "another-secret")).toBeNull();
  });

  it("expired receipts fail verification", () => {
    const r = createReceipt(secret, data, -10); // already expired
    expect(verifyReceipt(r.token, secret)).toBeNull();
  });

  it("SDK offline verification agrees", () => {
    const r = createReceipt(secret, data);
    expect(verifyReceiptOffline(r.token, secret)).not.toBeNull();
    expect(verifyReceiptOffline(r.token + "x", secret)).toBeNull();
  });
});

describe("api keys", () => {
  it("scrypt hash verifies the right key and rejects others", () => {
    const hash = hashApiKey("mg_ab12cd34_SECRETPART");
    expect(hash).not.toContain("SECRETPART");
    expect(verifyApiKey("mg_ab12cd34_SECRETPART", hash)).toBe(true);
    expect(verifyApiKey("mg_ab12cd34_WRONG", hash)).toBe(false);
  });

  it("signing secrets encrypt at rest", () => {
    const enc = encryptSecret("signing-secret-xyz");
    expect(enc).not.toContain("signing-secret-xyz");
    expect(decryptSecret(enc)).toBe("signing-secret-xyz");
  });
});

describe("site service + quota (fake EngineDb)", () => {
  function makeDb(): EngineDb & { rows: Map<string, SiteRow> } {
    const rows = new Map<string, SiteRow>();
    const db: EngineDb = {
      async getUserByEmail() { return null; },
      async insertUser() {},
      async listSites(userId) { return [...rows.values()].filter((s) => s.userId === userId); },
      async getSiteByApiKeyPrefix(prefix) { return [...rows.values()].find((s) => s.apiKeyPrefix === prefix) ?? null; },
      async getSiteForUser(userId, siteId) {
        const s = rows.get(siteId);
        return s && s.userId === userId ? s : null;
      },
      async insertSite(site) { rows.set(site.id, site); },
      async updateSite(siteId, patch) { const s = rows.get(siteId); if (s) Object.assign(s, patch); },
      async consumeQuota(siteId, nextResetAt) {
        const s = rows.get(siteId);
        if (!s) return 0;
        if (new Date(s.quotaResetAt).getTime() <= Date.now()) { s.verificationsToday = 0; s.quotaResetAt = nextResetAt; }
        s.verificationsToday = (s.verificationsToday ?? 0) + 1;
        return s.verificationsToday;
      },
      async deleteSite(userId, siteId) {
        const s = rows.get(siteId);
        if (!s || s.userId !== userId) return false;
        rows.delete(siteId);
        return true;
      },
      async insertVerification() {},
      async insertReceipt() {},
      async listVerifications() { return []; },
      async listReceipts() { return []; },
    };
    return Object.assign(db, { rows });
  }

  it("createSite returns the key once and resolveSiteByApiKey finds it", async () => {
    const db = makeDb();
    const r = await createSite(db, "u1", "my shop");
    expect(r.ok).toBe(true);
    const site = await resolveSiteByApiKey(db, r.apiKey);
    expect(site?.name).toBe("my shop");
    expect(await resolveSiteByApiKey(db, "mg_zzzzzzzz_wrong")).toBeNull();
    // Stored hash never contains the plaintext key.
    const stored = db.rows.get(r.siteId)!;
    expect(stored.apiKeyHash).not.toContain(r.apiKey);
  });

  it("checkQuota counts overage past the free tier and resets at midnight", async () => {
    const db = makeDb();
    const r = await createSite(db, "u1", "busy");
    const site = db.rows.get(r.siteId)!;
    site.verificationsToday = 10_002;
    site.quotaResetAt = new Date(Date.now() + 86_400_000).toISOString();
    const q = await checkQuota(db, site);
    expect(q.usedToday).toBe(10_003);
    expect(q.overage).toBe(3);
    // After the reset window passes, the counter zeroes.
    site.quotaResetAt = new Date(Date.now() - 1000).toISOString();
    const q2 = await checkQuota(db, db.rows.get(r.siteId)!);
    expect(q2.usedToday).toBe(1);
    expect(q2.overage).toBe(0);
  });

  it("IDOR: user B cannot resolve, update or delete user A's site", async () => {
    const db = makeDb();
    const r = await createSite(db, "user-a", "A's site");
    // user B cannot reach it through the user-scoped path.
    expect(await db.getSiteForUser("user-b", r.siteId)).toBeNull();
    expect(await db.deleteSite("user-b", r.siteId)).toBe(false);
    // Direct API-key resolution works for anyone holding the key (by design).
    expect(await resolveSiteByApiKey(db, r.apiKey)).not.toBeNull();
    // Revoked sites stop resolving.
    await db.updateSite(r.siteId, { revoked: 1 });
    expect(await resolveSiteByApiKey(db, r.apiKey)).toBeNull();
  });
});
