import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

/**
 * sites — one per registered property.
 * api_key_hash: "s2:<salt>:<hash>" scrypt of the full plaintext API key
 *   (plaintext shown once at creation; lookup is by key prefix → site id).
 * signing_secret_enc: AES-GCM encrypted per-site receipt signing secret —
 *   never stored or logged in plaintext.
 * plan counters: verifications_today / quota_reset_at enforce free 10k/day.
 */
export const users = sqliteTable("users", {
  id: text("id").primaryKey(),
  email: text("email").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  createdAt: integer("created_at").notNull(),
});

export const sites = sqliteTable("sites", {
  id: text("id").primaryKey(),
  userId: text("user_id").notNull(),
  name: text("name").notNull(),
  apiKeyHash: text("api_key_hash").notNull(),
  apiKeyPrefix: text("api_key_prefix").notNull(), // "mg_<short>" for lookup, non-secret
  signingSecretEnc: text("signing_secret_enc").notNull(),
  verificationsToday: integer("verifications_today").notNull().default(0),
  quotaResetAt: text("quota_reset_at").notNull(),
  revoked: integer("revoked").notNull().default(0),
  createdAt: integer("created_at").notNull(),
});

export const verifications = sqliteTable("verifications", {
  id: text("id").primaryKey(),
  siteId: text("site_id").notNull(),
  receivedAt: integer("received_at").notNull(),
  verdict: text("verdict").notNull(), // human | bot | unknown
  confidence: integer("confidence").notNull(), // 0-1000 (confidence * 1000)
  receiptId: text("receipt_id").notNull(),
  signalsJson: text("signals_json").notNull(),
});

export const receipts = sqliteTable("receipts", {
  id: text("id").primaryKey(),
  siteId: text("site_id").notNull(),
  eventId: text("event_id").notNull(),
  contentHash: text("content_hash").notNull(),
  signature: text("signature").notNull(),
  createdAt: integer("created_at").notNull(),
});
