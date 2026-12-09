import { index, pgTable, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";

/**
 * Keysquid for Chrome (browser extension). A connected browser holds a random
 * device token (only its SHA-256 is stored here) that may read the person's
 * encrypted vault and add items. It can't decrypt anything: unlocking needs the
 * vault password + Secret Key, inside the browser. Migration: drizzle/0049_browser_extension.sql.
 */
export const extDevices = pgTable(
  "ext_devices",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: uuid("user_id").notNull(),
    workspaceId: uuid("workspace_id").notNull(),
    extensionId: text("extension_id").notNull(),
    /** "Chrome on Windows", from the extension; shown in Passwords → Settings. */
    name: text("name").notNull(),
    tokenHash: text("token_hash").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
  },
  (t) => [uniqueIndex("ext_devices_token").on(t.tokenHash), index("ext_devices_user").on(t.userId, t.workspaceId)],
);

/** One-time codes from the "Connect Keysquid for Chrome" page (5 minutes, PKCE-bound, single use). */
export const extPairCodes = pgTable("ext_pair_codes", {
  codeHash: text("code_hash").primaryKey(),
  userId: uuid("user_id").notNull(),
  workspaceId: uuid("workspace_id").notNull(),
  extensionId: text("extension_id").notNull(),
  challenge: text("challenge").notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  usedAt: timestamp("used_at", { withTimezone: true }),
});
