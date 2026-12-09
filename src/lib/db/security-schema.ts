import { bigint, boolean, index, integer, jsonb, pgTable, primaryKey, real, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";
import { secrets, users, workspaces } from "./schema";
import type { UsageReport } from "@/integrations/types";

/** One row per workspace and vendor incident: when we alerted them, and whether they rotated or dismissed it. */
export const incidentNotices = pgTable("incident_notices", {
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  slug: text("slug").notNull(),
  notifiedAt: timestamp("notified_at", { withTimezone: true }),
  rotatedAt: timestamp("rotated_at", { withTimezone: true }),
  dismissedAt: timestamp("dismissed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.slug] })]);

/** Spend guard: watch one AI or cloud key's usage and alert or rotate when it spikes or passes a cap. */
export const spendGuards = pgTable("spend_guards", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  secretId: uuid("secret_id").notNull().references(() => secrets.id, { onDelete: "cascade" }),
  enabled: boolean("enabled").notNull().default(true),
  action: text("action").$type<"alert" | "rotate">().notNull().default("rotate"),
  spikeFactor: real("spike_factor").notNull().default(5),
  minRequests: integer("min_requests").notNull().default(1000),
  minTokens: bigint("min_tokens", { mode: "number" }).notNull().default(5_000_000),
  hourlyUsdMax: real("hourly_usd_max"),
  dailyUsdMax: real("daily_usd_max"),
  newModels: boolean("new_models").notNull().default(true),
  /** Readings the guard keeps between checks (lifetime-spend history for providers that only report that). */
  state: jsonb("state").$type<{ cum?: { at: string; usd: number }[] }>().notNull().default({}),
  lastReport: jsonb("last_report").$type<UsageReport | null>(),
  lastVerdict: text("last_verdict").$type<"ok" | "alert" | "trip" | null>(),
  lastReasons: jsonb("last_reasons").$type<string[]>().notNull().default([]),
  lastError: text("last_error"),
  lastCheckedAt: timestamp("last_checked_at", { withTimezone: true }),
  lastRequestedAt: timestamp("last_requested_at", { withTimezone: true }),
  trippedAt: timestamp("tripped_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("spend_guards_secret_idx").on(t.secretId), index("spend_guards_ws_idx").on(t.workspaceId)]);

/** A key for `keysquid scan --report` (CI, pre-commit, laptops). Stored as a SHA-256 hash. */
export const leakReporters = pgTable("leak_reporters", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull(),
  /** Rotate a matched managed key immediately, without waiting for someone to click. */
  autoRotate: boolean("auto_rotate").notNull().default(false),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("leak_reporters_token_idx").on(t.tokenHash)]);

/** One leaked value in one place (file, commit, config). Only metadata: rule, location, last-4 hint, one-way fingerprint. */
export const leakFindings = pgTable("leak_findings", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  reporterId: uuid("reporter_id").references(() => leakReporters.id, { onDelete: "set null" }),
  source: text("source").$type<"repo" | "history" | "staged" | "ci" | "machine" | "ai-config">().notNull(),
  location: text("location").notNull(),
  commit: text("commit"),
  rule: text("rule").notNull(),
  ruleName: text("rule_name").notNull(),
  hint: text("hint"),
  fp: text("fp").notNull(),
  secretId: uuid("secret_id").references(() => secrets.id, { onDelete: "set null" }),
  status: text("status").$type<"open" | "rotated" | "resolved" | "false_positive">().notNull().default("open"),
  firstSeen: timestamp("first_seen", { withTimezone: true }).notNull().defaultNow(),
  lastSeen: timestamp("last_seen", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("leak_findings_uniq").on(t.workspaceId, t.fp, t.location), index("leak_findings_ws_idx").on(t.workspaceId, t.status)]);

/** A periodic access review (NIS2 CIR 11.2.3, SOC 2 CC6.3): a snapshot of who and what has access, each kept or revoked. */
export const accessReviews = pgTable("access_reviews", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  title: text("title").notNull(),
  status: text("status").$type<"open" | "closed">().notNull().default("open"),
  createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  closedAt: timestamp("closed_at", { withTimezone: true }),
}, (t) => [index("access_reviews_ws_idx").on(t.workspaceId, t.createdAt)]);

export const accessReviewItems = pgTable("access_review_items", {
  id: uuid("id").primaryKey().defaultRandom(),
  reviewId: uuid("review_id").notNull().references(() => accessReviews.id, { onDelete: "cascade" }),
  kind: text("kind").$type<"member" | "identity" | "platform" | "provider">().notNull(),
  subjectId: text("subject_id").notNull(),
  label: text("label").notNull(),
  detail: text("detail"),
  decision: text("decision").$type<"keep" | "revoke" | null>(),
  note: text("note"),
  decidedBy: uuid("decided_by").references(() => users.id, { onDelete: "set null" }),
  decidedAt: timestamp("decided_at", { withTimezone: true }),
}, (t) => [index("access_review_items_review_idx").on(t.reviewId)]);

/** Public sites whose TLS certificate Keysquid watches for expiry and weak or quantum-vulnerable keys. */
export const monitoredDomains = pgTable("monitored_domains", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  host: text("host").notNull(),
  notAfter: timestamp("not_after", { withTimezone: true }),
  issuer: text("issuer"),
  keyType: text("key_type"),
  keyBits: integer("key_bits"),
  protocol: text("protocol"),
  lastError: text("last_error"),
  lastCheckedAt: timestamp("last_checked_at", { withTimezone: true }),
  /** The certificate expiry we last emailed about, so each certificate is announced once. */
  alertedFor: timestamp("alerted_for", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("monitored_domains_ws_host_idx").on(t.workspaceId, t.host)]);
