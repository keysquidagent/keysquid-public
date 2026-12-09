import { sql } from "drizzle-orm";
import { pgTable, uuid, text, timestamp, boolean, integer, jsonb, bigserial, index, uniqueIndex } from "drizzle-orm/pg-core";

/**
 * Loss prevention (migration 0029). The Postgres functions that
 * move rows in and out of the Trash, the ciphertext-archive trigger and the
 * workspace delete guard live in the migration; see src/lib/retention.
 */

/** A deleted thing and everything that cascaded from it, restorable with the same ids for 30 days. */
export const trashItems = pgTable("trash_items", {
  id: uuid("id").primaryKey().defaultRandom(),
  // No foreign key on purpose: the Trash outlives an accidental workspace delete.
  workspaceId: uuid("workspace_id").notNull(),
  kind: text("kind").notNull(),
  rootTable: text("root_table").notNull(),
  rootId: uuid("root_id").notNull(),
  label: text("label").notNull(),
  detail: jsonb("detail").$type<Record<string, unknown>>().notNull().default({}),
  // pending: KMS key / CA (or a project holding them) disabled in place, deleted at effective_at.
  state: text("state").$type<"pending" | "trashed">().notNull().default("trashed"),
  rows: jsonb("rows").$type<{ t: string; r: Record<string, unknown>; link?: string }[]>().notNull().default([]),
  extra: jsonb("extra").$type<{ t: string; col: string; vals: string[] }[]>().notNull().default([]),
  // What a cancel/restore switches back on: { kms: [{ id, enabled }], cas: [{ id, status }] }.
  prior: jsonb("prior").$type<Record<string, unknown>>().notNull().default({}),
  approval: jsonb("approval").$type<unknown>(),
  deletedBy: uuid("deleted_by"),
  deletedByEmail: text("deleted_by_email"),
  deletedAt: timestamp("deleted_at", { withTimezone: true }).notNull().defaultNow(),
  effectiveAt: timestamp("effective_at", { withTimezone: true }).notNull().defaultNow(),
  purgeAfter: timestamp("purge_after", { withTimezone: true }).notNull(),
}, (t) => [
  index("trash_items_ws_idx").on(t.workspaceId, t.deletedAt),
  index("trash_items_due_idx").on(t.state, t.effectiveAt),
  index("trash_items_purge_idx").on(t.purgeAfter),
  uniqueIndex("trash_items_live_root_idx").on(t.rootTable, t.rootId).where(sql`state = 'pending'`),
]);

/** Previous ciphertext of every sealed column, written by trigger on UPDATE and DELETE. */
export const ciphertextArchive = pgTable("ciphertext_archive", {
  id: bigserial("id", { mode: "number" }).primaryKey(),
  workspaceId: uuid("workspace_id"),
  tableName: text("table_name").notNull(),
  rowId: text("row_id").notNull(),
  columnName: text("column_name").notNull(),
  ciphertext: text("ciphertext").notNull(),
  reason: text("reason").$type<"update" | "delete">().notNull(),
  archivedAt: timestamp("archived_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [index("ciphertext_archive_row_idx").on(t.tableName, t.rowId, t.columnName, t.archivedAt), index("ciphertext_archive_ws_idx").on(t.workspaceId, t.archivedAt)]);

/** What the agent last reported about the customer-held backup, its test decrypt and its wrapping KMS key. */
export const backupStatus = pgTable("backup_status", {
  // References workspaces(id) ON DELETE CASCADE (in the migration; not declared here to keep the import graph acyclic).
  workspaceId: uuid("workspace_id").primaryKey(),
  agentId: uuid("agent_id"),
  enabled: boolean("enabled").notNull().default(false),
  // Display only, e.g. "s3://acme-backups/keysquid" (no credentials).
  target: text("target"),
  lastAttemptAt: timestamp("last_attempt_at", { withTimezone: true }),
  lastOkAt: timestamp("last_ok_at", { withTimezone: true }),
  lastError: text("last_error"),
  objectKey: text("object_key"),
  sha256: text("sha256"),
  bytes: integer("bytes"),
  items: integer("items"),
  selftest: jsonb("selftest").$type<{ at?: string; tested?: number; ok?: number; failed?: number; error?: string | null }>().notNull().default({}),
  kms: jsonb("kms").$type<{ provider?: string | null; state?: string | null; checkedAt?: string; error?: string | null }>().notNull().default({}),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});
