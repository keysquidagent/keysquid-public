import { index, integer, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";
import type { KeysetRecord, Statement } from "../crypto/keyset";

/**
 * Workspace keys (keyset chain + wrapped keyring), recovery
 * holders, key-management tasks for agents, re-seal progress and browser
 * pins. Hand-written migration: drizzle/0028_workspace_keys.sql. Every value here is public or ciphertext.
 *
 * The agents table gained role / signing_key / intent / acked_epoch; those
 * columns are declared on `agents` in schema.ts.
 */

export const workspaceKeysets = pgTable("workspace_keysets", {
  workspaceId: uuid("workspace_id").notNull(),
  epoch: integer("epoch").notNull(),
  statement: jsonb("statement").$type<Statement>().notNull(),
  statementHash: text("statement_hash").notNull(),
  signer: text("signer").notNull(),
  sig: text("sig").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.epoch] })]);

export const workspaceKeyWraps = pgTable("workspace_key_wraps", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull(),
  epoch: integer("epoch").notNull(),
  holderId: text("holder_id").notNull(),
  blob: text("blob").notNull(),
  purgeAfter: timestamp("purge_after", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("workspace_key_wraps_holder_idx").on(t.workspaceId, t.epoch, t.holderId)]);

/**
 * 0.5.1 post-quantum ring (src/lib/crypto/pq-ring.ts): one hybrid (X25519 + ML-KEM-768) wrap per holder, the newest
 * version only. Opaque ciphertext; the server reads only the header (holder id, version).
 */
export const workspacePqWraps = pgTable("workspace_pq_wraps", {
  workspaceId: uuid("workspace_id").notNull(),
  holderId: text("holder_id").notNull(),
  version: integer("version").notNull(),
  blob: text("blob").notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("workspace_pq_wraps_holder_idx").on(t.workspaceId, t.holderId)]);

export const workspaceKeyHolders = pgTable("workspace_key_holders", {
  workspaceId: uuid("workspace_id").notNull(),
  holderId: text("holder_id").notNull(),
  kind: text("kind").$type<"agent" | "recovery">().notNull(),
  label: text("label").notNull().default(""),
  agentId: uuid("agent_id"),
  kitVerifiedAt: timestamp("kit_verified_at", { withTimezone: true }),
  kitCreatedBy: uuid("kit_created_by"),
  shares: integer("shares").notNull().default(0),
  compromisedAt: timestamp("compromised_at", { withTimezone: true }),
  removedAt: timestamp("removed_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.holderId] })]);

export type KeyTaskKind = "add_holder" | "remove_holder" | "rekey" | "destroy_key";
export type KeyTaskStatus = "queued" | "running" | "done" | "error" | "cancelled";

export const keyTasks = pgTable("key_tasks", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull(),
  kind: text("kind").$type<KeyTaskKind>().notNull(),
  /** Flat string map (it is what a passkey approval signs). */
  payload: jsonb("payload").$type<Record<string, unknown>>().notNull().default({}),
  status: text("status").$type<KeyTaskStatus>().notNull().default("queued"),
  targetAgentId: uuid("target_agent_id"),
  claimedBy: uuid("claimed_by"),
  attempts: integer("attempts").notNull().default(0),
  lockedAt: timestamp("locked_at", { withTimezone: true }),
  result: jsonb("result").$type<unknown>(),
  error: text("error"),
  createdBy: uuid("created_by"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [index("key_tasks_queue_idx").on(t.workspaceId, t.status, t.createdAt)]);

export const resealProgress = pgTable("reseal_progress", {
  workspaceId: uuid("workspace_id").notNull(),
  toKid: text("to_kid").notNull(),
  tableName: text("table_name").notNull(),
  done: integer("done").notNull().default(0),
  failed: integer("failed").notNull().default(0),
  skipped: jsonb("skipped").$type<string[]>().notNull().default([]),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.toKid, t.tableName] })]);

export const keysetPins = pgTable("keyset_pins", {
  userId: uuid("user_id").notNull(),
  workspaceId: uuid("workspace_id").notNull(),
  epoch: integer("epoch").notNull(),
  statementHash: text("statement_hash").notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.userId, t.workspaceId] })]);

export type { KeysetRecord };
