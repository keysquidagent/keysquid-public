import { boolean, index, integer, jsonb, pgTable, primaryKey, text, timestamp, uniqueIndex, uuid } from "drizzle-orm/pg-core";
import type { Kdf, RecoveryWrap, VaultWrap } from "../passwords/crypto";
import type { PwKitStatement } from "../passwords/kit";

/**
 * Keysquid Passwords (team password manager). Hand-written migration:
 * drizzle/0034_passwords.sql.
 *
 * Every column is public (ids, public keys, timestamps) or ciphertext made in
 * the browser. Vault names, item titles, URLs and types are inside the
 * ciphertext too. Keysquid holds no key that opens any of it.
 */

/** One per user (shared by all their workspaces): the 2SKD-protected personal keyset. */
export const pwKeysets = pgTable("pw_keysets", {
  userId: uuid("user_id").primaryKey(),
  encPub: text("enc_pub").notNull(),
  signPub: text("sign_pub").notNull(),
  kdf: jsonb("kdf").$type<Kdf>().notNull(),
  /** User key wrapped by the Account Unlock Key (vault password + Secret Key). */
  ukWrap: text("uk_wrap").notNull(),
  /** X25519 + Ed25519 private keys sealed by the user key (AAD binds the public keys). */
  keysetSealed: text("keyset_sealed").notNull(),
  /** Whether new Personal vaults also get a wrap for the workspace recovery kit. */
  recoverPersonal: boolean("recover_personal").notNull().default(true),
  /** Set when this keyset replaced an earlier one (lost password + Secret Key). Migration 0051. */
  resetAt: timestamp("reset_at", { withTimezone: true }),
  /**
   * Keyset v2 (migration 0054): the ML-KEM-768 public key, the owner's Ed25519
   * signature binding it to this keyset, and the 64-byte ML-KEM seed sealed by the user key. All null = classical.
   */
  kemPub: text("kem_pub"),
  kemSig: text("kem_sig"),
  kemSealed: text("kem_sealed"),
  kemAt: timestamp("kem_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

/** Passkey (WebAuthn PRF) unlock: the user key wrapped by a key only that passkey can re-derive. */
export const pwUnlockPasskeys = pgTable("pw_unlock_passkeys", {
  id: uuid("id").primaryKey().defaultRandom(),
  userId: uuid("user_id").notNull(),
  credentialId: text("credential_id").notNull(),
  prfSalt: text("prf_salt").notNull(),
  ukWrap: text("uk_wrap").notNull(),
  label: text("label").notNull().default("Passkey"),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [uniqueIndex("pw_unlock_passkeys_cred_idx").on(t.userId, t.credentialId)]);

export const pwVaults = pgTable("pw_vaults", {
  id: uuid("id").primaryKey(),
  workspaceId: uuid("workspace_id").notNull(),
  kind: text("kind").$type<"personal" | "shared">().notNull(),
  /** Set for personal vaults: at most one per user per workspace (partial unique index). */
  ownerUserId: uuid("owner_user_id"),
  /** {name, description} sealed with the vault key. */
  metaSealed: text("meta_sealed").notNull(),
  /** The vault key wrapped to the workspace recovery holder (from the verified keyset), or null. */
  recovery: jsonb("recovery").$type<RecoveryWrap | null>(),
  /**
   * True once any classical (X25519-only) copy of this vault's key was stored: a member wrap or a recovery copy.
   * Only a vault whose key was hybrid from its first day has false. It never goes back to false: upgrading the
   * copies later does not un-expose a key that sat on the server under X25519 (migration 0054).
   */
  classicalSeen: boolean("classical_seen").notNull().default(true),
  createdBy: uuid("created_by"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [index("pw_vaults_ws_idx").on(t.workspaceId)]);

export type PwRole = "view" | "edit" | "manage";

export const pwVaultMembers = pgTable("pw_vault_members", {
  vaultId: uuid("vault_id").notNull(),
  userId: uuid("user_id").notNull(),
  role: text("role").$type<PwRole>().notNull(),
  /** The vault key HPKE-wrapped to this member, signed by `wrap.by`. */
  wrap: jsonb("wrap").$type<VaultWrap>().notNull(),
  addedBy: uuid("added_by"),
  /**
   * Set when the member replaced their keyset: `wrap` was made for their OLD key and opens nothing.
   * The membership (and role) stays so the vault can be restored with the recovery kit or re-shared
   * by a manager; until then it gives no access. Null = current.
   */
  staleSince: timestamp("stale_since", { withTimezone: true }),
  /**
   * A hybrid (v2) copy the member's own browser made and is about to verify: `wrap` is replaced by it only
   * after that browser read it back from here and opened it (migration 0054). Null otherwise.
   */
  wrapNext: jsonb("wrap_next").$type<VaultWrap | null>(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.vaultId, t.userId] }), index("pw_vault_members_user_idx").on(t.userId)]);

export const pwItems = pgTable("pw_items", {
  id: uuid("id").primaryKey(),
  workspaceId: uuid("workspace_id").notNull(),
  vaultId: uuid("vault_id").notNull(),
  /** Per-item key wrapped by the vault key (AAD: vault id + item id). */
  keyWrapped: text("key_wrapped").notNull(),
  /** The item payload sealed by the item key (AAD: vault id + item id). */
  sealed: text("sealed").notNull(),
  revision: integer("revision").notNull().default(1),
  createdBy: uuid("created_by"),
  updatedBy: uuid("updated_by"),
  deletedAt: timestamp("deleted_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [index("pw_items_vault_idx").on(t.vaultId), index("pw_items_ws_idx").on(t.workspaceId)]);

/**
 * Keysets that were replaced by a reset (migration 0051). Kept because (a) vault-key wraps a person
 * signed with their old key must still verify for the teammates who hold them, and (b) nothing is
 * destroyed by a reset: the private half is still locked by the lost password + Secret Key.
 */
export const pwKeysetArchive = pgTable("pw_keyset_archive", {
  id: uuid("id").primaryKey().defaultRandom(),
  userId: uuid("user_id").notNull(),
  encPub: text("enc_pub").notNull(),
  signPub: text("sign_pub").notNull(),
  kdf: jsonb("kdf").$type<Kdf>().notNull(),
  ukWrap: text("uk_wrap").notNull(),
  keysetSealed: text("keyset_sealed").notNull(),
  kemPub: text("kem_pub"),
  kemSig: text("kem_sig"),
  kemSealed: text("kem_sealed"),
  replacedAt: timestamp("replaced_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [index("pw_keyset_archive_user_idx").on(t.userId)]);

/**
 * "I can't unlock": a member (with a NEW keyset) asks a workspace owner to restore their vaults with
 * the recovery kit. Bound to the public keys the member had when asking; expires. At most one pending
 * request per person per workspace (partial unique index).
 */
export const pwRecoveryRequests = pgTable("pw_recovery_requests", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull(),
  userId: uuid("user_id").notNull(),
  encPub: text("enc_pub").notNull(),
  signPub: text("sign_pub").notNull(),
  status: text("status").$type<"pending" | "completed" | "cancelled">().notNull().default("pending"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  completedAt: timestamp("completed_at", { withTimezone: true }),
  completedBy: uuid("completed_by"),
  /** How many vaults were restored (for the audit trail and the member's screen). */
  restored: integer("restored").notNull().default(0),
}, (t) => [index("pw_recovery_requests_ws_idx").on(t.workspaceId, t.status)]);

/**
 * Recovery kits for Passwords in a workspace WITHOUT an agent (migration 0052; lib/passwords/kit.ts).
 * Only public data: the kit's public keys and a statement the owner who made it signed in their browser.
 * The current kit is the newest row with `replacedAt` null; older rows stay so their copies can still be
 * opened with the old kit and so browsers can verify older statements.
 */
export const pwRecoveryKits = pgTable("pw_recovery_kits", {
  id: uuid("id").primaryKey().defaultRandom(),
  workspaceId: uuid("workspace_id").notNull(),
  epoch: integer("epoch").notNull(),
  holderId: text("holder_id").notNull(),
  pub: text("pub").notNull(),
  spub: text("spub").notNull(),
  shares: integer("shares").notNull().default(0),
  createdBy: uuid("created_by").notNull(),
  /** The signer's public keys when they signed (they may replace their keys later). */
  signerEncPub: text("signer_enc_pub").notNull(),
  signerSignPub: text("signer_sign_pub").notNull(),
  /** The statement exactly as signed (PwKitStatement) and the signature. */
  statement: jsonb("statement").$type<PwKitStatement>().notNull(),
  sig: text("sig").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  replacedAt: timestamp("replaced_at", { withTimezone: true }),
}, (t) => [uniqueIndex("pw_recovery_kits_ws_epoch_idx").on(t.workspaceId, t.epoch)]);

/**
 * The recovery kit's ML-KEM-768 public key (migration 0054): derived from the kit secret in the owner's
 * browser and signed with the kit's own Ed25519 key (`spub` in the agent's key list or the owner's kit
 * statement). Public data only. Works for both kinds of kit; one row per kit.
 */
export const pwKitKem = pgTable("pw_kit_kem", {
  workspaceId: uuid("workspace_id").notNull(),
  holderId: text("holder_id").notNull(),
  kemPub: text("kem_pub").notNull(),
  kemSig: text("kem_sig").notNull(),
  createdBy: uuid("created_by"),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.holderId] })]);
