import type { ApprovalEnvelope } from "../approvals/core";
import type { RunStep } from "../../engine/run-step";
import { sql } from "drizzle-orm";
import {
  pgTable,
  uuid,
  text,
  timestamp,
  boolean,
  integer,
  jsonb,
  bigserial,
  primaryKey,
  index,
  uniqueIndex,
} from "drizzle-orm/pg-core";

/**
 * Data model.
 *
 * Every column suffixed `Sealed` holds ciphertext produced by the vault
 * (X25519 + HKDF + AES-256-GCM), sealed in the browser to the workspace's own
 * agent. Keysquid's servers hold no key that can open customer ciphertext.
 */

const id = () => uuid("id").primaryKey().defaultRandom();
const createdAt = () => timestamp("created_at", { withTimezone: true }).notNull().defaultNow();

export const users = pgTable("users", {
  id: id(),
  email: text("email").notNull(),
  passwordHash: text("password_hash").notNull(),
  // TOTP secret encrypted with APP_ENCRYPTION_KEY (web tier must verify codes).
  totpSecretEnc: text("totp_secret_enc"),
  totpEnabledAt: timestamp("totp_enabled_at", { withTimezone: true }),
  // Highest accepted TOTP time-step; codes at or below it are rejected (replay protection).
  totpLastCounter: integer("totp_last_counter").notNull().default(0),
  // SHA-256 hashes of single-use recovery codes.
  recoveryCodeHashes: jsonb("recovery_code_hashes").$type<string[]>().notNull().default([]),
  failedLogins: integer("failed_logins").notNull().default(0),
  lockedUntil: timestamp("locked_until", { withTimezone: true }),
  // When control of this email address was last proven (today: by a Google sign-in with
  // email_verified). Null = never proven (e.g. email + password sign-up). See lib/auth/google-login.ts.
  emailVerifiedAt: timestamp("email_verified_at", { withTimezone: true }),
  // Email confirmation at sign-up (migration 0053, lib/auth/email-confirm.ts): set while an email + password
  // sign-up hasn't confirmed its address yet. Such an account never gets a session. Null = confirmed (every
  // account from before the feature, Google, SSO, invites).
  emailUnconfirmedAt: timestamp("email_unconfirmed_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("users_email_idx").on(t.email)]);

// Pending email confirmation for an unconfirmed sign-up: the 6-digit code (30 min, 5 tries) and the link
// (24 h), both stored hashed; browser_hash binds it to the browser that signed up (pending cookie).
export const emailConfirmations = pgTable("email_confirmations", {
  userId: uuid("user_id").primaryKey().references(() => users.id, { onDelete: "cascade" }),
  browserHash: text("browser_hash").notNull(),
  codeHash: text("code_hash"),
  codeExpiresAt: timestamp("code_expires_at", { withTimezone: true }),
  attempts: integer("attempts").notNull().default(0),
  linkHash: text("link_hash"),
  linkExpiresAt: timestamp("link_expires_at", { withTimezone: true }),
  next: text("next"),
  timeZone: text("time_zone"),
  lastSentAt: timestamp("last_sent_at", { withTimezone: true }),
  confirmedAt: timestamp("confirmed_at", { withTimezone: true }),
  createdAt: createdAt(),
});

// "Forgot password" links: only the SHA-256 of the token is stored; single use, 30 minutes.
export const passwordResets = pgTable("password_resets", {
  id: id(),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  tokenHash: text("token_hash").notNull().unique(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  usedAt: timestamp("used_at", { withTimezone: true }),
  createdAt: createdAt(),
});

export const sessions = pgTable("sessions", {
  // SHA-256 of the session token; the raw token only ever lives in the cookie.
  idHash: text("id_hash").primaryKey(),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  // When the second factor was last proven on this session (null = not yet).
  mfaVerifiedAt: timestamp("mfa_verified_at", { withTimezone: true }),
  // How the session was created: password (+TOTP) or sso (the IdP vouched for MFA when trustIdpMfa).
  via: text("via").$type<"password" | "sso">().notNull().default("password"),
  // One-time nonce for a passkey second-factor check on this session.
  passkeyNonce: text("passkey_nonce"),
  passkeyNonceAt: timestamp("passkey_nonce_at", { withTimezone: true }),
  // Admin "view as role": narrows this session's rules in one project until `until`.
  assume: jsonb("assume").$type<{ projectId: string; role: string; until: string } | null>(),
  ip: text("ip"),
  userAgent: text("user_agent"),
  createdAt: createdAt(),
  lastSeenAt: timestamp("last_seen_at", { withTimezone: true }).notNull().defaultNow(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
}, (t) => [index("sessions_user_idx").on(t.userId)]);

export const workspaces = pgTable("workspaces", {
  id: id(),
  name: text("name").notNull(),
  ownerId: uuid("owner_id").notNull().references(() => users.id),
  stripeCustomerId: text("stripe_customer_id"),
  stripeSubscriptionId: text("stripe_subscription_id"),
  // free | pro | team | enterprise — see src/lib/plans.ts
  plan: text("plan").notNull().default("free"),
  // Dashboard/API access only from these IPs/CIDRs (comma separated); empty = anywhere.
  trustedIps: text("trusted_ips"),
  // Paid identities (members + machine identities). Per-identity billing.
  seats: integer("seats").notNull().default(1),
  subscriptionStatus: text("subscription_status").notNull().default("none"),
  // "stripe" (recurring card) or "crypto" (prepaid USDC via a wallet such as MetaMask).
  // stripe (recurring card), crypto (prepaid USDC) or trial (7-day Pro trial, no card).
  billingSource: text("billing_source").$type<"stripe" | "crypto" | "trial" | "lifetime">().notNull().default("stripe"),
  currentPeriodEnd: timestamp("current_period_end", { withTimezone: true }),
  // Optional Slack/Discord-compatible webhook for failure alerts (not a secret value store).
  alertWebhookUrlSealed: text("alert_webhook_url_sealed"),
  alertEmail: text("alert_email"),
  // Where credentials are decrypted: always "agent", a Keysquid agent running
  // in the customer's own infrastructure. Everything is sealed to that agent's
  // key, which never leaves it. ("hosted" is retired: Keysquid never decrypts.)
  vaultMode: text("vault_mode").$type<"hosted" | "agent">().notNull().default("agent"),
  createdAt: createdAt(),
});

/**
 * Customer-hosted agents. The agent generates its keypair locally and only
 * ever sends us the public half. `tokenHash` authenticates its API calls.
 */
export const agents = pgTable("agents", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull(),
  // waiting: token issued, agent not seen yet; registered: agent sent its public key
  // and awaits the user's fingerprint confirmation; active: sealing key in use; revoked.
  status: text("status").$type<"waiting" | "registered" | "active" | "revoked">().notNull().default("waiting"),
  publicKey: text("public_key"),
  fingerprint: text("fingerprint"),
  version: text("version"),
  hostname: text("hostname"),
  // What the agent reports about its own hardening (key storage, allowlist,
  // approvals, gateway, circuit breaker). Display only: the agent enforces.
  info: jsonb("info").$type<AgentInfo>().notNull().default({}),
  lastSeenAt: timestamp("last_seen_at", { withTimezone: true }),
  activatedAt: timestamp("activated_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  // ── Migration 0027: proof of possession and token lifetime ──
  // Ed25519 key the agent signs every request with (agent 0.4+). Null = legacy bearer-only agent.
  signingKey: text("signing_key"),
  // Set once a signing key is bound; the agent renews before it passes. Null = legacy token (no expiry).
  tokenExpiresAt: timestamp("token_expires_at", { withTimezone: true }),
  // A renewed token, valid alongside the current one until the agent first uses it.
  nextTokenHash: text("next_token_hash"),
  nextTokenExpiresAt: timestamp("next_token_expires_at", { withTimezone: true }),
  // Registration challenge, sealed to the agent's X25519 key, that binds the signing key to it.
  popChallengeHash: text("pop_challenge_hash"),
  popChallengeExpiresAt: timestamp("pop_challenge_expires_at", { withTimezone: true }),
  // ── Migration 0028: workspace keys, replacement and standby agents ──
  // primary: runs jobs; standby: holds the keyring, takes over when the primary is offline.
  role: text("role").$type<"primary" | "standby">().notNull().default("primary"),
  // Why this agent was created: first agent, replacement, standby or clean agent after a compromise.
  intent: text("intent").$type<"first" | "replace" | "standby" | "rekey">(),
  // Last keyset epoch this agent proved it can unwrap (signed ack).
  ackedEpoch: integer("acked_epoch"),
  createdAt: createdAt(),
}, (t) => [
  uniqueIndex("agents_token_hash_idx").on(t.tokenHash),
  uniqueIndex("agents_next_token_hash_idx").on(t.nextTokenHash),
  index("agents_workspace_idx").on(t.workspaceId),
  // At most one active PRIMARY agent per workspace (standbys may be active too). Sealing uses the
  // workspace key from the signed keyset, not an agent key (src/lib/keys/server.ts).
  uniqueIndex("agents_one_primary_idx").on(t.workspaceId).where(sql`status = 'active' and role = 'primary'`),
]);

/**
 * Passkeys that approve what the agent may do. The agent trusts only the ones
 * pinned in its own KEYSQUID_APPROVERS, so this table is a convenience for the
 * dashboard (which credentials to ask for), not a source of trust.
 */
export const approvers = pgTable("approvers", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  credentialId: text("credential_id").notNull(),
  alg: integer("alg").notNull(),
  spki: text("spki").notNull(),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("approvers_ws_idx").on(t.workspaceId), uniqueIndex("approvers_cred_idx").on(t.credentialId)]);

export type AgentInfo = {
  keyStorage?: string;
  /** Agent-local high-risk policy (approve | refuse | allow), agent 0.4+. */
  highRisk?: string;
  /** Entries of KEYSQUID_APPROVERS the agent couldn't use. */
  approverErrors?: number;
  /** Allowlist mode: env (KEYSQUID_ALLOW), learned (default), approvals, off (KEYSQUID_ALLOW=*). */
  allowMode?: string;
  allowlist?: number;
  approvers?: string[];
  gateway?: { route: string; secretId: string; clients: number }[];
  breaker?: { createsPerHour: number; revokesPerHour: number; writesPerHour: number; tripped?: string | null };
  /** Agent 0.5.0 only: ML-KEM-768 key DERIVED from the workspace key (not post-quantum secure). Kept for display; never sealed to. */
  kem?: { pub: string; kem: string };
  /** Agent 0.5.1+: the agent's own ML-KEM-768 key, signed by its holder key (receives the post-quantum ring). */
  hkem?: { kemPub: string; kemSig: string };
  /** Agent 0.5.1+: the signed v3 sealing key, present only when every holder has the post-quantum ring. */
  kem3?: { pub: string; kem: string; holder: string; sig: string };
  /** Agent 0.5.1+: post-quantum ring status (version, ready, what it waits for). */
  pq?: { ring: number | null; ready: boolean; waiting?: string };
};

export const memberships = pgTable("memberships", {
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  role: text("role").$type<"owner" | "admin" | "viewer">().notNull().default("owner"),
  createdAt: createdAt(),
}, (t) => [primaryKey({ columns: [t.workspaceId, t.userId] })]);

/** A connected provider account (OpenAI org, OpenRouter account, AWS account…). */
export const integrations = pgTable("integrations", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  provider: text("provider").notNull(),
  name: text("name").notNull(),
  credentialSealed: text("credential_sealed").notNull(),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // Owner's passkey signature over (provider, sealed credential). See lib/approvals.
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  status: text("status").$type<"unverified" | "ok" | "error">().notNull().default("unverified"),
  lastError: text("last_error"),
  lastValidatedAt: timestamp("last_validated_at", { withTimezone: true }),
  deletedAt: timestamp("deleted_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("integrations_ws_idx").on(t.workspaceId)]);

/** A managed, rotating credential produced by an integration. */
export const secrets = pgTable("secrets", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  integrationId: uuid("integration_id").notNull().references(() => integrations.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  intervalMinutes: integer("interval_minutes").notNull().default(60),
  graceMinutes: integer("grace_minutes").notNull().default(10),
  enabled: boolean("enabled").notNull().default(true),
  status: text("status").$type<"pending" | "healthy" | "rotating" | "failing" | "paused">().notNull().default("pending"),
  nextRotationAt: timestamp("next_rotation_at", { withTimezone: true }).notNull().defaultNow(),
  lastRotatedAt: timestamp("last_rotated_at", { withTimezone: true }),
  consecutiveFailures: integer("consecutive_failures").notNull().default(0),
  lockedUntil: timestamp("locked_until", { withTimezone: true }),
  // Fencing token for the lock: only the run holding it may promote.
  lockToken: text("lock_token"),
  // Soft delete: the worker revokes outstanding keys, then purges the row.
  deletedAt: timestamp("deleted_at", { withTimezone: true }),
  // A pre-existing (possibly leaked) key to revoke after the first successful rotation.
  adoptExternalId: text("adopt_external_id"),
  // Provider-native limits applied to every key this secret mints (spend cap,
  // expiry, IP allowlist…). Keys and meaning are defined per provider.
  limits: jsonb("limits").$type<Record<string, string>>().notNull().default({}),
  limitsError: text("limits_error"),
  limitsAppliedAt: timestamp("limits_applied_at", { withTimezone: true }),
  // Owner's passkey signature over (integration, config, limits, adopt).
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [index("secrets_due_idx").on(t.enabled, t.nextRotationAt), index("secrets_ws_idx").on(t.workspaceId)]);

export const secretVersions = pgTable("secret_versions", {
  id: id(),
  secretId: uuid("secret_id").notNull().references(() => secrets.id, { onDelete: "cascade" }),
  valueSealed: text("value_sealed"),
  // HMAC by the agent that minted (or distributed) this version, over its id,
  // ciphertext, key ID and metadata. Lets the agent prove a row is its own
  // before it revokes, restores or serves it. See engine/version-auth.
  valueTag: text("value_tag"),
  externalId: text("external_id"),
  externalMeta: jsonb("external_meta").$type<Record<string, string>>().notNull().default({}),
  hint: text("hint"),
  // stranded = still deployed somewhere after a failed rollback; never auto-revoked until a later rotation replaces it.
  state: text("state").$type<"pending" | "active" | "retiring" | "revoked" | "failed" | "stranded">().notNull(),
  revokeAfter: timestamp("revoke_after", { withTimezone: true }),
  revokeAttempts: integer("revoke_attempts").notNull().default(0),
  lastRevokeError: text("last_revoke_error"),
  activatedAt: timestamp("activated_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("versions_secret_idx").on(t.secretId, t.state), index("versions_revoke_idx").on(t.state, t.revokeAfter)]);

/** A connected hosting platform account (Railway, Render, Vercel…). */
export const destinations = pgTable("destinations", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  platform: text("platform").notNull(),
  name: text("name").notNull(),
  credentialSealed: text("credential_sealed").notNull(),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  status: text("status").$type<"unverified" | "ok" | "error">().notNull().default("unverified"),
  lastError: text("last_error"),
  lastValidatedAt: timestamp("last_validated_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("destinations_ws_idx").on(t.workspaceId)]);

/** Wires one secret's outputs into env vars on one destination target. */
export const bindings = pgTable("bindings", {
  id: id(),
  secretId: uuid("secret_id").notNull().references(() => secrets.id, { onDelete: "cascade" }),
  destinationId: uuid("destination_id").notNull().references(() => destinations.id, { onDelete: "cascade" }),
  target: jsonb("target").$type<Record<string, string>>().notNull(),
  // Human-readable name of the target ("Distribute · staging · web"), for display only.
  targetLabel: text("target_label"),
  // provider output key -> env var name, e.g. { apiKey: "OPENAI_API_KEY" }
  mapping: jsonb("mapping").$type<Record<string, string>>().notNull(),
  redeploy: boolean("redeploy").notNull().default(true),
  // Owner's passkey signature over (secret, destination, target, mapping).
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  lastSyncedAt: timestamp("last_synced_at", { withTimezone: true }),
  lastError: text("last_error"),
  createdAt: createdAt(),
}, (t) => [index("bindings_secret_idx").on(t.secretId)]);

export type { RunStep };

export const rotationRuns = pgTable("rotation_runs", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  secretId: uuid("secret_id").notNull().references(() => secrets.id, { onDelete: "cascade" }),
  trigger: text("trigger").$type<"schedule" | "manual" | "emergency">().notNull(),
  status: text("status").$type<"running" | "succeeded" | "failed" | "rolled_back">().notNull().default("running"),
  steps: jsonb("steps").$type<RunStep[]>().notNull().default([]),
  error: text("error"),
  startedAt: timestamp("started_at", { withTimezone: true }).notNull().defaultNow(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [index("runs_ws_idx").on(t.workspaceId, t.startedAt), index("runs_secret_idx").on(t.secretId, t.startedAt)]);

/**
 * Work the web tier asks the worker to do (anything that needs plaintext
 * credentials: validating a connection, discovering projects, rotating now).
 */
export const jobs = pgTable("jobs", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  kind: text("kind")
    .$type<
      | "validate_integration"
      | "validate_destination"
      | "discover_targets"
      | "rotate_now"
      | "emergency_rotate_all"
      | "purge_secret"
      | "purge_integration"
      | "revoke_version"
      | "revoke_active"
      | "list_keys"
      | "revoke_external"
      | "apply_limits"
      | "send_alert"
      | "reveal_secrets"
      | "sync_secrets"
      | "dynamic_lease"
      | "dynamic_revoke"
      | "honey_create"
      | "pki_create_ca"
      | "pki_import_ca"
      | "pki_issue"
      | "pki_crl"
      | "ssh_sign"
      | "kms_create_key"
      | "kms_rotate_key"
      | "kms_crypt"
      // ── PAM ──
      | "pam_session_start"
      | "pam_session_end"
      | "pam_replay"
      | "pam_rotate"
      // ── Agent Vault ──
      | "vault_session"
      // ── Smart setup ──
      | "scan_platform"
      | "adopt_credential"
      // ── Spend guard ──
      | "usage_check"
    >()
    .notNull(),
  payload: jsonb("payload").$type<Record<string, unknown>>().notNull().default({}),
  status: text("status").$type<"queued" | "running" | "done" | "error">().notNull().default("queued"),
  result: jsonb("result").$type<unknown>(),
  error: text("error"),
  attempts: integer("attempts").notNull().default(0),
  lockedAt: timestamp("locked_at", { withTimezone: true }),
  createdAt: createdAt(),
  finishedAt: timestamp("finished_at", { withTimezone: true }),
}, (t) => [index("jobs_queue_idx").on(t.status, t.createdAt)]);

/** Append-only, hash-chained audit log (tamper-evident per workspace). */
export const auditEvents = pgTable("audit_events", {
  seq: bigserial("seq", { mode: "number" }).primaryKey(),
  workspaceId: uuid("workspace_id").notNull(),
  actorUserId: uuid("actor_user_id"),
  actor: text("actor").notNull(), // "user" | "worker" | "stripe"
  action: text("action").notNull(),
  targetType: text("target_type"),
  targetId: text("target_id"),
  meta: jsonb("meta").$type<Record<string, unknown>>().notNull().default({}),
  ip: text("ip"),
  prevHash: text("prev_hash").notNull(),
  hash: text("hash").notNull(),
  createdAt: createdAt(),
}, (t) => [index("audit_ws_idx").on(t.workspaceId, t.seq)]);

export const rateLimits = pgTable("rate_limits", {
  key: text("key").primaryKey(),
  count: integer("count").notNull().default(0),
  windowStart: timestamp("window_start", { withTimezone: true }).notNull().defaultNow(),
});

/** Prepaid USDC payments made from a browser wallet (MetaMask). */
export const cryptoPayments = pgTable("crypto_payments", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  chainId: integer("chain_id").notNull(),
  wallet: text("wallet").notNull(),
  amountUnits: text("amount_units").notNull(), // USDC base units (6 decimals), as a decimal string
  months: integer("months").notNull(),
  plan: text("plan").notNull().default("pro"),
  seats: integer("seats").notNull().default(1),
  txHash: text("tx_hash"),
  // The wallet signed a message naming this order, proving the payer controls it.
  walletVerifiedAt: timestamp("wallet_verified_at", { withTimezone: true }),
  status: text("status").$type<"awaiting_tx" | "pending" | "confirmed" | "failed" | "expired">().notNull().default("awaiting_tx"),
  error: text("error"),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  confirmedAt: timestamp("confirmed_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("crypto_tx_idx").on(t.chainId, t.txHash), index("crypto_ws_idx").on(t.workspaceId)]);

// ── Secrets manager ──────────────────────────────────────────────────────────
// Zero-knowledge: every value is sealed in the browser (or by the agent) to the
// workspace's agent key. Keysquid stores ciphertext, names and structure only.

export const projects = pgTable("projects", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  // secrets | pki | ssh | kms (like Infisical's project types)
  type: text("type").$type<"secrets" | "pki" | "ssh" | "kms" | "pam">().notNull().default("secrets"),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  description: text("description"),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("projects_ws_slug_idx").on(t.workspaceId, t.slug)]);

export const projectEnvironments = pgTable("project_environments", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  position: integer("position").notNull().default(0),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("envs_project_slug_idx").on(t.projectId, t.slug)]);

/** Folders exist explicitly so empty ones can be created; secrets carry their path. */
export const folders = pgTable("folders", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull(),
  path: text("path").notNull(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("folders_unique_idx").on(t.projectId, t.env, t.path)]);

export const kvSecrets = pgTable("kv_secrets", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull(),
  path: text("path").notNull().default("/"),
  key: text("key").notNull(),
  // sealJson({ v }) to the agent key, context "kv:<id>"
  valueSealed: text("value_sealed").notNull(),
  comment: text("comment"),
  tags: jsonb("tags").$type<string[]>().notNull().default([]),
  version: integer("version").notNull().default(1),
  // Owner's passkey signature (dashboard writes) or the agent's own tag (writes by a machine identity it authorised).
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  valueTag: text("value_tag"),
  // Personal override: only this user sees it, and it replaces the shared value for them. Never served to identities or synced.
  ownerUserId: uuid("owner_user_id").references(() => users.id, { onDelete: "cascade" }),
  // Plain setting (true) or secret (false), decided where the value was visible (browser or agent) or by the user.
  // Null: decided by name. Settings don't count towards the plan (lib/quota.ts); credential-like names always do.
  isSetting: boolean("is_setting"),
  createdBy: text("created_by"),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  createdAt: createdAt(),
  deletedAt: timestamp("deleted_at", { withTimezone: true }),
}, (t) => [
  index("kv_folder_idx").on(t.projectId, t.env, t.path),
  uniqueIndex("kv_live_key_idx").on(t.projectId, t.env, t.path, t.key).where(sql`deleted_at is null and owner_user_id is null`),
  uniqueIndex("kv_personal_key_idx").on(t.projectId, t.env, t.path, t.key, t.ownerUserId).where(sql`deleted_at is null and owner_user_id is not null`),
]);

/** Every change, including deletions, for history, rollback and point-in-time restore. */
export const kvSecretVersions = pgTable("kv_secret_versions", {
  id: id(),
  secretId: uuid("secret_id").notNull().references(() => kvSecrets.id, { onDelete: "cascade" }),
  version: integer("version").notNull(),
  key: text("key").notNull(),
  valueSealed: text("value_sealed"),
  comment: text("comment"),
  tags: jsonb("tags").$type<string[]>().notNull().default([]),
  deleted: boolean("deleted").notNull().default(false),
  actor: text("actor"),
  createdAt: createdAt(),
}, (t) => [index("kv_versions_secret_idx").on(t.secretId, t.version)]);

/** A folder that includes another folder's secrets (its own keys win). */
export const secretImports = pgTable("secret_imports", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull(),
  path: text("path").notNull(),
  fromEnv: text("from_env").notNull(),
  fromPath: text("from_path").notNull(),
  position: integer("position").notNull().default(0),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [index("imports_folder_idx").on(t.projectId, t.env, t.path)]);

/** Machine identities: apps, CI jobs and servers that read secrets from the agent. */
export const identities = pgTable("identities", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  // universal | token | kubernetes | aws | gcp | azure | oidc | jwt | ldap | tls-cert | oci | alicloud | spiffe
  method: text("method").notNull().default("universal"),
  // Non-secret method settings (audiences, allowed accounts…) plus tokenTtlSeconds and trustedIps.
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  clientId: text("client_id").notNull(),
  // sha256 of the client secret (universal) or token (token auth); null for federated methods.
  secretHash: text("secret_hash"),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("identities_client_idx").on(t.clientId), index("identities_ws_idx").on(t.workspaceId)]);

export const identityGrants = pgTable("identity_grants", {
  id: id(),
  identityId: uuid("identity_id").notNull().references(() => identities.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  // environment slug or "*"; path glob like "/", "/api/**"
  env: text("env").notNull(),
  path: text("path").notNull().default("/**"),
  permission: text("permission").$type<"read" | "write">().notNull().default("read"),
  createdAt: createdAt(),
}, (t) => [index("grants_identity_idx").on(t.identityId)]);

/** Push a folder's secrets to a platform (uses the same platform connections as rotation). */
export const secretSyncs = pgTable("secret_syncs", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull(),
  path: text("path").notNull().default("/"),
  destinationId: uuid("destination_id").notNull().references(() => destinations.id, { onDelete: "cascade" }),
  target: jsonb("target").$type<Record<string, string>>().notNull().default({}),
  keyPrefix: text("key_prefix").notNull().default(""),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  status: text("status").$type<"pending" | "ok" | "error">().notNull().default("pending"),
  lastSyncedAt: timestamp("last_synced_at", { withTimezone: true }),
  lastError: text("last_error"),
  createdAt: createdAt(),
}, (t) => [index("syncs_folder_idx").on(t.projectId, t.env, t.path)]);

/**
 * One-time share links. The browser encrypts with a random key that lives
 * only in the link's #fragment, so Keysquid stores ciphertext it can't open.
 */
export const secretShares = pgTable("secret_shares", {
  id: id(),
  workspaceId: uuid("workspace_id").references(() => workspaces.id, { onDelete: "cascade" }),
  ciphertext: text("ciphertext").notNull(),
  iv: text("iv").notNull(),
  passwordHash: text("password_hash"),
  viewsLeft: integer("views_left").notNull().default(1),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  createdBy: uuid("created_by"),
  createdAt: createdAt(),
}, (t) => [index("shares_expiry_idx").on(t.expiresAt)]);

// ── Teams, roles and access ──────────────────────────────────────────────────

export const invites = pgTable("invites", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  email: text("email").notNull(),
  role: text("role").$type<"owner" | "admin" | "viewer">().notNull().default("viewer"),
  tokenHash: text("token_hash").notNull(),
  invitedBy: uuid("invited_by").references(() => users.id, { onDelete: "set null" }),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  acceptedAt: timestamp("accepted_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("invites_token_idx").on(t.tokenHash), index("invites_ws_idx").on(t.workspaceId)]);

export const groups = pgTable("groups", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  // Set when the group is managed by SCIM / directory sync.
  externalId: text("external_id"),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("groups_ws_slug_idx").on(t.workspaceId, t.slug)]);

export const groupMembers = pgTable("group_members", {
  groupId: uuid("group_id").notNull().references(() => groups.id, { onDelete: "cascade" }),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  createdAt: createdAt(),
}, (t) => [primaryKey({ columns: [t.groupId, t.userId] })]);

/**
 * Project roles. Built-in slugs: admin, member (read+write), viewer (read only),
 * no-access. Custom roles list permission rules (see lib/rbac).
 */
/**
 * Rules secrets in a folder must follow. Keys are checked by the server; values
 * (which it can't read) by the browser before sealing and by the agent on writes.
 */
export const secretValidationRules = pgTable("secret_validation_rules", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull().default("*"),
  path: text("path").notNull().default("/**"),
  keyPattern: text("key_pattern"),
  valuePattern: text("value_pattern"),
  minLength: integer("min_length"),
  maxLength: integer("max_length"),
  description: text("description"),
  createdAt: createdAt(),
}, (t) => [index("validation_rules_project_idx").on(t.projectId)]);

/** Reusable starting point for new projects: environments and who gets access. */
export const projectTemplates = pgTable("project_templates", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  description: text("description"),
  environments: jsonb("environments").$type<{ name: string; slug: string }[]>().notNull().default([]),
  // Groups added to every project made from this template, with their project role slug.
  members: jsonb("members").$type<{ groupId: string; role: string }[]>().notNull().default([]),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("project_templates_ws_name_idx").on(t.workspaceId, t.name)]);

export const projectRoles = pgTable("project_roles", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  slug: text("slug").notNull(),
  description: text("description"),
  // [{ action: "read"|"write"|"delete"|"reveal"|"manage", env: "*"|slug, path: glob, tags?: string[] }]
  rules: jsonb("rules").$type<{ action: string; env: string; path: string; tags?: string[] }[]>().notNull().default([]),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("project_roles_ws_slug_idx").on(t.workspaceId, t.slug)]);

/** Who can do what in a project: a user or a group, with a role, optionally only until expiresAt (temporary access). */
export const projectMembers = pgTable("project_members", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
  groupId: uuid("group_id").references(() => groups.id, { onDelete: "cascade" }),
  role: text("role").notNull().default("member"),
  // Additional privileges on top of the role (same rule format as custom roles).
  extraRules: jsonb("extra_rules").$type<{ action: string; env: string; path: string }[]>().notNull().default([]),
  expiresAt: timestamp("expires_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("project_members_project_idx").on(t.projectId)]);

/** Someone asking for (temporary) access to a project; approvers decide. */
export const accessRequests = pgTable("access_requests", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  role: text("role").notNull().default("viewer"),
  env: text("env").notNull().default("*"),
  path: text("path").notNull().default("/**"),
  durationMinutes: integer("duration_minutes"),
  reason: text("reason"),
  status: text("status").$type<"pending" | "approved" | "rejected" | "expired">().notNull().default("pending"),
  decidedBy: uuid("decided_by").references(() => users.id, { onDelete: "set null" }),
  decidedAt: timestamp("decided_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("access_requests_project_idx").on(t.projectId, t.status)]);

/** Changes to protected folders need N approvals before they apply. */
export const changePolicies = pgTable("change_policies", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  env: text("env").notNull(),
  path: text("path").notNull().default("/**"),
  approvals: integer("approvals").notNull().default(1),
  // user ids and/or group ids allowed to approve
  approverUserIds: jsonb("approver_user_ids").$type<string[]>().notNull().default([]),
  approverGroupIds: jsonb("approver_group_ids").$type<string[]>().notNull().default([]),
  // "hard": nobody (not even admins) can bypass; "soft": admins can bypass with a reason.
  enforcement: text("enforcement").$type<"hard" | "soft">().notNull().default("hard"),
  createdAt: createdAt(),
}, (t) => [index("change_policies_project_idx").on(t.projectId)]);

export const changeRequests = pgTable("change_requests", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  policyId: uuid("policy_id").references(() => changePolicies.id, { onDelete: "set null" }),
  env: text("env").notNull(),
  path: text("path").notNull(),
  title: text("title").notNull(),
  // [{ op: "upsert"|"delete", secretId, key, valueSealed?, comment?, tags? }]
  changes: jsonb("changes").$type<{ op: "upsert" | "delete"; secretId: string; key: string; valueSealed?: string; comment?: string | null; tags?: string[] }[]>().notNull(),
  status: text("status").$type<"open" | "merged" | "closed">().notNull().default("open"),
  authorId: uuid("author_id").references(() => users.id, { onDelete: "set null" }),
  mergedBy: uuid("merged_by").references(() => users.id, { onDelete: "set null" }),
  mergedAt: timestamp("merged_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("change_requests_project_idx").on(t.projectId, t.status)]);

export const changeReviews = pgTable("change_reviews", {
  id: id(),
  requestId: uuid("request_id").notNull().references(() => changeRequests.id, { onDelete: "cascade" }),
  userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
  decision: text("decision").$type<"approve" | "reject">().notNull(),
  comment: text("comment"),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("change_reviews_unique_idx").on(t.requestId, t.userId)]);

// ── Enterprise identity ──────────────────────────────────────────────────────

/** Email domains a workspace has proven it controls (DNS TXT), for SSO routing and account creation. */
export const verifiedDomains = pgTable("verified_domains", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  domain: text("domain").notNull(),
  token: text("token").notNull(),
  verifiedAt: timestamp("verified_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("verified_domains_ws_domain_idx").on(t.workspaceId, t.domain)]);

export const ssoConfigs = pgTable("sso_configs", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  kind: text("kind").$type<"saml" | "oidc" | "ldap">().notNull(),
  enabled: boolean("enabled").notNull().default(false),
  // Only sign in through SSO (passwords disabled for non-owners).
  enforced: boolean("enforced").notNull().default(false),
  // Email domains that route to this provider, e.g. ["acme.com"]
  domains: jsonb("domains").$type<string[]>().notNull().default([]),
  // Non-secret settings (entry point, issuer, certificate, client id, LDAP url…)
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // Secrets the server needs (OIDC client secret, LDAP bind password), encrypted with the app key.
  secretEnc: text("secret_enc"),
  defaultRole: text("default_role").$type<"admin" | "viewer">().notNull().default("viewer"),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("sso_ws_kind_idx").on(t.workspaceId, t.kind)]);

export const scimTokens = pgTable("scim_tokens", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  tokenHash: text("token_hash").notNull(),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("scim_token_idx").on(t.tokenHash)]);

/** Users provisioned or deprovisioned by SCIM. */
export const scimUsers = pgTable("scim_users", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  userId: uuid("user_id").references(() => users.id, { onDelete: "cascade" }),
  externalId: text("external_id"),
  userName: text("user_name").notNull(),
  active: boolean("active").notNull().default(true),
  attributes: jsonb("attributes").$type<Record<string, unknown>>().notNull().default({}),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("scim_users_ws_name_idx").on(t.workspaceId, t.userName)]);

// ── Integrations around the audit log ────────────────────────────────────────

/** Ship every audit event to a SIEM (generic HTTPS, Datadog, Splunk HEC, Elastic, Azure, CrowdStrike…). */
export const auditStreams = pgTable("audit_streams", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  kind: text("kind").notNull(),
  name: text("name").notNull(),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // Token / API key, encrypted with the app key.
  secretEnc: text("secret_enc"),
  enabled: boolean("enabled").notNull().default(true),
  lastSentId: integer("last_sent_id").notNull().default(0),
  lastError: text("last_error"),
  lastSentAt: timestamp("last_sent_at", { withTimezone: true }),
  createdAt: createdAt(),
});

/** Outgoing webhooks for secret changes (signed with HMAC-SHA256). */
export const webhooks = pgTable("webhooks", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
  env: text("env"),
  path: text("path").notNull().default("/**"),
  url: text("url").notNull(),
  kind: text("kind").$type<"generic" | "slack" | "teams" | "discord">().notNull().default("generic"),
  signingSecretEnc: text("signing_secret_enc"),
  enabled: boolean("enabled").notNull().default(true),
  lastStatus: integer("last_status"),
  lastError: text("last_error"),
  lastSentAt: timestamp("last_sent_at", { withTimezone: true }),
  createdAt: createdAt(),
});

export const secretReminders = pgTable("secret_reminders", {
  id: id(),
  secretId: uuid("secret_id").notNull().references(() => kvSecrets.id, { onDelete: "cascade" }),
  intervalDays: integer("interval_days").notNull(),
  note: text("note"),
  nextAt: timestamp("next_at", { withTimezone: true }).notNull(),
  createdAt: createdAt(),
}, (t) => [index("reminders_due_idx").on(t.nextAt)]);

// ── Dynamic secrets (short-lived credentials per request) ────────────────────

export const dynamicSecrets = pgTable("dynamic_secrets", {
  id: id(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  env: text("env").notNull(),
  path: text("path").notNull().default("/"),
  name: text("name").notNull(),
  engine: text("engine").notNull(),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // Admin credential for the engine, sealed in the browser to the agent (context dynamic:<id>).
  credentialSealed: text("credential_sealed").notNull(),
  defaultTtlSeconds: integer("default_ttl_seconds").notNull().default(3600),
  maxTtlSeconds: integer("max_ttl_seconds").notNull().default(86400),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("dynamic_name_idx").on(t.projectId, t.env, t.path, t.name)]);

export const dynamicLeases = pgTable("dynamic_leases", {
  id: id(),
  dynamicSecretId: uuid("dynamic_secret_id").notNull().references(() => dynamicSecrets.id, { onDelete: "cascade" }),
  // Who asked (identity name or user email)
  requestedBy: text("requested_by"),
  externalId: text("external_id").notNull(),
  meta: jsonb("meta").$type<Record<string, string>>().notNull().default({}),
  status: text("status").$type<"active" | "revoked" | "failed">().notNull().default("active"),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  revokeAttempts: integer("revoke_attempts").notNull().default(0),
  lastError: text("last_error"),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("leases_due_idx").on(t.status, t.expiresAt)]);

// ── Certificates, SSH and keys (all key material held by the agent) ──────────

export const certAuthorities = pgTable("cert_authorities", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
  kind: text("kind").$type<"x509" | "ssh">().notNull().default("x509"),
  name: text("name").notNull(),
  // root | intermediate (x509); user | host (ssh)
  type: text("type").notNull(),
  parentId: uuid("parent_id"),
  subject: text("subject").notNull(),
  keyAlgorithm: text("key_algorithm").notNull(),
  // Private key sealed to the agent (context ca:<id>); public cert / public key in clear.
  keySealed: text("key_sealed"),
  certificate: text("certificate"),
  // Issuer chain above this CA (PEM, parent first) for intermediates.
  chain: text("chain"),
  // CSR waiting to be signed by an external parent (intermediate without a parent in Keysquid).
  csr: text("csr"),
  publicKey: text("public_key"),
  status: text("status").$type<"pending" | "active" | "disabled">().notNull().default("pending"),
  notAfter: timestamp("not_after", { withTimezone: true }),
  crl: text("crl"),
  crlUpdatedAt: timestamp("crl_updated_at", { withTimezone: true }),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [index("cas_ws_idx").on(t.workspaceId), uniqueIndex("cas_project_name_idx").on(t.projectId, t.name)]);

export const certTemplates = pgTable("cert_templates", {
  id: id(),
  caId: uuid("ca_id").notNull().references(() => certAuthorities.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  // Allowed names (globs), key usages, extended key usages, max TTL…
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // Owner's passkey signature over the template (a loosened template is refused in strict mode).
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("cert_templates_ca_name_idx").on(t.caId, t.name)]);

/** ACME server state (accounts, orders, authorizations, challenges, certificates) for a CA served by the agent. */
export const acmeObjects = pgTable("acme_objects", {
  caId: uuid("ca_id").notNull().references(() => certAuthorities.id, { onDelete: "cascade" }),
  // account | order | authz | challenge | cert
  kind: text("kind").notNull(),
  id: text("id").notNull(),
  // Secondary lookup: account thumbprint, order account id, certificate serial.
  lookup: text("lookup"),
  data: jsonb("data").$type<Record<string, unknown>>().notNull(),
  createdAt: createdAt(),
}, (t) => [primaryKey({ columns: [t.caId, t.kind, t.id] }), index("acme_lookup_idx").on(t.caId, t.kind, t.lookup)]);

export const certificates = pgTable("certificates", {
  id: id(),
  caId: uuid("ca_id").notNull().references(() => certAuthorities.id, { onDelete: "cascade" }),
  serial: text("serial").notNull(),
  commonName: text("common_name").notNull(),
  sans: jsonb("sans").$type<string[]>().notNull().default([]),
  certificate: text("certificate").notNull(),
  notBefore: timestamp("not_before", { withTimezone: true }).notNull(),
  notAfter: timestamp("not_after", { withTimezone: true }).notNull(),
  status: text("status").$type<"active" | "revoked">().notNull().default("active"),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  revocationReason: integer("revocation_reason"),
  issuedTo: text("issued_to"),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("certs_ca_serial_idx").on(t.caId, t.serial), index("certs_expiry_idx").on(t.notAfter)]);

export const kmsKeys = pgTable("kms_keys", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  // aes-256-gcm | rsa-4096 | ecc-p256 | ecc-p384 | ed25519 | hmac-sha256
  algorithm: text("algorithm").notNull(),
  usage: text("usage").$type<"encrypt-decrypt" | "sign-verify" | "mac">().notNull(),
  // Every version's key material sealed to the agent (context kms:<id>:<version>).
  versions: jsonb("versions").$type<{ version: number; sealed: string; publicKey?: string; createdAt: string; /** Agent MAC over (key, version, sealed) ; required for versions added by agent 0.4+. */ mac?: string }[]>().notNull().default([]),
  currentVersion: integer("current_version").notNull().default(0),
  enabled: boolean("enabled").notNull().default(true),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("kms_ws_name_idx").on(t.workspaceId, t.name)]);

/** Canary credentials: any use is a breach signal. */
export const honeyTokens = pgTable("honey_tokens", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  kind: text("kind").notNull(),
  externalId: text("external_id"),
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  status: text("status").$type<"armed" | "triggered" | "disabled">().notNull().default("armed"),
  triggeredAt: timestamp("triggered_at", { withTimezone: true }),
  lastCheckedAt: timestamp("last_checked_at", { withTimezone: true }),
  lastEvent: jsonb("last_event").$type<Record<string, unknown>>(),
  createdAt: createdAt(),
});

// ── Privileged access (PAM) ──────────────────────────────────────────────────
// Everything the agent connects with is sealed in the browser to the agent
// (context pam:<id>) together with where it points and its policy; the
// plaintext columns are a display copy the agent checks against the sealed one.

export const pamResources = pgTable("pam_resources", {
  id: uuid("id").primaryKey(),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  // ssh | postgres | mysql
  kind: text("kind").$type<"ssh" | "postgres" | "mysql">().notNull(),
  name: text("name").notNull(),
  host: text("host").notNull(),
  port: integer("port").notNull(),
  username: text("username").notNull(),
  // database, tls, hostKey (pinned SHA256 fingerprint), tofu, maxSessionMinutes
  config: jsonb("config").$type<Record<string, string>>().notNull().default({}),
  // deny / mask: newline-separated regexes
  policy: jsonb("policy").$type<Record<string, string>>().notNull().default({}),
  connectionSealed: text("connection_sealed").notNull(),
  // After a rotation: the new credential, sealed by the agent to itself (pam-rot:<id>) and tagged by it.
  rotatedSealed: text("rotated_sealed"),
  rotatedTag: text("rotated_tag"),
  lastRotatedAt: timestamp("last_rotated_at", { withTimezone: true }),
  rotationError: text("rotation_error"),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("pam_resource_name_idx").on(t.projectId, t.name)]);

export const pamSessions = pgTable("pam_sessions", {
  id: uuid("id").primaryKey(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  resourceId: uuid("resource_id").notNull().references(() => pamResources.id, { onDelete: "cascade" }),
  userId: uuid("user_id"),
  userEmail: text("user_email").notNull(),
  reason: text("reason"),
  status: text("status").$type<"active" | "ended" | "failed">().notNull().default("active"),
  endReason: text("end_reason"),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  connectedAt: timestamp("connected_at", { withTimezone: true }),
  endedAt: timestamp("ended_at", { withTimezone: true }),
  clientAddr: text("client_addr"),
  bytes: integer("bytes").notNull().default(0),
  commandCount: integer("command_count").notNull().default(0),
  blockedCount: integer("blocked_count").notNull().default(0),
  recordingChunks: integer("recording_chunks").notNull().default(0),
  createdAt: createdAt(),
}, (t) => [index("pam_sessions_ws_idx").on(t.workspaceId, t.createdAt), index("pam_sessions_resource_idx").on(t.resourceId)]);

/** Session recordings: ciphertext only, sealed by the agent to itself (pam-rec:<sessionId>:<seq>). */
export const pamRecordingChunks = pgTable("pam_recording_chunks", {
  sessionId: uuid("session_id").notNull().references(() => pamSessions.id, { onDelete: "cascade" }),
  seq: integer("seq").notNull(),
  sealed: text("sealed").notNull(),
  bytes: integer("bytes").notNull(),
  createdAt: createdAt(),
}, (t) => [primaryKey({ columns: [t.sessionId, t.seq] })]);

// ── Agent Vault ──────────────────────────────────────────────────────────────
// AI agents (Claude Code, Codex, custom agents) call APIs and MCP servers
// through the customer's own Keysquid agent, which attaches the real
// credential on the way out. The agent never hands the credential to the AI
// agent, and Keysquid's servers only ever hold it sealed to the agent's key.

/** One API or remote MCP server an AI agent may call, with its credential. */
export const vaultServices = pgTable("vault_services", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  kind: text("kind").$type<"http" | "mcp">().notNull().default("http"),
  // Display copy only. The agent trusts the host sealed together with the credential.
  host: text("host").notNull(),
  // Placeholder env var the CLI sets (e.g. GITHUB_TOKEN) so tools send an auth header to replace.
  envVar: text("env_var"),
  // sealJson({ host, pathPrefix, auth: { type, header, prefix, username }, credential, allow }) to the agent, context "vault:<id>"
  configSealed: text("config_sealed").notNull(),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("vault_services_name_idx").on(t.workspaceId, t.name)]);

/** A group of services granted as a unit, usually one per job ("code-review", "support-bot"). */
export const vaultBundles = pgTable("vault_bundles", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  name: text("name").notNull(),
  description: text("description"),
  serviceIds: jsonb("service_ids").$type<string[]>().notNull().default([]),
  // Machine identities that may open sessions with this bundle (owners and admins always can, from the dashboard).
  identityIds: jsonb("identity_ids").$type<string[]>().notNull().default([]),
  // Strict: the AI agent may reach ONLY this bundle's hosts. Otherwise other traffic passes through untouched.
  strict: boolean("strict").notNull().default(false),
  maxTtlMinutes: integer("max_ttl_minutes").notNull().default(480),
  approval: jsonb("approval").$type<ApprovalEnvelope | null>(),
  createdAt: createdAt(),
}, (t) => [uniqueIndex("vault_bundles_name_idx").on(t.workspaceId, t.name)]);

/**
 * A time-bound grant scoped to one bundle. The session token is minted by the
 * agent (an HMAC under its own key) and delivered sealed to whoever asked, so
 * Keysquid never sees it and can't forge one. Keysquid can still revoke.
 */
export const vaultSessions = pgTable("vault_sessions", {
  id: uuid("id").primaryKey(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  bundleId: uuid("bundle_id").notNull().references(() => vaultBundles.id, { onDelete: "cascade" }),
  label: text("label").notNull().default("agent"),
  createdBy: text("created_by").notNull(),
  identityId: uuid("identity_id"),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  mintedAt: timestamp("minted_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
  requests: integer("requests").notNull().default(0),
  lastRequestAt: timestamp("last_request_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [index("vault_sessions_ws_idx").on(t.workspaceId, t.createdAt)]);

/** Request log: metadata only (no path, query, headers or bodies). The agent's own logs have the full line. */
export const vaultRequests = pgTable("vault_requests", {
  id: bigserial("id", { mode: "number" }).primaryKey(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  sessionId: uuid("session_id").notNull().references(() => vaultSessions.id, { onDelete: "cascade" }),
  serviceId: uuid("service_id"),
  host: text("host").notNull(),
  method: text("method").notNull(),
  status: integer("status").notNull(),
  outcome: text("outcome").$type<"injected" | "passthrough" | "blocked">().notNull(),
  ms: integer("ms").notNull().default(0),
  at: timestamp("at", { withTimezone: true }).notNull(),
}, (t) => [index("vault_requests_session_idx").on(t.sessionId, t.at)]);

// ── Smart setup (onboarding) ─────────────────────────────────────────────────
// Progress lives here so the wizard resumes on any device. Names, labels and
// ids only: no value, no value hash, at most a four-character hint.

// "recovery" and "approvals" follow the agent step; the column is plain text, so no migration.
export type OnboardingStep = "agent" | "recovery" | "approvals" | "source" | "scan" | "select" | "connect" | "done";

export type OnboardingSource = {
  kind?: "platform" | "dotenv";
  /** Platform the keys were read from (or, for a .env, where the app runs). */
  platform?: string;
  destinationId?: string;
  target?: Record<string, string>;
  targetLabel?: string;
  /** Project the keys were imported into. */
  projectId?: string;
  projectSlug?: string;
  env?: string;
  appName?: string;
  /** Keysquid Secrets Manager connection used for the project-copy binding. */
  kwDestinationId?: string;
  syncId?: string;
};

export type OnboardingItem = {
  var: string;
  kind: "key" | "setting" | "unknown";
  ruleId: string | null;
  providerId: string | null;
  service: string | null;
  icon: string | null;
  confidence: "value" | "name" | "none";
  hint: string | null;
  output: string | null;
  companion: boolean;
  /** The source showed the value (false: names only, e.g. GitHub secrets). */
  readable: boolean;
  /** "reference": the platform fills it in itself (Railway's ${{Postgres.DATABASE_URL}}): name only, not counted, never rotated. */
  stored: "stored" | "quota" | "unreadable" | "failed" | "reference";
  kvSecretId: string | null;
  autopilot: boolean;
  state: "detected" | "connecting" | "connected" | "autopilot" | "reminder" | "skipped";
  integrationId: string | null;
  secretId: string | null;
};

export const onboarding = pgTable("onboarding", {
  workspaceId: uuid("workspace_id").primaryKey().references(() => workspaces.id, { onDelete: "cascade" }),
  step: text("step").$type<OnboardingStep>().notNull().default("agent"),
  source: jsonb("source").$type<OnboardingSource>().notNull().default({}),
  scanJobId: uuid("scan_job_id"),
  items: jsonb("items").$type<OnboardingItem[]>().notNull().default([]),
  skipped: jsonb("skipped").$type<string[]>().notNull().default([]),
  completedAt: timestamp("completed_at", { withTimezone: true }),
  dismissedAt: timestamp("dismissed_at", { withTimezone: true }),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  createdAt: createdAt(),
});

/** Single-use, short-lived codes a deploy button carries instead of the agent token. */
export const agentEnrollments = pgTable("agent_enrollments", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  agentId: uuid("agent_id").notNull().references(() => agents.id, { onDelete: "cascade" }),
  codeHash: text("code_hash").notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
  usedAt: timestamp("used_at", { withTimezone: true }),
  createdAt: createdAt(),
}, (t) => [
  uniqueIndex("agent_enrollments_code_idx").on(t.codeHash),
  index("agent_enrollments_agent_idx").on(t.agentId),
  // At most one live (unused) code per agent.
  uniqueIndex("agent_enrollments_live_idx").on(t.agentId).where(sql`used_at is null`),
]);

/**
 * "Import another app": the wizard's Source → Choose → Connect steps for a
 * second (third…) project, reusing the workspace's connections. One row per
 * import; names, labels and ids only, like the onboarding row.
 */
export const onboardingImports = pgTable("onboarding_imports", {
  id: id(),
  workspaceId: uuid("workspace_id").notNull().references(() => workspaces.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").references(() => projects.id, { onDelete: "set null" }),
  createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
  step: text("step").$type<OnboardingStep>().notNull().default("source"),
  source: jsonb("source").$type<OnboardingSource>().notNull().default({}),
  scanJobId: uuid("scan_job_id"),
  items: jsonb("items").$type<OnboardingItem[]>().notNull().default([]),
  completedAt: timestamp("completed_at", { withTimezone: true }),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  createdAt: createdAt(),
}, (t) => [index("onboarding_imports_ws_idx").on(t.workspaceId, t.createdAt)]);


export * from "./ws3-schema";
export * from "./ws2-schema";
export * from "./passwords-schema";
export * from "./security-schema";
export * from "./extension-schema";
