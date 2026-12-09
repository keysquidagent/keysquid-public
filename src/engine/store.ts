import type { acmeObjects, certAuthorities, certificates, certTemplates, dynamicLeases, dynamicSecrets, kmsKeys, identities, identityGrants, kvSecrets, projects, projectEnvironments, secretImports, secretSyncs } from "@/lib/db/schema";
import type { agents, bindings, destinations, integrations, jobs, rotationRuns, secrets, secretVersions, workspaces, RunStep } from "@/lib/db/schema";
import type { AuditInput } from "@/lib/audit-types";

export type SecretRow = typeof secrets.$inferSelect;
export type SecretPatch = Partial<Pick<SecretRow, "status" | "nextRotationAt" | "consecutiveFailures" | "enabled" | "lastRotatedAt">>;
export type WorkspaceRow = Pick<typeof workspaces.$inferSelect, "id" | "plan" | "subscriptionStatus" | "billingSource" | "currentPeriodEnd" | "vaultMode">;
export type IntegrationRow = typeof integrations.$inferSelect;
export type DestinationRow = typeof destinations.$inferSelect;
export type VersionRow = typeof secretVersions.$inferSelect;
export type VersionInsert = Pick<VersionRow, "id" | "secretId" | "valueSealed" | "externalId" | "externalMeta" | "hint" | "state"> & Partial<Pick<VersionRow, "revokeAfter" | "valueTag">>;
export type VersionPatch = Partial<Pick<VersionRow, "state" | "revokedAt" | "revokeAfter" | "revokeAttempts" | "lastRevokeError" | "activatedAt" | "valueTag">> & { valueSealed?: null };
export type BindingRow = typeof bindings.$inferSelect;
export type JobRow = typeof jobs.$inferSelect;
export type RunStatus = (typeof rotationRuns.$inferSelect)["status"];
export type AgentRow = typeof agents.$inferSelect;
export type StatusPatch = { status: "ok" | "error"; lastError: string | null; lastValidatedAt: Date };
export type LimitsPatch = { limitsError: string | null; limitsAppliedAt: Date | null };
export type KvSecretRow = typeof kvSecrets.$inferSelect;
export type IdentityRow = typeof identities.$inferSelect;
export type GrantRow = typeof identityGrants.$inferSelect;
export type ImportRow = typeof secretImports.$inferSelect;
export type SyncRow = typeof secretSyncs.$inferSelect;
export type ProjectRow = typeof projects.$inferSelect;
export type EnvRow = typeof projectEnvironments.$inferSelect;
export type DynamicRow = typeof dynamicSecrets.$inferSelect;
export type LeaseRow = typeof dynamicLeases.$inferSelect;
export type HoneyRow = typeof import("@/lib/db/schema").honeyTokens.$inferSelect;
export type LeaseInsert = { id: string; dynamicSecretId: string; requestedBy: string; externalId: string; meta: Record<string, string>; expiresAt: Date };
export type LeasePatch = Partial<Pick<LeaseRow, "status" | "revokedAt" | "revokeAttempts" | "lastError" | "expiresAt">>;
export type KvAgentWrite = { id: string; projectId: string; env: string; path: string; key: string; valueSealed: string; valueTag: string; comment: string | null; actor: string; /** Plain setting (free) or secret, decided by the agent from the value before sealing. Absent: by name. */ isSetting?: boolean | null };
export type VSI = { v: VersionRow; s: SecretRow; i: IntegrationRow };
export type CaRow = typeof certAuthorities.$inferSelect;
export type CertTemplateRow = typeof certTemplates.$inferSelect;
export type CertificateRow = typeof certificates.$inferSelect;
export type KmsKeyRow = typeof kmsKeys.$inferSelect;
export type KmsVersion = KmsKeyRow["versions"][number];
export type AcmeKind = (typeof acmeObjects.$inferSelect)["kind"];
/** What the agent may write back on a CA it is setting up (see the RPC route for the rules). */
export type CaPatch = Partial<Pick<CaRow, "keySealed" | "certificate" | "chain" | "csr" | "publicKey" | "notAfter">> & { status?: "pending" | "active" };
export type CertificateInsert = Pick<CertificateRow, "caId" | "serial" | "commonName" | "sans" | "certificate" | "notBefore" | "notAfter" | "issuedTo">;
export type RevokedCert = { serial: string; revokedAt: Date; reason: number | null };

/**
 * Everything the rotation engine reads or writes. Two implementations:
 *
 *  - DbStore: talks to Postgres. Used by Keysquid's hosted worker (scoped to
 *    workspaces that use hosted decryption) and by the agent API on the
 *    server (scoped to one agent's workspace).
 *  - RpcStore: used inside a customer-hosted agent. Every call goes to the
 *    agent API, which forwards it to a DbStore scoped to that workspace.
 *
 * Nothing here carries plaintext: credentials and key values only ever pass
 * through as ciphertext sealed to whichever party does the decrypting.
 */
export interface EngineStore {
  lockSecret(secretId: string, token: string, until: Date, now: Date): Promise<boolean>;
  renewLock(secretId: string, token: string, until: Date): Promise<boolean>;
  /** Clear the lock (only if we still hold it) and apply `patch`. */
  releaseSecret(secretId: string, token: string, patch: SecretPatch): Promise<void>;
  getSecret(secretId: string): Promise<SecretRow | null>;
  countOlderSecrets(workspaceId: string, createdAt: Date): Promise<number>;
  listEnabledSecrets(workspaceId: string): Promise<string[]>;
  dueSecrets(now: Date, limit: number): Promise<string[]>;
  setSecretLimitsStatus(secretId: string, patch: LimitsPatch): Promise<void>;
  promote(a: { secretId: string; token: string; now: Date; nextRotationAt: Date; versionId: string; graceUntil: Date; adopt: { externalId: string; meta: Record<string, string> } | null; hasBindings: boolean }): Promise<boolean>;
  softDeletedSecrets(limit: number): Promise<string[]>;
  deleteSecret(secretId: string): Promise<void>;

  getWorkspace(workspaceId: string): Promise<WorkspaceRow | null>;

  getIntegration(integrationId: string): Promise<IntegrationRow | null>;
  setIntegrationStatus(integrationId: string, patch: StatusPatch): Promise<void>;
  deadIntegrations(): Promise<string[]>;
  integrationHasSecrets(integrationId: string): Promise<boolean>;
  deleteIntegration(integrationId: string): Promise<void>;
  /** Every version (any state) of every live secret using this integration — for the key inventory. */
  versionsForIntegration(integrationId: string): Promise<{ externalId: string | null; state: string; secretId: string; secretName: string }[]>;

  getDestination(destinationId: string): Promise<DestinationRow | null>;
  setDestinationStatus(destinationId: string, patch: StatusPatch): Promise<void>;

  getActiveVersion(secretId: string): Promise<VersionRow | null>;
  getVersion(secretId: string, versionId: string): Promise<VersionRow | null>;
  insertVersion(v: VersionInsert): Promise<void>;
  /** lockToken: the rotation lock held while changing the live version (the agent API checks it). */
  updateVersion(versionId: string, patch: VersionPatch, lockToken?: string): Promise<void>;
  outstandingVersions(secretId: string): Promise<VersionRow[]>;
  dueRetiring(now: Date, maxAttempts: number, limit: number): Promise<VSI[]>;
  orphanPending(cutoff: Date, now: Date, limit: number): Promise<VSI[]>;
  getSecretWithIntegration(secretId: string): Promise<{ s: SecretRow; i: IntegrationRow } | null>;

  getBindings(secretId: string): Promise<{ b: BindingRow; d: DestinationRow }[]>;
  setBindingsError(bindingIds: string[], error: string): Promise<void>;

  insertRun(workspaceId: string, secretId: string, trigger: "schedule" | "manual" | "emergency"): Promise<string>;
  finishRun(runId: string, status: RunStatus, steps: RunStep[], error: string | null, finishedAt: Date): Promise<void>;

  claimJob(): Promise<JobRow | null>;
  finishJob(jobId: string, patch: { status: "done" | "error"; result?: unknown; error?: string | null; finishedAt: Date }): Promise<void>;

  audit(input: AuditInput): Promise<void>;

  // ── Secrets manager ──
  getProject(projectIdOrSlug: string): Promise<ProjectRow | null>;
  listEnvironments(projectId: string): Promise<EnvRow[]>;
  /** Live secrets in one folder (recursive: the folder and everything below it). */
  listKvSecrets(projectId: string, env: string, path: string, recursive: boolean, personalFor?: string): Promise<KvSecretRow[]>;
  listImports(projectId: string, env: string, path: string): Promise<ImportRow[]>;
  /** Write by a machine identity through the agent (sealed + tagged by the agent). Returns the secret id. */
  writeKvSecret(w: KvAgentWrite): Promise<string>;
  getIdentityByClientId(clientId: string): Promise<{ identity: IdentityRow; grants: GrantRow[] } | null>;
  touchIdentity(identityId: string): Promise<void>;
  getSync(syncId: string): Promise<SyncRow | null>;
  setSyncStatus(syncId: string, patch: { status: "ok" | "error"; lastError: string | null; lastSyncedAt: Date }): Promise<void>;
  /** Folder validation rules of a project (checked by the agent on writes from identities). */
  listValidationRules(projectId: string): Promise<{ env: string; path: string; keyPattern: string | null; valuePattern: string | null; minLength: number | null; maxLength: number | null; description: string | null }[]>;

  // ── Dynamic secrets ──
  getDynamicSecret(id: string): Promise<DynamicRow | null>;
  findDynamicSecret(projectId: string, env: string, path: string, name: string): Promise<DynamicRow | null>;
  insertLease(l: LeaseInsert): Promise<void>;
  getLease(id: string): Promise<LeaseRow | null>;
  updateLease(id: string, patch: LeasePatch): Promise<void>;
  /** Active leases past their expiry (oldest first). */
  dueLeases(limit: number): Promise<LeaseRow[]>;

  // ── Honey tokens ──
  getHoneyToken(id: string): Promise<HoneyRow | null>;
  armedHoneyTokens(limit: number): Promise<HoneyRow[]>;
  updateHoneyToken(id: string, patch: Partial<Pick<HoneyRow, "externalId" | "config" | "status" | "triggeredAt" | "lastCheckedAt" | "lastEvent">>): Promise<void>;

  // ── PKI / SSH CA ──
  getCa(id: string): Promise<CaRow | null>;
  /** By id or by name within a project. */
  findCa(projectId: string, ref: string): Promise<CaRow | null>;
  /** Active CAs of one kind (for CRL refresh). */
  listActiveCas(kind: "x509" | "ssh"): Promise<CaRow[]>;
  /** Agent writes back key material / certificates for a CA it is setting up. */
  updateCa(id: string, patch: CaPatch): Promise<void>;
  setCaCrl(id: string, crlPem: string): Promise<void>;
  getCertTemplate(caId: string, ref: string): Promise<CertTemplateRow | null>;
  insertCertificate(c: CertificateInsert): Promise<void>;
  getCertificate(caId: string, serial: string): Promise<CertificateRow | null>;
  revokedCertificates(caId: string): Promise<RevokedCert[]>;
  /** Mark an issued certificate revoked (ACME revokeCert, issued-by-agent flows). */
  revokeCertificate(caId: string, serial: string, reason: number): Promise<boolean>;
  acmeGet(caId: string, kind: AcmeKind, id: string): Promise<Record<string, unknown> | null>;
  acmePut(caId: string, kind: AcmeKind, id: string, lookup: string | null, data: Record<string, unknown>): Promise<void>;
  acmeFind(caId: string, kind: AcmeKind, lookup: string): Promise<Record<string, unknown>[]>;

  // ── KMS ──
  getKmsKey(id: string): Promise<KmsKeyRow | null>;
  findKmsKey(name: string): Promise<KmsKeyRow | null>;
  /** Append versions sealed by the agent (earlier versions must be unchanged). */
  setKmsVersions(id: string, versions: KmsVersion[], currentVersion: number): Promise<void>;
}
