/**
 * Owner approvals: the workspace owner signs, with a passkey, exactly what
 * the agent may use: each provider connection, platform connection, key
 * definition (incl. its limits), each place a key is written, and every
 * destructive action. The agent verifies those signatures against passkeys
 * pinned in ITS OWN environment (KEYSQUID_APPROVERS), so someone who controls
 * Keysquid's servers or database can't add a credential, redirect a key, weaken
 * a limit or revoke anything without the owner's passkey.
 *
 * This file is pure (no Node or browser APIs) so the browser, the server and
 * the agent all compute the same canonical bytes.
 */

import { highRiskNeedsApproval } from "./high-risk";

export type ApprovalItem = {
  /** What is approved: integration | destination | secret | binding | job:<kind> */
  k: string;
  /** Row id (or a fresh nonce for one-off actions). */
  id: string;
  /** sha256 hex of canonical(subject). */
  d: string;
  /** Human description shown when signing (not part of what the agent checks). */
  label?: string;
};

export type Approval = { v: 1; ws: string; iat: number; items: ApprovalItem[] };

/** A signed approval as stored on a row (or in a job payload). */
export type ApprovalEnvelope = {
  approval: Approval;
  assertion: { credentialId: string; authenticatorData: string; clientDataJSON: string; signature: string };
};

/** Deterministic JSON: object keys sorted recursively, no whitespace. */
export function canonical(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number" || typeof v === "boolean") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
      .join(",")}}`;
  }
  throw new Error("canonical: unsupported value");
}

/**
 * Signed maps must be flat string→string. Anything else is refused rather than
 * coerced: {access: ["read"]} must not hash the same as {access: "read"}.
 */
const strMap = (m: unknown): Record<string, string> => {
  if (m === null || m === undefined) return {};
  if (typeof m !== "object" || Array.isArray(m)) throw new Error("signed field must be an object of strings");
  for (const [k, v] of Object.entries(m)) if (typeof v !== "string") throw new Error(`signed field "${k}" must be a string`);
  return { ...(m as Record<string, string>) };
};

/**
 * The exact fields each kind of approval covers. Anything that could
 * redirect a key or change what it may do is in here; status and timestamps
 * are not.
 */
export const subjects = {
  integration: (r: { provider: string; credentialSealed: string }) => ({ provider: r.provider, sealed: r.credentialSealed }),
  destination: (r: { platform: string; credentialSealed: string }) => ({ platform: r.platform, sealed: r.credentialSealed }),
  secret: (r: { integrationId: string; config: unknown; limits: unknown; adoptExternalId: string | null }) => ({
    integrationId: subjects.str(r.integrationId, "integrationId"),
    config: strMap(r.config),
    limits: strMap(r.limits),
    adopt: r.adoptExternalId ?? "",
  }),
  binding: (r: { secretId: string; destinationId: string; target: unknown; mapping: unknown }) => ({
    secretId: r.secretId,
    destinationId: r.destinationId,
    target: strMap(r.target),
    mapping: strMap(r.mapping),
  }),
  /** A secret value in the secrets manager (what apps will receive). */
  kvsecret: (r: { projectId: string; env: string; path: string; key: string; valueSealed: string; ownerUserId?: string | null }) => ({
    projectId: subjects.str(r.projectId, "projectId"),
    env: subjects.str(r.env, "env"),
    path: subjects.str(r.path, "path"),
    key: subjects.str(r.key, "key"),
    sealed: subjects.str(r.valueSealed, "value"),
    // A personal override stays personal: turning it into a shared value invalidates the approval.
    ...(r.ownerUserId ? { owner: subjects.str(r.ownerUserId, "owner") } : {}),
  }),
  /** A machine identity: who it is, how it logs in, and exactly what it may read or write. */
  identity: (r: { workspaceId: string; name: string; method: string; config: unknown; secretHash: string | null; revokedAt: Date | string | null }, grants: { projectId: string; env: string; path: string; permission: string }[]) => ({
    workspaceId: subjects.str(r.workspaceId, "workspaceId"),
    name: subjects.str(r.name, "name"),
    method: subjects.str(r.method, "method"),
    config: strMap(r.config),
    secretHash: r.secretHash ?? "",
    revoked: r.revokedAt ? "yes" : "no",
    grants: grants.map((g) => [g.projectId, g.env, g.path, g.permission].map((x) => subjects.str(x, "grant")).join("|")).sort().join(";"),
  }),
  /** A folder pushed to a platform. */
  sync: (r: { projectId: string; env: string; path: string; destinationId: string; target: unknown; keyPrefix: string }) => ({
    projectId: subjects.str(r.projectId, "projectId"),
    env: subjects.str(r.env, "env"),
    path: subjects.str(r.path, "path"),
    destinationId: subjects.str(r.destinationId, "destinationId"),
    target: strMap(r.target),
    keyPrefix: subjects.str(r.keyPrefix, "keyPrefix"),
  }),
  /** A folder that pulls in another folder's secrets. */
  import: (r: { projectId: string; env: string; path: string; fromEnv: string; fromPath: string }) => ({
    projectId: subjects.str(r.projectId, "projectId"),
    env: subjects.str(r.env, "env"),
    path: subjects.str(r.path, "path"),
    fromEnv: subjects.str(r.fromEnv, "fromEnv"),
    fromPath: subjects.str(r.fromPath, "fromPath"),
  }),
  /** A dynamic secret: which engine, where it's served, and the sealed admin connection (config included). */
  dynamic: (r: { projectId: string; env: string; path: string; name: string; engine: string; credentialSealed: string; defaultTtlSeconds: number; maxTtlSeconds: number }) => ({
    projectId: subjects.str(r.projectId, "projectId"),
    env: subjects.str(r.env, "env"),
    path: subjects.str(r.path, "path"),
    name: subjects.str(r.name, "name"),
    engine: subjects.str(r.engine, "engine"),
    sealed: subjects.str(r.credentialSealed, "credential"),
    ttl: `${Number(r.defaultTtlSeconds)}/${Number(r.maxTtlSeconds)}`,
  }),
  /** A certificate authority (x509 or ssh): what it is, where it lives and its policy (config). */
  ca: (r: { kind: string; type: string; name: string; subject: string; keyAlgorithm: string; parentId: string | null; projectId: string | null; config: unknown }) => ({
    kind: subjects.str(r.kind, "kind"),
    type: subjects.str(r.type, "type"),
    name: subjects.str(r.name, "name"),
    subject: subjects.str(r.subject, "subject"),
    keyAlgorithm: subjects.str(r.keyAlgorithm, "keyAlgorithm"),
    parentId: r.parentId ?? "",
    projectId: r.projectId ?? "",
    config: strMap(r.config),
  }),
  /** A certificate template: which CA and exactly which names, usages and lifetimes it allows. */
  certtemplate: (r: { caId: string; name: string; config: unknown }) => ({
    caId: subjects.str(r.caId, "caId"),
    name: subjects.str(r.name, "name"),
    config: strMap(r.config),
  }),
  /** A KMS key: its name, algorithm, usage and project (who can be granted it). */
  kmskey: (r: { name: string; algorithm: string; usage: string; projectId: string | null }) => ({
    name: subjects.str(r.name, "name"),
    algorithm: subjects.str(r.algorithm, "algorithm"),
    usage: subjects.str(r.usage, "usage"),
    projectId: r.projectId ?? "",
  }),
  /** A PAM resource: where the agent connects, as whom, with which sealed credential and session policy. */
  pamresource: (r: { projectId: string; kind: string; name: string; host: string; port: number; username: string; config: unknown; policy: unknown; connectionSealed: string }) => ({
    projectId: subjects.str(r.projectId, "projectId"),
    kind: subjects.str(r.kind, "kind"),
    name: subjects.str(r.name, "name"),
    host: subjects.str(r.host, "host"),
    port: String(Number(r.port)),
    username: subjects.str(r.username, "username"),
    config: strMap(r.config),
    policy: strMap(r.policy),
    sealed: subjects.str(r.connectionSealed, "connection"),
  }),
  /** An Agent Vault service: its name, kind and the sealed host + auth + credential (what AI agents may reach, and with what). */
  vaultservice: (r: { name: string; kind: string; configSealed: string }) => ({
    name: subjects.str(r.name, "name"),
    kind: subjects.str(r.kind, "kind"),
    sealed: subjects.str(r.configSealed, "config"),
  }),
  /** An Agent Vault bundle: exactly which services, which machine identities, strictness and session length. */
  vaultbundle: (r: { name: string; serviceIds: unknown; identityIds: unknown; strict: boolean; maxTtlMinutes: number }) => ({
    name: subjects.str(r.name, "name"),
    services: strList(r.serviceIds, "services"),
    identities: strList(r.identityIds, "identities"),
    strict: r.strict ? "yes" : "no",
    ttl: String(Number(r.maxTtlMinutes)),
  }),
  /** Destructive or value-injecting jobs. `payload` excludes the approval itself. */
  job: (kind: string, workspaceId: string, payload: Record<string, unknown>) => {
    const { approval: _a, ...rest } = payload;
    return { kind, ws: workspaceId, payload: strMap(flattenJobPayload(rest)) };
  },
  str(v: unknown, name: string): string {
    if (typeof v !== "string") throw new Error(`${name} must be a string`);
    return v;
  },
};

/** Jobs the agent only runs with a fresh passkey approval. */
export const APPROVED_JOBS = ["revoke_active", "revoke_version", "revoke_external", "reveal_secrets", "dynamic_lease", "honey_create", "pki_import_ca", "pki_issue", "ssh_sign", "kms_crypt", /* PAM */ "pam_session_start", "pam_replay", /* Agent Vault */ "vault_session"] as const;
/** rotate_now needs approval only when it distributes a key a human pasted. High-risk jobs (high-risk.ts) always do. */
export function jobNeedsApproval(kind: string, payload: Record<string, unknown>): boolean {
  return (APPROVED_JOBS as readonly string[]).includes(kind) || highRiskNeedsApproval(kind) || (kind === "rotate_now" && !!payload.versionId);
}

/** How long a signed one-off action stays valid. */
export const JOB_APPROVAL_TTL_MS = 15 * 60_000;

/** Pinned approver passkey, as written into KEYSQUID_APPROVERS: "kwk1.<credentialId>.<alg>.<spki>". */
export type Approver = { credentialId: string; alg: number; spki: string };

/** The tag the dashboard writes. */
export const APPROVER_TAG = "kwk1";
/** Tags the agent accepts: kwk1, plus r8k1 from before the ROT8 → Keysquid rename (hand-edited values). */
export const APPROVER_TAGS = ["kwk1", "r8k1"] as const;

export function encodeApprover(a: Approver): string {
  return `${APPROVER_TAG}.${a.credentialId}.${a.alg}.${a.spki}`;
}

const B64U = /^[A-Za-z0-9_-]+$/;

/** One KEYSQUID_APPROVERS entry, or why it isn't one. */
export function parseApprover(s: string): Approver | string {
  const parts = s.split(".");
  const [tag, credentialId, alg, spki] = parts;
  const shown = `"${s.slice(0, 24)}${s.length > 24 ? "…" : ""}"`;
  if (parts.length !== 4 || !(APPROVER_TAGS as readonly string[]).includes(tag ?? "")) return `${shown} is not an approver key from Keysquid → Agent (it should start with ${APPROVER_TAG}.)`;
  if (!credentialId || !B64U.test(credentialId)) return `${shown} has a malformed passkey id`;
  if (!/^-?\d+$/.test(alg ?? "") || ![-7, -8, -257].includes(Number(alg))) return `${shown} uses an unsupported passkey algorithm (${alg})`;
  if (!spki || !B64U.test(spki) || spki.length < 40) return `${shown} has a malformed public key`;
  return { credentialId, alg: Number(alg), spki };
}

/**
 * Lenient parse for agent startup: a bad entry is reported, never fatal, so a
 * typo can't crash the agent. The caller must treat any error as "approvals
 * are misconfigured" and refuse high-risk jobs (see high-risk.ts).
 */
export function parseApproversLenient(raw: string | undefined): { approvers: Approver[] | null; errors: string[] } {
  if (!raw || !raw.trim()) return { approvers: null, errors: [] };
  const approvers: Approver[] = [];
  const errors: string[] = [];
  for (const s of raw.split(/[\s,]+/).filter(Boolean)) {
    // Tolerate the quotes people paste around the whole value.
    const r = parseApprover(s.replace(/^["']|["']$/g, ""));
    if (typeof r === "string") errors.push(`KEYSQUID_APPROVERS: ${r}`);
    else if (!approvers.some((a) => a.credentialId === r.credentialId)) approvers.push(r);
  }
  return { approvers: approvers.length ? approvers : null, errors };
}

/** Strict parse: throws on the first bad entry. */
export function parseApprovers(raw: string | undefined): Approver[] | null {
  const { approvers, errors } = parseApproversLenient(raw);
  if (errors.length) throw new Error(errors[0]);
  return approvers;
}

/**
 * Job payloads are signed as flat string maps. A structured value (e.g. the
 * field map of adopt_credential) is signed as its canonical JSON behind a
 * marker no plain string may carry, so ["a"] and "[\"a\"]" never collide.
 * All-string payloads (every job signed before 0.4.0) are unchanged.
 */
const JSON_MARK = "\u0000json:";
function flattenJobPayload(p: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    if (v === undefined) continue;
    if (typeof v === "string") {
      if (v.startsWith(JSON_MARK)) throw new Error(`signed field "${k}" is malformed`);
      out[k] = v;
    } else out[k] = JSON_MARK + canonical(v);
  }
  return out;
}

/** A list of ids as one canonical string (sorted, so order doesn't matter). */
function strList(v: unknown, name: string): string {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new Error(`${name} must be a list of strings`);
  return [...(v as string[])].sort().join(",");
}
