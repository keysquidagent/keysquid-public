import { randomUUID } from "node:crypto";
import { ctx as vctx, openJson, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { redact } from "@/integrations/http";
import { getDynamicEngine, type DynamicEngine } from "@/lib/dynamic";
import type { EngineDeps } from "./deps";
import type { DynamicRow, JobRow, LeaseRow } from "./store";
import { ApprovalError, requireApproved } from "./rotate";

/**
 * Dynamic secrets, inside the agent. The admin connection (engine, settings,
 * credential, AND where it may be served) is sealed in the browser to the
 * agent, so the control plane can neither read it nor quietly point it at
 * another host or folder: the agent only uses the sealed copy and refuses a
 * row whose plaintext columns disagree with it.
 */

export type DynamicSealed = {
  engine: string;
  config: Record<string, string>;
  credential: Record<string, string>;
  projectId: string;
  env: string;
  path: string;
  name: string;
  defaultTtlSeconds: number;
  maxTtlSeconds: number;
};

export function openDynamic(d: EngineDeps, row: DynamicRow, workspaceId: string): { sealed: DynamicSealed; engine: DynamicEngine } {
  if (d.approvals) requireApproved(d, { kind: "dynamic", row, workspaceId }, row.name);
  const s = openJson<DynamicSealed>(d.keys, row.credentialSealed, vctx.dynamic(row.id));
  const same =
    s && s.engine === row.engine && s.projectId === row.projectId && s.env === row.env && s.path === row.path && s.name === row.name &&
    Number(s.defaultTtlSeconds) === row.defaultTtlSeconds && Number(s.maxTtlSeconds) === row.maxTtlSeconds;
  if (!same) throw new Error("This dynamic secret's stored settings don't match what was sealed for the agent. Recreate it.");
  const engine = getDynamicEngine(s.engine);
  if (!engine) throw new Error(`This agent doesn't know the ${s.engine} engine. Update the agent.`);
  return { sealed: s, engine };
}

export function clampTtl(s: Pick<DynamicSealed, "defaultTtlSeconds" | "maxTtlSeconds">, requested?: number): number {
  const max = Math.max(60, Math.min(Number(s.maxTtlSeconds) || 86400, 400 * 86400));
  const want = requested && Number.isFinite(requested) ? Math.round(requested) : Number(s.defaultTtlSeconds) || 3600;
  return Math.max(60, Math.min(want, max));
}

export async function createLease(d: EngineDeps, workspaceId: string, row: DynamicRow, o: { ttlSeconds?: number; requestedBy: string }) {
  const { sealed, engine } = openDynamic(d, row, workspaceId);
  const ttlSeconds = clampTtl(sealed, o.ttlSeconds);
  const leaseId = randomUUID();
  const lease = await engine.create({ config: sealed.config, credential: sealed.credential, ttlSeconds, leaseId, now: d.now() });
  try {
    await d.store.insertLease({ id: leaseId, dynamicSecretId: row.id, requestedBy: o.requestedBy, externalId: lease.externalId, meta: tagLease(d, leaseId, row.id, lease.externalId, lease.meta), expiresAt: lease.expiresAt });
  } catch (e) {
    // Couldn't record it: don't leave a credential nobody will ever revoke.
    await engine.revoke({ config: sealed.config, credential: sealed.credential, leaseId, now: d.now() }, lease).catch(() => {});
    throw e;
  }
  await d.store.audit({ workspaceId, actor: "worker", action: "dynamic.lease_created", targetType: "dynamic_secret", targetId: row.id, meta: { lease: leaseId, by: o.requestedBy, ttlSeconds, expiresAt: lease.expiresAt.toISOString() } });
  return { leaseId, values: lease.values, expiresAt: lease.expiresAt };
}

/** The agent's MAC over what revoke/renew will act on, so the control plane can't redirect or neuter it. */
function tagLease(d: EngineDeps, leaseId: string, dynamicSecretId: string, externalId: string, meta: Record<string, string>): Record<string, string> {
  const m = d.versionAuth?.mac;
  if (!m) return meta;
  const { __r8tag: _t, ...rest } = meta;
  return { ...rest, __r8tag: m("lease", { leaseId, dynamicSecretId, externalId, meta: rest }) };
}

function leaseMeta(d: EngineDeps, lease: LeaseRow): Record<string, string> {
  const { __r8tag: tag, ...rest } = lease.meta;
  const m = d.versionAuth?.mac;
  if (m) {
    const want = m("lease", { leaseId: lease.id, dynamicSecretId: lease.dynamicSecretId, externalId: lease.externalId, meta: rest });
    if (tag !== want && (tag !== undefined || d.versionAuth?.strict)) throw new Error("This lease's stored details were changed outside the agent; refusing to act on it. Remove the credential by hand.");
  }
  return rest;
}

async function leaseAndRow(d: EngineDeps, leaseId: string) {
  const lease = await d.store.getLease(leaseId);
  if (!lease) throw new Error("Lease not found");
  const row = await d.store.getDynamicSecret(lease.dynamicSecretId);
  if (!row) throw new Error("Dynamic secret not found");
  return { lease, row };
}

export async function revokeLease(d: EngineDeps, workspaceId: string, leaseId: string, by: string) {
  const { lease, row } = await leaseAndRow(d, leaseId);
  if (lease.status === "revoked") return { revoked: true, already: true };
  return revokeOne(d, workspaceId, row, lease, by);
}

async function revokeOne(d: EngineDeps, workspaceId: string, row: DynamicRow, lease: LeaseRow, by: string) {
  try {
    // Revoking only ever removes access, so it doesn't need a fresh approval —
    // but it still only uses the sealed connection settings.
    const s = openJson<DynamicSealed>(d.keys, row.credentialSealed, vctx.dynamic(row.id));
    const engine = getDynamicEngine(s.engine);
    if (!engine || s.engine !== row.engine) throw new Error("engine mismatch");
    await engine.revoke({ config: s.config, credential: s.credential, leaseId: lease.id, now: d.now() }, { externalId: lease.externalId, meta: leaseMeta(d, lease) });
    await d.store.updateLease(lease.id, { status: "revoked", revokedAt: d.now(), lastError: null });
    await d.store.audit({ workspaceId, actor: "worker", action: "dynamic.lease_revoked", targetType: "dynamic_secret", targetId: row.id, meta: { lease: lease.id, by } });
    return { revoked: true };
  } catch (e) {
    const attempts = lease.revokeAttempts + 1;
    const msg = redact((e as Error).message).slice(0, 300);
    await d.store.updateLease(lease.id, { revokeAttempts: attempts, lastError: msg, ...(attempts >= 10 ? { status: "failed" as const } : {}) });
    if (attempts === 5 || attempts === 10) {
      await d.alert(workspaceId, "A dynamic credential couldn't be revoked", `Lease ${lease.id} of “${row.name}” (${row.engine}) is still valid after ${attempts} attempts: ${msg}. Remove ${lease.externalId} by hand if it persists.`).catch(() => {});
    }
    throw e;
  }
}

export async function renewLease(d: EngineDeps, workspaceId: string, leaseId: string, ttlSeconds?: number) {
  const { lease, row } = await leaseAndRow(d, leaseId);
  if (lease.status !== "active" || lease.expiresAt <= d.now()) throw new Error("This lease has expired.");
  const { sealed, engine } = openDynamic(d, row, workspaceId);
  if (!engine.renew) throw new Error(`${engine.name} credentials can't be renewed; request a new lease.`);
  const ttl = clampTtl(sealed, ttlSeconds);
  // Never past max TTL from when the lease was created.
  const cap = lease.createdAt.getTime() + clampTtl(sealed, sealed.maxTtlSeconds) * 1000;
  const r = await engine.renew({ config: sealed.config, credential: sealed.credential, ttlSeconds: Math.max(60, Math.min(ttl, Math.floor((cap - d.now().getTime()) / 1000))), leaseId, now: d.now() }, { externalId: lease.externalId, meta: leaseMeta(d, lease) });
  await d.store.updateLease(lease.id, { expiresAt: r.expiresAt });
  await d.store.audit({ workspaceId, actor: "worker", action: "dynamic.lease_renewed", targetType: "dynamic_secret", targetId: row.id, meta: { lease: lease.id, expiresAt: r.expiresAt.toISOString() } });
  return { expiresAt: r.expiresAt };
}

/** Revoke everything past its expiry. Runs on a timer in the agent. */
export async function sweepLeases(d: EngineDeps, workspaceId: string) {
  let revoked = 0;
  let failed = 0;
  for (const lease of await d.store.dueLeases(50)) {
    const row = await d.store.getDynamicSecret(lease.dynamicSecretId);
    if (!row) continue;
    try {
      await revokeOne(d, workspaceId, row, lease, "expiry");
      revoked++;
    } catch {
      failed++;
    }
  }
  return { revoked, failed };
}

/** Dashboard jobs: issue (sealed to the browser tab's one-time key) and revoke. */
export async function dynamicJob(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  if (job.kind === "dynamic_revoke") {
    if (p.leaseId) return revokeLease(d, job.workspaceId, p.leaseId, String(p.by ?? "dashboard"));
    // Revoke every active lease of one dynamic secret (before deleting it).
    const row = await d.store.getDynamicSecret(p.dynamicSecretId!);
    if (!row) throw new Error("Dynamic secret not found");
    const ids = (p.leaseIds ?? "").split(",").filter(Boolean).slice(0, 500);
    let n = 0;
    for (const id of ids) {
      const l = await d.store.getLease(id);
      if (l && l.dynamicSecretId === row.id && l.status === "active") {
        await revokeOne(d, job.workspaceId, row, l, String(p.by ?? "dashboard"));
        n++;
      }
    }
    return { revoked: n };
  }
  const row = await d.store.getDynamicSecret(p.dynamicSecretId!);
  if (!row) throw new Error("Dynamic secret not found");
  const project = await d.store.getProject(row.projectId);
  if (!project || project.workspaceId !== job.workspaceId) throw new Error("Dynamic secret not found");
  const tab = publicKeyFromRaw(p.ephemeralPub!);
  try {
    const r = await createLease(d, job.workspaceId, row, { ttlSeconds: p.ttlSeconds ? Number(p.ttlSeconds) : undefined, requestedBy: String(p.by ?? "dashboard").slice(0, 120) });
    return { leaseId: r.leaseId, expiresAt: r.expiresAt.toISOString(), sealed: sealJson(tab, { values: r.values }, vctx.reveal(p.ephemeralPub!)) };
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this dynamic secret with your passkey first (${e.message}).`);
    throw e;
  }
}
