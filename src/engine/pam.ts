import { createHash, randomBytes, randomUUID } from "node:crypto";
import { ctx as vctx, openJson, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { canonical } from "@/lib/approvals/core";
import { redact } from "@/integrations/http";
import { changePassword, generatePamPassword } from "@/lib/pam/rotate";
import type { EngineDeps } from "./deps";
import type { JobRow } from "./store";
import { ApprovalError, requireApproved } from "./rotate";
import { PAM_KINDS, PAM_MAX_SESSION_SECONDS, PAM_MIN_SESSION_SECONDS, pamCtx, type PamDeps, type PamKind, type PamResourceRow, type PamSealed } from "./pam-types";

/**
 * Privileged access, inside the agent. A resource's connection (where, as
 * whom, with which credential, and its session policy) is sealed in the
 * browser to the agent; the agent only connects with the sealed copy and
 * refuses a row whose plaintext columns disagree with it.
 *
 * Sessions are minted by the agent: a random one-time secret, bound to the
 * resource and an expiry, kept (hashed) by the agent only and handed to the
 * user sealed to their browser tab's one-time key. The control plane stores
 * a session row for display; the agent checks it against its own record.
 */

export type OpenedResource = { sealed: PamSealed; row: PamResourceRow };

const sha = (s: string) => createHash("sha256").update(s).digest("hex");

/** What the agent tags when it writes a rotated credential back (binds it to the approved base connection). */
export const rotationTagData = (r: Pick<PamResourceRow, "id" | "connectionSealed">, rotatedSealed: string) => canonical({ i: r.id, b: sha(r.connectionSealed), r: sha(rotatedSealed) });

export function pamDeps(d: EngineDeps): Required<PamDeps> {
  if (!d.pam?.runtime) throw new Error("Privileged access runs on your customer-hosted agent. Update the agent and set KEYSQUID_PAM_*_PORT.");
  return d.pam as Required<PamDeps>;
}

/** Open a resource's sealed connection after checking approval, scope and binding. */
export async function openPamResource(d: EngineDeps, row: PamResourceRow, workspaceId: string): Promise<OpenedResource> {
  const pam = pamDeps(d);
  const project = await d.store.getProject(row.projectId);
  if (!project || project.workspaceId !== workspaceId) throw new Error("PAM resource not found");
  if (d.approvals) requireApproved(d, { kind: "pamresource", row, workspaceId }, row.name);
  const s = openJson<PamSealed>(d.keys, row.connectionSealed, pamCtx.resource(row.id));
  const same =
    s &&
    PAM_KINDS.includes(s.kind) &&
    s.kind === row.kind &&
    s.projectId === row.projectId &&
    s.name === row.name &&
    s.host === row.host &&
    Number(s.port) === row.port &&
    s.username === row.username &&
    canonical(s.config ?? {}) === canonical(row.config ?? {}) &&
    canonical(s.policy ?? {}) === canonical(row.policy ?? {});
  if (!same) throw new Error(`The resource “${row.name}” doesn't match what was sealed for the agent (host, user or policy changed). Recreate it.`);
  let credential = s.credential ?? {};
  if (row.rotatedSealed) {
    // A credential this agent rotated: only trust it with the agent's own tag over this base connection.
    if (!pam.runtime.tagOk(rotationTagData(row, row.rotatedSealed), row.rotatedTag)) throw new Error(`The rotated credential of “${row.name}” isn't one this agent wrote. Refusing to use it.`);
    const rot = openJson<{ password: string }>(d.keys, row.rotatedSealed, pamCtx.rotated(row.id));
    credential = { ...credential, password: rot.password };
  }
  return { row, sealed: { ...s, port: Number(s.port), credential } };
}

export function clampSessionTtl(sealed: Pick<PamSealed, "config">, requested?: number): number {
  const cfgMax = Number(sealed.config?.maxSessionMinutes) * 60;
  const max = Math.min(PAM_MAX_SESSION_SECONDS, Number.isFinite(cfgMax) && cfgMax >= PAM_MIN_SESSION_SECONDS ? cfgMax : PAM_MAX_SESSION_SECONDS);
  const want = requested && Number.isFinite(requested) ? Math.round(requested) : 3600;
  return Math.max(PAM_MIN_SESSION_SECONDS, Math.min(want, max));
}

export function connectCommand(kind: PamKind, host: string, port: number, sessionId: string, sealed: PamSealed): string {
  const db = sealed.config?.database ?? "";
  switch (kind) {
    case "ssh":
      return `ssh -o StrictHostKeyChecking=accept-new -p ${port} ${sessionId}@${host}`;
    case "postgres":
      return `psql "host=${host} port=${port} user=${sessionId} dbname=${db || "postgres"} sslmode=require"`;
    case "mysql":
      return `mysql --ssl-mode=REQUIRED -h ${host} -P ${port} -u ${sessionId} -p${db ? ` ${db}` : ""}`;
  }
}

async function sessionStart(d: EngineDeps, job: JobRow) {
  const pam = pamDeps(d);
  const p = job.payload as Record<string, string>;
  const row = await pam.store.getResource(String(p.resourceId ?? ""));
  if (!row) throw new Error("PAM resource not found");
  const tab = publicKeyFromRaw(String(p.ephemeralPub ?? ""));
  let opened: OpenedResource;
  try {
    opened = await openPamResource(d, row, job.workspaceId);
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this resource with your passkey first (${e.message}).`);
    throw e;
  }
  const where = pam.runtime.connectInfo(row.kind);
  if (!where) throw new Error(`Your agent isn't listening for ${row.kind} sessions. Set KEYSQUID_PAM_${row.kind === "ssh" ? "SSH" : row.kind === "postgres" ? "PG" : "MYSQL"}_PORT on the agent.`);
  const ttl = clampSessionTtl(opened.sealed, Number(p.ttlSeconds));
  const id = randomUUID();
  const secret = randomBytes(24).toString("base64url");
  const expiresAt = new Date(d.now().getTime() + ttl * 1000);
  const by = String(p.by ?? "dashboard").slice(0, 200);
  const reason = p.reason ? String(p.reason).slice(0, 500) : null;
  await pam.store.insertSession({ id, resourceId: row.id, userId: p.userId || null, userEmail: by, reason, expiresAt });
  pam.runtime.register({ id, resourceId: row.id, kind: row.kind, secret, expiresAt, userEmail: by });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "agent", action: "pam.session_started", targetType: "pam_resource", targetId: row.id, meta: { session: id, by, ttlSeconds: ttl, reason: reason ?? "", kind: row.kind } });
  const connect = { sessionId: id, secret, kind: row.kind, host: where.host, port: where.port, user: id, database: opened.sealed.config?.database ?? "", command: connectCommand(row.kind, where.host, where.port, id, opened.sealed), expiresAt: expiresAt.toISOString() };
  return { sessionId: id, expiresAt: expiresAt.toISOString(), sealed: sealJson(tab, connect, vctx.reveal(p.ephemeralPub!)) };
}

async function sessionEnd(d: EngineDeps, job: JobRow) {
  const pam = pamDeps(d);
  const p = job.payload as Record<string, string>;
  const s = await pam.store.getSession(String(p.sessionId ?? ""));
  if (!s || s.workspaceId !== job.workspaceId) throw new Error("Session not found");
  const by = String(p.by ?? "dashboard").slice(0, 200);
  // Ending only removes access, so it needs no approval.
  const live = await pam.runtime.end(s.id, `terminated by ${by}`);
  if (s.status === "active") await pam.store.updateSession(s.id, { status: "ended", endedAt: d.now(), endReason: `terminated by ${by}`.slice(0, 200) });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "agent", action: "pam.session_terminated", targetType: "pam_resource", targetId: s.resourceId, meta: { session: s.id, by, wasConnected: live } });
  return { ended: true, live };
}

/** Largest recording returned in one replay (the job result is capped at 512 KiB). */
const REPLAY_MAX = 300 * 1024;

async function replay(d: EngineDeps, job: JobRow) {
  const pam = pamDeps(d);
  const p = job.payload as Record<string, string>;
  const s = await pam.store.getSession(String(p.sessionId ?? ""));
  if (!s || s.workspaceId !== job.workspaceId) throw new Error("Session not found");
  const tab = publicKeyFromRaw(String(p.ephemeralPub ?? ""));
  const chunks = (await pam.store.getRecording(s.id)).sort((a, b) => a.seq - b.seq);
  let text = "";
  let truncated = false;
  for (const [i, c] of chunks.entries()) {
    // Chunks are bound to their session and position: a reordered or swapped chunk won't open.
    if (c.seq !== i) throw new Error("This recording has a missing or reordered chunk.");
    const part = openJson<{ text: string }>(d.keys, c.sealed, pamCtx.recording(s.id, c.seq)).text;
    if (text.length + part.length > REPLAY_MAX) {
      text += part.slice(0, Math.max(0, REPLAY_MAX - text.length)).replace(/\n[^\n]*$/, "\n");
      truncated = true;
      break;
    }
    text += part;
  }
  const by = String(p.by ?? "dashboard").slice(0, 200);
  await d.store.audit({ workspaceId: job.workspaceId, actor: "agent", action: "pam.recording_viewed", targetType: "pam_resource", targetId: s.resourceId, meta: { session: s.id, by } });
  return { sessionId: s.id, chunks: chunks.length, truncated, sealed: sealJson(tab, { text, truncated }, vctx.reveal(p.ephemeralPub!)) };
}

async function rotateResource(d: EngineDeps, job: JobRow) {
  const pam = pamDeps(d);
  const p = job.payload as Record<string, string>;
  const row = await pam.store.getResource(String(p.resourceId ?? ""));
  if (!row) throw new Error("PAM resource not found");
  const { sealed } = await openPamResource(d, row, job.workspaceId);
  if (!sealed.credential.password) throw new Error("Only password credentials can be rotated (this resource uses a private key).");
  const next = generatePamPassword();
  try {
    await changePassword(sealed, next, { memory: pam.runtime.hostKeys, resourceId: row.id });
  } catch (e) {
    const msg = redact((e as Error).message, [sealed.credential.password, next]).slice(0, 300);
    await pam.store.setResourceRotation(row.id, { rotationError: msg });
    await d.store.audit({ workspaceId: job.workspaceId, actor: "agent", action: "pam.rotation_failed", targetType: "pam_resource", targetId: row.id, meta: { error: msg } });
    throw new Error(msg);
  }
  const rotatedSealed = sealJson(d.pub, { password: next }, pamCtx.rotated(row.id));
  const rotatedTag = pam.runtime.tag(rotationTagData(row, rotatedSealed));
  let lastErr: unknown;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      await pam.store.setResourceRotation(row.id, { rotatedSealed, rotatedTag, lastRotatedAt: d.now(), rotationError: null });
      lastErr = null;
      break;
    } catch (e) {
      lastErr = e;
      await d.sleep(1000 * 2 ** attempt);
    }
  }
  if (lastErr) {
    await d.alert(job.workspaceId, "A PAM password was changed but couldn't be saved", `The agent changed the password of ${row.username}@${row.host} (“${row.name}”) but couldn't store the new one: ${(lastErr as Error).message}. Reset it by hand and update the resource.`).catch(() => {});
    throw new Error("The password was changed on the target but couldn't be saved. Your agent sent an alert.");
  }
  await d.store.audit({ workspaceId: job.workspaceId, actor: "agent", action: "pam.credential_rotated", targetType: "pam_resource", targetId: row.id, meta: { kind: row.kind, by: String(p.by ?? "dashboard").slice(0, 200) } });
  return { rotated: true };
}

/** Dashboard jobs: start / end a session, replay a recording, rotate a credential. */
export async function pamJob(d: EngineDeps, job: JobRow): Promise<unknown> {
  switch (job.kind) {
    case "pam_session_start":
      return sessionStart(d, job);
    case "pam_session_end":
      return sessionEnd(d, job);
    case "pam_replay":
      return replay(d, job);
    case "pam_rotate":
      return rotateResource(d, job);
    default:
      throw new Error(`Unknown PAM job ${job.kind}`);
  }
}
