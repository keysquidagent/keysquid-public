import { ctx as vctx, openJson, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { redact } from "@/integrations/http";
import { normalizePath } from "@/lib/secrets/paths";
import { resolveFolder, type Loaded } from "@/lib/secrets/resolve";
import type { EngineDeps } from "./deps";
import type { JobRow, KvSecretRow } from "./store";
import { ApprovalError, destinationCtx, requireApproved } from "./rotate";
import { bulkRevealRefusal } from "@/lib/approvals/high-risk";

/**
 * Secrets manager, inside the agent. Values are sealed to the agent's key;
 * this is the only code that opens them. With owner approvals on, a value is
 * only served if the owner signed it in the dashboard or the agent itself
 * wrote it for an identity it authorised (its own tag): a value anyone else
 * sealed to the agent's public key is ignored.
 */

export function kvTrusted(d: EngineDeps, row: KvSecretRow, workspaceId: string): boolean {
  // A value that claims to be agent-written (the agent API only accepts tagged writes) but whose tag doesn't verify
  // was forged with a stolen agent token: never trust it, approvals or not.
  if (row.valueTag && d.versionAuth && !d.versionAuth.kvOk(row)) return false;
  if (!d.approvals) return true;
  if (d.versionAuth?.kvOk(row)) return true;
  return d.approvals.check({ kind: "kvsecret", row, workspaceId }) === null;
}

export function openKv(d: EngineDeps, row: Pick<KvSecretRow, "id" | "valueSealed">): string {
  const v = openJson<{ v: string }>(d.keys, row.valueSealed, vctx.kv(row.id));
  if (typeof v?.v !== "string") throw new Error("malformed secret value");
  return v.v;
}

/** A loader for resolveFolder: only trusted values, only readable folders, only approved imports. */
export function folderLoader(d: EngineDeps, o: { workspaceId: string; projectId: string; canRead: (env: string, path: string) => boolean; skipped?: string[]; canaries?: string[] }) {
  return async (env: string, path: string): Promise<Loaded | null> => {
    if (!o.canRead(env, path)) return null;
    const rows = await d.store.listKvSecrets(o.projectId, env, path, false);
    const secrets = new Map<string, string>();
    for (const r of rows) {
      // Personal overrides are never served to machine identities or synced.
      if (r.projectId !== o.projectId || r.env !== env || r.path !== normalizePath(path) || r.ownerUserId) continue;
      if (!kvTrusted(d, r, o.workspaceId)) {
        o.skipped?.push(`${env}:${r.path}:${r.key}`);
        continue;
      }
      secrets.set(r.key, openKv(d, r));
      // Honey tokens: any read of a secret tagged "canary" is a breach signal.
      if (r.tags.includes("canary")) o.canaries?.push(`${env}:${r.path}:${r.key}`);
    }
    const imports = (await d.store.listImports(o.projectId, env, path))
      .filter((i) => i.projectId === o.projectId && (!d.approvals || d.approvals.check({ kind: "import", row: i, workspaceId: o.workspaceId }) === null))
      .map((i) => ({ env: i.fromEnv, path: i.fromPath }));
    return { secrets, imports };
  };
}

/**
 * Dashboard "reveal": decrypt one folder and seal the values to the browser's
 * one-time key. The control plane relays ciphertext it can't open; with
 * approvals on, the owner's passkey signed which key may receive them.
 */
export async function revealSecrets(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const project = await d.store.getProject(p.projectId!);
  if (!project || project.workspaceId !== job.workspaceId) throw new Error("Project not found");
  const recipient = publicKeyFromRaw(String(p.ephemeralPub));
  const me = p.userId ? String(p.userId) : undefined;
  const all = await d.store.listKvSecrets(project.id, String(p.env), normalizePath(String(p.path ?? "/")), p.recursive === "true", me);
  const rows = all
    .filter((r) => {
      const base = normalizePath(String(p.path ?? "/"));
      const inFolder = p.recursive === "true" ? base === "/" || r.path === base || r.path.startsWith(base + "/") : r.path === base;
      return r.projectId === project.id && r.env === String(p.env) && inFolder && (!r.ownerUserId || r.ownerUserId === me);
    })
    .slice(0, 2000);
  if (d.approvals && d.jobPolicy) {
    // A single folder is one passkey tap; many values (or every subfolder) must have been signed as a bulk reveal.
    const refused = bulkRevealRefusal({ recursive: p.recursive === "true", count: rows.length, max: d.jobPolicy.revealMax, bulk: p.bulk === "true" });
    if (refused) throw new ApprovalError(refused);
  }
  const items = rows.map((r) => ({ id: r.id, key: r.key, path: r.path, value: openKv(d, r), trusted: kvTrusted(d, r, job.workspaceId) }));
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "secrets.revealed", targetType: "project", targetId: project.id, meta: { env: p.env, path: p.path, count: items.length } });
  return { sealed: sealJson(recipient, { items }, vctx.reveal(String(p.ephemeralPub))), count: items.length };
}

/** Push a folder (with imports and references resolved) to a platform. Only writes, never deletes. */
export async function syncSecrets(d: EngineDeps, job: JobRow) {
  const syncId = String((job.payload as Record<string, string>).syncId);
  const sync = await d.store.getSync(syncId);
  if (!sync) throw new Error("Sync not found");
  const project = await d.store.getProject(sync.projectId);
  if (!project || project.workspaceId !== job.workspaceId) throw new Error("Sync not found");
  const fail = async (msg: string) => {
    await d.store.setSyncStatus(sync.id, { status: "error", lastError: msg.slice(0, 500), lastSyncedAt: d.now() });
    throw new Error(msg);
  };
  try {
    requireApproved(d, { kind: "sync", row: sync, workspaceId: job.workspaceId }, `${sync.env}:${sync.path}`);
  } catch (e) {
    return fail((e as Error).message);
  }
  const dest = await d.store.getDestination(sync.destinationId);
  if (!dest || dest.workspaceId !== job.workspaceId) return fail("Platform connection not found");
  const def = d.destination(dest.platform);
  if (!def) return fail(`Unknown platform ${dest.platform}`);
  const target = Object.fromEntries(def.targetFields.filter((f) => sync.target[f.key] !== undefined).map((f) => [f.key, String(sync.target[f.key])]));
  let dctx;
  try {
    dctx = destinationCtx(d, dest, () => {});
  } catch (e) {
    return fail((e as Error).message);
  }
  const refused = d.allowDestination?.(dest.platform, target, dctx.config);
  if (refused) return fail(`${def.name}: ${refused}`);
  const skipped: string[] = [];
  const resolved = await resolveFolder(folderLoader(d, { workspaceId: job.workspaceId, projectId: project.id, canRead: () => true, skipped }), sync.env, sync.path);
  const vars: Record<string, string> = {};
  for (const [k, v] of resolved.values) vars[`${sync.keyPrefix}${k}`] = v;
  if (!Object.keys(vars).length) return fail(skipped.length ? `Nothing to sync: ${skipped.length} value(s) are waiting for your approval` : "Nothing to sync: the folder is empty");
  try {
    await def.setVariables(dctx, target, vars, { redeploy: true });
  } catch (e) {
    return fail(redact((e as Error).message, [...Object.values(vars), ...Object.values(dctx.credential)]));
  }
  await d.store.setSyncStatus(sync.id, { status: "ok", lastError: skipped.length ? `${skipped.length} unapproved value(s) were not synced` : null, lastSyncedAt: d.now() });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "secrets.synced", targetType: "sync", targetId: sync.id, meta: { platform: dest.platform, count: Object.keys(vars).length, skipped: skipped.length, warnings: resolved.warnings.slice(0, 10) } });
  return { synced: Object.keys(vars).length, skipped: skipped.length, warnings: resolved.warnings };
}

export { ApprovalError };
