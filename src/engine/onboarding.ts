import { ctx as vctx, openJson, sealJson } from "@/lib/crypto/vault";
import { normalizePath } from "@/lib/secrets/paths";
import { detect, DETECT_RULES } from "@/integrations/detect";
import type { ScannedVar } from "@/lib/onboarding/items";
import { adoptContext } from "@/lib/onboarding/effort";
import type { EngineDeps } from "./deps";
import type { DestinationContext } from "@/integrations/types";
import type { JobRow } from "./store";
import { ApprovalError, destinationCtx, unreadable } from "./rotate";
import { kvTrusted, openKv } from "./secrets";

/** At most this many variables are read from one platform target. */
export const SCAN_MAX_VARS = 500;

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
const QUOTA_RE = /plan includes|no active plan/i;

/**
 * Smart setup, inside the agent: read the variables already set on a platform
 * target, seal each value to this agent and store it (tagged by the agent) in
 * the setup project, then recognise them. The result holds names and labels
 * only. Values exist in readable form only in this process, and every one of
 * them is added to the error redaction list.
 */
export async function scanPlatform(d: EngineDeps, job: JobRow, redactList: string[]): Promise<{ items: ScannedVar[]; total: number; stored: number; quota: number }> {
  const p = job.payload as { destinationId?: string; target?: Record<string, unknown>; projectId?: string; env?: string; path?: string };
  if (!d.versionAuth) throw new Error("Importing variables runs in your agent. Update and restart it.");
  const dest = await d.store.getDestination(String(p.destinationId ?? ""));
  if (!dest || dest.workspaceId !== job.workspaceId) throw new Error("Destination not found");
  const def = d.destination(dest.platform);
  if (!def) throw new Error("Unknown platform");
  if (!def.readVariables) throw new Error(`${def.name} can't list its variables.`);

  let dctx: DestinationContext;
  try {
    dctx = destinationCtx(d, dest, () => {});
  } catch (e) {
    throw e instanceof ApprovalError ? e : new Error(unreadable(e, def.name));
  }
  redactList.push(...Object.values(dctx.credential));
  // The agent's allowlist covers connections too: a changed host must not get the credential.
  const refused = d.allowConnection?.(dest.platform, dctx.config);
  if (refused) throw new Error(refused);

  const raw = p.target && typeof p.target === "object" ? p.target : {};
  const target = Object.fromEntries(def.targetFields.filter((f) => typeof raw[f.key] === "string" && raw[f.key]).map((f) => [f.key, String(raw[f.key]).slice(0, 300)]));
  for (const f of def.targetFields) if (f.required && !target[f.key]) throw new Error(`${f.label} is required.`);

  const project = await d.store.getProject(String(p.projectId ?? ""));
  if (!project || project.workspaceId !== job.workspaceId) throw new Error("Project not found");
  const env = String(p.env ?? "");
  if (!(await d.store.listEnvironments(project.id)).some((e) => e.slug === env)) throw new Error(`Environment "${env}" not found`);
  const path = normalizePath(String(p.path || "/"));

  const vars = (await def.readVariables(dctx, target)).filter((v) => v && typeof v.key === "string" && KEY_RE.test(v.key)).slice(0, SCAN_MAX_VARS);
  for (const v of vars) if (typeof v.value === "string" && v.value.length >= 4) redactList.push(v.value);

  // Settings first (they're free), then recognised keys, then everything else, so a
  // plan limit cuts the least useful variables.
  const detected = vars.map((v) => ({ v, det: detect(v.key, v.value) }));
  const rank = (k: string, known: boolean) => (k === "setting" ? 0 : known ? 1 : 2);
  detected.sort((a, b) => rank(a.det.kind, !!a.det.providerId) - rank(b.det.kind, !!b.det.providerId));

  const existing = await d.store.listKvSecrets(project.id, env, path, false);
  const items: ScannedVar[] = [];
  let stored = 0;
  let quota = 0;
  for (const { v, det } of detected) {
    const prior = existing.find((r) => r.key === v.key && r.projectId === project.id && !r.ownerUserId);
    if (prior) {
      // Never overwrite a value that's already in the project.
      items.push({ ...det, readable: v.value !== null, stored: "stored", kvSecretId: prior.id });
      continue;
    }
    // A platform reference (Railway's ${{Postgres.DATABASE_URL}}): the platform manages it. Name only, never counted or rotated.
    if (v.reference) {
      items.push({ ...det, kind: "setting", providerId: null, ruleId: null, companion: false, output: null, hint: null, readable: false, stored: "reference", kvSecretId: null });
      continue;
    }
    if (v.value === null) {
      items.push({ ...det, readable: false, stored: "unreadable", kvSecretId: null });
      continue;
    }
    const id = crypto.randomUUID();
    const row = { id, projectId: project.id, env, path, key: v.key, valueSealed: sealJson(d.pub, { v: v.value }, vctx.kv(id)) };
    const write = { ...row, valueTag: d.versionAuth.kvTag(row), comment: `imported from ${def.name}`, actor: "onboarding" };
    try {
      // Plain settings are free: classified here, where the value is visible; only the flag leaves.
      await d.store.writeKvSecret({ ...write, isSetting: det.kind === "setting" }).catch((e: Error) => {
        // An older Keysquid server doesn't know the flag yet: store it without (it then decides by name).
        if (/isSetting is not allowed/.test(String(e?.message))) return d.store.writeKvSecret(write);
        throw e;
      });
      items.push({ ...det, readable: true, stored: "stored", kvSecretId: id });
      stored++;
    } catch (e) {
      const over = QUOTA_RE.test(String((e as Error).message));
      if (over) quota++;
      items.push({ ...det, readable: true, stored: over ? "quota" : "failed", kvSecretId: null });
    }
  }
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "onboarding.scanned", targetType: "destination", targetId: dest.id, meta: { platform: dest.platform, count: vars.length, stored, quota } });
  // Names and labels only: no value, and the hint is at most four characters.
  return { items, total: vars.length, stored, quota };
}


/**
 * "Use the key my app already has": build a provider connection from values
 * already stored in the setup project, inside the agent. The agent opens
 * them, merges anything the user pasted (sealed to it in the browser), and
 * seals the result as the connection credential. The value never goes back to
 * the browser or the server: the job result is ciphertext sealed to this agent.
 *
 * `map` entries may only fill SECRET connect fields; `config` entries only
 * non-secret settings (which are sealed with the credential too).
 */
export async function adoptCredential(d: EngineDeps, job: JobRow, redactList: string[]): Promise<{ credentialSealed: string; filled: string[] }> {
  const p = job.payload as {
    recordId?: string;
    providerId?: string;
    projectId?: string;
    env?: string;
    path?: string;
    map?: { kvSecretId: string; fields: string[] }[];
    config?: { kvSecretId: string; field: string }[];
    pastedSealed?: string;
  };
  const recordId = String(p.recordId ?? "");
  if (!/^[0-9a-f-]{36}$/.test(recordId)) throw new Error("Bad connection id");
  const provider = d.provider(String(p.providerId ?? ""));
  if (!provider) throw new Error("Unknown provider");
  const fields = new Map(provider.connectFields.map((f) => [f.key, f]));
  const project = await d.store.getProject(String(p.projectId ?? ""));
  if (!project || project.workspaceId !== job.workspaceId) throw new Error("Project not found");
  const env = String(p.env ?? "");
  const path = normalizePath(String(p.path || "/"));
  const rows = await d.store.listKvSecrets(project.id, env, path, false);
  // Only the moves our own rules declare (RESEND_API_KEY → Resend adminKey, …): a control
  // plane can't use this job to put an arbitrary stored value into an arbitrary field.
  const rules = DETECT_RULES.filter((r) => r.providerId === provider.id);
  const allowed = (key: string, field: string) =>
    rules.some((r) => [...(r.selfConnect?.map ?? []).flatMap((m) => m.fields.map((f) => ({ name: m.name, field: f }))), ...(r.selfConnect?.config ?? []), ...(r.prefill ?? [])].some((m) => m.field === field && m.name.test(key)));
  const valueOf = (id: string, field: string) => {
    const row = rows.find((r) => r.id === id && r.projectId === project.id && !r.ownerUserId);
    if (!row) throw new Error("A stored key for this connection wasn't found");
    if (!allowed(row.key, field)) throw new Error(`${row.key} can't be used as ${provider.name}'s ${field}`);
    if (!kvTrusted(d, row, job.workspaceId)) throw new ApprovalError(`"${row.key}" isn't approved with your passkey yet.`);
    const v = openKv(d, row);
    redactList.push(v);
    return v;
  };

  const credential: Record<string, string> = {};
  const config: Record<string, string> = {};
  if (p.pastedSealed) {
    const pasted = openJson<Record<string, unknown>>(d.keys, String(p.pastedSealed), adoptContext(recordId));
    const { __config, ...rest } = pasted;
    for (const [k, v] of Object.entries(rest)) if (fields.get(k)?.secret && typeof v === "string") credential[k] = v;
    // Host-like settings are never taken from this path: a stored key must only go to the provider's own API.
    if (__config && typeof __config === "object") for (const [k, v] of Object.entries(__config as Record<string, unknown>)) if (fields.has(k) && !fields.get(k)!.secret && fields.get(k)!.type !== "url" && typeof v === "string") config[k] = v;
    redactList.push(...Object.values(credential));
  }
  for (const m of (p.map ?? []).slice(0, 10)) {
    for (const f of m.fields ?? []) if (!fields.get(f)?.secret) throw new Error(`${f} isn't a secret field of ${provider.name}`);
    for (const f of m.fields) credential[f] = valueOf(String(m.kvSecretId), f);
  }
  for (const c of (p.config ?? []).slice(0, 10)) {
    const f = fields.get(String(c.field));
    if (!f || f.secret || f.type === "url") throw new Error(`${c.field} isn't a setting of ${provider.name}`);
    config[f.key] = valueOf(String(c.kvSecretId), f.key);
  }
  for (const f of provider.connectFields) if (f.required && !(f.secret ? credential[f.key] : config[f.key])) throw new Error(`${f.label} is missing`);
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "onboarding.credential_adopted", targetType: "integration", targetId: recordId, meta: { provider: provider.id, fields: Object.keys(credential) } });
  return { credentialSealed: sealJson(d.pub, { ...credential, __config: config }, vctx.integration(recordId)), filled: [...Object.keys(credential), ...Object.keys(config)] };
}
