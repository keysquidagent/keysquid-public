import type { RunStep } from "./run-step";
import { ctx as vctx, openJson, sealJson } from "@/lib/crypto/vault";
import { hintFor } from "@/lib/crypto/app-crypto";
import { redact } from "@/integrations/http";
import type { DestinationContext, ProviderContext, ProviderDefinition } from "@/integrations/types";
import type { ApprovalSubject, EngineDeps } from "./deps";
import type { BindingRow, DestinationRow, IntegrationRow, SecretPatch, SecretRow, VersionRow } from "./store";
import { effectivePlan } from "@/lib/plans";
import { sanitizeMeta } from "./version-auth";
import { normalizePath } from "@/lib/secrets/paths";

/** Lock lease. Long-running steps renew it; promotion is fenced on the token. */
const LOCK_MINUTES = 15;
const PENDING_ORPHAN_MINUTES = 30;
const MAX_REVOKE_ATTEMPTS = 12;

export type RotateResult = { status: "succeeded" | "failed" | "rolled_back" | "skipped"; reason?: string; runId?: string };

type Cred = Record<string, string>;

/** Take the per-secret lock. Returns the fencing token, or null if another worker holds it. */
async function lock(d: EngineDeps, secretId: string): Promise<string | null> {
  const now = d.now();
  const token = crypto.randomUUID();
  return (await d.store.lockSecret(secretId, token, new Date(now.getTime() + LOCK_MINUTES * 60_000), now)) ? token : null;
}

/** Extend the lease; returns false if we lost the lock (another run took over). */
async function renew(d: EngineDeps, secretId: string, token: string): Promise<boolean> {
  return d.store.renewLock(secretId, token, new Date(d.now().getTime() + LOCK_MINUTES * 60_000));
}

/**
 * Open a sealed credential. Connection settings (hosts, accounts, regions) are
 * sealed together with it in the browser under "__config"; when present they
 * win over the copy in the database, which the control plane could change.
 */
export function openCredential(d: EngineDeps, sealed: string, context: string, dbConfig: Record<string, string>, name: string): { credential: Cred; config: Record<string, string> } {
  const raw = openJson<Record<string, unknown>>(d.keys, sealed, context);
  const { __config, ...rest } = raw;
  const bound = __config && typeof __config === "object" && !Array.isArray(__config) ? (Object.fromEntries(Object.entries(__config as Record<string, unknown>).map(([k, v]) => [k, String(v)])) as Record<string, string>) : null;
  if (!bound && d.requireBoundConfig && Object.keys(dbConfig ?? {}).length) {
    throw new Error(`The ${name} connection settings weren't sealed with its credential. Reconnect it so its hosts and accounts can't be changed by anyone but you.`);
  }
  return { credential: rest as Cred, config: bound ?? (d.requireBoundConfig ? {} : dbConfig) };
}

/** Thrown when the owner hasn't approved (with a passkey) something the agent was asked to use. */
export class ApprovalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalError";
  }
}

const KIND_LABEL = { integration: "provider connection", destination: "platform connection", secret: "key definition", binding: "write target", kvsecret: "secret", identity: "machine identity", sync: "secret sync", import: "folder import", dynamic: "dynamic secret", ca: "certificate authority", certtemplate: "certificate template", kmskey: "KMS key", pamresource: "privileged-access resource", vaultservice: "Agent Vault service", vaultbundle: "Agent Vault bundle" } as const;

export function requireApproved(d: EngineDeps, subject: ApprovalSubject, name: string) {
  const refused = d.approvals?.check(subject);
  if (refused) throw new ApprovalError(`The ${KIND_LABEL[subject.kind]} “${name}” isn't approved with your passkey (${refused}). Approve it in Keysquid → Approvals.`);
}

/** Open a provider connection's credential, after checking the owner approved it. */
export function openIntegration(d: EngineDeps, integ: IntegrationRow) {
  const name = d.provider(integ.provider)?.name ?? integ.provider;
  requireApproved(d, { kind: "integration", row: integ }, `${name} · ${integ.name}`);
  return openCredential(d, integ.credentialSealed, vctx.integration(integ.id), integ.config, name);
}

export function providerCtx(
  d: EngineDeps,
  integ: IntegrationRow,
  secret: Pick<SecretRow, "name" | "config"> & { limits?: Record<string, string> },
  log: ProviderContext["log"],
  previous?: { externalId: string | null; externalMeta: Record<string, string> } | null,
): ProviderContext {
  const { credential, config } = openIntegration(d, integ);
  const stamp = d.now().toISOString().replace(/[-:]/g, "").replace(/\..+/, "");
  return {
    credential,
    config,
    secretConfig: secret.config,
    log,
    newKeyName: `keysquid-${secret.name.toLowerCase().replace(/[^a-z0-9-]+/g, "-").slice(0, 30)}-${stamp}`,
    previous: previous?.externalId ? { externalId: previous.externalId, meta: previous.externalMeta } : undefined,
    limits: secret.limits ?? {},
  };
}

export function destinationCtx(d: EngineDeps, dest: DestinationRow, log: DestinationContext["log"]): DestinationContext {
  requireApproved(d, { kind: "destination", row: dest }, `${d.destination(dest.platform)?.name ?? dest.platform} · ${dest.name}`);
  const { credential, config } = openCredential(d, dest.credentialSealed, vctx.destination(dest.id), dest.config, d.destination(dest.platform)?.name ?? dest.platform);
  return { credential, config, log };
}

/** Write variables to a destination; Keysquid's own secrets manager is written by the engine itself. */
export async function writeVars(d: EngineDeps, dest: DestinationRow, dctx: DestinationContext, target: Record<string, string>, vars: Record<string, string>, redeploy: boolean, workspaceId: string) {
  if (dest.platform !== "keysquid-secrets") return d.destination(dest.platform)!.setVariables(dctx, target, vars, { redeploy });
  if (!d.versionAuth) throw new Error("Writing into the secrets manager needs your customer-hosted agent.");
  const project = await d.store.getProject(String(target.project ?? ""));
  if (!project || project.workspaceId !== workspaceId) throw new Error(`Project "${target.project}" not found`);
  const env = String(target.env ?? "");
  if (!(await d.store.listEnvironments(project.id)).some((e) => e.slug === env)) throw new Error(`Environment "${env}" not found in ${project.slug}`);
  const path = normalizePath(String(target.path || "/"));
  const existing = await d.store.listKvSecrets(project.id, env, path, false);
  for (const [key, value] of Object.entries(vars)) {
    const id = existing.find((r) => r.key === key && r.projectId === project.id)?.id ?? crypto.randomUUID();
    const row = { id, projectId: project.id, env, path, key, valueSealed: sealJson(d.pub, { v: value }, vctx.kv(id)) };
    await d.store.writeKvSecret({ ...row, valueTag: d.versionAuth.kvTag(row), comment: "written by rotation", actor: "rotation" });
  }
}

type Group = {
  dest: DestinationRow;
  target: Record<string, string>;
  bindingIds: string[];
  bindings: BindingRow[];
  mappings: Record<string, string>[];
  redeploy: boolean;
};

function groupBindings(rows: { b: BindingRow; d: DestinationRow }[]): Group[] {
  const map = new Map<string, Group>();
  for (const { b, d } of rows) {
    const key = `${d.id}|${JSON.stringify(Object.entries(b.target).sort())}`;
    const g = map.get(key) ?? { dest: d, target: b.target, bindingIds: [], bindings: [], mappings: [], redeploy: false };
    g.bindingIds.push(b.id);
    g.bindings.push(b);
    g.mappings.push(b.mapping);
    g.redeploy ||= b.redeploy;
    map.set(key, g);
  }
  return [...map.values()];
}

function varsFor(g: Group, values: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of g.mappings) {
    for (const [outputKey, envName] of Object.entries(m)) {
      const v = values[outputKey];
      if (v !== undefined && envName) out[envName] = v;
    }
  }
  return out;
}

export async function rotateSecret(
  d: EngineDeps,
  secretId: string,
  trigger: "schedule" | "manual" | "emergency",
  opts: { /** Assisted mode: a version a human pasted (already sealed by the web tier). */ suppliedVersionId?: string } = {},
): Promise<RotateResult> {
  const token = await lock(d, secretId);
  if (!token) return { status: "skipped", reason: "locked" };

  const steps: RunStep[] = [];
  const allSecretValues: string[] = [];
  const scrub = (t: string) => redact(t, allSecretValues);
  const log = (step: string, detail?: string, ok = true) => {
    steps.push({ at: d.now().toISOString(), step, ok, detail: detail ? scrub(detail) : undefined });
  };

  const secret = await d.store.getSecret(secretId);
  if (!secret) return { status: "skipped", reason: "not found" };
  const ws = await d.store.getWorkspace(secret.workspaceId);
  const integ = await d.store.getIntegration(secret.integrationId);
  if (!ws || !integ) return { status: "skipped", reason: "not found" };
  // Rows come from the store; never trust that they belong together.
  if (integ.id !== secret.integrationId || integ.workspaceId !== secret.workspaceId || ws.id !== secret.workspaceId) return { status: "skipped", reason: "inconsistent records" };

  const release = async (patch: SecretPatch) => d.store.releaseSecret(secretId, token, patch);

  // Plan limits: a lapsed plan falls back to "No plan". Keys beyond the plan's
  // allowance (oldest first) keep their current key but stop rotating.
  const plan = effectivePlan(ws, d.now());
  if (Number.isFinite(plan.limits.keys)) {
    const older = await d.store.countOlderSecrets(ws.id, secret.createdAt);
    if (older >= plan.limits.keys) {
      await release({ status: "paused" });
      return { status: "skipped", reason: plan.id === "free" ? "no active plan" : `over the ${plan.name} plan's ${plan.limits.keys}-key limit` };
    }
  }
  const intervalMinutes = Math.max(secret.intervalMinutes, plan.limits.minIntervalMinutes);
  if (trigger === "emergency" && !plan.limits.emergency) {
    await release({ status: secret.status === "rotating" ? "healthy" : secret.status });
    return { status: "skipped", reason: "emergency rotation needs an active plan" };
  }
  const provider = d.provider(integ.provider);
  if (!provider || integ.deletedAt) {
    await release({ status: "paused" });
    return { status: "skipped", reason: "provider unavailable" };
  }
  if (provider.mode !== "automatic" && !opts.suppliedVersionId) {
    // Assisted providers: we can't mint keys, so remind the human instead.
    await release({ status: "pending", nextRotationAt: new Date(d.now().getTime() + intervalMinutes * 60_000) });
    await d.alert(ws.id, `Time to rotate ${secret.name}`, `${provider.name} doesn't allow creating keys through an API. Create a new key in ${provider.name}, then paste it into Keysquid — it will be pushed everywhere and the old one disabled.`);
    return { status: "skipped", reason: "assisted provider: reminder sent" };
  }

  const runId = await d.store.insertRun(ws.id, secretId, trigger);
  const finish = async (status: "succeeded" | "failed" | "rolled_back", error?: string) => {
    await d.store.finishRun(runId, status, steps, error ? scrub(error) : null, d.now());
  };
  const fail = async (status: "failed" | "rolled_back", title: string, reason: string): Promise<RotateResult> => {
    await finish(status, reason);
    await onFailure(d, secret, token, ws.id, title, reason, allSecretValues);
    return { status, reason: scrub(reason), runId };
  };

  const active = await d.store.getActiveVersion(secretId);
  let pctx: ProviderContext;
  try {
    requireApproved(d, { kind: "secret", row: secret }, secret.name);
    pctx = providerCtx(d, integ, secret, (s, det) => log(s, det), active);
    if (provider.usesCurrentValue) pctx.current = trustedValues(d, secretId, active) ?? undefined;
  } catch (e) {
    log("credentials", (e as Error).message, false);
    if (e instanceof ApprovalError) return fail("failed", `${secret.name} is waiting for your approval`, e.message);
    return fail("failed", `Can't open the ${provider.name} credentials for ${secret.name}`, unreadable(e, provider.name));
  }
  allSecretValues.push(...Object.values(pctx.credential));
  const bindingRows = await d.store.getBindings(secretId);
  if (bindingRows.some(({ b, d: dest }) => b.secretId !== secretId || dest.id !== b.destinationId || dest.workspaceId !== secret.workspaceId)) {
    log("bindings", "A write target doesn't belong to this key", false);
    return fail("failed", `Refused to rotate ${secret.name}`, "The control plane returned a write target that doesn't belong to this key.");
  }
  const groups = groupBindings(bindingRows);

  // ── 1. Create the new credential (or take the one a human supplied) ─────
  let created: { values: Record<string, string>; externalId: string; meta?: Record<string, string> };
  let versionId = "";
  /** Revoke a key we minted that nothing uses yet; on failure the sweeper retries. */
  const discardNew = async () => {
    try {
      await provider.revoke(pctx, { externalId: created.externalId, meta: created.meta ?? {} });
      await d.store.updateVersion(versionId, { state: "failed", valueSealed: null, revokedAt: d.now() });
      log("revoke-new", "Revoked the unused new credential");
    } catch (e) {
      // Hand it to the retiring sweeper, which retries and alerts.
      await d.store.updateVersion(versionId, { state: "retiring", revokeAfter: d.now() });
      log("revoke-new", `Will retry: ${(e as Error).message}`, false);
    }
  };
  if (opts.suppliedVersionId) {
    const found = await d.store.getVersion(secretId, opts.suppliedVersionId);
    const v = found?.state === "pending" ? found : null;
    if (!v?.valueSealed) {
      await finish("failed", "Supplied key not found");
      await release({ status: "failing" });
      return { status: "failed", reason: "supplied version not found", runId };
    }
    versionId = v.id;
    created = { values: openJson<Record<string, string>>(d.keys, v.valueSealed, vctx.version(secretId, v.id)), externalId: v.externalId ?? "", meta: v.externalMeta };
    // From here it's a version this agent distributed (the job layer already checked the owner's approval).
    if (d.versionAuth) await d.store.updateVersion(v.id, { valueTag: d.versionAuth.tag(v) });
    allSecretValues.push(...Object.values(created.values));
    log("create", "Using the key you pasted");
  } else {
    try {
      created = await provider.create(pctx);
      allSecretValues.push(...Object.values(created.values));
      log("create", `Created new ${provider.name} credential ${created.externalId}`);
    } catch (e) {
      log("create", (e as Error).message, false);
      return fail("failed", `Could not create a new ${provider.name} credential`, (e as Error).message);
    }
    // Persist immediately (sealed) so a crash can never orphan a live key.
    versionId = crypto.randomUUID();
    const primary = created.values[provider.outputs[0]!.key] ?? Object.values(created.values)[0] ?? "";
    created.meta = sanitizeMeta(created.meta);
    try {
      const row = { id: versionId, secretId, valueSealed: sealJson(d.pub, created.values, vctx.version(secretId, versionId)), externalId: created.externalId, externalMeta: created.meta };
      await d.store.insertVersion({
        ...row,
        hint: hintFor(primary),
        state: "pending",
        valueTag: d.versionAuth ? d.versionAuth.tag(row) : null,
      });
    } catch (e) {
      // Couldn't record it (e.g. the workspace just switched where keys are
      // decrypted). Never leave an untracked live key behind: revoke it now.
      try {
        await provider.revoke(pctx, { externalId: created.externalId, meta: created.meta ?? {} });
        log("revoke-new", "Couldn't store the new key, so it was revoked");
      } catch (re) {
        log("revoke-new", `Couldn't store or revoke the new key ${created.externalId}: ${(re as Error).message}`, false);
        await d.alert(ws.id, `Revoke ${provider.name} key ${created.externalId} by hand`, `Keysquid created it for ${secret.name} but couldn't record or revoke it. Delete it in ${provider.name}.`);
      }
      return fail("failed", `Rotation for ${secret.name} couldn't be recorded`, (e as Error).message);
    }
    // Provider-native limits (spend cap, expiry, IP allowlist…) go on before anything uses the key.
    if (provider.limits && Object.keys(secret.limits ?? {}).length) {
      try {
        await provider.limits.apply(pctx, { externalId: created.externalId, meta: created.meta ?? {} }, secret.limits);
        log("limits", `Applied ${Object.keys(secret.limits).join(", ")}`);
        await d.store.setSecretLimitsStatus(secretId, { limitsError: null, limitsAppliedAt: d.now() });
      } catch (e) {
        log("limits", (e as Error).message, false);
        await d.store.setSecretLimitsStatus(secretId, { limitsError: scrub((e as Error).message).slice(0, 500), limitsAppliedAt: null });
        await discardNew();
        return fail("failed", `Could not apply limits to the new ${provider.name} key`, (e as Error).message);
      }
    }
  }

  /** Discard the new key — only ever called when nothing is using it. */
  const revokeNew = async () => {
    if (opts.suppliedVersionId || !created.externalId) {
      // We didn't mint it, so we don't revoke it; just drop our copy.
      await d.store.updateVersion(versionId, { state: "failed", valueSealed: null });
      return;
    }
    await discardNew();
  };

  // ── 2. Verify it works (with propagation retries) ─────────────────────────
  if (provider.verify) {
    let ok = false;
    let lastErr = "";
    for (let i = 0; i < 6 && !ok; i++) {
      try {
        await provider.verify(pctx, created.values);
        ok = true;
      } catch (e) {
        lastErr = (e as Error).message;
        await d.sleep(Math.min(2000 * 2 ** i, 15_000));
      }
    }
    if (!ok) {
      log("verify", lastErr, false);
      await revokeNew();
      return fail("failed", `New ${provider.name} credential failed verification`, `New credential failed verification: ${lastErr}`);
    }
    log("verify", "New credential verified");
  }

  // ── 3. Distribute to every destination ───────────────────────────────────
  // `touched` includes the group that failed: per-variable platforms may
  // have written some of its variables before erroring.
  const touched: Group[] = [];
  let pushError: string | null = null;
  for (const g of groups) {
    if (!(await renew(d, secretId, token))) {
      pushError = "Lost the rotation lock to another worker";
      break;
    }
    const def = d.destination(g.dest.platform);
    if (!def) {
      pushError = `Unknown platform ${g.dest.platform}`;
      break;
    }
    // Only the fields this platform defines as a target; anything else in the row is ignored.
    g.target = Object.fromEntries(def.targetFields.filter((f) => g.target[f.key] !== undefined).map((f) => [f.key, String(g.target[f.key])]));
    let boundConfig: Record<string, string>;
    try {
      for (const b of g.bindings) requireApproved(d, { kind: "binding", row: b, workspaceId: secret.workspaceId }, `${def.name} (${g.dest.name}) ${Object.values(b.mapping).join(", ")}`);
      boundConfig = destinationCtx(d, g.dest, () => {}).config;
    } catch (e) {
      pushError = `${def.name} (${g.dest.name}): ${unreadable(e, def.name)}`;
      log("push", pushError, false);
      await d.store.setBindingsError(g.bindingIds, scrub(pushError));
      break;
    }
    const refused = d.allowDestination?.(g.dest.platform, g.target, boundConfig);
    if (refused) {
      pushError = `${def.name} (${g.dest.name}): ${refused}`;
      log("push", pushError, false);
      await d.store.setBindingsError(g.bindingIds, scrub(pushError));
      break;
    }
    touched.push(g);
    try {
      const dctx = destinationCtx(d, g.dest, (s, det) => log(`${def.name}: ${s}`, det));
      allSecretValues.push(...Object.values(dctx.credential));
      const vars = varsFor(g, created.values);
      await writeVars(d, g.dest, dctx, g.target, vars, g.redeploy, secret.workspaceId);
      log("push", `${def.name} (${g.dest.name}): updated ${Object.keys(vars).join(", ")}${g.redeploy ? " + redeploy" : ""}`);
    } catch (e) {
      pushError = `${def.name} (${g.dest.name}): ${(e as Error).message}`;
      log("push", pushError, false);
      await d.store.setBindingsError(g.bindingIds, scrub(pushError));
      break;
    }
  }

  if (pushError) {
    // ── Rollback: restore previous values everywhere we may have written. ──
    let rollbackClean = true;
    if (touched.length) {
      let prev: Record<string, string> | null = null;
      try {
        // Only restore a value this agent made or distributed: anyone can seal a forged one to its public key.
        const trusted = !d.versionAuth?.strict || (active ? d.versionAuth.ok(active) : false);
        prev = active?.valueSealed && trusted ? openJson<Record<string, string>>(d.keys, active.valueSealed, vctx.version(secretId, active.id)) : null;
      } catch {
        prev = null; // sealed for another key (e.g. before switching to an agent): can't restore it
      }
      if (prev) {
        allSecretValues.push(...Object.values(prev));
        for (const g of touched) {
          const def = d.destination(g.dest.platform)!;
          try {
            await writeVars(d, g.dest, destinationCtx(d, g.dest, () => {}), g.target, varsFor(g, prev), g.redeploy, secret.workspaceId);
            log("rollback", `${def.name} (${g.dest.name}): restored previous values`);
          } catch (e) {
            rollbackClean = false;
            log("rollback", `${def.name} (${g.dest.name}): ${(e as Error).message}`, false);
          }
        }
      } else {
        rollbackClean = false; // first rotation: nothing to restore
      }
    }
    if (rollbackClean) {
      await revokeNew();
    } else {
      // The new key may be live somewhere. Never revoke it: keep it as a
      // stranded version until a later successful rotation replaces it.
      await d.store.updateVersion(versionId, { state: active ? "stranded" : "active", activatedAt: d.now() });
      log("rollback", "Some targets may still use the new key, so it was kept alive. A later successful rotation will retire it.", false);
    }
    return fail("rolled_back", rollbackClean ? `Rotation rolled back for ${secret.name}` : `Rotation for ${secret.name} needs attention`, pushError);
  }

  // ── 4. Promote (fenced): new → active, every other live version → retiring
  const now = d.now();
  const graceMs = trigger === "emergency" ? 0 : secret.graceMinutes * 60_000;
  const promoted = await d.store.promote({
    secretId,
    token,
    now,
    nextRotationAt: new Date(now.getTime() + intervalMinutes * 60_000),
    versionId,
    graceUntil: new Date(now.getTime() + graceMs),
    adopt: secret.adoptExternalId ? { externalId: secret.adoptExternalId, meta: adoptMetaFor(provider, created.meta ?? {}) } : null,
    hasBindings: groups.length > 0,
  });
  if (!promoted) {
    // Our key is deployed but another run owns the secret now; retire ours safely after grace.
    await d.store.updateVersion(versionId, { state: "retiring", revokeAfter: new Date(now.getTime() + Math.max(graceMs, 10 * 60_000)) });
    log("promote", "Another rotation took over; this key will be retired after the grace period", false);
    await finish("failed", "Lost the rotation lock");
    return { status: "failed", reason: "Lost the rotation lock", runId };
  }
  log("promote", active ? `Previous credential will be revoked in ${Math.round(graceMs / 60000)} min` : "First version is now active");
  await finish("succeeded");
  await d.store.audit({ workspaceId: ws.id, actor: "worker", action: "secret.rotated", targetType: "secret", targetId: secretId, meta: { trigger, runId, destinations: groups.length } });
  return { status: "succeeded", runId };
}

function adoptMetaFor(provider: ProviderDefinition, createdMeta: Record<string, string>) {
  return provider.adoptMeta ? provider.adoptMeta(createdMeta) : createdMeta;
}

async function onFailure(d: EngineDeps, secret: SecretRow, token: string, workspaceId: string, title: string, detail: string, redactList: string[]) {
  const failures = secret.consecutiveFailures + 1;
  // Retry sooner than the normal interval, backing off: 5, 10, 20 … capped at the interval.
  const retryMin = Math.min(5 * 2 ** (failures - 1), Math.max(secret.intervalMinutes, 5));
  await d.store.releaseSecret(secret.id, token, { status: "failing", consecutiveFailures: failures, nextRotationAt: new Date(d.now().getTime() + retryMin * 60_000) });
  await d.store.audit({ workspaceId, actor: "worker", action: "secret.rotation_failed", targetType: "secret", targetId: secret.id, meta: { failures } });
  await d.alert(workspaceId, title, `${redact(detail, redactList)}\n\nYour apps keep using a working key. Keysquid will retry in ${retryMin} minutes.`);
}

/** Revoke retiring versions whose grace period is over; shred their ciphertext. */
export async function sweepRetiring(d: EngineDeps): Promise<number> {
  const due = await d.store.dueRetiring(d.now(), MAX_REVOKE_ATTEMPTS, 50);
  let n = 0;
  for (const { v, s, i } of due) {
    if (await revokeVersion(d, v, s, i)) n++;
  }
  return n;
}

/** Open a version's values, but only one this agent made or distributed (anyone can seal a forged value to its public key). */
function trustedValues(d: EngineDeps, secretId: string, v: VersionRow | null | undefined): Record<string, string> | null {
  if (!v?.valueSealed) return null;
  if (d.versionAuth?.strict && !d.versionAuth.ok(v)) return null;
  try {
    return openJson<Record<string, string>>(d.keys, v.valueSealed, vctx.version(secretId, v.id));
  } catch {
    return null;
  }
}

export async function revokeVersion(d: EngineDeps, v: VersionRow, s: SecretRow, i: IntegrationRow, opts: { /** The owner signed revoking exactly this key ID. */ approvedExternalId?: string } = {}): Promise<boolean> {
  const provider = d.provider(i.provider);
  if (!provider) return false;
  if (v.secretId !== s.id || s.integrationId !== i.id || s.workspaceId !== i.workspaceId) return false;
  // Never revoke the live key here (that's revokeActive, the explicit kill switch).
  const live = await liveVersionRefusal(d, v, s, !!opts.approvedExternalId && opts.approvedExternalId === v.externalId);
  if (live) {
    await d.store.updateVersion(v.id, { revokeAttempts: 999, lastRevokeError: live });
    await d.alert(s.workspaceId, `Refused to revoke the live ${provider.name} key for ${s.name}`, `Your agent was asked to revoke ${provider.name} key ${v.externalId ?? "(no key ID)"}, but it looks like the key your apps use right now: ${live} Nothing was revoked. If you didn't expect this, someone may be tampering with Keysquid.`);
    return false;
  }
  if (d.versionAuth?.strict && v.externalId) {
    // Only revoke a key ID this agent created, the key the owner asked to retire when adding this key, or one the owner just signed for.
    const ours = d.versionAuth.ok(v);
    const adopted = !!s.adoptExternalId && v.externalId === s.adoptExternalId && !d.approvals?.check({ kind: "secret", row: s });
    const signed = !!opts.approvedExternalId && opts.approvedExternalId === v.externalId;
    if (!ours && !adopted && !signed) {
      await d.store.updateVersion(v.id, { revokeAttempts: 999, lastRevokeError: "Not revoked: your agent can't verify it created this key. Revoke it from the key page (with your passkey) or at the provider." });
      await d.alert(s.workspaceId, `Check an old ${provider.name} key for ${s.name}`, `Your agent was asked to revoke ${provider.name} key ${v.externalId} but can't verify it created it, so it didn't. If you expected this key to be retired, revoke it from the key page with your passkey or in ${provider.name}. If not, someone may be tampering with Keysquid.`);
      return false;
    }
  }
  if (!v.externalId) {
    // Nothing we can revoke at the provider (assisted key without an ID): shred our copy and tell the human.
    await d.store.updateVersion(v.id, { state: "revoked", revokedAt: d.now(), valueSealed: null, lastRevokeError: "No key ID — revoke manually at the provider" });
    await d.alert(s.workspaceId, `Revoke the old ${provider.name} key for ${s.name}`, `Keysquid replaced it everywhere, but ${provider.name} doesn't let us revoke it without its key ID. Delete it in the ${provider.name} dashboard.`);
    return false;
  }
  try {
    const rctx = providerCtx(d, i, s, () => {});
    let values: Record<string, string> | undefined;
    if (provider.usesCurrentValue) {
      rctx.current = trustedValues(d, s.id, await d.store.getActiveVersion(s.id)) ?? undefined;
      values = trustedValues(d, s.id, v) ?? undefined;
    }
    await provider.revoke(rctx, { externalId: v.externalId, meta: v.externalMeta, values });
    await d.store.updateVersion(v.id, { state: "revoked", revokedAt: d.now(), valueSealed: null, lastRevokeError: null });
    await d.store.audit({ workspaceId: s.workspaceId, actor: "worker", action: "secret.old_revoked", targetType: "secret", targetId: s.id, meta: { versionId: v.id } });
    return true;
  } catch (e) {
    const attempts = v.revokeAttempts + 1;
    const msg = redact((e as Error).message).slice(0, 500);
    await d.store.updateVersion(v.id, { revokeAttempts: attempts, lastRevokeError: msg, revokeAfter: new Date(d.now().getTime() + Math.min(2 ** attempts, 60) * 60_000) });
    if (attempts === 3 || attempts === MAX_REVOKE_ATTEMPTS) {
      await d.alert(s.workspaceId, `Could not revoke an old ${provider.name} key`, `Secret "${s.name}": ${msg}\nRevoke it manually in ${provider.name} if this keeps failing.`);
    }
    return false;
  }
}

/**
 * Is `v` the key apps are using right now? Uses the stored row (not the copy
 * the caller passed, which callers relabel "retiring"):
 *  1. it IS the active version;
 *  2. the secret has no active version, yet `v` was activated (it was the last
 *     live key: something flipped its state);
 *  3. it's marked retiring but was activated after the current active
 *     version, which promote never produces.
 * A version the owner just signed to revoke (by key ID) skips 2 and 3.
 */
export async function liveVersionRefusal(d: EngineDeps, v: VersionRow, s: SecretRow, ownerSigned: boolean): Promise<string | null> {
  const [stored, active] = await Promise.all([d.store.getVersion(s.id, v.id), d.store.getActiveVersion(s.id)]);
  const cur = stored ?? v;
  if (cur.state === "active" || (active && active.id === v.id && active.secretId === s.id)) return "It is the key's active version.";
  if (ownerSigned) return null;
  if (!cur.activatedAt) return null; // never went live (orphan, pre-existing adopted key, discarded new key)
  // (After the kill switch the secret is disabled and has no active version on purpose.)
  if (!active) return s.enabled ? "The key has no active version, and this one has been live." : null;
  if (cur.state === "retiring" && active.activatedAt && new Date(cur.activatedAt).getTime() > new Date(active.activatedAt).getTime()) return "It went live after the version marked active.";
  return null;
}

/** Revoke keys that were created but never promoted (worker crashed mid-run). */
export async function sweepOrphans(d: EngineDeps): Promise<number> {
  const now = d.now();
  const cutoff = new Date(now.getTime() - PENDING_ORPHAN_MINUTES * 60_000);
  const rows = await d.store.orphanPending(cutoff, now, 50);
  for (const { v, i } of rows) {
    const provider = d.provider(i.provider);
    if (provider?.mode !== "automatic") {
      // A pasted key that was never distributed: we didn't mint it, so just drop our copy.
      await d.store.updateVersion(v.id, { state: "failed", valueSealed: null });
      continue;
    }
    // Hand it to the retiring sweeper so revocation gets retries + alerts.
    await d.store.updateVersion(v.id, { state: "retiring", revokeAfter: now });
  }
  return rows.length;
}

/**
 * Deleting a key in the UI only soft-deletes it. Here we revoke anything
 * still outstanding at the provider (retiring/pending/stranded versions),
 * then remove the rows. The active key is left working, as the UI promises.
 */
export async function purgeSecret(d: EngineDeps, secretId: string): Promise<{ revoked: number; remaining: number }> {
  const row = await d.store.getSecretWithIntegration(secretId);
  if (!row || !row.s.deletedAt) return { revoked: 0, remaining: 0 };
  const outstanding = await d.store.outstandingVersions(secretId);
  let revoked = 0;
  let remaining = 0;
  for (const v of outstanding) {
    if (d.provider(row.i.provider)?.mode !== "automatic" && v.state === "pending") continue;
    if (await revokeVersion(d, { ...v, state: "retiring" }, row.s, row.i)) revoked++;
    else if (v.externalId) remaining++;
  }
  if (remaining === 0) await d.store.deleteSecret(secretId);
  return { revoked, remaining };
}

/** Secrets due for rotation in this store's scope. */
export async function dueSecrets(d: EngineDeps, limit = 25): Promise<string[]> {
  return d.store.dueSecrets(d.now(), limit);
}

/** Explain a credential that can't be opened here (usually: sealed for a different key). */
export function unreadable(e: unknown, providerName: string): string {
  const msg = (e as Error).message ?? "";
  return /no private key/.test(msg)
    ? `These ${providerName} credentials were encrypted for a different key (for example before you switched to a customer-hosted agent). Reconnect them so they're sealed for the key that runs your rotations.`
    : msg;
}
