import { redact } from "@/integrations/http";
import type { ProviderKey, UsageReport } from "@/integrations/types";
import type { EngineDeps } from "./deps";
import { ApprovalError, openIntegration, providerCtx, requireApproved, revokeVersion, unreadable } from "./rotate";

/**
 * Manual controls on top of scheduled rotation: revoke things now, find and
 * revoke keys Keysquid doesn't manage, and push provider-native limits.
 */

const LOCK_MINUTES = 5;

/** Revoke one retiring or stranded version immediately instead of after its grace period. */
export async function revokeVersionNow(d: EngineDeps, secretId: string, versionId: string, approvedExternalId?: string): Promise<{ revoked: boolean; error?: string }> {
  const row = await d.store.getSecretWithIntegration(secretId);
  const v = await d.store.getVersion(secretId, versionId);
  if (!row || !v) throw new Error("Key version not found");
  if (approvedExternalId !== undefined && v.externalId !== approvedExternalId) throw new Error("This version's key ID changed after you approved revoking it. Nothing was revoked.");
  if (!["retiring", "stranded"].includes(v.state)) throw new Error(v.state === "active" ? "This is the live key. Use “Revoke without replacing” to kill it." : "This version is already gone.");
  const ok = await revokeVersion(d, { ...v, state: "retiring" }, row.s, row.i, { approvedExternalId });
  const after = await d.store.getVersion(secretId, versionId);
  return ok ? { revoked: true } : { revoked: false, error: after?.lastRevokeError ?? "The provider refused. Keysquid keeps retrying." };
}

/**
 * Kill switch: revoke the live key at the provider without minting a
 * replacement, and stop rotating. Apps using it lose access immediately.
 */
export async function revokeActive(d: EngineDeps, secretId: string, approvedExternalId?: string): Promise<{ revoked: boolean; error?: string }> {
  const now = d.now();
  const token = crypto.randomUUID();
  if (!(await d.store.lockSecret(secretId, token, new Date(now.getTime() + LOCK_MINUTES * 60_000), now))) throw new Error("A rotation is running for this key. Try again in a minute.");
  const row = await d.store.getSecretWithIntegration(secretId);
  if (!row) throw new Error("Key not found");
  const { s, i } = row;
  if (s.id !== secretId || s.integrationId !== i.id) throw new Error("Inconsistent records");
  const provider = d.provider(i.provider);
  const active = await d.store.getActiveVersion(secretId);
  if (active && active.secretId !== secretId) throw new Error("Inconsistent records");
  try {
    if (!provider) throw new Error("Provider unavailable");
    if (!active) {
      await d.store.releaseSecret(secretId, token, { enabled: false, status: "paused" });
      return { revoked: false, error: "There is no live key to revoke." };
    }
    if (approvedExternalId !== undefined && (active.externalId ?? "") !== approvedExternalId) throw new Error("The live key changed after you approved revoking it. Nothing was revoked; check the key page and approve again.");
    if (d.versionAuth?.strict && approvedExternalId === undefined && active.externalId && !d.versionAuth.ok(active)) throw new Error("Your agent can't verify it created this key, so it won't revoke it without your passkey.");
    if (!active.externalId) {
      await d.store.updateVersion(active.id, { state: "revoked", revokedAt: now, valueSealed: null, lastRevokeError: "No key ID — revoke manually at the provider" }, token);
      await d.store.releaseSecret(secretId, token, { enabled: false, status: "paused" });
      await d.alert(s.workspaceId, `Revoke ${s.name} in ${provider.name}`, `Keysquid stopped managing it, but ${provider.name} needs the key ID to revoke it. Delete it in the ${provider.name} dashboard now.`);
      return { revoked: false, error: `${provider.name} needs the key ID to revoke it. Delete it in the ${provider.name} dashboard.` };
    }
    let pctx;
    try {
      pctx = providerCtx(d, i, s, () => {});
    } catch (e) {
      throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
    }
    await provider.revoke(pctx, { externalId: active.externalId, meta: active.externalMeta });
    await d.store.updateVersion(active.id, { state: "revoked", revokedAt: d.now(), valueSealed: null, lastRevokeError: null }, token);
    await d.store.releaseSecret(secretId, token, { enabled: false, status: "paused" });
    await d.store.audit({ workspaceId: s.workspaceId, actor: "worker", action: "secret.revoked_active", targetType: "secret", targetId: s.id, meta: { versionId: active.id } });
    return { revoked: true };
  } catch (e) {
    await d.store.releaseSecret(secretId, token, { status: s.status === "rotating" ? "healthy" : s.status });
    throw new Error(redact((e as Error).message));
  }
}

export type InventoryKey = ProviderKey & { managed: "active" | "old" | null; secretId?: string; secretName?: string };

/** Every key at the provider for this connection, marked managed or not. */
export async function listProviderKeys(d: EngineDeps, integrationId: string): Promise<{ keys: InventoryKey[]; supported: boolean }> {
  const i = await d.store.getIntegration(integrationId);
  if (!i || i.deletedAt) throw new Error("Provider connection not found");
  const provider = d.provider(i.provider);
  if (!provider) throw new Error("Unknown provider");
  if (!provider.listKeys) return { keys: [], supported: false };
  let credential: Record<string, string>;
  let config: Record<string, string>;
  try {
    ({ credential, config } = openIntegration(d, i));
  } catch (e) {
    throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
  }
  try {
    const found = await provider.listKeys({ credential, config, secretConfig: {}, log: () => {} });
    const ours = await d.store.versionsForIntegration(integrationId);
    const byId = new Map(ours.filter((o) => o.externalId).map((o) => [o.externalId!, o]));
    const keys = found.slice(0, 1000).map((k): InventoryKey => {
      const m = byId.get(k.externalId);
      const managed = !m ? null : m.state === "active" || m.state === "pending" || m.state === "stranded" ? "active" : "old";
      return { ...k, managed, secretId: m?.secretId, secretName: m?.secretName };
    });
    return { keys, supported: true };
  } catch (e) {
    throw new Error(redact((e as Error).message, Object.values(credential)));
  }
}

/**
 * Revoke a key at the provider that Keysquid doesn't manage (or an old one it
 * already replaced). Refuses keys that are live for a managed secret: those
 * must be rotated, or killed from their key page.
 */
export async function revokeExternal(d: EngineDeps, integrationId: string, externalId: string): Promise<{ revoked: true }> {
  const i = await d.store.getIntegration(integrationId);
  if (!i || i.deletedAt) throw new Error("Provider connection not found");
  const provider = d.provider(i.provider);
  if (!provider) throw new Error("Unknown provider");
  const ours = (await d.store.versionsForIntegration(integrationId)).find((o) => o.externalId === externalId);
  if (ours && ["active", "pending", "stranded"].includes(ours.state)) {
    throw new Error(`This is the live key for “${ours.secretName}”. Rotate it, or use “Revoke without replacing” on that key.`);
  }
  // Re-list so we revoke exactly what the provider reports (and get the meta revoke() needs).
  const listing = await listProviderKeys(d, integrationId);
  const key = listing.keys.find((k) => k.externalId === externalId);
  if (!key) throw new Error("That key no longer exists at the provider.");
  let credential: Record<string, string>;
  let config: Record<string, string>;
  try {
    ({ credential, config } = openIntegration(d, i));
  } catch (e) {
    throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
  }
  try {
    await provider.revoke(
      { credential, config, secretConfig: {}, log: () => {}, newKeyName: "" },
      { externalId, meta: provider.revokeMetaFor ? provider.revokeMetaFor(key) : key.meta },
    );
  } catch (e) {
    throw new Error(redact((e as Error).message, Object.values(credential)));
  }
  await d.store.audit({ workspaceId: i.workspaceId, actor: "worker", action: "integration.key_revoked", targetType: "integration", targetId: i.id, meta: { externalId, name: key.name ?? null } });
  return { revoked: true };
}

/** Push the secret's limits onto its live key now (new keys get them at creation). */
export async function applyLimitsNow(d: EngineDeps, secretId: string): Promise<{ applied: boolean; error?: string }> {
  const row = await d.store.getSecretWithIntegration(secretId);
  if (!row) throw new Error("Key not found");
  const { s, i } = row;
  const provider = d.provider(i.provider);
  if (!provider?.limits) throw new Error("This provider has no API for per-key limits.");
  requireApproved(d, { kind: "secret", row: s }, s.name);
  const active = await d.store.getActiveVersion(secretId);
  if (!active?.externalId) {
    await d.store.setSecretLimitsStatus(secretId, { limitsError: null, limitsAppliedAt: null });
    return { applied: false, error: "Saved. They'll be applied to the next key Keysquid creates." };
  }
  try {
    let pctx;
    try {
      pctx = providerCtx(d, i, s, () => {});
    } catch (e) {
      throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
    }
    await provider.limits.apply(pctx, { externalId: active.externalId, meta: active.externalMeta }, s.limits);
    await d.store.setSecretLimitsStatus(secretId, { limitsError: null, limitsAppliedAt: d.now() });
    await d.store.audit({ workspaceId: s.workspaceId, actor: "worker", action: "secret.limits_applied", targetType: "secret", targetId: s.id, meta: { fields: Object.keys(s.limits) } });
    return { applied: true };
  } catch (e) {
    const msg = redact((e as Error).message).slice(0, 500);
    await d.store.setSecretLimitsStatus(secretId, { limitsError: msg, limitsAppliedAt: null });
    return { applied: false, error: msg };
  }
}

/** Spend guard: the live key's recent usage, read by the customer's agent with the connection's admin credential. */
export async function usageReport(d: EngineDeps, secretId: string): Promise<UsageReport & { supported: boolean }> {
  const row = await d.store.getSecretWithIntegration(secretId);
  if (!row) throw new Error("Key not found");
  const provider = d.provider(row.i.provider);
  if (!provider) throw new Error("Unknown provider");
  if (!provider.usage) return { scope: "key", supported: false };
  const active = await d.store.getActiveVersion(secretId);
  if (!active?.externalId) throw new Error("There is no live key to watch yet. Rotate it once first.");
  let credential: Record<string, string>;
  let config: Record<string, string>;
  try {
    ({ credential, config } = openIntegration(d, row.i));
  } catch (e) {
    throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
  }
  try {
    const since = new Date(d.now().getTime() - 7 * 86400_000);
    const r = await provider.usage({ credential, config, secretConfig: row.s.config, log: () => {} }, { externalId: active.externalId, meta: active.externalMeta }, since);
    // Only numbers and model names leave the agent.
    return {
      supported: true,
      scope: r.scope,
      ...(r.hourly ? { hourly: r.hourly.slice(-200).map((h) => ({ at: String(h.at), requests: Number(h.requests) || 0, tokens: Number(h.tokens) || 0, models: (h.models ?? []).map(String).slice(0, 20) })) } : {}),
      ...(r.daily ? { daily: r.daily.slice(-40).map((x) => ({ day: String(x.day), usd: Number(x.usd) || 0 })) } : {}),
      ...(r.cumulativeUsd != null ? { cumulativeUsd: Number(r.cumulativeUsd) || 0 } : {}),
    };
  } catch (e) {
    throw new Error(redact((e as Error).message, Object.values(credential)));
  }
}
