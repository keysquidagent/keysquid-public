import { createHash } from "node:crypto";
import { http, bearer, need, requireField } from "../../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { EXPIRY_FIELD, hoursToSeconds, isoIn, usd } from "../../limits-util";
import { csv, idHint, idSeg, vendorOrigin } from "./util";

// ── Fireworks AI API keys ────────────────────────────────────────────────────
const FW = "https://api.fireworks.ai/v1";
const fwKeys = (config: Record<string, string>, userId: string) =>
  `${FW}/accounts/${idSeg(config.accountId, "Account ID", /^[a-z0-9-]+$/)}/users/${idSeg(userId, "User ID", /^[A-Za-z0-9_.@-]+$/)}/apiKeys`;

export const fireworks: ProviderDefinition = {
  id: "fireworks-api-key",
  name: "Fireworks AI",
  category: "ai",
  color: "#6720FF",
  description: "API keys for a Fireworks user or service account, created and deleted through the control-plane API.",
  docsUrl: "https://docs.fireworks.ai/api-reference/create-api-key",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "accountId", label: "Account ID", required: true, placeholder: "my-account" },
    { key: "apiKey", label: "Admin API key", type: "password", secret: true, required: true, help: "A key belonging to an account admin, used only by Keysquid." },
  ],
  secretFields: [{ key: "userId", label: "User or service account ID", required: true, help: "Whose keys to rotate. Prefer a service account dedicated to the app." }],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "FIREWORKS_API_KEY" }],
  setup: [
    "Create a service account for your app in Fireworks (firectl create user --service-account) and note its user ID.",
    "Create an API key for an admin user and paste it here as Keysquid's management key.",
  ],
  async validate({ credential, config }) {
    await http(`${FW}/accounts/${idSeg(config.accountId, "Account ID", /^[a-z0-9-]+$/)}`, { headers: bearer(requireField(credential, "apiKey")) });
    return { account: config.accountId };
  },
  async create({ credential, config, secretConfig, newKeyName, limits = {} }) {
    const userId = requireField(secretConfig, "userId", "User ID");
    const ttl = hoursToSeconds(limits.expireHours);
    const { data } = await http<{ keyId: string; key: string }>(fwKeys(config, userId), {
      method: "POST",
      headers: bearer(requireField(credential, "apiKey")),
      json: { apiKey: { displayName: newKeyName, ...(ttl ? { expireTime: isoIn(ttl) } : {}) } },
    });
    if (!data?.keyId || !data.key) throw new IntegrationError("Fireworks didn't return the new key.");
    return { values: { apiKey: data.key }, externalId: data.keyId, meta: { userId } };
  },
  async revoke({ credential, config }, { externalId, meta }) {
    await http(`${fwKeys(config, need(meta, "userId"))}:delete`, { method: "POST", headers: bearer(requireField(credential, "apiKey")), json: { keyId: externalId }, retry: true, okStatuses: [404] });
  },
  limits: {
    summary: "Fireworks can expire each key on its own.",
    fields: [{ ...EXPIRY_FIELD, createOnly: true }],
    async apply() {
      // Expiry is set at creation.
    },
  },
  async listKeys({ credential, config, secretConfig }) {
    const userId = requireField(secretConfig, "userId", "User ID");
    const { data } = await http<{ apiKeys?: { keyId: string; displayName?: string; prefix?: string; createTime?: string; lastUsed?: string; expireTime?: string }[] }>(`${fwKeys(config, userId)}?pageSize=200`, {
      headers: bearer(requireField(credential, "apiKey")),
    });
    return (data.apiKeys ?? []).map((k): ProviderKey => ({
      externalId: k.keyId,
      name: k.displayName,
      hint: k.prefix ? `${k.prefix}…` : undefined,
      createdAt: k.createTime,
      lastUsedAt: k.lastUsed ?? null,
      status: k.expireTime && new Date(k.expireTime).getTime() < Date.now() ? "expired" : "active",
      meta: { userId },
    }));
  },
};

// ── LiteLLM proxy virtual keys (self-hosted) ─────────────────────────────────
// LiteLLM stores sha256(key) as the key's token and accepts it in /key/delete,
// so Keysquid never needs to keep the plaintext key to revoke it.
const llmBase = (config: Record<string, string>) => {
  const raw = requireField(config, "baseUrl", "Proxy URL").replace(/\/+$/, "");
  const origin = vendorOrigin(raw, "Proxy URL");
  return origin + new URL(raw.includes("://") ? raw : `https://${raw}`).pathname.replace(/\/+$/, "");
};
const llmAuth = (credential: Record<string, string>) => bearer(requireField(credential, "masterKey", "Master / admin key"));
const HASH = /^[0-9a-f]{64}$/;

export const litellm: ProviderDefinition = {
  id: "litellm-api-key",
  name: "LiteLLM virtual key",
  category: "ai",
  color: "#1E293B",
  description: "Virtual keys on your self-hosted LiteLLM proxy, with the models, team and budget you choose.",
  docsUrl: "https://docs.litellm.ai/docs/proxy/virtual_keys",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "baseUrl", label: "Proxy URL", type: "url", required: true, placeholder: "https://llm.example.com", help: "Must be reachable from the internet over HTTPS." },
    { key: "masterKey", label: "Master / admin key", type: "password", secret: true, required: true, placeholder: "sk-…" },
  ],
  secretFields: [
    { key: "models", label: "Models", placeholder: "gpt-4o, claude-sonnet", help: "Comma separated. Empty = all models the team/user may use." },
    { key: "teamId", label: "Team ID", placeholder: "Optional" },
    { key: "userId", label: "User ID", placeholder: "Optional" },
  ],
  outputs: [{ key: "apiKey", label: "Virtual key", defaultEnv: "LITELLM_API_KEY" }],
  setup: [
    "Use a LiteLLM admin key (the master key, or a key for a proxy_admin user) that Keysquid keeps only to manage keys.",
    "Put the app's team or user ID on each key so budgets and model access carry over to new keys.",
  ],
  async validate({ credential, config }) {
    await http(`${llmBase(config)}/key/list?size=1`, { headers: llmAuth(credential), untrustedHost: true });
    return { account: new URL(llmBase(config)).host };
  },
  async create({ credential, config, secretConfig, newKeyName, limits = {} }) {
    const models = csv(secretConfig.models);
    const ttl = hoursToSeconds(limits.expireHours);
    const budget = usd(limits.maxBudget);
    const { data } = await http<{ key: string; token?: string; token_id?: string }>(`${llmBase(config)}/key/generate`, {
      method: "POST",
      headers: llmAuth(credential),
      json: {
        key_alias: newKeyName,
        metadata: { managed_by: "keysquid" },
        ...(models.length ? { models } : {}),
        ...(secretConfig.teamId ? { team_id: secretConfig.teamId } : {}),
        ...(secretConfig.userId ? { user_id: secretConfig.userId } : {}),
        ...(ttl ? { duration: `${ttl}s` } : {}),
        ...(budget !== undefined ? { max_budget: budget } : {}),
      },
      untrustedHost: true,
    });
    if (!data?.key) throw new IntegrationError("LiteLLM didn't return the new key.");
    const hashed = data.token_id && HASH.test(data.token_id) ? data.token_id : createHash("sha256").update(data.key).digest("hex");
    return { values: { apiKey: data.key }, externalId: hashed, meta: { alias: newKeyName } };
  },
  async revoke({ credential, config }, { externalId }) {
    if (!HASH.test(externalId)) throw new IntegrationError("Expected the key's hashed token (64 hex characters).");
    await http(`${llmBase(config)}/key/delete`, { method: "POST", headers: llmAuth(credential), json: { keys: [externalId] }, retry: true, okStatuses: [404], untrustedHost: true });
  },
  async verify({ config }, values) {
    await http(`${llmBase(config)}/key/info`, { headers: bearer(values.apiKey!), untrustedHost: true, redact: [values.apiKey!] });
  },
  limits: {
    summary: "LiteLLM enforces an expiry and a spend budget per key.",
    fields: [
      { ...EXPIRY_FIELD, createOnly: true },
      { key: "maxBudget", label: "Max budget (USD)", type: "number", placeholder: "e.g. 50", help: "LiteLLM blocks the key once it has spent this much.", createOnly: true },
    ],
    async apply() {
      // Set at creation; LiteLLM's /key/update needs the plaintext key, which Keysquid doesn't keep here.
    },
  },
  async listKeys({ credential, config }) {
    const out: ProviderKey[] = [];
    for (let page = 1; page <= 10; page++) {
      const { data } = await http<{ keys?: ({ token?: string; key_alias?: string | null; key_name?: string | null; created_at?: string; expires?: string | null; last_active?: string | null; team_id?: string | null } | string)[]; total_pages?: number }>(
        `${llmBase(config)}/key/list?return_full_object=true&page=${page}&size=100`,
        { headers: llmAuth(credential), untrustedHost: true },
      );
      for (const k of data.keys ?? []) {
        if (typeof k === "string") {
          if (HASH.test(k)) out.push({ externalId: k, hint: idHint(k), meta: {} });
          continue;
        }
        if (!k.token) continue;
        out.push({
          externalId: k.token,
          name: k.key_alias ?? undefined,
          // key_name is LiteLLM's own redacted form, e.g. "sk-...AbCd".
          hint: k.key_name ?? idHint(k.token),
          createdAt: k.created_at,
          lastUsedAt: k.last_active ?? null,
          status: k.expires && new Date(k.expires).getTime() < Date.now() ? "expired" : "active",
          scope: k.team_id ? `team ${k.team_id}` : undefined,
          meta: {},
        });
      }
      if (!data.total_pages || page >= data.total_pages) break;
    }
    return out;
  },
};

// ── Datadog application keys ─────────────────────────────────────────────────
const DD_SITES = ["datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com", "uk1.datadoghq.com", "ddog-gov.com"];
function ddBase(config: Record<string, string>) {
  const site = config.site || "datadoghq.com";
  if (!DD_SITES.includes(site)) throw new IntegrationError("Unknown Datadog site");
  return `https://api.${site}`;
}
const ddHeaders = (c: Record<string, string>) => ({ "DD-API-KEY": requireField(c, "apiKey"), "DD-APPLICATION-KEY": requireField(c, "appKey") });
const ddKeys = (config: Record<string, string>, saId: string) =>
  `${ddBase(config)}/api/v2/service_accounts/${idSeg(saId, "Service account ID", /^[0-9a-f-]{36}$/i)}/application_keys`;

export const datadogAppKey: ProviderDefinition = {
  id: "datadog-application-key",
  name: "Datadog application key",
  category: "observability",
  color: "#632CA6",
  description: "Application keys owned by a Datadog service account, optionally limited to scopes.",
  docsUrl: "https://docs.datadoghq.com/api/latest/service-accounts/#create-an-application-key-for-this-service-account",
  mode: "automatic",
  connectFields: [
    { key: "apiKey", label: "API key", type: "password", secret: true, required: true },
    { key: "appKey", label: "Application key with service_account_write", type: "password", secret: true, required: true },
    { key: "site", label: "Site", type: "select", default: "datadoghq.com", options: DD_SITES.map((s) => ({ value: s, label: s })) },
  ],
  secretFields: [
    { key: "serviceAccountId", label: "Service account ID", required: true, help: "Organization settings → Service accounts → the account's ID (a UUID)." },
    { key: "scopes", label: "Scopes", placeholder: "Optional, e.g. dashboards_read, metrics_read", help: "Comma separated. Empty = everything the service account's roles allow." },
  ],
  outputs: [{ key: "appKey", label: "Application key", defaultEnv: "DD_APP_KEY" }],
  setup: [
    "Create a Datadog service account for your app with only the roles it needs.",
    "Create a separate service account for Keysquid whose role has the Service Account Write permission, and give it an application key scoped to service_account_write.",
    "Paste Keysquid's API key and application key here. The app's own keys are created on its service account.",
  ],
  async validate({ credential, config }) {
    await http(`${ddBase(config)}/api/v1/validate`, { headers: { "DD-API-KEY": requireField(credential, "apiKey") } });
    return {};
  },
  async create({ credential, config, secretConfig, newKeyName }) {
    const saId = requireField(secretConfig, "serviceAccountId", "Service account ID");
    const scopes = csv(secretConfig.scopes);
    const { data } = await http<{ data: { id: string; attributes: { key: string } } }>(ddKeys(config, saId), {
      method: "POST",
      headers: ddHeaders(credential),
      json: { data: { type: "application_keys", attributes: { name: newKeyName, ...(scopes.length ? { scopes } : {}) } } },
    });
    if (!data?.data?.id || !data.data.attributes?.key) throw new IntegrationError("Datadog didn't return the new application key.");
    if (data.data.attributes.key === credential.appKey) throw new IntegrationError("Unexpected: Datadog returned Keysquid's own key.");
    return { values: { appKey: data.data.attributes.key }, externalId: data.data.id, meta: { serviceAccountId: saId } };
  },
  async revoke({ credential, config }, { externalId, meta }) {
    await http(`${ddKeys(config, need(meta, "serviceAccountId"))}/${idSeg(externalId, "Application key ID")}`, { method: "DELETE", headers: ddHeaders(credential), okStatuses: [404] });
  },
  async listKeys({ credential, config, secretConfig }) {
    const saId = requireField(secretConfig, "serviceAccountId", "Service account ID");
    const out: ProviderKey[] = [];
    for (let page = 0; page < 10; page++) {
      const { data } = await http<{ data?: { id: string; attributes?: { name?: string; last4?: string; created_at?: string; last_used_at?: string | null } }[] }>(
        `${ddKeys(config, saId)}?page[size]=100&page[number]=${page}`,
        { headers: ddHeaders(credential) },
      );
      for (const k of data.data ?? []) out.push({ externalId: k.id, name: k.attributes?.name, hint: k.attributes?.last4 ? `…${k.attributes.last4}` : undefined, createdAt: k.attributes?.created_at, lastUsedAt: k.attributes?.last_used_at ?? null, meta: { serviceAccountId: saId } });
      if ((data.data ?? []).length < 100) break;
    }
    return out;
  },
};
