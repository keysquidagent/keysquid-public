import { http, bearer, need, requireField } from "../http";
import { googleAccessToken, parseServiceAccount, waitForOperation } from "../google-auth";
import { IntegrationError, type ProviderDefinition, type ProviderKey, type UsageReport } from "../types";
import { EXPIRY_FIELD, IP_FIELD, hoursToSeconds, ipList, isoIn, usd } from "../limits-util";

const unix = (n: number | null | undefined) => (n ? new Date(n * 1000).toISOString() : null);

// ── OpenAI ───────────────────────────────────────────────────────────────────
// One long-lived project service account; each rotation adds a key to it and
// deletes the previous key. Docs: Admin API › projects › service_accounts.
const OPENAI = "https://api.openai.com/v1/organization";

export const openai: ProviderDefinition = {
  id: "openai",
  name: "OpenAI",
  category: "ai",
  color: "#10A37F",
  description: "Project API keys via a dedicated service account.",
  docsUrl: "https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/service_accounts",
  mode: "automatic",
  connectFields: [
    { key: "adminKey", label: "Admin API key", type: "password", secret: true, required: true, placeholder: "sk-admin-…", help: "Organization settings → Admin keys. Only org owners can create one." },
  ],
  secretFields: [
    { key: "projectId", label: "Project ID", required: true, placeholder: "proj_…", help: "Settings → Projects. Keys are created in this project." },
    { key: "serviceAccountId", label: "Service account ID", placeholder: "user-… or svc_acct_…", help: "Optional. Leave empty and each rotation creates a fresh service account and deletes the previous one." },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "OPENAI_API_KEY" }],
  setup: [
    "In OpenAI, open Organization settings → Admin keys and create a key named “Keysquid”.",
    "Keysquid uses it only to create and delete project service-account keys. Store nothing else with it.",
    "Pick the project whose key you want rotated and copy its ID (proj_…).",
  ],
  async validate({ credential }) {
    const key = requireField(credential, "adminKey", "Admin API key");
    await http(`${OPENAI}/projects?limit=1`, { headers: bearer(key) });
    return {};
  },
  async create({ credential, secretConfig, newKeyName }) {
    const key = requireField(credential, "adminKey");
    const projectId = requireField(secretConfig, "projectId", "Project ID");
    let sa = secretConfig.serviceAccountId?.trim();
    if (!sa) {
      // Bootstrap: first key arrives with the new service account.
      const { data } = await http<{ id: string; api_key: { id: string; value: string } }>(`${OPENAI}/projects/${encodeURIComponent(projectId)}/service_accounts`, {
        method: "POST",
        headers: bearer(key),
        json: { name: newKeyName },
      });
      return { values: { apiKey: data.api_key.value }, externalId: data.api_key.id, meta: { projectId, serviceAccountId: data.id, kind: "service_account" } };
    }
    const { data } = await http<{ id: string; value: string }>(
      `${OPENAI}/projects/${encodeURIComponent(projectId)}/service_accounts/${encodeURIComponent(sa)}/api_keys`,
      { method: "POST", headers: bearer(key), json: { name: newKeyName } },
    );
    return { values: { apiKey: data.value }, externalId: data.id, meta: { projectId, serviceAccountId: sa, kind: "key" } };
  },
  // An adopted (hand-made) key is a plain project key in the same project.
  adoptMeta: (m) => ({ projectId: m.projectId ?? "", kind: "key" }),
  async revoke({ credential }, { externalId, meta }) {
    const key = requireField(credential, "adminKey");
    const projectId = need(meta, "projectId");
    if (meta.kind === "service_account") {
      await http(`${OPENAI}/projects/${encodeURIComponent(projectId)}/service_accounts/${encodeURIComponent(need(meta, "serviceAccountId"))}`, {
        method: "DELETE",
        headers: bearer(key),
        okStatuses: [404],
      });
      return;
    }
    await http(`${OPENAI}/projects/${encodeURIComponent(projectId)}/api_keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(key), okStatuses: [404] });
  },
  async verify(_ctx, values) {
    await http("https://api.openai.com/v1/models", { headers: bearer(values.apiKey!) });
  },
  limits: {
    summary: "Per-key expiry and read-only access, plus a monthly hard spend limit on the key's project.",
    fields: [
      EXPIRY_FIELD,
      { key: "access", label: "Permissions", type: "select", default: "", options: [{ value: "", label: "All permissions" }, { value: "read", label: "Read-only" }], help: "Read-only keys can list and fetch, but not create anything (scope api.all.read)." },
      { key: "projectSpendUsd", label: "Project hard spend limit (USD / month)", type: "number", placeholder: "e.g. 200", shared: true, help: "OpenAI blocks every request in the project once it's reached. Applies to the whole project, not just this key." },
    ],
    async apply({ credential }, { externalId, meta }, limits) {
      const key = requireField(credential, "adminKey");
      const projectId = need(meta, "projectId");
      const expires = hoursToSeconds(limits.expireHours);
      if (expires || limits.access) {
        await http(`${OPENAI}/projects/${encodeURIComponent(projectId)}/api_keys/${encodeURIComponent(externalId)}`, {
          method: "POST",
          headers: bearer(key),
          json: { ...(expires ? { expires_in_seconds: expires } : {}), ...(limits.access === "read" ? { scopes: ["api.all.read"] } : {}) },
        });
      }
      const spend = usd(limits.projectSpendUsd);
      if (spend !== undefined) {
        await http(`${OPENAI}/projects/${encodeURIComponent(projectId)}/spend_limit`, {
          method: "POST",
          headers: bearer(key),
          json: { threshold_amount: Math.round(spend * 100), currency: "USD", interval: "month" },
        });
      }
    },
  },
  // Spend guard: hourly requests and tokens for this key (Usage API), daily dollars for its project (Costs API).
  async usage({ credential }, { externalId, meta }, since) {
    const key = requireField(credential, "adminKey");
    const start = Math.floor(since.getTime() / 1000);
    const hourly = new Map<string, { at: string; requests: number; tokens: number; models: Set<string> }>();
    let page: string | undefined;
    for (let n = 0; n < 4; n++) {
      const q = `start_time=${start}&bucket_width=1h&limit=168&group_by=model&api_key_ids=${encodeURIComponent(externalId)}${page ? `&page=${encodeURIComponent(page)}` : ""}`;
      const { data } = await http<{ data: { start_time: number; results: { num_model_requests?: number; input_tokens?: number; output_tokens?: number; model?: string | null }[] }[]; has_more?: boolean; next_page?: string | null }>(`${OPENAI}/usage/completions?${q}`, { headers: bearer(key) });
      for (const b of data.data) {
        const at = unix(b.start_time)!;
        const h = hourly.get(at) ?? { at, requests: 0, tokens: 0, models: new Set<string>() };
        for (const r of b.results) {
          h.requests += r.num_model_requests ?? 0;
          h.tokens += (r.input_tokens ?? 0) + (r.output_tokens ?? 0);
          if (r.model) h.models.add(r.model);
        }
        hourly.set(at, h);
      }
      if (!data.has_more || !data.next_page) break;
      page = data.next_page;
    }
    const report: UsageReport = { scope: "key", hourly: [...hourly.values()].map((h) => ({ at: h.at, requests: h.requests, tokens: h.tokens, models: [...h.models] })) };
    if (meta.projectId) {
      const { data } = await http<{ data: { start_time: number; results: { amount?: { value?: number } }[] }[] }>(`${OPENAI}/costs?start_time=${start}&bucket_width=1d&limit=31&project_ids=${encodeURIComponent(meta.projectId)}`, { headers: bearer(key) });
      report.daily = data.data.map((b) => ({ day: unix(b.start_time)!.slice(0, 10), usd: b.results.reduce((t, r) => t + (Number(r.amount?.value) || 0), 0) }));
    }
    return report;
  },
  async listKeys({ credential }) {
    const key = requireField(credential, "adminKey");
    const { data: projects } = await http<{ data: { id: string; name: string; status?: string }[] }>(`${OPENAI}/projects?limit=100`, { headers: bearer(key) });
    const out: ProviderKey[] = [];
    for (const p of projects.data.filter((x) => x.status !== "archived").slice(0, 25)) {
      let after: string | undefined;
      for (let page = 0; page < 10; page++) {
        const { data } = await http<{ data: { id: string; name: string; redacted_value: string; created_at: number; last_used_at: number | null; owner?: { type?: string } }[]; has_more?: boolean; last_id?: string }>(
          `${OPENAI}/projects/${encodeURIComponent(p.id)}/api_keys?limit=100&owner_project_access=any${after ? `&after=${encodeURIComponent(after)}` : ""}`,
          { headers: bearer(key) },
        );
        for (const k of data.data) {
          out.push({ externalId: k.id, name: k.name, hint: k.redacted_value, createdAt: unix(k.created_at) ?? undefined, lastUsedAt: unix(k.last_used_at), scope: `${p.name}${k.owner?.type === "service_account" ? " · service account" : ""}`, meta: { projectId: p.id, kind: "key" } });
        }
        if (!data.has_more || !data.last_id) break;
        after = data.last_id;
      }
    }
    return out;
  },
};

// ── OpenRouter ───────────────────────────────────────────────────────────────
export const openrouter: ProviderDefinition = {
  id: "openrouter",
  name: "OpenRouter",
  category: "ai",
  color: "#6467F2",
  description: "Inference keys via a management key, with optional spend limits.",
  docsUrl: "https://openrouter.ai/docs/features/provisioning-api-keys",
  mode: "automatic",
  connectFields: [
    { key: "managementKey", label: "Management API key", type: "password", secret: true, required: true, placeholder: "sk-or-v1-…", help: "Settings → Management keys. It can manage keys but can't call models." },
  ],
  secretFields: [
    { key: "limit", label: "Credit limit per key (USD)", type: "number", placeholder: "Optional", help: "Each new key gets this spend cap. Leave empty for no cap." },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "OPENROUTER_API_KEY" }],
  setup: ["In OpenRouter, open Settings → Management keys and create one named “Keysquid”.", "Optionally set a credit limit so a leaked key can only ever spend that much."],
  async validate({ credential }) {
    await http("https://openrouter.ai/api/v1/keys?offset=0", { headers: bearer(requireField(credential, "managementKey")) });
    return {};
  },
  async create({ credential, secretConfig, newKeyName, limits = {} }) {
    const body: Record<string, unknown> = { name: newKeyName, ...openrouterLimits(limits) };
    const limit = Number(secretConfig.limit);
    if (body.limit === undefined && secretConfig.limit && Number.isFinite(limit) && limit > 0) body.limit = limit;
    const expires = hoursToSeconds(limits.expireHours);
    if (expires) body.expires_at = isoIn(expires);
    const { data } = await http<{ key?: string; data?: { key?: string; hash?: string }; hash?: string }>("https://openrouter.ai/api/v1/keys", {
      method: "POST",
      headers: bearer(requireField(credential, "managementKey")),
      json: body,
    });
    // The docs show the secret at `key` and the id at `data.hash`; accept either shape.
    const value = data.key ?? data.data?.key;
    const hash = data.data?.hash ?? data.hash;
    if (!value || !hash) throw new IntegrationError("OpenRouter returned an unexpected response when creating a key.");
    return { values: { apiKey: value }, externalId: hash };
  },
  async revoke({ credential }, { externalId }) {
    await http(`https://openrouter.ai/api/v1/keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(requireField(credential, "managementKey")), okStatuses: [404] });
  },
  async verify(_c, values) {
    await http("https://openrouter.ai/api/v1/key", { headers: bearer(values.apiKey!) });
  },
  limits: {
    summary: "Spend cap with an automatic daily, weekly or monthly reset, and a hard expiry on every key.",
    fields: [
      { key: "limit", label: "Spend cap (USD)", type: "number", placeholder: "e.g. 50", help: "The key stops working once it has spent this much." },
      { key: "limitReset", label: "Reset the cap", type: "select", default: "", options: [{ value: "", label: "Never" }, { value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "monthly", label: "Monthly" }], help: "Resets at midnight UTC." },
      { key: "includeByok", label: "Count your own provider keys (BYOK)", type: "select", default: "", options: [{ value: "", label: "No" }, { value: "yes", label: "Yes" }] },
      { ...EXPIRY_FIELD, createOnly: true },
    ],
    async apply({ credential }, { externalId }, limits) {
      const body = openrouterLimits(limits);
      if (!Object.keys(body).length) return;
      await http(`https://openrouter.ai/api/v1/keys/${encodeURIComponent(externalId)}`, { method: "PATCH", headers: bearer(requireField(credential, "managementKey")), json: body });
    },
  },
  // Spend guard: the key's lifetime spend in dollars; the guard compares successive readings.
  async usage({ credential }, { externalId }) {
    const { data } = await http<{ data?: { usage?: number } }>(`https://openrouter.ai/api/v1/keys/${encodeURIComponent(externalId)}`, { headers: bearer(requireField(credential, "managementKey")) });
    return { scope: "key", cumulativeUsd: Number(data.data?.usage ?? 0) };
  },
  async listKeys({ credential }) {
    const out: ProviderKey[] = [];
    for (let offset = 0; offset < 1000; offset += 100) {
      const { data } = await http<{ data: { hash: string; name?: string; label?: string; disabled?: boolean; created_at?: string; last_used_at?: string | null; expires_at?: string | null; limit?: number | null; usage?: number }[] }>(
        `https://openrouter.ai/api/v1/keys?offset=${offset}`,
        { headers: bearer(requireField(credential, "managementKey")) },
      );
      for (const k of data.data ?? []) {
        const expired = k.expires_at ? new Date(k.expires_at).getTime() < Date.now() : false;
        out.push({ externalId: k.hash, name: k.name, hint: k.label, createdAt: k.created_at, lastUsedAt: k.last_used_at ?? null, status: k.disabled ? "disabled" : expired ? "expired" : "active", scope: k.limit ? `$${k.usage?.toFixed(2) ?? "0"} of $${k.limit} spent` : undefined, meta: {} });
      }
      if ((data.data ?? []).length < 100) break;
    }
    return out;
  },
};

function openrouterLimits(limits: Record<string, string>) {
  const body: Record<string, unknown> = {};
  const cap = usd(limits.limit);
  if (cap !== undefined) body.limit = cap;
  if (limits.limitReset) body.limit_reset = limits.limitReset;
  if (limits.includeByok) body.include_byok_in_limit = limits.includeByok === "yes";
  return body;
}

// ── Google Gemini (Cloud API Keys API v2) ────────────────────────────────────
const APIKEYS = "https://apikeys.googleapis.com/v2";

export const gemini: ProviderDefinition = {
  id: "gemini",
  name: "Google Gemini",
  category: "ai",
  color: "#4285F4",
  description: "Gemini API keys restricted to the Generative Language API.",
  docsUrl: "https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys/create",
  mode: "automatic",
  connectFields: [
    { key: "serviceAccountJson", label: "Service account key (JSON)", type: "textarea", secret: true, required: true, help: "A service account with the API Keys Admin role on the project." },
    { key: "projectId", label: "Google Cloud project ID", required: true, placeholder: "my-project-123" },
  ],
  secretFields: [
    { key: "service", label: "Restrict key to API", default: "generativelanguage.googleapis.com", placeholder: "generativelanguage.googleapis.com", help: "Each new key can only call this API." },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "GEMINI_API_KEY" }],
  setup: [
    "In Google Cloud, create a service account in the project that owns your Gemini key.",
    "Grant it only the “API Keys Admin” role (roles/serviceusage.apiKeysAdmin).",
    "Create a JSON key for it and paste it here. Make sure the Generative Language API is enabled.",
  ],
  async validate({ credential, config }) {
    parseServiceAccount(requireField(credential, "serviceAccountJson"));
    const token = await googleAccessToken(credential.serviceAccountJson!);
    await http(`${APIKEYS}/projects/${encodeURIComponent(requireField(config, "projectId"))}/locations/global/keys?pageSize=1`, { headers: bearer(token) });
    return {};
  },
  async create({ credential, config, secretConfig, newKeyName }) {
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    const project = requireField(config, "projectId");
    const keyId = newKeyName.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^[^a-z]+/, "k").slice(0, 62).replace(/-+$/, "");
    const { data: op } = await http<{ name: string }>(`${APIKEYS}/projects/${encodeURIComponent(project)}/locations/global/keys?keyId=${keyId}`, {
      method: "POST",
      headers: bearer(token),
      json: { displayName: newKeyName.slice(0, 63), restrictions: { apiTargets: [{ service: secretConfig.service || "generativelanguage.googleapis.com" }] } },
    });
    const key = await waitForOperation<{ name: string; keyString?: string }>(`${APIKEYS}/${op.name}`, token);
    let value = key.keyString;
    if (!value) {
      const { data } = await http<{ keyString: string }>(`${APIKEYS}/${key.name}/keyString`, { headers: bearer(token) });
      value = data.keyString;
    }
    return { values: { apiKey: value }, externalId: key.name };
  },
  async revoke({ credential }, { externalId }) {
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    if (!externalId.startsWith("projects/")) throw new IntegrationError("Unexpected Google key name");
    await http(`${APIKEYS}/${externalId}`, { method: "DELETE", headers: bearer(token), okStatuses: [404] });
  },
  async verify(_c, values) {
    await http("https://generativelanguage.googleapis.com/v1beta/models?pageSize=1", { headers: { "x-goog-api-key": values.apiKey! } });
  },
  limits: {
    summary: "Lock each key to your servers' IP addresses. Quotas are per project in Google Cloud, not per key.",
    fields: [IP_FIELD],
    async apply({ credential }, { externalId }, limits) {
      const ips = ipList(limits.allowedIps);
      if (!ips.length) return;
      if (!externalId.startsWith("projects/")) throw new IntegrationError("Unexpected Google key name");
      const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
      const { data: key } = await http<{ etag?: string; restrictions?: { apiTargets?: unknown[] } }>(`${APIKEYS}/${externalId}`, { headers: bearer(token) });
      const { data: op } = await http<{ name: string; done?: boolean }>(`${APIKEYS}/${externalId}?updateMask=restrictions`, {
        method: "PATCH",
        headers: bearer(token),
        json: { etag: key.etag, restrictions: { ...(key.restrictions?.apiTargets ? { apiTargets: key.restrictions.apiTargets } : {}), serverKeyRestrictions: { allowedIps: ips } } },
      });
      if (!op.done && op.name) await waitForOperation(`${APIKEYS}/${op.name}`, token);
    },
  },
  manualLimits: [
    { title: "Request quotas", body: "Gemini rate limits apply per Google Cloud project. Lower them in the project's quota settings.", url: "https://console.cloud.google.com/apis/api/generativelanguage.googleapis.com/quotas", cta: "Open quotas" },
  ],
  async listKeys({ credential, config }) {
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    const project = requireField(config, "projectId");
    const out: ProviderKey[] = [];
    let pageToken = "";
    for (let page = 0; page < 10; page++) {
      const { data } = await http<{ keys?: { name: string; displayName?: string; createTime?: string; restrictions?: { apiTargets?: { service: string }[] } }[]; nextPageToken?: string }>(
        `${APIKEYS}/projects/${encodeURIComponent(project)}/locations/global/keys?pageSize=300${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`,
        { headers: bearer(token) },
      );
      for (const k of data.keys ?? []) out.push({ externalId: k.name, name: k.displayName || k.name.split("/").pop(), createdAt: k.createTime, scope: k.restrictions?.apiTargets?.map((t) => t.service).join(", ") || "unrestricted", meta: {} });
      if (!data.nextPageToken) break;
      pageToken = data.nextPageToken;
    }
    return out;
  },
};

// ── Pinecone (Admin API) ─────────────────────────────────────────────────────
async function pineconeToken(credential: Record<string, string>) {
  const { data } = await http<{ access_token: string }>("https://login.pinecone.io/oauth/token", {
    method: "POST",
    headers: { "X-Pinecone-Api-Version": "2025-10" },
    json: { grant_type: "client_credentials", client_id: requireField(credential, "clientId"), client_secret: requireField(credential, "clientSecret"), audience: "https://api.pinecone.io/" },
    retry: true,
  });
  return data.access_token;
}
const PC_VERSION = { "X-Pinecone-Api-Version": "2026-07" };

export const pinecone: ProviderDefinition = {
  id: "pinecone",
  name: "Pinecone",
  category: "ai",
  color: "#1B17F5",
  description: "Project API keys via a service account.",
  docsUrl: "https://docs.pinecone.io/reference/api/latest/admin/create_api_key",
  mode: "automatic",
  connectFields: [
    { key: "clientId", label: "Service account client ID", required: true, secret: true },
    { key: "clientSecret", label: "Service account client secret", type: "password", secret: true, required: true },
  ],
  secretFields: [
    { key: "projectId", label: "Project ID", required: true },
    { key: "role", label: "Key role", type: "select", default: "ProjectEditor", options: ["ProjectEditor", "ProjectViewer", "DataPlaneEditor", "DataPlaneViewer", "ControlPlaneEditor", "ControlPlaneViewer"].map((v) => ({ value: v, label: v })) },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "PINECONE_API_KEY" }],
  setup: ["In Pinecone, open Organization settings → Access → Service accounts and create one for Keysquid.", "Give it access to the project whose key should rotate."],
  async validate({ credential }) {
    await pineconeToken(credential);
    return {};
  },
  async create({ credential, secretConfig, newKeyName }) {
    const token = await pineconeToken(credential);
    const { data } = await http<{ value: string; key: { id: string } }>(`https://api.pinecone.io/admin/projects/${encodeURIComponent(requireField(secretConfig, "projectId"))}/api-keys`, {
      method: "POST",
      headers: { ...bearer(token), ...PC_VERSION },
      json: { name: newKeyName.slice(0, 80), roles: [secretConfig.role || "ProjectEditor"] },
    });
    return { values: { apiKey: data.value }, externalId: data.key.id };
  },
  async revoke({ credential }, { externalId }) {
    const token = await pineconeToken(credential);
    await http(`https://api.pinecone.io/admin/api-keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: { ...bearer(token), ...PC_VERSION }, okStatuses: [404] });
  },
  async verify(_c, values) {
    await http("https://api.pinecone.io/indexes", { headers: { "Api-Key": values.apiKey!, ...PC_VERSION } });
  },
};

// ── Anthropic (assisted: no create-key API) ──────────────────────────────────
export const anthropic: ProviderDefinition = {
  id: "anthropic",
  name: "Anthropic",
  category: "ai",
  color: "#C96442",
  description: "Not automatic: Anthropic has no API for creating keys. Paste a new key and Keysquid distributes it and deactivates the old one.",
  docsUrl: "https://platform.claude.com/docs/en/manage-claude/admin-api",
  mode: "assisted",
  connectFields: [
    { key: "adminKey", label: "Admin API key (optional)", type: "password", secret: true, placeholder: "sk-ant-admin…", help: "Lets Keysquid deactivate the old key automatically. Without it you'll be reminded to do it yourself." },
  ],
  secretFields: [],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "ANTHROPIC_API_KEY" }],
  setup: [
    "Automatic rotation isn't possible for Anthropic. Protect yourself first: put the key in its own workspace and set a monthly spend limit on it in the Claude Console.",
    "Create new keys in the Claude Console → API keys when Keysquid reminds you.",
    "Optional: an Admin API key (org admins only) lets Keysquid deactivate the previous key for you. When you paste a key, include its key ID (apikey_…).",
  ],
  minIntervalMinutes: 60 * 24,
  assistedKeyIdLabel: "Key ID of the new key (apikey_…)",
  caution:
    "Anthropic keys can't be rotated automatically, because Anthropic doesn't offer an API to create them. Set a monthly spend limit on the key's workspace in the Claude Console so a leaked key can only ever cost that much.",
  async validate({ credential }) {
    if (!credential.adminKey) return {};
    await http("https://api.anthropic.com/v1/organizations/api_keys?limit=1", { headers: { "x-api-key": credential.adminKey, "anthropic-version": "2023-06-01" } });
    return {};
  },
  async create() {
    throw new IntegrationError("Anthropic keys can only be created in the Claude Console.");
  },
  async revoke({ credential }, { externalId }) {
    if (!credential.adminKey) throw new IntegrationError("No Admin API key connected. Deactivate the old key in the Claude Console.");
    await http(`https://api.anthropic.com/v1/organizations/api_keys/${encodeURIComponent(externalId)}`, {
      method: "POST",
      headers: { "x-api-key": credential.adminKey, "anthropic-version": "2023-06-01" },
      json: { status: "inactive" },
      retry: true,
    });
  },
  async verify(_c, values) {
    await http("https://api.anthropic.com/v1/models?limit=1", { headers: { "x-api-key": values.apiKey!, "anthropic-version": "2023-06-01" } });
  },
  manualLimits: [
    { title: "Workspace spend limit", body: "Put this key in its own workspace and give the workspace a monthly spend limit. Anthropic only allows this in the Claude Console (not the Default Workspace).", url: "https://platform.claude.com/settings/workspaces", cta: "Open workspaces" },
  ],
  // Spend guard (needs the optional Admin API key): hourly requests and tokens for this key from the Usage report.
  async usage({ credential }, { externalId }, since) {
    if (!credential.adminKey) throw new IntegrationError("Add an Admin API key to this Anthropic connection to watch usage.");
    const headers = { "x-api-key": credential.adminKey, "anthropic-version": "2023-06-01" };
    const out: NonNullable<UsageReport["hourly"]> = [];
    let page: string | undefined;
    for (let n = 0; n < 4; n++) {
      const q = `starting_at=${encodeURIComponent(since.toISOString())}&bucket_width=1h&limit=168&group_by[]=model&api_key_ids[]=${encodeURIComponent(externalId)}${page ? `&page=${encodeURIComponent(page)}` : ""}`;
      const { data } = await http<{ data: { starting_at: string; results: { uncached_input_tokens?: number; cache_read_input_tokens?: number; output_tokens?: number; cache_creation?: { ephemeral_5m_input_tokens?: number; ephemeral_1h_input_tokens?: number }; model?: string | null }[] }[]; has_more?: boolean; next_page?: string | null }>(
        `https://api.anthropic.com/v1/organizations/usage_report/messages?${q}`,
        { headers },
      );
      for (const b of data.data) {
        const models = new Set<string>();
        let tokens = 0;
        for (const r of b.results) {
          tokens += (r.uncached_input_tokens ?? 0) + (r.cache_read_input_tokens ?? 0) + (r.output_tokens ?? 0) + (r.cache_creation?.ephemeral_5m_input_tokens ?? 0) + (r.cache_creation?.ephemeral_1h_input_tokens ?? 0);
          if (r.model) models.add(r.model);
        }
        // Anthropic reports tokens, not requests: the guard watches tokens for this provider.
        out.push({ at: new Date(b.starting_at).toISOString(), requests: 0, tokens, models: [...models] });
      }
      if (!data.has_more || !data.next_page) break;
      page = data.next_page;
    }
    return { scope: "key", hourly: out };
  },
  async listKeys({ credential }) {
    if (!credential.adminKey) throw new IntegrationError("Connect an Admin API key to list Anthropic keys.");
    const out: ProviderKey[] = [];
    let after = "";
    for (let page = 0; page < 5; page++) {
      const { data } = await http<{ data: { id: string; name: string; created_at: string; partial_key_hint?: string; status: string; scope?: { workspace_id?: string | null } }[]; has_more?: boolean; last_id?: string }>(
        `https://api.anthropic.com/v1/organizations/api_keys?limit=1000${after ? `&after_id=${encodeURIComponent(after)}` : ""}`,
        { headers: { "x-api-key": credential.adminKey, "anthropic-version": "2023-06-01" } },
      );
      for (const k of data.data) {
        if (k.status === "archived") continue;
        out.push({ externalId: k.id, name: k.name, hint: k.partial_key_hint, createdAt: k.created_at, status: k.status === "active" ? "active" : k.status === "expired" ? "expired" : "disabled", scope: k.scope?.workspace_id ? `workspace ${k.scope.workspace_id}` : "default workspace", meta: {} });
      }
      if (!data.has_more || !data.last_id) break;
      after = data.last_id;
    }
    return out;
  },
};
