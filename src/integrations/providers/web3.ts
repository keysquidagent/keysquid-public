import { http, bearer, need, requireField } from "../http";
import { IntegrationError, type ProviderDefinition } from "../types";
import { IP_FIELD, ipList } from "../limits-util";

// ── QuickNode (endpoint security tokens) ─────────────────────────────────────
export const quicknode: ProviderDefinition = {
  id: "quicknode",
  name: "QuickNode",
  category: "web3",
  color: "#0EC9A5",
  description: "Endpoint authentication tokens. The full endpoint URL (which contains the token) is pushed for you.",
  docsUrl: "https://www.quicknode.com/docs/admin-api/endpoint-security/v0-endpoints-id-security-tokens",
  mode: "automatic",
  connectFields: [{ key: "apiKey", label: "Console API key", type: "password", secret: true, required: true, help: "Paid plans only." }],
  secretFields: [
    { key: "endpointId", label: "Endpoint ID", required: true },
    { key: "endpointBase", label: "Endpoint URL without the token", required: true, placeholder: "https://name.quiknode.pro" },
  ],
  outputs: [
    { key: "url", label: "Endpoint URL", defaultEnv: "RPC_URL" },
    { key: "token", label: "Token only", defaultEnv: "QUICKNODE_TOKEN" },
  ],
  setup: ["Create a Console API key in QuickNode → API keys.", "Enable token authentication on the endpoint."],
  async validate({ credential }) {
    await http("https://api.quicknode.com/v0/endpoints?limit=1", { headers: { "x-api-key": requireField(credential, "apiKey") } });
    return {};
  },
  async create({ credential, secretConfig }) {
    const id = requireField(secretConfig, "endpointId");
    const { data } = await http<{ data: { id: string; token: string } }>(`https://api.quicknode.com/v0/endpoints/${encodeURIComponent(id)}/security/tokens`, {
      method: "POST",
      headers: { "x-api-key": requireField(credential, "apiKey") },
    });
    const base = requireField(secretConfig, "endpointBase").replace(/\/+$/, "");
    if (!base.startsWith("https://")) throw new IntegrationError("Endpoint URL must start with https://");
    return { values: { url: `${base}/${data.data.token}/`, token: data.data.token }, externalId: data.data.id, meta: { endpointId: id } };
  },
  async revoke({ credential }, { externalId, meta }) {
    await http(`https://api.quicknode.com/v0/endpoints/${encodeURIComponent(need(meta, "endpointId"))}/security/tokens/${encodeURIComponent(externalId)}`, {
      method: "DELETE",
      headers: { "x-api-key": requireField(credential, "apiKey") },
      okStatuses: [404],
    });
  },
  async verify(_c, values) {
    await http(values.url!, { method: "POST", json: { jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }, retry: true, untrustedHost: true, redact: [values.token!] });
  },
  limits: {
    summary: "Request rate limits on the endpoint, so a leaked token can't run up usage.",
    fields: [
      { key: "rps", label: "Requests per second", type: "number", placeholder: "e.g. 25", shared: true },
      { key: "rpm", label: "Requests per minute", type: "number", placeholder: "e.g. 1000", shared: true },
      { key: "rpd", label: "Requests per day", type: "number", placeholder: "e.g. 200000", shared: true, help: "Limits apply to the whole endpoint, not just this token." },
    ],
    async apply({ credential }, { meta }, limits) {
      const rate_limits: Record<string, number> = {};
      for (const k of ["rps", "rpm", "rpd"] as const) {
        if (!limits[k]) continue;
        const n = Number(limits[k]);
        if (!Number.isInteger(n) || n <= 0) throw new IntegrationError("Rate limits must be whole numbers.");
        rate_limits[k] = n;
      }
      if (!Object.keys(rate_limits).length) return;
      await http(`https://api.quicknode.com/v0/endpoints/${encodeURIComponent(need(meta, "endpointId"))}/rate-limits`, { method: "PUT", headers: { "x-api-key": requireField(credential, "apiKey") }, json: { rate_limits } });
    },
  },
};

// ── Alchemy (new app per rotation) ───────────────────────────────────────────
export const alchemy: ProviderDefinition = {
  id: "alchemy",
  name: "Alchemy",
  category: "web3",
  color: "#363FF9",
  beta: true,
  description: "Alchemy has no rotate-key endpoint, so each rotation creates a new app with the same networks and deletes the old one.",
  docsUrl: "https://www.alchemy.com/docs/admin-api/apps/create-app",
  mode: "automatic",
  connectFields: [{ key: "accessKey", label: "Admin API access key", type: "password", secret: true, required: true, help: "Dashboard → Settings → Security, with App Management enabled." }],
  secretFields: [
    { key: "networks", label: "Networks (comma separated)", required: true, default: "ETH_MAINNET", placeholder: "ETH_MAINNET, BASE_MAINNET" },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "ALCHEMY_API_KEY" }],
  setup: ["Create an Admin API access key with App Management.", "Note: each rotation gets a new app ID, so per-app analytics reset."],
  minIntervalMinutes: 60 * 6,
  async validate({ credential }) {
    await http("https://admin-api.alchemy.com/v1/apps?limit=1", { headers: bearer(requireField(credential, "accessKey")) });
    return {};
  },
  async create({ credential, secretConfig, newKeyName }) {
    const networks = requireField(secretConfig, "networks").split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
    const { data } = await http<{ data: { id: string; apiKey: string } }>("https://admin-api.alchemy.com/v1/apps", {
      method: "POST",
      headers: bearer(requireField(credential, "accessKey")),
      json: { name: newKeyName.slice(0, 60), networkAllowlist: networks, description: "Managed by Keysquid" },
    });
    return { values: { apiKey: data.data.apiKey }, externalId: data.data.id };
  },
  async revoke({ credential }, { externalId }) {
    await http(`https://admin-api.alchemy.com/v1/apps/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(requireField(credential, "accessKey")), okStatuses: [404] });
  },
  limits: {
    summary: "Only accept requests from your servers' IP addresses.",
    fields: [IP_FIELD],
    async apply({ credential }, { externalId }, limits) {
      const ips = ipList(limits.allowedIps);
      if (!ips.length) return;
      await http(`https://admin-api.alchemy.com/v1/apps/${encodeURIComponent(externalId)}/ip-allowlist`, {
        method: "PUT",
        headers: bearer(requireField(credential, "accessKey")),
        json: { ipAllowlist: ips.map((value) => ({ value, name: "Keysquid" })) },
      });
    },
  },
};
