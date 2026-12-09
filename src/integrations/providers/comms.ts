import { http, bearer, basic, requireField } from "../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../types";
import { EXPIRY_FIELD, hoursToSeconds } from "../limits-util";

// ── Twilio (IAM v1 API keys) ─────────────────────────────────────────────────
function twilioAuth(c: Record<string, string>) {
  return basic(requireField(c, "username", "Main API key SID or Account SID"), requireField(c, "password", "Secret / Auth token"));
}

export const twilio: ProviderDefinition = {
  id: "twilio",
  name: "Twilio",
  category: "messaging",
  color: "#F22F46",
  description: "Standard API keys (SK…) with secrets, created and deleted through IAM v1.",
  docsUrl: "https://www.twilio.com/docs/iam/api-keys/key-resource-v1",
  mode: "automatic",
  connectFields: [
    { key: "accountSid", label: "Account SID", required: true, placeholder: "AC…" },
    { key: "username", label: "API key SID", required: true, secret: true, placeholder: "SK…", help: "A Main API key. Your Account SID (AC…) also works, with your auth token as the secret." },
    { key: "password", label: "API key secret", type: "password", secret: true, required: true, help: "Or your auth token, if you used your Account SID above." },
  ],
  secretFields: [],
  outputs: [
    { key: "sid", label: "API key SID", defaultEnv: "TWILIO_API_KEY" },
    { key: "secret", label: "API key secret", defaultEnv: "TWILIO_API_SECRET" },
  ],
  setup: ["In the Twilio Console create a Main API key for Keysquid (Main keys can manage other keys).", "Your app should authenticate with an API key + secret rather than the Auth Token."],
  async validate({ credential, config }) {
    await http(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(requireField(config, "accountSid"))}.json`, { headers: twilioAuth(credential) });
    return {};
  },
  async create({ credential, config, newKeyName }) {
    const { data } = await http<{ sid: string; secret: string }>("https://iam.twilio.com/v1/Keys", {
      method: "POST",
      headers: twilioAuth(credential),
      form: { AccountSid: requireField(config, "accountSid"), FriendlyName: newKeyName.slice(0, 64) },
    });
    return { values: { sid: data.sid, secret: data.secret }, externalId: data.sid };
  },
  async revoke({ credential }, { externalId }) {
    await http(`https://iam.twilio.com/v1/Keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: twilioAuth(credential), okStatuses: [404] });
  },
  async verify({ config }, values) {
    await http(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(config.accountSid!)}.json`, { headers: basic(values.sid!, values.secret!) });
  },
  async listKeys({ credential, config }) {
    const { data } = await http<{ keys?: { sid: string; friendly_name?: string; date_created?: string }[]; api_keys?: { sid: string; friendly_name?: string; date_created?: string }[] }>(
      `https://iam.twilio.com/v1/Keys?AccountSid=${encodeURIComponent(requireField(config, "accountSid"))}&PageSize=1000`,
      { headers: twilioAuth(credential) },
    );
    return (data.keys ?? data.api_keys ?? []).map((k): ProviderKey => ({ externalId: k.sid, name: k.friendly_name, hint: `${k.sid.slice(0, 6)}…${k.sid.slice(-4)}`, createdAt: k.date_created, meta: {} }));
  },
};

// ── SendGrid ─────────────────────────────────────────────────────────────────
function sgBase(config: Record<string, string>) {
  return config.region === "eu" ? "https://api.eu.sendgrid.com" : "https://api.sendgrid.com";
}

export const sendgrid: ProviderDefinition = {
  id: "sendgrid",
  name: "SendGrid",
  category: "email",
  color: "#1A82E2",
  description: "API keys with the scopes you choose (mail.send by default).",
  docsUrl: "https://www.twilio.com/docs/sendgrid/api-reference/api-keys/create-api-keys",
  mode: "automatic",
  connectFields: [
    { key: "adminKey", label: "API key that can manage keys", type: "password", secret: true, required: true, placeholder: "SG.…" },
    { key: "region", label: "Region", type: "select", default: "global", options: [{ value: "global", label: "Global" }, { value: "eu", label: "EU" }] },
  ],
  secretFields: [{ key: "scopes", label: "Scopes (comma separated)", default: "mail.send", placeholder: "mail.send" }],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "SENDGRID_API_KEY" }],
  setup: ["Create a SendGrid API key with the “API Keys” permission for Keysquid.", "SendGrid allows 100 keys per account; Keysquid deletes old keys so you won't hit it."],
  async validate({ credential, config }) {
    await http(`${sgBase(config)}/v3/scopes`, { headers: bearer(requireField(credential, "adminKey")) });
    return {};
  },
  async create({ credential, config, secretConfig, newKeyName }) {
    const scopes = (secretConfig.scopes || "mail.send").split(",").map((s) => s.trim()).filter(Boolean);
    const { data } = await http<{ api_key: string; api_key_id: string }>(`${sgBase(config)}/v3/api_keys`, {
      method: "POST",
      headers: bearer(requireField(credential, "adminKey")),
      json: { name: newKeyName.slice(0, 100), scopes },
    });
    return { values: { apiKey: data.api_key }, externalId: data.api_key_id };
  },
  async revoke({ credential, config }, { externalId }) {
    await http(`${sgBase(config)}/v3/api_keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(requireField(credential, "adminKey")), okStatuses: [404] });
  },
  async verify({ config }, values) {
    await http(`${sgBase(config)}/v3/scopes`, { headers: bearer(values.apiKey!) });
  },
  async listKeys({ credential, config }) {
    const { data } = await http<{ result?: { api_key_id: string; name?: string }[] }>(`${sgBase(config)}/v3/api_keys?limit=500`, { headers: bearer(requireField(credential, "adminKey")) });
    return (data.result ?? []).map((k): ProviderKey => ({ externalId: k.api_key_id, name: k.name, meta: {} }));
  },
};

// ── Resend ───────────────────────────────────────────────────────────────────
export const resend: ProviderDefinition = {
  id: "resend",
  name: "Resend",
  category: "email",
  color: "#000000",
  description: "Sending-access (or full-access) API keys, optionally limited to one domain.",
  docsUrl: "https://resend.com/docs/api-reference/api-keys/create-api-key",
  mode: "automatic",
  connectFields: [{ key: "adminKey", label: "Full-access API key", type: "password", secret: true, required: true, placeholder: "re_…" }],
  secretFields: [
    { key: "permission", label: "Permission", type: "select", default: "sending_access", options: [{ value: "sending_access", label: "Sending access" }, { value: "full_access", label: "Full access" }] },
    { key: "domainId", label: "Limit to domain ID", placeholder: "Optional" },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "RESEND_API_KEY" }],
  setup: ["Create a full-access Resend key for Keysquid only. Your app gets sending-access keys."],
  async validate({ credential }) {
    await http("https://api.resend.com/api-keys", { headers: bearer(requireField(credential, "adminKey")) });
    return {};
  },
  async create({ credential, secretConfig, newKeyName }) {
    const { data } = await http<{ id: string; token: string }>("https://api.resend.com/api-keys", {
      method: "POST",
      headers: bearer(requireField(credential, "adminKey")),
      json: { name: newKeyName.slice(0, 50), permission: secretConfig.permission || "sending_access", ...(secretConfig.domainId ? { domain_id: secretConfig.domainId } : {}) },
    });
    return { values: { apiKey: data.token }, externalId: data.id };
  },
  async revoke({ credential }, { externalId }) {
    await http(`https://api.resend.com/api-keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(requireField(credential, "adminKey")), okStatuses: [404] });
  },
  async listKeys({ credential }) {
    const { data } = await http<{ data?: { id: string; name?: string; created_at?: string; last_used_at?: string | null }[] }>("https://api.resend.com/api-keys?limit=100", { headers: bearer(requireField(credential, "adminKey")) });
    return (data.data ?? []).map((k): ProviderKey => ({ externalId: k.id, name: k.name, createdAt: k.created_at, lastUsedAt: k.last_used_at ?? null, meta: {} }));
  },
};

// ── Mailgun (Keys API v1) ────────────────────────────────────────────────────
function mgBase(config: Record<string, string>) {
  return config.region === "eu" ? "https://api.eu.mailgun.net" : "https://api.mailgun.net";
}

export const mailgun: ProviderDefinition = {
  id: "mailgun",
  name: "Mailgun",
  category: "email",
  color: "#F06B66",
  description: "Account or domain-scoped sending keys through the Keys API.",
  docsUrl: "https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun/keys",
  mode: "automatic",
  connectFields: [
    { key: "adminKey", label: "Admin API key", type: "password", secret: true, required: true },
    { key: "region", label: "Region", type: "select", default: "us", options: [{ value: "us", label: "US" }, { value: "eu", label: "EU" }] },
  ],
  secretFields: [
    { key: "role", label: "Key role", type: "select", default: "sending", options: ["sending", "basic", "developer", "admin"].map((v) => ({ value: v, label: v })) },
    { key: "domain", label: "Domain (required for sending keys)", placeholder: "mg.example.com" },
  ],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "MAILGUN_API_KEY" }],
  setup: ["Create an Admin-role key in Mailgun → API Security for Keysquid."],
  async validate({ credential, config }) {
    await http(`${mgBase(config)}/v1/keys`, { headers: basic("api", requireField(credential, "adminKey")) });
    return {};
  },
  async create({ credential, config, secretConfig, newKeyName, limits = {} }) {
    const role = secretConfig.role || "sending";
    const form: Record<string, string> = { role, description: newKeyName };
    const expires = hoursToSeconds(limits.expireHours);
    if (expires) form.expiration = String(expires);
    if (role === "sending") {
      form.kind = "domain";
      form.domain_name = requireField(secretConfig, "domain", "Domain");
    } else {
      form.kind = "user";
    }
    const { data } = await http<{ key: { id: string; secret: string } }>(`${mgBase(config)}/v1/keys`, {
      method: "POST",
      headers: basic("api", requireField(credential, "adminKey")),
      multipart: form,
    });
    return { values: { apiKey: data.key.secret }, externalId: data.key.id };
  },
  async revoke({ credential, config }, { externalId }) {
    await http(`${mgBase(config)}/v1/keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: basic("api", requireField(credential, "adminKey")), okStatuses: [404] });
  },
  limits: {
    summary: "Mailgun can expire each key on its own.",
    fields: [{ ...EXPIRY_FIELD, createOnly: true }],
    async apply() {
      // Expiry is set when a key is created; nothing to change on an existing key.
    },
  },
  async listKeys({ credential, config }) {
    const { data } = await http<{ items?: MgKey[]; keys?: MgKey[] }>(`${mgBase(config)}/v1/keys`, { headers: basic("api", requireField(credential, "adminKey")) });
    return (data.items ?? data.keys ?? []).map((k): ProviderKey => ({
      externalId: k.id,
      name: k.description,
      hint: k.secret ? undefined : k.id.slice(-4),
      createdAt: k.created_at,
      status: k.is_disabled ? "disabled" : k.expires_at && new Date(k.expires_at).getTime() < Date.now() ? "expired" : "active",
      scope: [k.role, k.domain_name].filter(Boolean).join(" · ") || undefined,
      meta: {},
    }));
  },
};
type MgKey = { id: string; description?: string; role?: string; domain_name?: string; created_at?: string; expires_at?: string | null; is_disabled?: boolean; secret?: string };

// ── Datadog ──────────────────────────────────────────────────────────────────
const DD_SITES = ["datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com", "uk1.datadoghq.com", "ddog-gov.com"];
function ddBase(config: Record<string, string>) {
  const site = config.site || "datadoghq.com";
  if (!DD_SITES.includes(site)) throw new IntegrationError("Unknown Datadog site");
  return `https://api.${site}`;
}
function ddHeaders(c: Record<string, string>) {
  return { "DD-API-KEY": requireField(c, "apiKey"), "DD-APPLICATION-KEY": requireField(c, "appKey") };
}

export const datadog: ProviderDefinition = {
  id: "datadog",
  name: "Datadog",
  category: "observability",
  color: "#632CA6",
  description: "Organization API keys (the ones agents and SDKs send data with).",
  docsUrl: "https://docs.datadoghq.com/api/latest/key-management/",
  mode: "automatic",
  connectFields: [
    { key: "apiKey", label: "API key", type: "password", secret: true, required: true },
    { key: "appKey", label: "Application key with api_keys_write", type: "password", secret: true, required: true },
    { key: "site", label: "Site", type: "select", default: "datadoghq.com", options: DD_SITES.map((s) => ({ value: s, label: s })) },
  ],
  secretFields: [],
  outputs: [{ key: "apiKey", label: "API key", defaultEnv: "DD_API_KEY" }],
  setup: ["Create an application key scoped to api_keys_read and api_keys_write for Keysquid.", "Pick the Datadog site your org lives on."],
  async validate({ credential, config }) {
    await http(`${ddBase(config)}/api/v2/validate_keys`, { headers: ddHeaders(credential) });
    return {};
  },
  async create({ credential, config, newKeyName }) {
    const { data } = await http<{ data: { id: string; attributes: { key: string } } }>(`${ddBase(config)}/api/v2/api_keys`, {
      method: "POST",
      headers: ddHeaders(credential),
      json: { data: { type: "api_keys", attributes: { name: newKeyName } } },
    });
    return { values: { apiKey: data.data.attributes.key }, externalId: data.data.id };
  },
  async revoke({ credential, config }, { externalId }) {
    await http(`${ddBase(config)}/api/v2/api_keys/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: ddHeaders(credential), okStatuses: [404] });
  },
  async verify({ config }, values) {
    await http(`${ddBase(config)}/api/v1/validate`, { headers: { "DD-API-KEY": values.apiKey! } });
  },
  async listKeys({ credential, config }) {
    const out: ProviderKey[] = [];
    for (let page = 0; page < 10; page++) {
      const { data } = await http<{ data?: { id: string; attributes?: { name?: string; last4?: string; created_at?: string; date_last_used?: string | null } }[] }>(
        `${ddBase(config)}/api/v2/api_keys?page[size]=100&page[number]=${page}`,
        { headers: ddHeaders(credential) },
      );
      for (const k of data.data ?? []) out.push({ externalId: k.id, name: k.attributes?.name, hint: k.attributes?.last4 ? `…${k.attributes.last4}` : undefined, createdAt: k.attributes?.created_at, lastUsedAt: k.attributes?.date_last_used ?? null, meta: {} });
      if ((data.data ?? []).length < 100) break;
    }
    return out;
  },
};
