import { http, bearer, need, requireField } from "../../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { EXPIRY_FIELD, hoursToSeconds, isoIn } from "../../limits-util";
import { idSeg, vendorOrigin } from "./util";

// ── Auth0 (application client secret) ────────────────────────────────────────
// Auth0's Management API can only replace a client secret in place
// (rotate-secret), so the old secret stops working the moment a new one exists.

function auth0Origin(config: Record<string, string>) {
  return vendorOrigin(config.domain, "Auth0 tenant domain", ["auth0.com"]);
}

async function auth0Token(credential: Record<string, string>, config: Record<string, string>): Promise<string> {
  const origin = auth0Origin(config);
  const clientSecret = requireField(credential, "clientSecret", "Management client secret");
  const { data } = await http<{ access_token: string }>(`${origin}/oauth/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: requireField(config, "clientId", "Management client ID"), client_secret: clientSecret, audience: `${origin}/api/v2/` },
    retry: true,
    untrustedHost: true,
    redact: [clientSecret],
  });
  if (!data?.access_token) throw new IntegrationError("Auth0 didn't return a Management API token.");
  return data.access_token;
}

export const auth0ClientSecret: ProviderDefinition = {
  id: "auth0-client-secret",
  name: "Auth0 client secret",
  category: "cloud",
  color: "#EB5424",
  description: "The client secret of an Auth0 application, replaced through the Management API.",
  docsUrl: "https://auth0.com/docs/api/management/v2/clients/post-rotate-secret",
  mode: "automatic",
  connectFields: [
    { key: "domain", label: "Tenant domain", required: true, placeholder: "your-tenant.us.auth0.com", help: "The canonical *.auth0.com domain, not a custom domain (the Management API only answers there)." },
    { key: "clientId", label: "Management client ID", required: true, help: "A Machine-to-Machine application used only by Keysquid." },
    { key: "clientSecret", label: "Management client secret", type: "password", secret: true, required: true },
  ],
  secretFields: [{ key: "targetClientId", label: "Client ID of the application to rotate", required: true }],
  outputs: [
    { key: "clientId", label: "Client ID", defaultEnv: "AUTH0_CLIENT_ID" },
    { key: "clientSecret", label: "Client secret", defaultEnv: "AUTH0_CLIENT_SECRET" },
  ],
  setup: [
    "In Auth0 → Applications create a Machine to Machine application named “Keysquid rotator”.",
    "Authorize it for the Auth0 Management API with only the update:client_keys scope.",
    "Paste its domain, client ID and secret. Your app's own client ID goes on each key.",
  ],
  caution: "Auth0 has no overlap for client secrets: the old secret stops working as soon as Keysquid rotates it, so anything still using it fails until the new value is deployed. Prefer destinations that redeploy quickly, or move the app to Private Key JWT.",
  async validate({ credential, config }) {
    await auth0Token(credential, config);
    return { account: new URL(auth0Origin(config)).hostname };
  },
  async create({ credential, config, secretConfig }) {
    const target = requireField(secretConfig, "targetClientId", "Client ID of the application to rotate");
    if (target === config.clientId) throw new IntegrationError("That's Keysquid's own management client. Rotating it would lock Keysquid out.");
    const token = await auth0Token(credential, config);
    const { data } = await http<{ client_id: string; client_secret: string }>(`${auth0Origin(config)}/api/v2/clients/${idSeg(target, "Client ID")}/rotate-secret`, {
      method: "POST",
      headers: bearer(token),
      untrustedHost: true,
    });
    if (!data?.client_secret) throw new IntegrationError("Auth0 didn't return the new client secret.");
    return { values: { clientId: data.client_id || target, clientSecret: data.client_secret }, externalId: `${target}@${Date.now()}`, meta: { clientId: target } };
  },
  async revoke({ log }) {
    // rotate-secret already invalidated the previous secret; there's nothing left to delete.
    log("revoke", "Auth0 invalidated the previous secret when the new one was issued.");
  },
};

// ── Microsoft Entra ID (Azure) app registration client secret ────────────────
const GRAPH = "https://graph.microsoft.com/v1.0";
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function guid(v: string | undefined, label: string) {
  const s = (v ?? "").trim();
  if (!GUID.test(s)) throw new IntegrationError(`${label} must be a GUID like 00000000-0000-0000-0000-000000000000.`);
  return s.toLowerCase();
}

async function graphToken(credential: Record<string, string>, config: Record<string, string>) {
  const tenant = guid(config.tenantId, "Tenant ID");
  const secret = requireField(credential, "clientSecret", "Rotator client secret");
  const { data } = await http<{ access_token: string }>(`https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: guid(config.clientId, "Rotator client ID"), client_secret: secret, scope: "https://graph.microsoft.com/.default" },
    retry: true,
    redact: [secret],
  });
  return data.access_token;
}

const appPath = (appId: string) => `${GRAPH}/applications(appId='${guid(appId, "Application (client) ID")}')`;

export const azureClientSecret: ProviderDefinition = {
  id: "azure-client-secret",
  name: "Microsoft Entra ID client secret",
  category: "cloud",
  color: "#0078D4",
  description: "Client secrets on an Entra ID (Azure AD) app registration — added and removed through Microsoft Graph, so old and new overlap.",
  docsUrl: "https://learn.microsoft.com/en-us/graph/api/application-addpassword",
  mode: "automatic",
  connectFields: [
    { key: "tenantId", label: "Directory (tenant) ID", required: true, placeholder: "00000000-0000-0000-0000-000000000000" },
    { key: "clientId", label: "Rotator application (client) ID", required: true },
    { key: "clientSecret", label: "Rotator client secret", type: "password", secret: true, required: true },
  ],
  secretFields: [{ key: "appId", label: "Application (client) ID of the app to rotate", required: true, help: "From the app registration's Overview page." }],
  outputs: [
    { key: "clientId", label: "Client ID", defaultEnv: "AZURE_CLIENT_ID" },
    { key: "clientSecret", label: "Client secret", defaultEnv: "AZURE_CLIENT_SECRET" },
    { key: "tenantId", label: "Tenant ID", defaultEnv: "AZURE_TENANT_ID" },
  ],
  setup: [
    "Register an app named “Keysquid rotator” and give it the Microsoft Graph application permission Application.ReadWrite.OwnedBy (admin consent required).",
    "On each app registration Keysquid should rotate, add the rotator's service principal under Owners. OwnedBy limits Keysquid to exactly those apps.",
    "Create a client secret for the rotator and paste it here. Rotate it yourself, or add the rotator app as its own key in Keysquid.",
  ],
  async validate({ credential, config }) {
    await graphToken(credential, config);
    return { account: guid(config.tenantId, "Tenant ID") };
  },
  async create({ credential, config, secretConfig, newKeyName, limits = {} }) {
    const appId = guid(secretConfig.appId, "Application (client) ID");
    const token = await graphToken(credential, config);
    const ttl = hoursToSeconds(limits.expireHours) ?? 180 * 24 * 3600;
    const { data } = await http<{ keyId: string; secretText: string }>(`${appPath(appId)}/addPassword`, {
      method: "POST",
      headers: bearer(token),
      json: { passwordCredential: { displayName: newKeyName.slice(0, 120), endDateTime: isoIn(ttl) } },
    });
    if (!data?.secretText || !data.keyId) throw new IntegrationError("Microsoft Graph didn't return the new secret.");
    return { values: { clientId: appId, clientSecret: data.secretText, tenantId: guid(config.tenantId, "Tenant ID") }, externalId: data.keyId, meta: { appId } };
  },
  async revoke({ credential, config }, { externalId, meta }) {
    const token = await graphToken(credential, config);
    await http(`${appPath(need(meta, "appId"))}/removePassword`, { method: "POST", headers: bearer(token), json: { keyId: guid(externalId, "Secret key ID") }, retry: true, okStatuses: [404] });
  },
  limits: {
    summary: "Entra ID expires every client secret on its own (default 180 days here).",
    fields: [{ ...EXPIRY_FIELD, createOnly: true }],
    async apply() {
      // Graph can't change a password credential's end date after creation.
    },
  },
  async listKeys({ credential, config, secretConfig }) {
    const appId = guid(secretConfig.appId, "Application (client) ID");
    const token = await graphToken(credential, config);
    const { data } = await http<{ passwordCredentials?: { keyId: string; displayName?: string | null; hint?: string | null; startDateTime?: string; endDateTime?: string }[] }>(
      `${appPath(appId)}?$select=passwordCredentials`,
      { headers: bearer(token) },
    );
    return (data.passwordCredentials ?? []).map((p): ProviderKey => ({
      externalId: p.keyId,
      name: p.displayName ?? undefined,
      hint: p.hint ? `${p.hint}…` : undefined,
      createdAt: p.startDateTime,
      status: p.endDateTime && new Date(p.endDateTime).getTime() < Date.now() ? "expired" : "active",
      scope: p.endDateTime ? `expires ${p.endDateTime.slice(0, 10)}` : undefined,
      meta: { appId },
    }));
  },
};

// ── Okta (OIDC app client secrets) ───────────────────────────────────────────
const OKTA_DOMAINS = ["okta.com", "oktapreview.com", "okta-emea.com", "okta-gov.com", "okta.mil", "trexcloud.com"];
const oktaOrigin = (config: Record<string, string>) => vendorOrigin(config.domain, "Okta domain", OKTA_DOMAINS);
const oktaAuth = (credential: Record<string, string>) => ({ authorization: `SSWS ${requireField(credential, "apiToken", "API token")}` });

export const oktaClientSecret: ProviderDefinition = {
  id: "okta-client-secret",
  name: "Okta client secret",
  category: "cloud",
  color: "#007DC1",
  description: "Client secrets for an Okta OIDC app. Okta allows two at once, so old and new overlap.",
  docsUrl: "https://developer.okta.com/docs/api/openapi/okta-management/management/tag/ApplicationSSOCredentialOAuth2ClientAuth/",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "domain", label: "Okta org domain", required: true, placeholder: "acme.okta.com", help: "Your *.okta.com (or oktapreview.com) org URL, not a custom domain." },
    { key: "apiToken", label: "API token", type: "password", secret: true, required: true },
  ],
  secretFields: [{ key: "appId", label: "App ID to rotate", required: true, placeholder: "0oa…", help: "The app's ID (also its client ID for OIDC apps)." }],
  outputs: [
    { key: "clientId", label: "Client ID", defaultEnv: "OKTA_CLIENT_ID" },
    { key: "clientSecret", label: "Client secret", defaultEnv: "OKTA_CLIENT_SECRET" },
  ],
  setup: [
    "Create a dedicated Okta admin user for Keysquid with a custom admin role that has only “Edit application's authentication credentials”, scoped to the apps Keysquid should rotate.",
    "Sign in as that user and create an API token (Security → API → Tokens). Paste it here.",
    "Each app keeps at most two secrets; Keysquid removes the old one after the grace period so a slot is always free.",
  ],
  async validate({ credential, config }) {
    const { data } = await http<{ profile?: { login?: string } }>(`${oktaOrigin(config)}/api/v1/users/me`, { headers: oktaAuth(credential), untrustedHost: true });
    return { account: data?.profile?.login };
  },
  async create({ credential, config, secretConfig }) {
    const origin = oktaOrigin(config);
    const app = idSeg(secretConfig.appId, "App ID");
    const auth = oktaAuth(credential);
    const { data: appInfo } = await http<{ credentials?: { oauthClient?: { client_id?: string } } }>(`${origin}/api/v1/apps/${app}`, { headers: auth, untrustedHost: true });
    const { data } = await http<{ id: string; client_secret: string; status?: string }>(`${origin}/api/v1/apps/${app}/credentials/secrets`, {
      method: "POST",
      headers: auth,
      json: {},
      untrustedHost: true,
    });
    if (!data?.client_secret || !data.id) throw new IntegrationError("Okta didn't return the new client secret.");
    return { values: { clientId: appInfo?.credentials?.oauthClient?.client_id ?? decodeURIComponent(app), clientSecret: data.client_secret }, externalId: data.id, meta: { appId: decodeURIComponent(app) } };
  },
  async revoke({ credential, config }, { externalId, meta }) {
    const base = `${oktaOrigin(config)}/api/v1/apps/${idSeg(need(meta, "appId"), "App ID")}/credentials/secrets/${idSeg(externalId, "Secret ID")}`;
    const auth = oktaAuth(credential);
    // A secret must be inactive before Okta lets it be deleted.
    await http(`${base}/lifecycle/deactivate`, { method: "POST", headers: auth, retry: true, okStatuses: [404], untrustedHost: true });
    await http(base, { method: "DELETE", headers: auth, okStatuses: [404], untrustedHost: true });
  },
  async listKeys({ credential, config, secretConfig }) {
    const appId = (secretConfig.appId ?? "").trim();
    const { data } = await http<{ id: string; status?: string; created?: string; secret_hash?: string }[]>(
      `${oktaOrigin(config)}/api/v1/apps/${idSeg(appId, "App ID")}/credentials/secrets`,
      { headers: oktaAuth(credential), untrustedHost: true },
    );
    return (Array.isArray(data) ? data : []).map((s): ProviderKey => ({ externalId: s.id, createdAt: s.created, status: s.status === "ACTIVE" ? "active" : "disabled", meta: { appId } }));
  },
};

// ── Salesforce External Client App OAuth credentials ─────────────────────────
// Salesforce lets an ECA hold a "staged" consumer key+secret next to its main
// one. Keysquid stages a new pair (both work), distributes it, and on revoke
// promotes the staged pair to main, which retires the old main pair.

const SF_DOMAINS = ["salesforce.com", "salesforce.mil"];
const sfOrigin = (config: Record<string, string>) => vendorOrigin(config.instanceUrl, "My Domain URL", SF_DOMAINS);
const sfApi = (config: Record<string, string>) => {
  const v = (config.apiVersion || "v65.0").trim();
  if (!/^v\d{2,3}\.0$/.test(v) || Number(v.slice(1)) < 65) throw new IntegrationError("API version must be v65.0 or later.");
  return `${sfOrigin(config)}/services/data/${v}/apps/oauth`;
};

async function sfToken(credential: Record<string, string>, config: Record<string, string>) {
  const secret = requireField(credential, "consumerSecret", "Rotator consumer secret");
  const { data } = await http<{ access_token: string }>(`${sfOrigin(config)}/services/oauth2/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: requireField(credential, "consumerKey", "Rotator consumer key"), client_secret: secret },
    retry: true,
    untrustedHost: true,
    redact: [secret],
  });
  return data.access_token;
}

type SfStaged = { id: string; key?: string; secret?: string; state?: string; createdDate?: string; expirationDate?: string };

async function sfConsumer(config: Record<string, string>, token: string, appId: string) {
  const { data } = await http<{ consumers?: { id: string; key?: string }[] }>(`${sfApi(config)}/credentials/${idSeg(appId, "App identifier")}`, { headers: bearer(token), untrustedHost: true });
  const c = data?.consumers?.[0];
  if (!c?.id) throw new IntegrationError("That external client app has no OAuth consumer.");
  return c;
}

async function sfStagedList(config: Record<string, string>, token: string, appId: string, consumerId: string) {
  const { data } = await http<{ stagedCredentials?: SfStaged[] }>(`${sfApi(config)}/credentials/${idSeg(appId, "App identifier")}/${idSeg(consumerId, "Consumer ID")}/staged`, { headers: bearer(token), untrustedHost: true });
  return data?.stagedCredentials ?? [];
}

export const salesforceOauth: ProviderDefinition = {
  id: "salesforce",
  name: "Salesforce OAuth credentials",
  category: "cloud",
  color: "#00A1E0",
  description: "Consumer key and secret of a local External Client App, staged and promoted so old and new overlap.",
  docsUrl: "https://help.salesforce.com/s/articleView?id=xcloud.eca_stage_oauth_credentials.htm&type=5",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "instanceUrl", label: "My Domain URL", required: true, placeholder: "https://acme.my.salesforce.com" },
    { key: "consumerKey", label: "Rotator consumer key", secret: true, required: true, help: "From a separate External Client App used only by Keysquid (client credentials flow)." },
    { key: "consumerSecret", label: "Rotator consumer secret", type: "password", secret: true, required: true },
    { key: "apiVersion", label: "API version", default: "v65.0", placeholder: "v65.0" },
  ],
  secretFields: [{ key: "appId", label: "External client app identifier", required: true, help: "The “identifier” value from /services/data/v65.0/apps/oauth/usage for the app to rotate." }],
  outputs: [
    { key: "consumerKey", label: "Consumer key", defaultEnv: "SALESFORCE_CLIENT_ID" },
    { key: "consumerSecret", label: "Consumer secret", defaultEnv: "SALESFORCE_CLIENT_SECRET" },
  ],
  setup: [
    "In Setup → External Client App Settings, turn on “Allow access to External Client App consumer secrets via REST API”.",
    "Create an integration user for Keysquid with a permission set granting only “External Client App Developer” and “View Consumer Secret”.",
    "Create a separate local External Client App for Keysquid with the Client Credentials flow, Run As that user. Paste its consumer key and secret here.",
    "The app being rotated must be a local (not packaged) External Client App, and different from Keysquid's own.",
  ],
  caution: "Salesforce changes both the consumer key and the secret. When the old pair is retired, Keysquid promotes the new pair to main; anything still using the old pair stops working then.",
  async validate({ credential, config }) {
    const token = await sfToken(credential, config);
    await http(`${sfApi(config)}/usage`, { headers: bearer(token), untrustedHost: true });
    return { account: new URL(sfOrigin(config)).hostname };
  },
  async create({ credential, config, secretConfig }) {
    const appId = requireField(secretConfig, "appId", "External client app identifier");
    const token = await sfToken(credential, config);
    const consumer = await sfConsumer(config, token, appId);
    if (consumer.key && consumer.key === credential.consumerKey) throw new IntegrationError("That's Keysquid's own app. Use a different External Client App for Keysquid.");
    const { data } = await http<{ stagedCredentials?: SfStaged[] }>(`${sfApi(config)}/credentials/${idSeg(appId, "App identifier")}/${idSeg(consumer.id, "Consumer ID")}/staged`, {
      method: "POST",
      headers: bearer(token),
      json: {},
      untrustedHost: true,
    });
    const staged = (data?.stagedCredentials ?? []).find((s) => (s.state ?? "").toLowerCase() === "active" && s.secret) ?? data?.stagedCredentials?.[0];
    if (!staged?.id || !staged.key || !staged.secret) throw new IntegrationError("Salesforce didn't return the staged consumer key and secret.");
    return { values: { consumerKey: staged.key, consumerSecret: staged.secret }, externalId: staged.id, meta: { appId, consumerId: consumer.id } };
  },
  async revoke({ credential, config, log }, { externalId, meta }) {
    const appId = need(meta, "appId");
    const token = await sfToken(credential, config);
    const consumerId = meta.consumerId || (await sfConsumer(config, token, appId)).id;
    const base = `${sfApi(config)}/credentials/${idSeg(appId, "App identifier")}/${idSeg(consumerId, "Consumer ID")}/staged`;
    const active = (await sfStagedList(config, token, appId, consumerId)).filter((s) => (s.state ?? "").toLowerCase() === "active");
    const self = active.find((s) => s.id === externalId);
    if (self) {
      // Revoking a pair that is still only staged (e.g. a failed rotation): just delete it.
      await http(`${base}/${idSeg(self.id, "Staged credential ID")}`, { method: "DELETE", headers: bearer(token), okStatuses: [404], untrustedHost: true });
      return;
    }
    if (active.length === 0) {
      log("revoke", "No staged credentials to promote; the old pair was already retired.");
      return;
    }
    if (active.length > 1) throw new IntegrationError("More than one staged credential is active; promote the right one in Salesforce by hand.");
    // Promote the staged pair (the current key) to main. This retires the old main pair.
    await http(`${base}/${idSeg(active[0]!.id, "Staged credential ID")}`, { method: "PATCH", headers: bearer(token), json: { command: "rotate" }, untrustedHost: true });
  },
  async listKeys({ credential, config, secretConfig }) {
    const appId = requireField(secretConfig, "appId", "External client app identifier");
    const token = await sfToken(credential, config);
    const consumer = await sfConsumer(config, token, appId);
    const out: ProviderKey[] = [{ externalId: `main:${consumer.id}`, name: "Main consumer key", hint: consumer.key ? `${consumer.key.slice(0, 6)}…${consumer.key.slice(-4)}` : undefined, status: "active", meta: { appId, consumerId: consumer.id } }];
    for (const s of await sfStagedList(config, token, appId, consumer.id)) {
      out.push({
        externalId: s.id,
        name: "Staged consumer key",
        hint: s.key ? `${s.key.slice(0, 6)}…${s.key.slice(-4)}` : undefined,
        createdAt: s.createdDate,
        status: (s.state ?? "").toLowerCase() === "active" ? "active" : (s.state ?? "").toLowerCase() === "expired" ? "expired" : "disabled",
        scope: s.expirationDate ? `expires ${s.expirationDate.slice(0, 10)}` : undefined,
        meta: { appId, consumerId: consumer.id },
      });
    }
    return out;
  },
};
