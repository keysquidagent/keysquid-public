/**
 * Wave 2 rotation providers, run against fakes of each vendor's HTTP API
 * (built from the public docs): exact method, path and auth on create and
 * revoke, and that revoke uses the externalId/meta that create returned.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createHash, generateKeyPairSync } from "node:crypto";
import net from "node:net";
import type { ProviderContext, ProviderDefinition } from "@/integrations/types";

type Call = { method: string; url: URL; headers: Record<string, string>; body: string };
type Route = (c: Call) => { status?: number; json?: unknown } | undefined;
let calls: Call[] = [];
let routes: Route[] = [];

const fake = async (input: URL | string, init: RequestInit = {}) => {
  const url = new URL(String(input));
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries((init.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
  const call: Call = { method: init.method ?? "GET", url, headers, body: typeof init.body === "string" ? init.body : "" };
  calls.push(call);
  for (const r of routes) {
    const out = r(call);
    if (out) return new Response(out.json === undefined ? null : JSON.stringify(out.json), { status: out.status ?? 200, headers: { "content-type": "application/json" } });
  }
  return new Response(JSON.stringify({ error: "no fake route", path: url.pathname }), { status: 599 });
};
// User-supplied hosts go through undici with the SSRF-safe agent; route both to the same fake.
vi.mock("undici", async (orig) => ({ ...(await orig<typeof import("undici")>()), fetch: (...a: Parameters<typeof fake>) => fake(...a) }));
// Let the Redis tests reach a local fake server (the real guard blocks loopback).
vi.mock("@/integrations/ssrf", async (orig) => {
  const real = await orig<typeof import("@/integrations/ssrf")>();
  return { ...real, resolvePublic: async (h: string) => (h === "redis.test" ? "127.0.0.1" : real.resolvePublic(h)) };
});

const { wave2Providers } = await import("@/integrations/providers/wave2");
const P = (id: string): ProviderDefinition => {
  const p = wave2Providers.find((x) => x.id === id);
  if (!p) throw new Error(`no provider ${id}`);
  return p;
};

beforeEach(() => {
  calls = [];
  routes = [];
  vi.stubGlobal("fetch", fake);
});
afterEach(() => vi.unstubAllGlobals());

const on = (method: string, match: string | RegExp, reply: (c: Call) => { status?: number; json?: unknown } | undefined): void => {
  routes.push((c) => (c.method === method && (typeof match === "string" ? c.url.href.startsWith(match) : match.test(c.url.href)) ? reply(c) : undefined));
};
const body = (c: Call) => JSON.parse(c.body || "null");
const form = (c: Call) => Object.fromEntries(new URLSearchParams(c.body));
const pctx = (credential: Record<string, string>, secretConfig: Record<string, string> = {}, config: Record<string, string> = {}, extra: Partial<ProviderContext> = {}): ProviderContext => ({
  credential,
  config,
  secretConfig,
  log: () => {},
  newKeyName: "keysquid-prod-20261030T100000",
  ...extra,
});
const last = (method: string, path: string | RegExp) => calls.filter((c) => c.method === method && (typeof path === "string" ? c.url.pathname === path : path.test(c.url.pathname))).at(-1);

describe("registry", () => {
  it("has unique ids, sane outputs and setup for every wave 2 provider", () => {
    const ids = wave2Providers.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of wave2Providers) {
      expect(p.outputs.length).toBeGreaterThan(0);
      for (const o of p.outputs) expect(o.defaultEnv).toMatch(/^[A-Z_][A-Z0-9_]*$/);
      expect(p.setup.length).toBeGreaterThan(0);
      expect(p.color).toMatch(/^#[0-9A-F]{6}$/i);
      expect(p.docsUrl).toMatch(/^https:\/\//);
      for (const f of p.connectFields) if (f.type === "password") expect(f.secret).toBe(true);
    }
  });
});

describe("Auth0 client secret", () => {
  const p = P("auth0-client-secret");
  const cred = { clientSecret: "m2m-secret" };
  const cfg = { domain: "acme.us.auth0.com", clientId: "keysquidclient" };
  it("gets a management token and rotates the target client's secret", async () => {
    on("POST", "https://acme.us.auth0.com/oauth/token", () => ({ json: { access_token: "mgmt-tok", token_type: "Bearer" } }));
    on("POST", "https://acme.us.auth0.com/api/v2/clients/appclient/rotate-secret", () => ({ json: { client_id: "appclient", client_secret: "new-secret" } }));
    const c = await p.create(pctx(cred, { targetClientId: "appclient" }, cfg));
    expect(c.values).toEqual({ clientId: "appclient", clientSecret: "new-secret" });
    expect(form(calls[0]!)).toMatchObject({ grant_type: "client_credentials", client_id: "keysquidclient", client_secret: "m2m-secret", audience: "https://acme.us.auth0.com/api/v2/" });
    expect(calls[1]!.headers.authorization).toBe("Bearer mgmt-tok");
    calls = [];
    await p.revoke(pctx(cred, {}, cfg), { externalId: c.externalId, meta: c.meta! });
    expect(calls).toHaveLength(0); // old secret already invalid
  });
  it("refuses non-Auth0 domains and rotating its own client", async () => {
    await expect(p.create(pctx(cred, { targetClientId: "x" }, { ...cfg, domain: "evil.example.com" }))).rejects.toThrow(/auth0\.com/);
    await expect(p.create(pctx(cred, { targetClientId: "keysquidclient" }, cfg))).rejects.toThrow(/own management client/);
    expect(calls).toHaveLength(0);
  });
});

describe("Microsoft Entra ID client secret", () => {
  const p = P("azure-client-secret");
  const tenant = "11111111-2222-3333-4444-555555555555";
  const app = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
  const cfg = { tenantId: tenant, clientId: "99999999-8888-7777-6666-555555555555" };
  const cred = { clientSecret: "rotator~secret" };
  beforeEach(() => on("POST", `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`, () => ({ json: { access_token: "graph-tok" } })));

  it("adds a password and removes the old one by keyId", async () => {
    on("POST", `https://graph.microsoft.com/v1.0/applications(appId='${app}')/addPassword`, () => ({ json: { keyId: "f0f0f0f0-1111-2222-3333-444444444444", secretText: "Abc~new", hint: "Abc" } }));
    on("POST", `https://graph.microsoft.com/v1.0/applications(appId='${app}')/removePassword`, () => ({ status: 204 }));
    const c = await p.create(pctx(cred, { appId: app }, cfg));
    expect(c).toMatchObject({ values: { clientId: app, clientSecret: "Abc~new", tenantId: tenant }, externalId: "f0f0f0f0-1111-2222-3333-444444444444", meta: { appId: app } });
    expect(form(calls[0]!)).toMatchObject({ scope: "https://graph.microsoft.com/.default", client_secret: "rotator~secret" });
    const add = last("POST", /addPassword$/)!;
    expect(add.headers.authorization).toBe("Bearer graph-tok");
    expect(body(add).passwordCredential.displayName).toBe("keysquid-prod-20261030T100000");
    expect(new Date(body(add).passwordCredential.endDateTime).getTime()).toBeGreaterThan(Date.now() + 170 * 86400_000);
    await p.revoke(pctx(cred, {}, cfg), { externalId: c.externalId, meta: c.meta! });
    const rm = last("POST", /removePassword$/)!;
    expect(rm.url.pathname).toContain(app);
    expect(body(rm)).toEqual({ keyId: c.externalId });
  });
  it("lists secrets without values", async () => {
    on("GET", `https://graph.microsoft.com/v1.0/applications(appId='${app}')`, () => ({ json: { passwordCredentials: [{ keyId: "k1", displayName: "keysquid-x", hint: "Abc", startDateTime: "2026-01-01T00:00:00Z", endDateTime: "2099-01-01T00:00:00Z", secretText: null }] } }));
    const keys = await p.listKeys!(pctx(cred, { appId: app }, cfg));
    expect(keys).toEqual([expect.objectContaining({ externalId: "k1", name: "keysquid-x", hint: "Abc…", status: "active", meta: { appId: app } })]);
    expect(JSON.stringify(keys)).not.toContain("secretText");
  });
  it("rejects non-GUID app IDs before calling Graph", async () => {
    await expect(p.create(pctx(cred, { appId: "x') or 1" }, cfg))).rejects.toThrow(/GUID/);
  });
});

describe("Okta client secret", () => {
  const p = P("okta-client-secret");
  const cfg = { domain: "acme.okta.com" };
  const cred = { apiToken: "00okta" };
  it("creates a secret and deactivates + deletes the old one", async () => {
    on("GET", "https://acme.okta.com/api/v1/apps/0oaAPP", () => ({ json: { id: "0oaAPP", credentials: { oauthClient: { client_id: "0oaAPP" } } } }));
    on("POST", "https://acme.okta.com/api/v1/apps/0oaAPP/credentials/secrets", (c) => (c.url.pathname.endsWith("/secrets") ? { json: { id: "ocs_new", client_secret: "okta-new", status: "ACTIVE" } } : { json: {} }));
    on("DELETE", "https://acme.okta.com/api/v1/apps/0oaAPP/credentials/secrets/ocs_new", () => ({ status: 204 }));
    const c = await p.create(pctx(cred, { appId: "0oaAPP" }, cfg));
    expect(c).toMatchObject({ values: { clientId: "0oaAPP", clientSecret: "okta-new" }, externalId: "ocs_new", meta: { appId: "0oaAPP" } });
    expect(calls.every((x) => x.headers.authorization === "SSWS 00okta")).toBe(true);
    calls = [];
    await p.revoke(pctx(cred, {}, cfg), { externalId: c.externalId, meta: c.meta! });
    expect(calls.map((x) => `${x.method} ${x.url.pathname}`)).toEqual([
      "POST /api/v1/apps/0oaAPP/credentials/secrets/ocs_new/lifecycle/deactivate",
      "DELETE /api/v1/apps/0oaAPP/credentials/secrets/ocs_new",
    ]);
  });
});

describe("Salesforce OAuth credentials", () => {
  const p = P("salesforce");
  const cfg = { instanceUrl: "https://acme.my.salesforce.com" };
  const cred = { consumerKey: "keysquidkey", consumerSecret: "keysquidsecret" };
  const API = "https://acme.my.salesforce.com/services/data/v65.0/apps/oauth";
  beforeEach(() => {
    on("POST", "https://acme.my.salesforce.com/services/oauth2/token", () => ({ json: { access_token: "sf-tok", token_type: "Bearer" } }));
    on("GET", `${API}/credentials/ECA1`, (c) => (c.url.pathname.endsWith("/ECA1") ? { json: { consumers: [{ id: "C1", key: "mainkey" }] } } : undefined));
  });
  it("stages a new pair on create, then promotes it when the old pair is revoked", async () => {
    on("POST", `${API}/credentials/ECA1/C1/staged`, () => ({ json: { stagedCredentials: [{ id: "S1", key: "newkey", secret: "newsecret", state: "active" }] } }));
    const c = await p.create(pctx(cred, { appId: "ECA1" }, cfg));
    expect(c).toMatchObject({ values: { consumerKey: "newkey", consumerSecret: "newsecret" }, externalId: "S1", meta: { appId: "ECA1", consumerId: "C1" } });
    expect(form(calls[0]!)).toMatchObject({ grant_type: "client_credentials", client_id: "keysquidkey", client_secret: "keysquidsecret" });
    expect(last("POST", /staged$/)!.headers.authorization).toBe("Bearer sf-tok");

    on("GET", `${API}/credentials/ECA1/C1/staged`, () => ({ json: { stagedCredentials: [{ id: "S1", key: "newkey", state: "active" }] } }));
    on("PATCH", `${API}/credentials/ECA1/C1/staged/S1`, () => ({ json: {} }));
    // Revoking the OLD (main) pair promotes the staged one.
    await p.revoke(pctx(cred, {}, cfg), { externalId: "S0", meta: c.meta! });
    const patch = last("PATCH", /staged\/S1$/)!;
    expect(body(patch)).toEqual({ command: "rotate" });
  });
  it("revoking the still-staged new pair (failed rotation) deletes it instead", async () => {
    on("GET", `${API}/credentials/ECA1/C1/staged`, () => ({ json: { stagedCredentials: [{ id: "S1", state: "active" }] } }));
    on("DELETE", `${API}/credentials/ECA1/C1/staged/S1`, () => ({ status: 204 }));
    await p.revoke(pctx(cred, {}, cfg), { externalId: "S1", meta: { appId: "ECA1", consumerId: "C1" } });
    expect(last("DELETE", /staged\/S1$/)).toBeTruthy();
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
  });
});

describe("GCP service account key", () => {
  const p = P("gcp-service-account-key");
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
  const cred = { serviceAccountJson: JSON.stringify({ client_email: "keysquid@ops.iam.gserviceaccount.com", private_key: privateKey }) };
  const email = "app@prod-1.iam.gserviceaccount.com";
  it("creates a JSON key and deletes it by resource name", async () => {
    on("POST", "https://oauth2.googleapis.com/token", () => ({ json: { access_token: "ya29.x" } }));
    const keyName = `projects/prod-1/serviceAccounts/${email}/keys/abc123`;
    const keyFile = JSON.stringify({ type: "service_account", client_email: email, private_key_id: "abc123" });
    on("POST", `https://iam.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(email)}/keys`, () => ({ json: { name: keyName, privateKeyData: Buffer.from(keyFile).toString("base64") } }));
    on("DELETE", "https://iam.googleapis.com/v1/projects/prod-1/", () => ({ json: {} }));
    const c = await p.create(pctx(cred, { serviceAccountEmail: email }));
    expect(c.values.credentialsJson).toBe(keyFile);
    expect(c.externalId).toBe(keyName);
    const post = last("POST", /\/keys$/)!;
    expect(post.headers.authorization).toBe("Bearer ya29.x");
    expect(body(post)).toEqual({ privateKeyType: "TYPE_GOOGLE_CREDENTIALS_FILE", keyAlgorithm: "KEY_ALG_RSA_2048" });
    await p.revoke(pctx(cred), { externalId: c.externalId, meta: c.meta! });
    expect(decodeURIComponent(last("DELETE", /keys\/abc123$/)!.url.pathname)).toBe(`/v1/${keyName}`);
  });
  it("refuses to delete anything that isn't a key name", async () => {
    await expect(p.revoke(pctx(cred), { externalId: "projects/x/serviceAccounts/y", meta: {} })).rejects.toThrow(/key name/);
  });
});

describe("Cloudflare R2 access key", () => {
  const p = P("cloudflare-r2-access-key");
  const acct = "0123456789abcdef0123456789abcdef";
  const cfg = { accountId: acct };
  it("creates a bucket-scoped account token and derives S3 credentials", async () => {
    on("GET", `https://api.cloudflare.com/client/v4/accounts/${acct}/tokens/permission_groups`, () => ({ json: { result: [{ id: "pg-read", name: "Workers R2 Storage Bucket Item Read" }, { id: "pg-write", name: "Workers R2 Storage Bucket Item Write" }] } }));
    on("POST", `https://api.cloudflare.com/client/v4/accounts/${acct}/tokens`, () => ({ json: { result: { id: "tok123", value: "tokvalue" } } }));
    on("DELETE", `https://api.cloudflare.com/client/v4/accounts/${acct}/tokens/tok123`, () => ({ json: { result: { id: "tok123" } } }));
    const c = await p.create(pctx({ token: "cf-admin" }, { buckets: "assets, logs", access: "write" }, cfg));
    expect(c.values).toEqual({ accessKeyId: "tok123", secretAccessKey: createHash("sha256").update("tokvalue").digest("hex"), endpoint: `https://${acct}.r2.cloudflarestorage.com` });
    const post = last("POST", /\/tokens$/)!;
    expect(post.headers.authorization).toBe("Bearer cf-admin");
    expect(body(post).policies).toEqual([
      { effect: "allow", resources: { [`com.cloudflare.edge.r2.bucket.${acct}_default_assets`]: "*", [`com.cloudflare.edge.r2.bucket.${acct}_default_logs`]: "*" }, permission_groups: [{ id: "pg-write" }] },
    ]);
    await p.revoke(pctx({ token: "cf-admin" }, {}, cfg), { externalId: c.externalId, meta: c.meta ?? {} });
    expect(last("DELETE", /tokens\/tok123$/)!.headers.authorization).toBe("Bearer cf-admin");
  });
});

describe("Datadog application key", () => {
  const p = P("datadog-application-key");
  const sa = "3f0e3a52-1b7b-11ef-8f9c-da7ad0900002";
  const cred = { apiKey: "dd-api", appKey: "dd-admin-app" };
  it("creates a service account app key and deletes it from the same account", async () => {
    on("POST", `https://api.datadoghq.eu/api/v2/service_accounts/${sa}/application_keys`, () => ({ json: { data: { id: "ak-1", type: "application_keys", attributes: { key: "newappkey", last4: "pkey" } } } }));
    on("DELETE", `https://api.datadoghq.eu/api/v2/service_accounts/${sa}/application_keys/ak-1`, () => ({ status: 204 }));
    const c = await p.create(pctx(cred, { serviceAccountId: sa, scopes: "metrics_read, dashboards_read" }, { site: "datadoghq.eu" }));
    expect(c).toMatchObject({ values: { appKey: "newappkey" }, externalId: "ak-1", meta: { serviceAccountId: sa } });
    expect(calls[0]!.headers["dd-api-key"]).toBe("dd-api");
    expect(calls[0]!.headers["dd-application-key"]).toBe("dd-admin-app");
    expect(body(calls[0]!)).toEqual({ data: { type: "application_keys", attributes: { name: "keysquid-prod-20261030T100000", scopes: ["metrics_read", "dashboards_read"] } } });
    await p.revoke(pctx(cred, {}, { site: "datadoghq.eu" }), { externalId: c.externalId, meta: c.meta! });
    expect(calls[1]!.method).toBe("DELETE");
  });
});

describe("dbt Cloud service token", () => {
  const p = P("dbt-service-token");
  const cfg = { host: "cloud.getdbt.com", accountId: "42" };
  const B = "https://cloud.getdbt.com/api/v3/accounts/42/service-tokens";
  it("creates a token, copies the template's permissions and deletes by id", async () => {
    on("GET", `${B}/7/permissions/`, () => ({ json: { data: [{ id: 1, permission_set: "job_admin", all_projects: false, project_id: 9, state: 1 }] } }));
    on("POST", `${B}/88/permissions/`, () => ({ json: { data: [] } }));
    on("POST", `${B}/`, (c) => (c.url.pathname.endsWith("/service-tokens/") ? { json: { data: { id: 88, token_string: "dbtc_new" } } } : undefined));
    on("DELETE", `${B}/88/`, () => ({ json: {} }));
    const c = await p.create(pctx({ token: "dbtc_admin" }, { sourceTokenId: "7" }, cfg));
    expect(c).toMatchObject({ values: { token: "dbtc_new" }, externalId: "88" });
    expect(calls.every((x) => x.headers.authorization === "Bearer dbtc_admin")).toBe(true);
    expect(body(last("POST", "/api/v3/accounts/42/service-tokens/")!)).toEqual({ account_id: 42, name: "keysquid-prod-20261030T100000", state: 1 });
    expect(body(last("POST", /88\/permissions\/$/)!)).toEqual([{ account_id: 42, service_token_id: 88, permission_set: "job_admin", all_projects: false, project_id: 9 }]);
    await p.revoke(pctx({ token: "dbtc_admin" }, {}, cfg), { externalId: c.externalId, meta: c.meta ?? {} });
    expect(last("DELETE", "/api/v3/accounts/42/service-tokens/88/")).toBeTruthy();
  });
  it("deletes the new token if copying permissions fails", async () => {
    on("GET", `${B}/7/permissions/`, () => ({ json: { data: [{ permission_set: "job_admin", all_projects: true }] } }));
    on("POST", `${B}/88/permissions/`, () => ({ status: 400, json: { status: { user_message: "bad" } } }));
    on("POST", `${B}/`, (c) => (c.url.pathname.endsWith("/service-tokens/") ? { json: { data: { id: 88, token_string: "dbtc_new" } } } : undefined));
    on("DELETE", `${B}/88/`, () => ({ json: {} }));
    await expect(p.create(pctx({ token: "t" }, { sourceTokenId: "7" }, cfg))).rejects.toThrow(/400/);
    expect(last("DELETE", "/api/v3/accounts/42/service-tokens/88/")).toBeTruthy();
  });
  it("only talks to dbt Cloud hosts", async () => {
    await expect(p.create(pctx({ token: "t" }, { sourceTokenId: "7" }, { host: "attacker.example", accountId: "42" }))).rejects.toThrow(/dbt/);
    expect(calls).toHaveLength(0);
  });
});

describe("Databricks service principal secret", () => {
  const p = P("databricks-service-principal-secret");
  const H = "https://dbc-1234.cloud.databricks.com";
  const cfg = { workspaceUrl: H, clientId: "keysquid-app-id" };
  const cred = { clientSecret: "dose-keysquid" };
  it("mints a workspace OAuth token, creates a secret and deletes it on the same principal", async () => {
    on("POST", `${H}/oidc/v1/token`, () => ({ json: { access_token: "dbx-tok" } }));
    on("GET", `${H}/api/2.0/preview/scim/v2/ServicePrincipals/555`, () => ({ json: { id: "555", applicationId: "app-uuid" } }));
    on("POST", `${H}/api/2.0/accounts/servicePrincipals/555/credentials/secrets`, () => ({ json: { id: "sec-1", secret: "dose-new", status: "ACTIVE" } }));
    on("DELETE", `${H}/api/2.0/accounts/servicePrincipals/555/credentials/secrets/sec-1`, () => ({ json: {} }));
    const c = await p.create(pctx(cred, { servicePrincipalId: "555" }, cfg));
    expect(c).toMatchObject({ values: { clientId: "app-uuid", clientSecret: "dose-new", host: H }, externalId: "sec-1", meta: { servicePrincipalId: "555" } });
    expect(calls[0]!.headers.authorization).toBe(`Basic ${Buffer.from("keysquid-app-id:dose-keysquid").toString("base64")}`);
    expect(last("POST", /secrets$/)!.headers.authorization).toBe("Bearer dbx-tok");
    await p.revoke(pctx(cred, {}, cfg), { externalId: c.externalId, meta: c.meta! });
    expect(last("DELETE", /secrets\/sec-1$/)!.headers.authorization).toBe("Bearer dbx-tok");
  });
});

describe("Fireworks AI", () => {
  const p = P("fireworks-api-key");
  const B = "https://api.fireworks.ai/v1/accounts/acme/users/svc-app/apiKeys";
  it("creates a key for the user and deletes it via :delete", async () => {
    on("POST", B, (c) => (c.url.pathname.endsWith("apiKeys") ? { json: { keyId: "key_1", key: "fw_new", prefix: "fw_n" } } : { json: {} }));
    const c = await p.create(pctx({ apiKey: "fw_admin" }, { userId: "svc-app" }, { accountId: "acme" }));
    expect(c).toMatchObject({ values: { apiKey: "fw_new" }, externalId: "key_1", meta: { userId: "svc-app" } });
    expect(body(calls[0]!)).toEqual({ apiKey: { displayName: "keysquid-prod-20261030T100000" } });
    await p.revoke(pctx({ apiKey: "fw_admin" }, {}, { accountId: "acme" }), { externalId: c.externalId, meta: c.meta! });
    const del = calls[1]!;
    expect(del.url.pathname).toBe("/v1/accounts/acme/users/svc-app/apiKeys:delete");
    expect(del.headers.authorization).toBe("Bearer fw_admin");
    expect(body(del)).toEqual({ keyId: "key_1" });
  });
});

describe("LiteLLM virtual key", () => {
  const p = P("litellm-api-key");
  const cfg = { baseUrl: "https://llm.example.com/" };
  it("generates a key and deletes it by its hashed token", async () => {
    on("POST", "https://llm.example.com/key/generate", () => ({ json: { key: "sk-virtual-new", key_alias: "keysquid-prod-20261030T100000" } }));
    on("POST", "https://llm.example.com/key/delete", () => ({ json: { deleted_keys: ["x"] } }));
    const c = await p.create(pctx({ masterKey: "sk-master" }, { models: "gpt-4o, claude", teamId: "team-1" }, cfg, { limits: { expireHours: "48", maxBudget: "25" } }));
    const hashed = createHash("sha256").update("sk-virtual-new").digest("hex");
    expect(c).toMatchObject({ values: { apiKey: "sk-virtual-new" }, externalId: hashed });
    expect(calls[0]!.headers.authorization).toBe("Bearer sk-master");
    expect(body(calls[0]!)).toMatchObject({ key_alias: "keysquid-prod-20261030T100000", models: ["gpt-4o", "claude"], team_id: "team-1", duration: "172800s", max_budget: 25 });
    await p.revoke(pctx({ masterKey: "sk-master" }, {}, cfg), { externalId: c.externalId, meta: c.meta! });
    expect(body(calls[1]!)).toEqual({ keys: [hashed] });
  });
  it("blocks private proxy addresses", async () => {
    await expect(p.create(pctx({ masterKey: "k" }, {}, { baseUrl: "https://10.0.0.5" }))).rejects.toThrow(/non-public/);
  });
});

describe("Convex deploy key", () => {
  const p = P("convex-access-key");
  it("creates a named deploy key and deletes it by that name", async () => {
    on("POST", "https://api.convex.dev/v1/deployments/happy-animal-123/create_deploy_key", () => ({ json: { deployKey: "prod:happy-animal-123|ey..." } }));
    on("POST", "https://api.convex.dev/v1/deployments/happy-animal-123/delete_deploy_key", () => ({ json: {} }));
    const c = await p.create(pctx({ token: "cvx-team" }, { deployment: "happy-animal-123" }));
    expect(c).toMatchObject({ values: { deployKey: "prod:happy-animal-123|ey..." }, externalId: "keysquid-prod-20261030T100000", meta: { deployment: "happy-animal-123" } });
    expect(calls[0]!.headers.authorization).toBe("Bearer cvx-team");
    await p.revoke(pctx({ token: "cvx-team" }), { externalId: c.externalId, meta: c.meta! });
    expect(body(calls[1]!)).toEqual({ id: "keysquid-prod-20261030T100000" });
  });
});

describe("Snowflake key pair", () => {
  const p = P("snowflake-user-key-pair");
  const admin = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
  const cfg = { account: "myorg-myacct", adminUser: "KEYSQUID_ROTATOR", role: "KEYSQUID_ROTATOR" };
  const cred = { adminPrivateKey: admin.privateKey };
  const S = "https://myorg-myacct.snowflakecomputing.com/api/v2/statements";
  let slot1: string | null = "SHA256:old=";
  let slot2: string | null = null;

  beforeEach(() => {
    on("POST", S, (c) => {
      const st: string = body(c).statement;
      if (st.startsWith("DESC USER")) return { json: { data: [["RSA_PUBLIC_KEY_FP", slot1 ?? "null"], ["RSA_PUBLIC_KEY_2_FP", slot2 ?? "null"]] } };
      const set = st.match(/SET (RSA_PUBLIC_KEY(?:_2)?) = '([^']+)'/);
      if (set) {
        const fp = `SHA256:${createHash("sha256").update(Buffer.from(set[2]!, "base64")).digest("base64")}`;
        if (set[1] === "RSA_PUBLIC_KEY_2") slot2 = fp;
        else slot1 = fp;
      }
      const unset = st.match(/UNSET (RSA_PUBLIC_KEY(?:_2)?)$/);
      if (unset) unset[1] === "RSA_PUBLIC_KEY_2" ? (slot2 = null) : (slot1 = null);
      return { json: { data: [["Statement executed successfully."]] } };
    });
  });

  it("puts the new key in the free slot and unsets only the slot holding the old fingerprint", async () => {
    const c = await p.create(pctx(cred, { user: "APP_SVC" }, cfg));
    expect(c.values.privateKey).toMatch(/BEGIN PRIVATE KEY/);
    expect(c.values).toMatchObject({ user: "APP_SVC", account: "myorg-myacct" });
    expect(c.externalId).toBe(slot2);
    const alter = calls.map(body).find((b) => b.statement.startsWith("ALTER"))!;
    expect(alter.statement).toMatch(/^ALTER USER APP_SVC SET RSA_PUBLIC_KEY_2 = '[A-Za-z0-9+/=]+'$/);
    expect(alter.role).toBe("KEYSQUID_ROTATOR");
    // Key-pair JWT auth for the rotator.
    expect(calls[0]!.headers["x-snowflake-authorization-token-type"]).toBe("KEYPAIR_JWT");
    const jwt = calls[0]!.headers.authorization!.replace(/^Bearer /, "");
    const claims = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString());
    expect(claims.sub).toBe("MYORG-MYACCT.KEYSQUID_ROTATOR");
    expect(claims.iss).toMatch(/^MYORG-MYACCT\.KEYSQUID_ROTATOR\.SHA256:/);

    calls = [];
    await p.revoke(pctx(cred, { user: "APP_SVC" }, cfg), { externalId: "SHA256:old=", meta: {} });
    expect(calls.map(body).map((b) => b.statement)).toEqual(["DESC USER APP_SVC", "ALTER USER APP_SVC UNSET RSA_PUBLIC_KEY"]);
    expect(slot1).toBeNull();
    expect(slot2).toBe(c.externalId);

    // Revoking the same (now gone) key again is a no-op.
    calls = [];
    await p.revoke(pctx(cred, { user: "APP_SVC" }, cfg), { externalId: "SHA256:old=", meta: {} });
    expect(calls).toHaveLength(1);
  });
  it("refuses when both slots are taken and rejects unsafe user names", async () => {
    slot1 = "SHA256:a=";
    slot2 = "SHA256:b=";
    await expect(p.create(pctx(cred, { user: "APP_SVC" }, cfg))).rejects.toThrow(/Both public-key slots/);
    await expect(p.create(pctx(cred, { user: 'x"; DROP USER y; --' }, cfg))).rejects.toThrow(/User names/);
  });
});

describe("Redis ACL user", () => {
  const p = P("redis-credentials");
  // Tiny fake Redis speaking RESP2.
  const users: Record<string, { passwords: Set<string>; hashes: Set<string> }> = {};
  const commands: string[][] = [];
  let server: net.Server;
  let port = 0;
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const enc = (v: unknown): string =>
    v === null ? "$-1\r\n" : Array.isArray(v) ? `*${v.length}\r\n${v.map(enc).join("")}` : typeof v === "number" ? `:${v}\r\n` : `$${Buffer.byteLength(String(v))}\r\n${v}\r\n`;

  beforeAll(async () => {
    users.keysquid = { passwords: new Set(["adminpw"]), hashes: new Set([sha("adminpw")]) };
    users.app = { passwords: new Set(["oldpw"]), hashes: new Set([sha("oldpw")]) };
    server = net.createServer((sock) => {
      let buf = "";
      sock.on("data", (d) => {
        buf += d.toString();
        for (;;) {
          const m = buf.match(/^\*(\d+)\r\n/);
          if (!m) return;
          let pos = m[0].length;
          const args: string[] = [];
          for (let i = 0; i < Number(m[1]); i++) {
            const lm = buf.slice(pos).match(/^\$(\d+)\r\n/);
            if (!lm) return;
            pos += lm[0].length;
            args.push(buf.slice(pos, pos + Number(lm[1])));
            pos += Number(lm[1]) + 2;
          }
          if (pos > buf.length) return;
          buf = buf.slice(pos);
          commands.push(args);
          const [c, a, b, ...rest] = args;
          if (c === "AUTH") sock.write(users[a!]?.hashes.has(sha(b!)) ? "+OK\r\n" : "-WRONGPASS invalid username-password pair\r\n");
          else if (c === "PING") sock.write("+PONG\r\n");
          else if (c === "ACL" && a === "WHOAMI") sock.write(enc("keysquid"));
          else if (c === "ACL" && a === "SAVE") sock.write("-ERR This Redis instance is not configured to use an ACL file.\r\n");
          else if (c === "ACL" && a === "GETUSER") sock.write(users[b!] ? enc(["flags", ["on"], "passwords", [...users[b!]!.hashes], "commands", "+@all"]) : enc(null));
          else if (c === "ACL" && a === "SETUSER") {
            for (const r of rest) {
              if (r.startsWith(">")) users[b!]!.hashes.add(sha(r.slice(1)));
              if (r.startsWith("!")) users[b!]!.hashes.delete(r.slice(1));
            }
            sock.write("+OK\r\n");
          } else sock.write("-ERR unknown\r\n");
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as net.AddressInfo).port;
  });
  afterAll(() => server.close());

  const cfg = () => ({ host: "redis.test", port: String(port), tls: "off" });
  const cred = { adminUser: "keysquid", adminPassword: "adminpw" };

  it("adds a second password, verifies it, then removes the old one by hash", async () => {
    const c = await p.create(pctx(cred, { user: "app" }, cfg()));
    expect(c.values.username).toBe("app");
    expect(c.values.url).toBe(`redis://app:${encodeURIComponent(c.values.password!)}@redis.test:${port}`);
    expect(c.externalId).toBe(sha(c.values.password!));
    expect(commands[0]).toEqual(["AUTH", "keysquid", "adminpw"]);
    expect(commands.find((x) => x[1] === "SETUSER")).toEqual(["ACL", "SETUSER", "app", `>${c.values.password}`]);
    expect(users.app!.hashes.size).toBe(2); // old and new both work during the grace period

    await p.verify!(pctx(cred, { user: "app" }, cfg()), c.values);

    const keys = await p.listKeys!(pctx(cred, { user: "app" }, cfg()));
    expect(keys.map((k) => k.externalId).sort()).toEqual([sha("oldpw"), c.externalId].sort());
    expect(JSON.stringify(keys)).not.toContain(c.values.password!);

    await p.revoke(pctx(cred, { user: "app" }, cfg()), { externalId: sha("oldpw"), meta: { user: "app" } });
    expect(commands.find((x) => x[1] === "SETUSER" && x[3]!.startsWith("!"))).toEqual(["ACL", "SETUSER", "app", `!${sha("oldpw")}`]);
    expect([...users.app!.hashes]).toEqual([c.externalId]);
  });
  it("reports bad admin credentials without echoing them", async () => {
    await expect(p.validate({ credential: { adminUser: "keysquid", adminPassword: "nope-wrong" }, config: cfg(), log: () => {} })).rejects.toThrow(/rejected the username or password/);
  });
  it("refuses hosts that resolve to private addresses", async () => {
    await expect(p.create(pctx(cred, { user: "app" }, { host: "127.0.0.1", tls: "off" }))).rejects.toThrow(/non-public/);
  });
});
