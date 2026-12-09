/**
 * Contract tests for wave-2 sync destinations. Every destination is run
 * against a fake of its API (shapes from the vendors' docs), checking URL,
 * method, auth header and body — and that only the given variables are written.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDecipheriv, createHash, createHmac, createVerify, generateKeyPairSync } from "node:crypto";
import { getDestination } from "@/integrations/registry";
import type { DestinationContext } from "@/integrations/types";
import { sigV4Headers, upsertDotenv } from "@/integrations/destinations/wave2/util";
import { chefEncrypt } from "@/integrations/destinations/wave2/vaults";
import { encodePortainerValue } from "@/integrations/destinations/wave2/platforms";

type Call = { method: string; url: string; headers: Record<string, string>; body: string };
type Reply = { status?: number; json?: unknown; text?: string } | undefined;
let calls: Call[] = [];
let routes: ((c: Call) => Reply)[] = [];

// Self-hosted URLs go through undici with the SSRF-safe agent; route both paths to the same fake.
const fake = async (input: string | URL, init: RequestInit = {}) => {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries((init.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
  const c: Call = { method: init.method ?? "GET", url: String(input), headers, body: typeof init.body === "string" ? init.body : "" };
  calls.push(c);
  for (const r of routes) {
    const out = r(c);
    if (out) {
      const text = out.text ?? (out.json === undefined ? "" : JSON.stringify(out.json));
      return new Response(text, { status: out.status ?? 200, headers: { "content-type": "application/json" } });
    }
  }
  return new Response(JSON.stringify({ error: "no fake route", url: c.url, method: c.method }), { status: 599 });
};
vi.mock("undici", async (orig) => ({ ...(await orig<typeof import("undici")>()), fetch: (...a: Parameters<typeof fake>) => fake(...a) }));

beforeEach(() => {
  calls = [];
  routes = [];
  vi.stubGlobal("fetch", fake);
});
afterEach(() => vi.unstubAllGlobals());

const on = (method: string, match: string | RegExp, reply: (c: Call) => Reply = () => ({ json: {} })) =>
  routes.push((c) => (c.method === method && (typeof match === "string" ? c.url.startsWith(match) : match.test(c.url)) ? reply(c) : undefined));
const body = (c: Call) => JSON.parse(c.body || "null");
const ctx = (credential: Record<string, string>, config: Record<string, string> = {}): DestinationContext => ({ credential, config, log: () => {} });
const writes = () => calls.filter((c) => c.method !== "GET");
const VARS = { API_KEY: "sk-new-value-123", OTHER_KEY: "second-value-456" };
const noSecretsInUrls = () => {
  for (const c of calls) for (const v of Object.values(VARS)) expect(c.url).not.toContain(v);
};

describe("registry", () => {
  it("has every wave-2 destination with setup text, docs and a colour", () => {
    const ids = ["aws-parameter-store", "azure-key-vault", "azure-app-configuration", "azure-devops", "gitlab", "bitbucket", "circleci", "travis-ci", "teamcity", "terraform-cloud", "cloudflare-pages", "cloudflare-secrets-store", "1password", "keeper", "databricks", "hasura-cloud", "humanitec", "northflank", "qovery", "octopus-deploy", "laravel-forge", "windmill", "rundeck", "checkly", "zabbix", "camunda", "spacelift", "ovh", "portainer", "cloud66", "trigger-dev", "oci-vault", "chef"];
    for (const id of ids) {
      const d = getDestination(id);
      expect(d, id).toBeTruthy();
      expect(d!.setup.length, id).toBeGreaterThan(0);
      expect(d!.docsUrl, id).toMatch(/^https:\/\//);
      expect(d!.color, id).toMatch(/^#[0-9A-F]{6}$/i);
      for (const f of d!.connectFields) if (/token|secret|key|password/i.test(f.key) && !/Id$|^kmsKeyId$/.test(f.key)) expect(f.secret, `${id}.${f.key}`).toBe(true);
    }
  });
});

// ── Cloud ────────────────────────────────────────────────────────────────────
describe("AWS Parameter Store", () => {
  const d = getDestination("aws-parameter-store")!;
  const c = ctx({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" }, { region: "eu-west-1" });
  it("PutParameter (SecureString, Overwrite) per variable, SigV4 signed", async () => {
    on("POST", "https://ssm.eu-west-1.amazonaws.com/", () => ({ json: { Version: 2 } }));
    await d.setVariables(c, { path: "/app/prod", kmsKeyId: "alias/app" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(2);
    expect(calls[0]!.headers["x-amz-target"]).toBe("AmazonSSM.PutParameter");
    expect(calls[0]!.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/eu-west-1\/ssm\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=[0-9a-f]{64}$/);
    expect(body(calls[0]!)).toEqual({ Name: "/app/prod/API_KEY", Value: VARS.API_KEY, Type: "SecureString", Overwrite: true, KeyId: "alias/app" });
    expect(body(calls[1]!).Name).toBe("/app/prod/OTHER_KEY");
  });
  it("SigV4 matches the AWS reference signer (@smithy/signature-v4)", async () => {
    const { SignatureV4 } = await import("@smithy/signature-v4");
    class NodeSha256 {
      private h;
      constructor(secret?: string | Uint8Array) {
        this.h = secret ? createHmac("sha256", Buffer.from(secret as Uint8Array)) : createHash("sha256");
      }
      update(d: string | Uint8Array) {
        this.h.update(typeof d === "string" ? Buffer.from(d) : Buffer.from(d));
      }
      async digest() {
        return new Uint8Array(this.h.digest());
      }
    }
    const now = new Date("2026-01-02T03:04:05Z");
    const bodyStr = '{"Name":"x"}';
    const mine = sigV4Headers({ method: "POST", url: "https://ssm.eu-west-1.amazonaws.com/", region: "eu-west-1", service: "ssm", body: bodyStr, headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.PutParameter" }, accessKeyId: "AK", secretAccessKey: "SK", now });
    const ref = await new SignatureV4({ service: "ssm", region: "eu-west-1", credentials: { accessKeyId: "AK", secretAccessKey: "SK" }, sha256: NodeSha256 as never, applyChecksum: false }).sign(
      { method: "POST", protocol: "https:", hostname: "ssm.eu-west-1.amazonaws.com", path: "/", query: {}, headers: { host: "ssm.eu-west-1.amazonaws.com", "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonSSM.PutParameter" }, body: bodyStr },
      { signingDate: now },
    );
    const refAuth = String(ref.headers.authorization ?? ref.headers.Authorization);
    expect(mine.authorization).toBe(refAuth);
  });
  it("rejects bad paths", async () => {
    await expect(d.setVariables(c, { path: "app/../x" }, VARS, { redeploy: false })).rejects.toThrow(/Path/);
  });
});

const azureToken = () => on("POST", /login\.microsoftonline\.com\/tenant-1\/oauth2\/v2\.0\/token/, () => ({ json: { access_token: "aad-token" } }));
describe("Azure Key Vault", () => {
  const d = getDestination("azure-key-vault")!;
  const c = ctx({ clientSecret: "cs" }, { tenantId: "tenant-1", clientId: "app-1", vaultUrl: "https://myvault.vault.azure.net/" });
  it("sets one secret per variable with _ mapped to -", async () => {
    azureToken();
    on("PUT", "https://myvault.vault.azure.net/secrets/");
    await d.setVariables(c, {}, VARS, { redeploy: false });
    const w = writes().filter((x) => x.method === "PUT");
    expect(w.map((x) => x.url)).toEqual(["https://myvault.vault.azure.net/secrets/API-KEY?api-version=7.4", "https://myvault.vault.azure.net/secrets/OTHER-KEY?api-version=7.4"]);
    expect(w[0]!.headers.authorization).toBe("Bearer aad-token");
    expect(body(w[0]!).value).toBe(VARS.API_KEY);
    expect(calls[0]!.body).toContain("scope=https%3A%2F%2Fvault.azure.net%2F.default");
  });
  it("refuses non-Key-Vault hosts", async () => {
    await expect(d.setVariables(ctx({ clientSecret: "x" }, { tenantId: "t", clientId: "c", vaultUrl: "https://evil.example.com" }), {}, VARS, { redeploy: false })).rejects.toThrow(/vault\.azure\.net/);
  });
});

describe("Azure App Configuration", () => {
  const d = getDestination("azure-app-configuration")!;
  it("PUTs each key-value with label and prefix", async () => {
    azureToken();
    on("PUT", "https://store.azconfig.io/kv/");
    await d.setVariables(ctx({ clientSecret: "cs" }, { tenantId: "tenant-1", clientId: "a", endpoint: "https://store.azconfig.io" }), { label: "prod", prefix: "app:" }, VARS, { redeploy: false });
    const w = calls.filter((x) => x.method === "PUT");
    expect(w.map((x) => x.url)).toEqual(["https://store.azconfig.io/kv/app%3AAPI_KEY?api-version=2023-11-01&label=prod", "https://store.azconfig.io/kv/app%3AOTHER_KEY?api-version=2023-11-01&label=prod"]);
    expect(w[0]!.headers["content-type"]).toBe("application/vnd.microsoft.appconfig.kv+json");
    expect(w[0]!.headers.authorization).toBe("Bearer aad-token");
    expect(body(w[0]!).value).toBe(VARS.API_KEY);
  });
});

describe("Cloudflare Pages", () => {
  it("PATCHes deployment_configs env_vars (secret_text) for the chosen environments only", async () => {
    on("PATCH", "https://api.cloudflare.com/client/v4/accounts/acc/pages/projects/site", () => ({ json: { success: true, result: {} } }));
    await getDestination("cloudflare-pages")!.setVariables(ctx({ token: "cf" }, { accountId: "acc" }), { project: "site", environment: "both" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.headers.authorization).toBe("Bearer cf");
    const ev = { API_KEY: { type: "secret_text", value: VARS.API_KEY }, OTHER_KEY: { type: "secret_text", value: VARS.OTHER_KEY } };
    expect(body(calls[0]!)).toEqual({ deployment_configs: { production: { env_vars: ev }, preview: { env_vars: ev } } });
  });
});

describe("Cloudflare Secrets Store", () => {
  it("patches existing secrets by ID and creates missing ones", async () => {
    const base = "https://api.cloudflare.com/client/v4/accounts/acc/secrets_store/stores/st1/secrets";
    on("GET", base, () => ({ json: { result: [{ id: "s1", name: "API_KEY" }, { id: "s9", name: "UNRELATED" }], result_info: { total_pages: 1 } } }));
    on("PATCH", `${base}/s1`);
    on("POST", base);
    await getDestination("cloudflare-secrets-store")!.setVariables(ctx({ token: "cf" }, { accountId: "acc" }), { storeId: "st1", scopes: "workers" }, VARS, { redeploy: false });
    expect(writes().map((x) => `${x.method} ${x.url}`)).toEqual([`PATCH ${base}/s1`, `POST ${base}`]);
    expect(body(writes()[0]!)).toEqual({ value: VARS.API_KEY, scopes: ["workers"] });
    expect(body(writes()[1]!)[0]).toMatchObject({ name: "OTHER_KEY", value: VARS.OTHER_KEY, scopes: ["workers"] });
  });
});

describe("Databricks", () => {
  it("gets an OAuth M2M token and puts each key into the scope", async () => {
    on("POST", "https://dbc-1.cloud.databricks.com/oidc/v1/token", () => ({ json: { access_token: "dbx" } }));
    on("POST", "https://dbc-1.cloud.databricks.com/api/2.0/secrets/put");
    await getDestination("databricks")!.setVariables(ctx({ clientSecret: "sec" }, { workspaceUrl: "https://dbc-1.cloud.databricks.com/", authType: "oauth", clientId: "sp" }), { scope: "app" }, VARS, { redeploy: false });
    expect(calls[0]!.headers.authorization).toBe(`Basic ${Buffer.from("sp:sec").toString("base64")}`);
    const puts = calls.filter((x) => x.url.endsWith("/secrets/put"));
    expect(puts).toHaveLength(2);
    expect(puts[0]!.headers.authorization).toBe("Bearer dbx");
    expect(body(puts[0]!)).toEqual({ scope: "app", key: "API_KEY", string_value: VARS.API_KEY });
  });
  it("blocks private workspace URLs", async () => {
    await expect(getDestination("databricks")!.setVariables(ctx({ token: "t" }, { workspaceUrl: "https://10.0.0.1", authType: "pat" }), { scope: "a" }, VARS, { redeploy: false })).rejects.toThrow(/non-public/);
  });
});

describe("OCI Vault", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const c = ctx({ privateKey: pem }, { tenancyId: "ocid1.tenancy.oc1..t", userId: "ocid1.user.oc1..u", fingerprint: "aa:bb", region: "eu-frankfurt-1" });
  it("updates an existing secret and creates a missing one, with a valid request signature", async () => {
    const base = "https://vaults.eu-frankfurt-1.oci.oraclecloud.com/20180608/secrets";
    on("GET", base, (x) => ({ json: x.url.includes("name=API_KEY") ? [{ id: "ocid1.vaultsecret.1", secretName: "API_KEY", lifecycleState: "ACTIVE" }] : [] }));
    on("PUT", `${base}/ocid1.vaultsecret.1`);
    on("POST", base);
    await getDestination("oci-vault")!.setVariables(c, { compartmentId: "ocid1.compartment.x", vaultId: "ocid1.vault.v", keyId: "ocid1.key.k" }, VARS, { redeploy: false });
    const [put, post] = writes();
    expect(put!.url).toBe(`${base}/ocid1.vaultsecret.1`);
    expect(body(put!)).toEqual({ secretContent: { contentType: "BASE64", content: Buffer.from(VARS.API_KEY).toString("base64"), stage: "CURRENT" } });
    expect(body(post!)).toMatchObject({ compartmentId: "ocid1.compartment.x", vaultId: "ocid1.vault.v", keyId: "ocid1.key.k", secretName: "OTHER_KEY" });
    // Verify the signature over the documented signing string.
    const auth = put!.headers.authorization!;
    expect(auth).toContain('keyId="ocid1.tenancy.oc1..t/ocid1.user.oc1..u/aa:bb"');
    expect(auth).toContain('headers="(request-target) date host x-content-sha256 content-type content-length"');
    const u = new URL(put!.url);
    const signing = [`(request-target): put ${u.pathname}`, `date: ${put!.headers.date}`, `host: ${u.host}`, `x-content-sha256: ${createHash("sha256").update(put!.body).digest("base64")}`, "content-type: application/json", `content-length: ${Buffer.byteLength(put!.body)}`].join("\n");
    expect(createVerify("RSA-SHA256").update(signing).verify(publicKey, auth.match(/signature="([^"]+)"/)![1]!, "base64")).toBe(true);
  });
});

describe("OVHcloud Secret Manager", () => {
  const c = ctx({ certificate: "CERT", privateKey: "KEY" }, { okmsDomain: "https://eu-west-rbx.okms.ovh.net", okmsId: "okms-1" });
  it("merges into the existing path with check-and-set", async () => {
    const url = "https://eu-west-rbx.okms.ovh.net/api/okms-1/v2/secret/app%2Fprod";
    on("GET", url, () => ({ json: { metadata: { currentVersion: 7 }, version: { data: { KEEP_ME: "x", API_KEY: "old" } } } }));
    on("PUT", url);
    await getDestination("ovh")!.setVariables(c, { path: "app/prod" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    expect(put.url).toBe(`${url}?cas=7`);
    expect(body(put)).toEqual({ version: { data: { KEEP_ME: "x", ...VARS } } });
  });
  it("creates the path when it doesn't exist", async () => {
    on("GET", /v2\/secret\//, () => ({ status: 404, json: {} }));
    on("POST", "https://eu-west-rbx.okms.ovh.net/api/okms-1/v2/secret");
    await getDestination("ovh")!.setVariables(c, { path: "app" }, VARS, { redeploy: false });
    expect(body(writes()[0]!)).toEqual({ path: "app", version: { data: VARS } });
  });
});

// ── CI/CD ────────────────────────────────────────────────────────────────────
describe("Azure DevOps", () => {
  const d = getDestination("azure-devops")!;
  const c = ctx({ token: "pat" }, { organization: "contoso" });
  it("merges into the existing group, sending other secrets back untouched", async () => {
    on("GET", "https://dev.azure.com/contoso/web/_apis/distributedtask/variablegroups?groupName=prod", () => ({
      json: { value: [{ id: 7, name: "prod", type: "Vsts", variables: { EXISTING_SECRET: { value: null, isSecret: true }, PLAIN: { value: "p" } }, variableGroupProjectReferences: [{ name: "prod" }] }] },
    }));
    on("PUT", "https://dev.azure.com/contoso/_apis/distributedtask/variablegroups/7?api-version=7.1");
    await d.setVariables(c, { project: "web", group: "prod" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    expect(put.headers.authorization).toBe(`Basic ${Buffer.from(":pat").toString("base64")}`);
    expect(body(put).variables).toEqual({
      EXISTING_SECRET: { value: null, isSecret: true },
      PLAIN: { value: "p" },
      API_KEY: { value: VARS.API_KEY, isSecret: true },
      OTHER_KEY: { value: VARS.OTHER_KEY, isSecret: true },
    });
    expect(body(put).variableGroupProjectReferences).toEqual([{ name: "prod" }]);
  });
});

describe("GitLab", () => {
  const d = getDestination("gitlab")!;
  it("updates by key + environment scope, creating missing variables (masked, raw)", async () => {
    on("PUT", /\/variables\/API_KEY/, () => ({ json: {} }));
    on("PUT", /\/variables\/OTHER_KEY/, () => ({ status: 404, json: { message: "404 Variable Not Found" } }));
    on("POST", "https://gitlab.com/api/v4/projects/grp%2Fapp/variables");
    await d.setVariables(ctx({ token: "glpat" }), { scope: "project", id: "grp/app", environmentScope: "production", masked: "true" }, VARS, { redeploy: false });
    expect(calls[0]!.url).toBe("https://gitlab.com/api/v4/projects/grp%2Fapp/variables/API_KEY?filter[environment_scope]=production");
    expect(calls[0]!.headers["private-token"]).toBe("glpat");
    expect(body(calls[0]!)).toEqual({ value: VARS.API_KEY });
    expect(body(calls[2]!)).toMatchObject({ key: "OTHER_KEY", value: VARS.OTHER_KEY, environment_scope: "production", masked: true, protected: false, raw: true });
  });
  it("supports self-managed GitLab and group variables, refusing private hosts", async () => {
    on("PUT", "https://git.example.com/api/v4/groups/42/variables/API_KEY");
    await d.setVariables(ctx({ token: "t" }, { baseUrl: "https://git.example.com/" }), { scope: "group", id: "42" }, { API_KEY: "v-long-enough" }, { redeploy: false });
    expect(calls[0]!.url).toBe("https://git.example.com/api/v4/groups/42/variables/API_KEY");
    await expect(d.setVariables(ctx({ token: "t" }, { baseUrl: "https://192.168.0.5" }), { id: "1" }, VARS, { redeploy: false })).rejects.toThrow(/non-public/);
  });
});

describe("Bitbucket", () => {
  it("PUTs existing variables by UUID and POSTs new ones (secured)", async () => {
    const base = "https://api.bitbucket.org/2.0/repositories/ws/repo/pipelines_config/variables";
    on("GET", base, () => ({ json: { values: [{ key: "API_KEY", uuid: "{u-1}" }, { key: "UNRELATED", uuid: "{u-2}" }] } }));
    on("PUT", `${base}/%7Bu-1%7D`);
    on("POST", base);
    await getDestination("bitbucket")!.setVariables(ctx({ token: "rat" }), { workspace: "ws", repo: "repo" }, VARS, { redeploy: false });
    expect(writes().map((x) => x.method)).toEqual(["PUT", "POST"]);
    expect(writes()[0]!.headers.authorization).toBe("Bearer rat");
    expect(body(writes()[0]!)).toEqual({ key: "API_KEY", value: VARS.API_KEY, secured: true });
    expect(body(writes()[1]!)).toEqual({ key: "OTHER_KEY", value: VARS.OTHER_KEY, secured: true });
  });
});

describe("CircleCI", () => {
  const d = getDestination("circleci")!;
  it("project env vars", async () => {
    on("POST", "https://circleci.com/api/v2/project/gh/org/repo/envvar");
    await d.setVariables(ctx({ token: "cc" }), { kind: "project", projectSlug: "gh/org/repo" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(2);
    expect(calls[0]!.headers["circle-token"]).toBe("cc");
    expect(body(calls[0]!)).toEqual({ name: "API_KEY", value: VARS.API_KEY });
  });
  it("context env vars", async () => {
    on("PUT", "https://circleci.com/api/v2/context/ctx-1/environment-variable/");
    await d.setVariables(ctx({ token: "cc" }), { kind: "context", contextId: "ctx-1" }, VARS, { redeploy: false });
    expect(calls.map((x) => x.url)).toEqual(["https://circleci.com/api/v2/context/ctx-1/environment-variable/API_KEY", "https://circleci.com/api/v2/context/ctx-1/environment-variable/OTHER_KEY"]);
    expect(body(calls[0]!)).toEqual({ value: VARS.API_KEY });
  });
});

describe("Travis CI", () => {
  it("PATCHes the matching branch-scoped var and POSTs new ones", async () => {
    on("GET", "https://api.travis-ci.com/repo/o%2Fr/env_vars", () => ({ json: { env_vars: [{ id: "e1", name: "API_KEY", branch: null }, { id: "e2", name: "OTHER_KEY", branch: "dev" }] } }));
    on("PATCH", "https://api.travis-ci.com/repo/o%2Fr/env_var/e1");
    on("POST", "https://api.travis-ci.com/repo/o%2Fr/env_vars");
    await getDestination("travis-ci")!.setVariables(ctx({ token: "tt" }), { repo: "o/r" }, VARS, { redeploy: false });
    expect(writes().map((x) => x.method)).toEqual(["PATCH", "POST"]);
    expect(writes()[0]!.headers.authorization).toBe("token tt");
    expect(writes()[0]!.headers["travis-api-version"]).toBe("3");
    expect(body(writes()[1]!)).toEqual({ "env_var.name": "OTHER_KEY", "env_var.value": VARS.OTHER_KEY, "env_var.public": false });
  });
});

describe("TeamCity", () => {
  it("POSTs password parameters named env.X", async () => {
    on("POST", "https://tc.example.com/app/rest/projects/id:Proj/parameters");
    await getDestination("teamcity")!.setVariables(ctx({ token: "tc" }, { baseUrl: "https://tc.example.com" }), { project: "Proj" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(2);
    expect(calls[0]!.headers.authorization).toBe("Bearer tc");
    expect(body(calls[0]!)).toEqual({ name: "env.API_KEY", value: VARS.API_KEY, type: { rawValue: "password display='hidden'" } });
  });
});

describe("HCP Terraform", () => {
  it("PATCHes the matching key+category and creates missing sensitive vars", async () => {
    const coll = "https://app.terraform.io/api/v2/workspaces/ws-1/vars";
    on("GET", coll, () => ({ json: { data: [{ id: "var-1", attributes: { key: "API_KEY", category: "env" } }, { id: "var-2", attributes: { key: "OTHER_KEY", category: "terraform" } }] } }));
    on("PATCH", `${coll}/var-1`);
    on("POST", coll);
    await getDestination("terraform-cloud")!.setVariables(ctx({ token: "tfc" }), { kind: "workspace", id: "ws-1", category: "env" }, VARS, { redeploy: false });
    const [patch, post] = writes();
    expect(patch!.url).toBe(`${coll}/var-1`);
    expect(patch!.headers["content-type"]).toBe("application/vnd.api+json");
    expect(patch!.headers.authorization).toBe("Bearer tfc");
    expect(body(patch!)).toEqual({ data: { id: "var-1", type: "vars", attributes: { value: VARS.API_KEY, sensitive: true } } });
    expect(body(post!).data.attributes).toMatchObject({ key: "OTHER_KEY", category: "env", sensitive: true, hcl: false });
  });
});

describe("Spacelift", () => {
  it("exchanges the API key for a JWT and adds write-only context config", async () => {
    on("POST", "https://acme.app.spacelift.io/graphql", (x) => (x.body.includes("apiKeyUser") ? { json: { data: { apiKeyUser: { jwt: "jwt-1" } } } } : { json: { data: { contextConfigAdd: { id: "x" } } } }));
    await getDestination("spacelift")!.setVariables(ctx({ apiKeySecret: "s" }, { baseUrl: "https://acme.app.spacelift.io", apiKeyId: "K" }), { kind: "context", id: "ctx" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(3);
    expect(calls[1]!.headers.authorization).toBe("Bearer jwt-1");
    expect(body(calls[1]!).variables).toEqual({ t: "ctx", c: { id: "API_KEY", value: VARS.API_KEY, type: "ENVIRONMENT_VARIABLE", writeOnly: true, description: "Managed by Keysquid" } });
  });
});

describe("Octopus Deploy", () => {
  it("updates the matching variable in place and keeps every other variable", async () => {
    const url = "https://acme.octopus.app/api/Spaces-1/projects/Projects-1/variables";
    const other = { Id: "v2", Name: "DB_PASSWORD", Value: null, Type: "Sensitive", IsSensitive: true, Scope: {} };
    on("GET", url, () => ({ json: { Id: "set-1", Version: 3, Variables: [{ Id: "v1", Name: "API_KEY", Value: null, Type: "Sensitive", IsSensitive: true, Scope: {} }, other] } }));
    on("PUT", url);
    await getDestination("octopus-deploy")!.setVariables(ctx({ apiKey: "API-X" }, { baseUrl: "https://acme.octopus.app" }), { spaceId: "Spaces-1", projectId: "Projects-1" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    expect(put.headers["x-octopus-apikey"]).toBe("API-X");
    const sent = body(put);
    expect(sent.Version).toBe(3);
    expect(sent.Variables).toHaveLength(3);
    expect(sent.Variables[0]).toMatchObject({ Id: "v1", Name: "API_KEY", Value: VARS.API_KEY });
    expect(sent.Variables[1]).toEqual(other);
    expect(sent.Variables[2]).toMatchObject({ Name: "OTHER_KEY", Value: VARS.OTHER_KEY, IsSensitive: true });
  });
});

describe("Rundeck", () => {
  it("PUTs password keys, falling back to POST for new ones", async () => {
    const dir = "https://rd.example.com/api/41/storage/keys/project/web/app";
    on("PUT", `${dir}/API_KEY`);
    on("PUT", `${dir}/OTHER_KEY`, () => ({ status: 404, json: {} }));
    on("POST", `${dir}/OTHER_KEY`);
    await getDestination("rundeck")!.setVariables(ctx({ token: "rdt" }, { baseUrl: "https://rd.example.com" }), { project: "web", path: "app" }, VARS, { redeploy: false });
    expect(calls.map((x) => x.method)).toEqual(["PUT", "PUT", "POST"]);
    expect(calls[0]!.headers["x-rundeck-auth-token"]).toBe("rdt");
    expect(calls[0]!.headers["content-type"]).toBe("application/x-rundeck-data-password");
    expect(calls[0]!.body).toBe(VARS.API_KEY);
  });
});

// ── Platforms ────────────────────────────────────────────────────────────────
describe("Hasura Cloud", () => {
  it("resolves the tenant and upserts envs with the current hash", async () => {
    on("POST", "https://data.pro.hasura.io/v1/graphql", (x) => {
      if (x.body.includes("projects(where")) return { json: { data: { projects: [{ id: "p1", tenant: { id: "t1" } }] } } };
      if (x.body.includes("getTenantEnv")) return { json: { data: { getTenantEnv: { hash: "h1" } } } };
      return { json: { data: { updateTenantEnv: { hash: "h2" } } } };
    });
    await getDestination("hasura-cloud")!.setVariables(ctx({ token: "pat1" }), { projectId: "p1" }, VARS, { redeploy: false });
    expect(calls[0]!.headers.authorization).toBe("pat pat1");
    const m = body(calls[2]!);
    expect(m.query).toContain("updateTenantEnv");
    expect(m.variables).toEqual({ t: "t1", h: "h1", e: [{ key: "API_KEY", value: VARS.API_KEY }, { key: "OTHER_KEY", value: VARS.OTHER_KEY }] });
  });
});

describe("Humanitec", () => {
  it("PATCHes env values and POSTs missing ones as secrets", async () => {
    const base = "https://api.humanitec.io/orgs/o/apps/a/envs/prod/values";
    on("PATCH", `${base}/API_KEY`);
    on("PATCH", `${base}/OTHER_KEY`, () => ({ status: 404, json: {} }));
    on("POST", base);
    await getDestination("humanitec")!.setVariables(ctx({ token: "hum" }, { org: "o" }), { app: "a", env: "prod" }, VARS, { redeploy: false });
    expect(calls[0]!.headers.authorization).toBe("Bearer hum");
    expect(body(calls[2]!)).toMatchObject({ key: "OTHER_KEY", value: VARS.OTHER_KEY, is_secret: true });
  });
});

describe("Northflank", () => {
  it("merges into the secret group's variables", async () => {
    const url = "https://api.northflank.com/v1/projects/p/secrets/g";
    on("GET", `${url}/details`, () => ({ json: { data: { secrets: { variables: { KEEP: "k", API_KEY: "old" } } } } }));
    on("PATCH", url);
    await getDestination("northflank")!.setVariables(ctx({ token: "nf" }), { projectId: "p", secretGroupId: "g" }, VARS, { redeploy: false });
    expect(writes()[0]!.headers.authorization).toBe("Bearer nf");
    expect(body(writes()[0]!)).toEqual({ secrets: { variables: { KEEP: "k", ...VARS } } });
  });
});

describe("Qovery", () => {
  it("updates own-scope secrets by ID, ignores inherited ones, creates the rest", async () => {
    const base = "https://api.qovery.com/environment/env-1/secret";
    on("GET", base, () => ({ json: { results: [{ id: "q1", key: "API_KEY", scope: "ENVIRONMENT" }, { id: "q2", key: "OTHER_KEY", scope: "PROJECT" }] } }));
    on("PUT", `${base}/q1`);
    on("POST", base);
    await getDestination("qovery")!.setVariables(ctx({ token: "qv" }), { scope: "environment", id: "env-1" }, VARS, { redeploy: false });
    expect(writes().map((x) => `${x.method} ${x.url}`)).toEqual([`PUT ${base}/q1`, `POST ${base}`]);
    expect(writes()[0]!.headers.authorization).toBe("Token qv");
    expect(body(writes()[1]!)).toEqual({ key: "OTHER_KEY", value: VARS.OTHER_KEY });
  });
});

describe("Laravel Forge", () => {
  it("edits only the given keys in the .env file", async () => {
    const url = "https://forge.laravel.com/api/orgs/acme/servers/1/sites/2/environment";
    on("GET", url, () => ({ json: { data: { attributes: { content: "# app\nAPP_ENV=production\nAPI_KEY=old\nMULTI=\"a\nb\"\n" } } } }));
    on("PUT", url);
    await getDestination("laravel-forge")!.setVariables(ctx({ token: "lf" }, { org: "acme" }), { serverId: "1", siteId: "2" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    expect(put.headers.authorization).toBe("Bearer lf");
    expect(body(put).environment).toBe(`# app\nAPP_ENV=production\nAPI_KEY='${VARS.API_KEY}'\nMULTI="a\nb"\nOTHER_KEY='${VARS.OTHER_KEY}'\n`);
  });
  it("dotenv upsert replaces multi-line values and quotes safely", () => {
    expect(upsertDotenv('A=1\nK="x\ny"\nB=2', { K: "it's" })).toBe('A=1\nK="it\'s"\nB=2');
    expect(upsertDotenv("export K=1", { K: "$x" })).toBe("export K='$x'");
  });
});

describe("Windmill", () => {
  it("updates existing secret variables and creates new ones under the path prefix", async () => {
    const ws = "https://app.windmill.dev/api/w/main/variables";
    on("GET", `${ws}/exists/f/prod/API_KEY`, () => ({ json: true }));
    on("GET", `${ws}/exists/f/prod/OTHER_KEY`, () => ({ json: false }));
    on("POST", `${ws}/update/f/prod/API_KEY`);
    on("POST", `${ws}/create`);
    await getDestination("windmill")!.setVariables(ctx({ token: "wm" }), { workspace: "main", path: "f/prod" }, VARS, { redeploy: false });
    expect(writes().map((x) => x.url)).toEqual([`${ws}/update/f/prod/API_KEY`, `${ws}/create`]);
    expect(writes()[0]!.headers.authorization).toBe("Bearer wm");
    expect(body(writes()[1]!)).toMatchObject({ path: "f/prod/OTHER_KEY", value: VARS.OTHER_KEY, is_secret: true });
  });
});

describe("Checkly", () => {
  it("PUTs locked secret globals, POSTing on 404", async () => {
    on("PUT", "https://api.checklyhq.com/v1/variables/API_KEY");
    on("PUT", "https://api.checklyhq.com/v1/variables/OTHER_KEY", () => ({ status: 404, json: {} }));
    on("POST", "https://api.checklyhq.com/v1/variables");
    await getDestination("checkly")!.setVariables(ctx({ token: "ck" }, { accountId: "acc-1" }), {}, VARS, { redeploy: false });
    expect(calls.map((x) => x.method)).toEqual(["PUT", "PUT", "POST"]);
    expect(calls[0]!.headers.authorization).toBe("Bearer ck");
    expect(calls[0]!.headers["x-checkly-account"]).toBe("acc-1");
    expect(body(calls[2]!)).toEqual({ key: "OTHER_KEY", value: VARS.OTHER_KEY, secret: true, locked: true });
  });
});

describe("Zabbix", () => {
  it("updates existing host macros and creates missing ones as secret text", async () => {
    on("POST", "https://zbx.example.com/api_jsonrpc.php", (x) => {
      const m = body(x).method;
      if (m === "usermacro.get") return { json: { jsonrpc: "2.0", result: [{ macro: "{$API_KEY}", hostmacroid: "11" }], id: 1 } };
      return { json: { jsonrpc: "2.0", result: {}, id: 1 } };
    });
    await getDestination("zabbix")!.setVariables(ctx({ token: "zt" }, { baseUrl: "https://zbx.example.com" }), { hostId: "10084" }, VARS, { redeploy: false });
    expect(calls[0]!.headers.authorization).toBe("Bearer zt");
    expect(body(calls[0]!).params.filter).toEqual({ macro: ["{$API_KEY}", "{$OTHER_KEY}"] });
    expect(body(calls[1]!)).toMatchObject({ method: "usermacro.update", params: { hostmacroid: "11", value: VARS.API_KEY, type: 1 } });
    expect(body(calls[2]!)).toMatchObject({ method: "usermacro.create", params: { hostid: "10084", macro: "{$OTHER_KEY}", value: VARS.OTHER_KEY, type: 1 } });
  });
  it("surfaces JSON-RPC errors", async () => {
    on("POST", "https://zbx.example.com/api_jsonrpc.php", () => ({ json: { jsonrpc: "2.0", error: { message: "No permissions" }, id: 1 } }));
    await expect(getDestination("zabbix")!.setVariables(ctx({ token: "zt" }, { baseUrl: "https://zbx.example.com" }), {}, VARS, { redeploy: false })).rejects.toThrow(/No permissions/);
  });
});

describe("Camunda", () => {
  it("PUTs existing connector secrets and POSTs new ones", async () => {
    on("POST", "https://login.cloud.camunda.io/oauth/token", () => ({ json: { access_token: "cam" } }));
    const base = "https://api.cloud.camunda.io/clusters/c1/secrets";
    on("GET", base, () => ({ json: { API_KEY: "old", UNRELATED: "x" } }));
    on("PUT", `${base}/API_KEY`);
    on("POST", base);
    await getDestination("camunda")!.setVariables(ctx({ clientSecret: "cs" }, { clientId: "ci" }), { clusterId: "c1" }, VARS, { redeploy: false });
    const w = writes().slice(1);
    expect(w.map((x) => `${x.method} ${x.url}`)).toEqual([`PUT ${base}/API_KEY`, `POST ${base}`]);
    expect(w[0]!.headers.authorization).toBe("Bearer cam");
    expect(body(w[1]!)).toEqual({ secretName: "OTHER_KEY", secretValue: VARS.OTHER_KEY });
  });
});

describe("Portainer", () => {
  const c = ctx({ token: "ptr" }, { baseUrl: "https://portainer.example.com" });
  it("file stack: merges env and resends the compose file", async () => {
    on("GET", "https://portainer.example.com/api/stacks/5/file", () => ({ json: { StackFileContent: "services: {}" } }));
    on("GET", "https://portainer.example.com/api/stacks/5", () => ({ json: { Id: 5, Name: "web", Type: 2, EndpointId: 3, Env: [{ name: "KEEP", value: "k" }, { name: "API_KEY", value: "old" }], Option: { Prune: false } } }));
    on("PUT", "https://portainer.example.com/api/stacks/5?endpointId=3");
    await getDestination("portainer")!.setVariables(c, { stackId: "5" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    expect(put.headers["x-api-key"]).toBe("ptr");
    expect(body(put)).toEqual({ env: [{ name: "KEEP", value: "k" }, { name: "API_KEY", value: VARS.API_KEY }, { name: "OTHER_KEY", value: VARS.OTHER_KEY }], stackFileContent: "services: {}", prune: false });
  });
  it("git stack: posts to /git with the stack's git settings", async () => {
    on("GET", "https://portainer.example.com/api/stacks/6", () => ({ json: { Id: 6, Name: "g", Type: 1, EndpointId: 1, Env: [], GitConfig: { ReferenceName: "refs/heads/main" } } }));
    on("POST", "https://portainer.example.com/api/stacks/6/git?endpointId=1");
    await getDestination("portainer")!.setVariables(c, { stackId: "6" }, { API_KEY: "a$b" }, { redeploy: false });
    expect(body(writes()[0]!)).toMatchObject({ env: [{ name: "API_KEY", value: "a$b" }], repositoryReferenceName: "refs/heads/main", repositoryAuthentication: false });
  });
  it("encodes compose values for the dotenv parser", () => {
    expect(encodePortainerValue("a$b", 2)).toBe("a$$b");
    expect(encodePortainerValue(" x", 2)).toBe('" x"');
    expect(encodePortainerValue("a$b", 1)).toBe("a$b");
  });
});

describe("Cloud 66", () => {
  it("PUTs existing env vars and POSTs on 404", async () => {
    const base = "https://app.cloud66.com/api/3/stacks/stk/environments";
    on("PUT", `${base}/API_KEY`);
    on("PUT", `${base}/OTHER_KEY`, () => ({ status: 404, json: {} }));
    on("POST", base);
    await getDestination("cloud66")!.setVariables(ctx({ token: "c66" }), { stackId: "stk" }, VARS, { redeploy: false });
    expect(calls.map((x) => x.method)).toEqual(["PUT", "PUT", "POST"]);
    expect(calls[0]!.headers.authorization).toBe("Bearer c66");
    expect(body(calls[2]!)).toEqual({ key: "OTHER_KEY", value: VARS.OTHER_KEY });
  });
});

describe("Trigger.dev", () => {
  it("imports only the given variables with override", async () => {
    on("POST", "https://api.trigger.dev/api/v1/projects/proj_1/envvars/prod/import");
    await getDestination("trigger-dev")!.setVariables(ctx({ token: "tr_pat_x" }), { projectRef: "proj_1", environment: "prod" }, VARS, { redeploy: false });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.headers.authorization).toBe("Bearer tr_pat_x");
    expect(body(calls[0]!)).toEqual({ variables: VARS, override: true, isSecret: true });
  });
});

// ── Password managers / config management ────────────────────────────────────
describe("1Password Connect", () => {
  const c = ctx({ token: "op" }, { baseUrl: "https://op.example.com" });
  it("patches the value field of an existing item and creates missing items", async () => {
    const v = "https://op.example.com/v1/vaults/vlt";
    on("GET", `${v}/items?filter=`, (x) => ({ json: decodeURIComponent(x.url).includes('"API_KEY"') ? [{ id: "i1", title: "API_KEY" }] : [] }));
    on("GET", `${v}/items/i1`, () => ({ json: { id: "i1", fields: [{ id: "f-notes", label: "notesPlain" }, { id: "f-val", label: "value", type: "CONCEALED" }] } }));
    on("PATCH", `${v}/items/i1`);
    on("POST", `${v}/items`);
    await getDestination("1password")!.setVariables(c, { vaultId: "vlt" }, VARS, { redeploy: false });
    const [patch, post] = writes();
    expect(patch!.headers.authorization).toBe("Bearer op");
    expect(body(patch!)).toEqual([{ op: "replace", path: "/fields/f-val/value", value: VARS.API_KEY }]);
    expect(body(post!)).toMatchObject({ title: "OTHER_KEY", category: "API_CREDENTIAL", vault: { id: "vlt" }, fields: [{ label: "value", type: "CONCEALED", value: VARS.OTHER_KEY }] });
    expect(calls[0]!.url).toContain(encodeURIComponent('title eq "API_KEY"'));
  });
});

describe("Keeper", () => {
  it("updates existing records and adds new ones with base64-encoded passwords", async () => {
    const cmds: string[] = [];
    on("POST", "https://keeper.example.com/api/v1/executecommand", (x) => {
      const cmd = body(x).command as string;
      cmds.push(cmd);
      if (cmd.startsWith("ls ")) return { json: { status: "success", data: [{ type: "record", uid: "rec1", title: "API_KEY" }] } };
      return { json: { status: "success", data: {} } };
    });
    await getDestination("keeper")!.setVariables(ctx({ apiKey: "kk" }, { baseUrl: "https://keeper.example.com" }), { folderUid: "fold1" }, VARS, { redeploy: false });
    expect(calls[0]!.headers["api-key"]).toBe("kk");
    const b64 = (s: string) => Buffer.from(s).toString("base64");
    expect(cmds).toEqual([
      "sync-down",
      "ls --format=json fold1",
      `record-update -f --record=rec1 'password=$BASE64:${b64(VARS.API_KEY)}'`,
      `record-add -f --folder=fold1 --record-type=login --title='OTHER_KEY' 'password=$BASE64:${b64(VARS.OTHER_KEY)}'`,
    ]);
    for (const cmd of cmds) for (const v of Object.values(VARS)) expect(cmd).not.toContain(v);
  });
});

describe("Chef data bags", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const c = ctx({ privateKey: pem, dataBagSecret: "bag-secret" }, { serverUrl: "https://chef.example.com", organization: "acme", userId: "keysquid" });
  it("merges encrypted values into the item with v1.3 signed headers", async () => {
    const url = "https://chef.example.com/organizations/acme/data/secrets/prod";
    on("GET", url, () => ({ json: { id: "prod", KEEP: "k" } }));
    on("PUT", url);
    await getDestination("chef")!.setVariables(c, { dataBag: "secrets", item: "prod" }, VARS, { redeploy: false });
    const put = writes()[0]!;
    const sent = body(put);
    expect(sent.id).toBe("prod");
    expect(sent.KEEP).toBe("k");
    expect(put.body).not.toContain(VARS.API_KEY);
    // Decrypt like Chef::EncryptedDataBagItem (v3) would.
    const e = sent.API_KEY;
    expect(e).toMatchObject({ version: 3, cipher: "aes-256-gcm" });
    const d = createDecipheriv("aes-256-gcm", createHash("sha256").update("bag-secret").digest(), Buffer.from(e.iv, "base64"));
    d.setAuthTag(Buffer.from(e.auth_tag, "base64"));
    expect(JSON.parse(Buffer.concat([d.update(Buffer.from(e.encrypted_data, "base64")), d.final()]).toString()).json_wrapper).toBe(VARS.API_KEY);
    // Signature check over the documented 1.3 canonical request.
    const h = put.headers;
    const sig = Object.keys(h).filter((k) => k.startsWith("x-ops-authorization-")).sort((a, b) => Number(a.split("-").pop()) - Number(b.split("-").pop())).map((k) => h[k]).join("");
    const canonical = ["Method:PUT", "Path:/organizations/acme/data/secrets/prod", `X-Ops-Content-Hash:${createHash("sha256").update(put.body).digest("base64")}`, "X-Ops-Sign:version=1.3", `X-Ops-Timestamp:${h["x-ops-timestamp"]}`, "X-Ops-UserId:keysquid", "X-Ops-Server-API-Version:1"].join("\n");
    expect(createVerify("RSA-SHA256").update(canonical).verify(publicKey, sig, "base64")).toBe(true);
  });
  it("creates the item when missing", async () => {
    on("GET", /data\/secrets\/new$/, () => ({ status: 404, json: {} }));
    on("POST", "https://chef.example.com/organizations/acme/data/secrets");
    await getDestination("chef")!.setVariables(c, { dataBag: "secrets", item: "new" }, { API_KEY: "v" }, { redeploy: false });
    expect(body(writes()[0]!).id).toBe("new");
  });
  it("encrypts with a fresh IV each time", () => {
    expect(chefEncrypt("x", "s").iv).not.toBe(chefEncrypt("x", "s").iv);
  });
});

describe("secret values never appear in URLs", () => {
  it("holds for the calls made above (spot check)", async () => {
    on("POST", "https://circleci.com/api/v2/project/gh/o/r/envvar");
    await getDestination("circleci")!.setVariables(ctx({ token: "t" }), { kind: "project", projectSlug: "gh/o/r" }, VARS, { redeploy: false });
    noSecretsInUrls();
  });
});
