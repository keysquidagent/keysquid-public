import { createHash, createSign } from "node:crypto";
import { Agent, fetch as undiciFetch } from "undici";
import { http, bearer, basic, redact, requireField } from "../../http";
import { assertHttpsPublicUrl, safeLookup } from "../../ssrf";
import { IntegrationError, type DestinationContext, type DestinationDefinition } from "../../types";
import { assertVarName, azureToken, enc, selfHostedBase, sigV4Headers, vendorUrl } from "./util";

// ── AWS Systems Manager Parameter Store ──────────────────────────────────────
async function ssm<T>(c: DestinationContext, target: string, payload: unknown, secrets: string[] = []): Promise<T> {
  const region = requireField(c.config, "region", "Region");
  if (!/^[a-z]{2}(-[a-z]+)+-\d$/.test(region)) throw new IntegrationError("Region must look like eu-west-1");
  const url = `https://ssm.${region}.amazonaws.com/`;
  const body = JSON.stringify(payload);
  const headers = sigV4Headers({
    method: "POST",
    url,
    region,
    service: "ssm",
    body,
    headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `AmazonSSM.${target}` },
    accessKeyId: requireField(c.credential, "accessKeyId", "Access key ID"),
    secretAccessKey: requireField(c.credential, "secretAccessKey", "Secret access key"),
  });
  // PutParameter with Overwrite is idempotent, so retrying is safe.
  const { data } = await http<T>(url, { method: "POST", headers, body, retry: true, redact: [...secrets, c.credential.secretAccessKey!] });
  return data;
}
function ssmPrefix(target: Record<string, string>) {
  const p = (target.path ?? "").trim();
  if (!p) return "";
  if (!/^\/[A-Za-z0-9_.\-/]*$/.test(p) || p.includes("//")) throw new IntegrationError("Path must start with / and contain only letters, digits, _ . - /");
  return p.endsWith("/") ? p : `${p}/`;
}
export const awsParameterStore: DestinationDefinition = {
  id: "aws-parameter-store",
  name: "AWS Parameter Store",
  color: "#E7157B",
  description: "One SecureString parameter per variable under a path prefix (e.g. /myapp/prod/API_KEY).",
  docsUrl: "https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html",
  connectFields: [
    { key: "accessKeyId", label: "Access key ID", secret: true, required: true },
    { key: "secretAccessKey", label: "Secret access key", type: "password", secret: true, required: true },
    { key: "region", label: "Region", required: true, placeholder: "eu-west-1" },
  ],
  targetFields: [
    { key: "path", label: "Path prefix", placeholder: "/myapp/production/", help: "Parameter name = prefix + variable name." },
    { key: "kmsKeyId", label: "KMS key ID or alias", placeholder: "Optional, defaults to alias/aws/ssm" },
  ],
  setup: [
    "Create an IAM user (or role) whose only policy allows ssm:PutParameter and ssm:DescribeParameters on arn:aws:ssm:<region>:<account>:parameter/myapp/production/*.",
    "If you use a customer-managed KMS key, also allow kms:Encrypt on that key.",
  ],
  async validate(c) {
    await ssm(c, "DescribeParameters", { MaxResults: 1 });
    return {};
  },
  async setVariables(c, target, vars) {
    const prefix = ssmPrefix(target);
    for (const [name, value] of Object.entries(vars)) {
      assertVarName(name);
      await ssm(c, "PutParameter", { Name: `${prefix}${name}`, Value: value, Type: "SecureString", Overwrite: true, ...(target.kmsKeyId ? { KeyId: target.kmsKeyId } : {}) }, [value]);
    }
  },
};

// ── Azure Key Vault ──────────────────────────────────────────────────────────
const KV_SUFFIXES = [".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net", ".vault.microsoftazure.de"];
/** Key Vault secret names allow only letters, digits and dashes. */
export const keyVaultName = (k: string) => {
  const n = k.replace(/_/g, "-");
  if (!/^[0-9A-Za-z-]{1,127}$/.test(n)) throw new IntegrationError(`"${k.slice(0, 64)}" can't be a Key Vault secret name (letters, digits and dashes only).`);
  return n;
};
const AZURE_CONNECT = [
  { key: "tenantId", label: "Directory (tenant) ID", required: true },
  { key: "clientId", label: "Application (client) ID", required: true },
  { key: "clientSecret", label: "Client secret", type: "password" as const, secret: true, required: true },
];
export const azureKeyVault: DestinationDefinition = {
  id: "azure-key-vault",
  name: "Azure Key Vault",
  color: "#0078D4",
  beta: true,
  description: "Sets a new version of one Key Vault secret per variable. Underscores become dashes (API_KEY → API-KEY).",
  docsUrl: "https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/set-secret/set-secret",
  connectFields: [...AZURE_CONNECT, { key: "vaultUrl", label: "Vault URI", type: "url", required: true, placeholder: "https://my-vault.vault.azure.net" }],
  targetFields: [],
  setup: [
    "Register an app in Microsoft Entra ID and create a client secret for it.",
    "On the vault (RBAC permission model), assign the app the built-in role “Key Vault Secrets Officer” scoped to that vault only — or, with access policies, grant only Secret: Set.",
  ],
  async validate(c) {
    vendorUrl(requireField(c.config, "vaultUrl", "Vault URI"), KV_SUFFIXES, "Vault URI");
    await azureToken(c.credential, c.config, "https://vault.azure.net/.default");
    return {};
  },
  async setVariables(c, _target, vars) {
    const base = vendorUrl(requireField(c.config, "vaultUrl", "Vault URI"), KV_SUFFIXES, "Vault URI");
    const names = Object.keys(vars).map(keyVaultName);
    if (new Set(names).size !== names.length) throw new IntegrationError("Two variables map to the same Key Vault secret name after replacing _ with -.");
    const token = await azureToken(c.credential, c.config, "https://vault.azure.net/.default");
    for (const [name, value] of Object.entries(vars)) {
      await http(`${base}/secrets/${enc(keyVaultName(name))}?api-version=7.4`, { method: "PUT", headers: bearer(token), json: { value, tags: { "managed-by": "keysquid" } }, redact: [value] });
    }
  },
};

// ── Azure App Configuration ──────────────────────────────────────────────────
const APPCONFIG_SUFFIXES = [".azconfig.io", ".azconfig.azure.cn", ".azconfig.azure.us"];
export const azureAppConfiguration: DestinationDefinition = {
  id: "azure-app-configuration",
  name: "Azure App Configuration",
  color: "#0078D4",
  beta: true,
  description: "Key-values in an App Configuration store, optionally under a label. Other keys are untouched.",
  docsUrl: "https://learn.microsoft.com/en-us/azure/azure-app-configuration/rest-api-key-value",
  note: "App Configuration stores values in plain text to anyone with Data Reader. For secrets, prefer Key Vault and a Key Vault reference.",
  connectFields: [...AZURE_CONNECT, { key: "endpoint", label: "Store endpoint", type: "url", required: true, placeholder: "https://my-store.azconfig.io" }],
  targetFields: [
    { key: "label", label: "Label", placeholder: "Optional, e.g. production" },
    { key: "prefix", label: "Key prefix", placeholder: "Optional, e.g. myapp:" },
  ],
  setup: ["Register an app in Microsoft Entra ID with a client secret.", "Assign it “App Configuration Data Owner” on this one store (it is the only built-in role that can write key-values)."],
  async validate(c) {
    vendorUrl(requireField(c.config, "endpoint", "Store endpoint"), APPCONFIG_SUFFIXES, "Store endpoint");
    await azureToken(c.credential, c.config, "https://azconfig.io/.default");
    return {};
  },
  async setVariables(c, target, vars) {
    const base = vendorUrl(requireField(c.config, "endpoint", "Store endpoint"), APPCONFIG_SUFFIXES, "Store endpoint");
    const token = await azureToken(c.credential, c.config, "https://azconfig.io/.default");
    const label = target.label?.trim() ? `&label=${enc(target.label.trim())}` : "";
    for (const [name, value] of Object.entries(vars)) {
      const key = `${target.prefix ?? ""}${name}`;
      await http(`${base}/kv/${enc(key)}?api-version=2023-11-01${label}`, {
        method: "PUT",
        headers: { ...bearer(token), "content-type": "application/vnd.microsoft.appconfig.kv+json" },
        body: JSON.stringify({ value, tags: { "managed-by": "keysquid" } }),
        redact: [value],
      });
    }
  },
};

// ── Cloudflare Pages ─────────────────────────────────────────────────────────
const CF = "https://api.cloudflare.com/client/v4";
export const cloudflarePages: DestinationDefinition = {
  id: "cloudflare-pages",
  name: "Cloudflare Pages",
  color: "#F38020",
  description: "Encrypted environment variables for a Pages project (production, preview or both). Other variables are left alone.",
  docsUrl: "https://developers.cloudflare.com/api/resources/pages/subresources/projects/methods/edit/",
  note: "New values apply to the next deployment.",
  connectFields: [
    { key: "token", label: "API token", type: "password", secret: true, required: true, help: "Permission: Account → Cloudflare Pages → Edit." },
    { key: "accountId", label: "Account ID", required: true },
  ],
  targetFields: [
    { key: "project", label: "Pages project name", required: true },
    { key: "environment", label: "Environment", type: "select", default: "production", options: [{ value: "production", label: "Production" }, { value: "preview", label: "Preview" }, { value: "both", label: "Production and preview" }] },
  ],
  setup: ["Create a Cloudflare API token with only Account → Cloudflare Pages → Edit, limited to this account."],
  async validate(c) {
    await http(`${CF}/user/tokens/verify`, { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ result: { name: string }[] }>(`${CF}/accounts/${enc(requireField(c.config, "accountId"))}/pages/projects`, { headers: bearer(c.credential.token!) });
    return data.result.map((p) => ({ label: p.name, target: { project: p.name, environment: "production" } }));
  },
  async setVariables(c, target, vars) {
    const envs = target.environment === "both" ? ["production", "preview"] : [target.environment === "preview" ? "preview" : "production"];
    const env_vars = Object.fromEntries(Object.entries(vars).map(([k, value]) => [k, { type: "secret_text", value }]));
    // PATCH merges env_vars key by key; only a null value deletes, and we never send one.
    await http(`${CF}/accounts/${enc(requireField(c.config, "accountId"))}/pages/projects/${enc(requireField(target, "project"))}`, {
      method: "PATCH",
      headers: bearer(c.credential.token!),
      json: { deployment_configs: Object.fromEntries(envs.map((e) => [e, { env_vars }])) },
      redact: Object.values(vars),
    });
  },
};

// ── Cloudflare Secrets Store ─────────────────────────────────────────────────
export const cloudflareSecretsStore: DestinationDefinition = {
  id: "cloudflare-secrets-store",
  name: "Cloudflare Secrets Store",
  color: "#F38020",
  beta: true,
  description: "Account-level secrets that Workers and AI Gateway bind to. Existing secrets are updated in place.",
  docsUrl: "https://developers.cloudflare.com/api/resources/secrets_store/subresources/stores/subresources/secrets/methods/edit/",
  connectFields: [
    { key: "token", label: "API token", type: "password", secret: true, required: true, help: "Permission: Account → Secrets Store → Edit." },
    { key: "accountId", label: "Account ID", required: true },
  ],
  targetFields: [
    { key: "storeId", label: "Store ID", required: true },
    { key: "scopes", label: "Scopes", default: "workers", help: "Comma separated: workers, ai_gateway, containers." },
  ],
  setup: ["Create a Cloudflare API token with only Account → Secrets Store → Edit."],
  async validate(c) {
    await http(`${CF}/user/tokens/verify`, { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ result: { id: string; name: string }[] }>(`${CF}/accounts/${enc(requireField(c.config, "accountId"))}/secrets_store/stores`, { headers: bearer(c.credential.token!) });
    return data.result.map((s) => ({ label: s.name, target: { storeId: s.id, scopes: "workers" } }));
  },
  async setVariables(c, target, vars) {
    const scopes = (target.scopes || "workers").split(",").map((s) => s.trim()).filter((s) => ["workers", "ai_gateway", "containers"].includes(s));
    if (!scopes.length) throw new IntegrationError("Pick at least one scope: workers, ai_gateway or containers.");
    const base = `${CF}/accounts/${enc(requireField(c.config, "accountId"))}/secrets_store/stores/${enc(requireField(target, "storeId"))}/secrets`;
    const headers = bearer(c.credential.token!);
    for (const name of Object.keys(vars)) assertVarName(name, /^[A-Za-z0-9_-]+$/, "letters, digits, _ and -");
    const existingByName = new Map<string, string>();
    for (let page = 1; page <= 50; page++) {
      const { data } = await http<{ result: { id: string; name: string }[]; result_info?: { total_pages?: number } }>(`${base}?page=${page}&per_page=100`, { headers });
      for (const s of data.result ?? []) existingByName.set(s.name, s.id);
      if (page >= (data.result_info?.total_pages ?? 1)) break;
    }
    for (const [name, value] of Object.entries(vars)) {
      const existingId = existingByName.get(name);
      const existing = existingId ? { id: existingId } : undefined;
      if (existing) await http(`${base}/${enc(existing.id)}`, { method: "PATCH", headers, json: { value, scopes }, redact: [value] });
      else await http(base, { method: "POST", headers, json: [{ name, value, scopes, comment: "Managed by Keysquid" }], redact: [value] });
    }
  },
};

// ── Databricks secret scopes ─────────────────────────────────────────────────
async function databricksToken(c: DestinationContext, base: string) {
  if (c.config.authType !== "oauth") return requireField(c.credential, "token", "Personal access token");
  const id = requireField(c.config, "clientId", "Client ID");
  const secret = requireField(c.credential, "clientSecret", "Client secret");
  const { data } = await http<{ access_token?: string }>(`${base}/oidc/v1/token`, { method: "POST", headers: basic(id, secret), form: { grant_type: "client_credentials", scope: "all-apis" }, untrustedHost: true, retry: true, redact: [secret] });
  if (!data?.access_token) throw new IntegrationError("Databricks returned no access token");
  return data.access_token;
}
export const databricks: DestinationDefinition = {
  id: "databricks",
  name: "Databricks",
  color: "#FF3621",
  beta: true,
  description: "Writes each variable as a key in a Databricks secret scope (put overwrites only that key).",
  docsUrl: "https://docs.databricks.com/api/workspace/secrets/putsecret",
  connectFields: [
    { key: "workspaceUrl", label: "Workspace URL", type: "url", required: true, placeholder: "https://dbc-1234abcd-5678.cloud.databricks.com" },
    { key: "authType", label: "Authentication", type: "select", default: "oauth", options: [{ value: "oauth", label: "Service principal (OAuth M2M)" }, { value: "pat", label: "Personal access token" }] },
    { key: "clientId", label: "Service principal client ID", placeholder: "OAuth only" },
    { key: "clientSecret", label: "OAuth secret", type: "password", secret: true, placeholder: "OAuth only" },
    { key: "token", label: "Personal access token", type: "password", secret: true, placeholder: "PAT only" },
  ],
  targetFields: [{ key: "scope", label: "Secret scope", required: true }],
  setup: [
    "Create a service principal in the workspace and generate an OAuth secret for it.",
    "Give it only WRITE permission on the target scope: databricks secrets put-acl <scope> <application-id> WRITE.",
  ],
  async validate(c) {
    const base = selfHostedBase(c.config, "workspaceUrl", "Workspace URL");
    const token = await databricksToken(c, base);
    await http(`${base}/api/2.0/secrets/scopes/list`, { headers: bearer(token), untrustedHost: true });
    return {};
  },
  async discover(c) {
    const base = selfHostedBase(c.config, "workspaceUrl", "Workspace URL");
    const { data } = await http<{ scopes?: { name: string }[] }>(`${base}/api/2.0/secrets/scopes/list`, { headers: bearer(await databricksToken(c, base)), untrustedHost: true });
    return (data.scopes ?? []).map((s) => ({ label: s.name, target: { scope: s.name } }));
  },
  async setVariables(c, target, vars) {
    const base = selfHostedBase(c.config, "workspaceUrl", "Workspace URL");
    const token = await databricksToken(c, base);
    const scope = requireField(target, "scope");
    for (const [key, value] of Object.entries(vars)) {
      assertVarName(key, /^[A-Za-z0-9_.-]{1,128}$/, "letters, digits, _ . -, max 128");
      await http(`${base}/api/2.0/secrets/put`, { method: "POST", headers: bearer(token), json: { scope, key, string_value: value }, untrustedHost: true, retry: true, redact: [value] });
    }
  },
};

// ── OCI Vault (request signing, draft-cavage HTTP signatures) ────────────────
function ociSign(c: DestinationContext, method: string, url: string, body?: string): Record<string, string> {
  const u = new URL(url);
  const headers: Record<string, string> = { date: new Date().toUTCString(), host: u.host };
  const names = ["(request-target)", "date", "host"];
  if (body !== undefined) {
    headers["x-content-sha256"] = createHash("sha256").update(body, "utf8").digest("base64");
    headers["content-type"] = "application/json";
    headers["content-length"] = String(Buffer.byteLength(body, "utf8"));
    names.push("x-content-sha256", "content-type", "content-length");
  }
  const lines = names.map((n) => (n === "(request-target)" ? `(request-target): ${method.toLowerCase()} ${u.pathname}${u.search}` : `${n}: ${headers[n]}`));
  const signer = createSign("RSA-SHA256");
  signer.update(lines.join("\n"));
  let signature: string;
  try {
    signature = signer.sign(requireField(c.credential, "privateKey", "API signing key")).toString("base64");
  } catch {
    throw new IntegrationError("The OCI API signing key isn't a valid PEM private key.");
  }
  const keyId = `${requireField(c.config, "tenancyId", "Tenancy OCID")}/${requireField(c.config, "userId", "User OCID")}/${requireField(c.config, "fingerprint", "Key fingerprint")}`;
  // `host` and `content-length` are set by fetch itself with identical values.
  delete headers.host;
  delete headers["content-length"];
  return { ...headers, authorization: `Signature version="1",keyId="${keyId}",algorithm="rsa-sha256",headers="${names.join(" ")}",signature="${signature}"` };
}
function ociRegion(c: DestinationContext) {
  const r = requireField(c.config, "region", "Region");
  if (!/^[a-z]{2,3}-[a-z]+-\d$/.test(r)) throw new IntegrationError("Region must look like eu-frankfurt-1");
  return r;
}
async function oci<T>(c: DestinationContext, method: "GET" | "POST" | "PUT", url: string, json?: unknown, secrets: string[] = []) {
  const body = json === undefined ? undefined : JSON.stringify(json);
  const { data } = await http<T>(url, { method, headers: ociSign(c, method, url, body), body, retry: method !== "POST", redact: secrets });
  return data;
}
export const ociVault: DestinationDefinition = {
  id: "oci-vault",
  name: "OCI Vault",
  color: "#C74634",
  beta: true,
  description: "Oracle Cloud Infrastructure Vault secrets: rotates the existing secret's content, or creates it in the vault.",
  docsUrl: "https://docs.oracle.com/en-us/iaas/api/#/en/secretmgmt/20180608/Secret/UpdateSecret",
  connectFields: [
    { key: "tenancyId", label: "Tenancy OCID", required: true, placeholder: "ocid1.tenancy.oc1..…" },
    { key: "userId", label: "User OCID", required: true, placeholder: "ocid1.user.oc1..…" },
    { key: "fingerprint", label: "API key fingerprint", required: true, placeholder: "12:34:56:…" },
    { key: "privateKey", label: "API signing private key (PEM)", type: "textarea", secret: true, required: true },
    { key: "region", label: "Region", required: true, placeholder: "eu-frankfurt-1" },
  ],
  targetFields: [
    { key: "compartmentId", label: "Compartment OCID", required: true },
    { key: "vaultId", label: "Vault OCID", required: true },
    { key: "keyId", label: "Master encryption key OCID", help: "Needed only to create secrets that don't exist yet." },
  ],
  setup: [
    "Create an IAM user (or use a group) for Keysquid and upload an API signing key.",
    "Policy: Allow group keysquid to use secret-family in compartment <name> where target.vault.id = '<vault-ocid>'  (plus 'use keys' on the master key if Keysquid should create new secrets).",
  ],
  async validate(c) {
    const user = requireField(c.config, "userId", "User OCID");
    const data = await oci<{ name?: string }>(c, "GET", `https://identity.${ociRegion(c)}.oci.oraclecloud.com/20160918/users/${enc(user)}`);
    return { account: data?.name };
  },
  async setVariables(c, target, vars) {
    const base = `https://vaults.${ociRegion(c)}.oci.oraclecloud.com/20180608`;
    const compartmentId = requireField(target, "compartmentId", "Compartment OCID");
    const vaultId = requireField(target, "vaultId", "Vault OCID");
    for (const [name, value] of Object.entries(vars)) {
      assertVarName(name);
      const content = Buffer.from(value, "utf8").toString("base64");
      const list = await oci<{ id: string; secretName: string; lifecycleState: string }[]>(c, "GET", `${base}/secrets?compartmentId=${enc(compartmentId)}&vaultId=${enc(vaultId)}&name=${enc(name)}`);
      const existing = list.find((s) => s.secretName === name && s.lifecycleState === "ACTIVE");
      if (existing) {
        await oci(c, "PUT", `${base}/secrets/${enc(existing.id)}`, { secretContent: { contentType: "BASE64", content, stage: "CURRENT" } }, [value, content]);
      } else {
        if (list.some((s) => s.secretName === name)) throw new IntegrationError(`Secret ${name} exists but isn't ACTIVE (state: ${list.find((s) => s.secretName === name)!.lifecycleState}).`);
        const keyId = requireField(target, "keyId", "Master encryption key OCID (needed to create a new secret)");
        await oci(c, "POST", `${base}/secrets`, { compartmentId, vaultId, keyId, secretName: name, description: "Managed by Keysquid", secretContent: { contentType: "BASE64", content } }, [value, content]);
      }
    }
  },
};

// ── OVHcloud Secret Manager (OKMS, mTLS) ─────────────────────────────────────
async function okms<T>(c: DestinationContext, method: "GET" | "POST" | "PUT", url: string, json?: unknown, opts: { okStatuses?: number[]; secrets?: string[] } = {}): Promise<{ status: number; data: T }> {
  assertHttpsPublicUrl(url);
  const cert = requireField(c.credential, "certificate", "Client certificate");
  const key = requireField(c.credential, "privateKey", "Client private key");
  const dispatcher = new Agent({ connect: { lookup: safeLookup as never, cert, key }, headersTimeout: 20_000, bodyTimeout: 20_000 });
  const res = (await undiciFetch(url, {
    method,
    headers: { accept: "application/json", ...(json !== undefined ? { "content-type": "application/json" } : {}) },
    body: json === undefined ? undefined : JSON.stringify(json),
    dispatcher,
    redirect: "manual",
  } as never)) as unknown as Response;
  const text = await res.text();
  if (!res.ok && !opts.okStatuses?.includes(res.status)) {
    throw new IntegrationError(`OVHcloud OKMS ${method} ${new URL(url).pathname} → ${res.status}: ${redact(text.slice(0, 300), opts.secrets ?? [])}`, res.status, res.status >= 500 || res.status === 429);
  }
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, data: data as T };
}
export const ovh: DestinationDefinition = {
  id: "ovh",
  name: "OVHcloud Secret Manager",
  color: "#000E9C",
  beta: true,
  description: "Merges variables into one OKMS secret path (a new version; other keys are kept). Uses check-and-set to avoid lost updates.",
  docsUrl: "https://help.ovhcloud.com/csm/en-secret-manager-getting-started",
  connectFields: [
    { key: "okmsDomain", label: "OKMS endpoint", type: "url", required: true, placeholder: "https://eu-west-rbx.okms.ovh.net" },
    { key: "okmsId", label: "OKMS ID", required: true },
    { key: "certificate", label: "Access certificate (PEM)", type: "textarea", secret: true, required: true },
    { key: "privateKey", label: "Certificate private key (PEM)", type: "textarea", secret: true, required: true },
  ],
  targetFields: [{ key: "path", label: "Secret path", required: true, placeholder: "myapp/production" }],
  setup: [
    "In the OVHcloud Control Panel, create an access certificate for the OKMS domain.",
    "Attach it to an IAM identity whose policy allows only okms:apiovh:secret/get, okms:apiovh:secret/create and okms:apiovh:secret/version/create on this OKMS.",
  ],
  async validate(c) {
    const base = selfHostedBase(c.config, "okmsDomain", "OKMS endpoint");
    await okms(c, "GET", `${base}/api/${enc(requireField(c.config, "okmsId", "OKMS ID"))}/v1/servicekey`);
    return {};
  },
  async setVariables(c, target, vars) {
    const base = `${selfHostedBase(c.config, "okmsDomain", "OKMS endpoint")}/api/${enc(requireField(c.config, "okmsId", "OKMS ID"))}/v2/secret`;
    const path = requireField(target, "path", "Secret path").replace(/^\/+|\/+$/g, "");
    if (path.includes("..")) throw new IntegrationError("Invalid secret path");
    const secrets = Object.values(vars);
    const url = `${base}/${enc(path)}`;
    const cur = await okms<{ metadata?: { currentVersion?: number }; version?: { data?: Record<string, unknown> } }>(c, "GET", `${url}?includeData=true`, undefined, { okStatuses: [404], secrets });
    if (cur.status === 404) {
      await okms(c, "POST", base, { path, version: { data: vars } }, { secrets });
      return;
    }
    const merged = { ...(cur.data?.version?.data ?? {}), ...vars };
    const cas = cur.data?.metadata?.currentVersion;
    await okms(c, "PUT", typeof cas === "number" ? `${url}?cas=${cas}` : url, { version: { data: merged } }, { secrets: [...secrets, ...Object.values(merged).map(String)] });
  },
};
