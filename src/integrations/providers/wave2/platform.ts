import { createHash } from "node:crypto";
import { http, bearer, basic, need, requireField } from "../../http";
import { googleAccessToken, parseServiceAccount } from "../../google-auth";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { EXPIRY_FIELD, hoursToSeconds, isoIn } from "../../limits-util";
import { csv, idHint, idSeg, vendorOrigin } from "./util";

// ── Google Cloud service account keys ────────────────────────────────────────
const IAM = "https://iam.googleapis.com/v1";
const SA_EMAIL = /^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$|^[a-z0-9-]+@(appspot|developer)\.gserviceaccount\.com$|^\d+-compute@developer\.gserviceaccount\.com$/;
const GCP_KEY_NAME = /^projects\/[a-z0-9-:.]+\/serviceAccounts\/[^/]+\/keys\/[0-9a-f]+$/;

function saEmail(v: string | undefined) {
  const s = (v ?? "").trim().toLowerCase();
  if (!SA_EMAIL.test(s)) throw new IntegrationError("Enter the service account's email, e.g. app@my-project.iam.gserviceaccount.com.");
  return s;
}

export const gcpServiceAccountKey: ProviderDefinition = {
  id: "gcp-service-account-key",
  name: "Google Cloud service account key",
  category: "cloud",
  color: "#4285F4",
  description: "JSON keys for a GCP service account, created and deleted through the IAM API (up to 10 per account).",
  docsUrl: "https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys/create",
  mode: "automatic",
  connectFields: [
    {
      key: "serviceAccountJson",
      label: "Rotator service account key (JSON)",
      type: "textarea",
      secret: true,
      required: true,
      help: "A separate service account that holds Service Account Key Admin on the accounts it rotates.",
    },
  ],
  secretFields: [{ key: "serviceAccountEmail", label: "Service account to rotate", required: true, placeholder: "app@my-project.iam.gserviceaccount.com" }],
  outputs: [{ key: "credentialsJson", label: "Key file (JSON)", defaultEnv: "GOOGLE_APPLICATION_CREDENTIALS_JSON" }],
  setup: [
    "Create a service account “keysquid-rotator” in any project. Create one JSON key for it and paste it here.",
    "On each service account Keysquid should rotate (not the project), grant keysquid-rotator the role Service Account Key Admin (roles/iam.serviceAccountKeyAdmin).",
    "If your org enforces iam.disableServiceAccountKeyCreation, Keysquid can't create keys; consider Workload Identity Federation instead.",
  ],
  async validate({ credential }) {
    const sa = parseServiceAccount(requireField(credential, "serviceAccountJson"));
    await googleAccessToken(credential.serviceAccountJson!);
    return { account: sa.client_email };
  },
  async create({ credential, secretConfig }) {
    const email = saEmail(secretConfig.serviceAccountEmail);
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    const { data } = await http<{ name: string; privateKeyData: string }>(`${IAM}/projects/-/serviceAccounts/${encodeURIComponent(email)}/keys`, {
      method: "POST",
      headers: bearer(token),
      json: { privateKeyType: "TYPE_GOOGLE_CREDENTIALS_FILE", keyAlgorithm: "KEY_ALG_RSA_2048" },
    });
    if (!data?.name || !data.privateKeyData) throw new IntegrationError("Google didn't return the new key.");
    const json = Buffer.from(data.privateKeyData, "base64").toString("utf8");
    return { values: { credentialsJson: json }, externalId: data.name, meta: { serviceAccountEmail: email } };
  },
  async revoke({ credential }, { externalId }) {
    if (!GCP_KEY_NAME.test(externalId)) throw new IntegrationError("That doesn't look like a service account key name (projects/…/serviceAccounts/…/keys/…).");
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    await http(`${IAM}/${externalId.split("/").map(encodeURIComponent).join("/")}`, { method: "DELETE", headers: bearer(token), okStatuses: [404] });
  },
  async listKeys({ credential, secretConfig }) {
    const email = saEmail(secretConfig.serviceAccountEmail);
    const token = await googleAccessToken(requireField(credential, "serviceAccountJson"));
    const { data } = await http<{ keys?: { name: string; validAfterTime?: string; validBeforeTime?: string; disabled?: boolean }[] }>(
      `${IAM}/projects/-/serviceAccounts/${encodeURIComponent(email)}/keys?keyTypes=USER_MANAGED`,
      { headers: bearer(token) },
    );
    return (data.keys ?? []).map((k): ProviderKey => ({
      externalId: k.name,
      hint: idHint(k.name.split("/").pop() ?? ""),
      createdAt: k.validAfterTime,
      status: k.disabled ? "disabled" : k.validBeforeTime && new Date(k.validBeforeTime).getTime() < Date.now() ? "expired" : "active",
      scope: email,
      meta: { serviceAccountEmail: email },
    }));
  },
};

// ── Cloudflare R2 S3 access keys ─────────────────────────────────────────────
// An R2 access key is an API token: Access Key ID = token id, Secret = sha256(token value).
const CF = "https://api.cloudflare.com/client/v4";
const R2_GROUPS = { read: "Workers R2 Storage Bucket Item Read", write: "Workers R2 Storage Bucket Item Write" } as const;

function r2Tokens(config: Record<string, string>) {
  const account = idSeg(config.accountId, "Account ID", /^[0-9a-f]{32}$/);
  return config.tokenOwner === "user" ? `${CF}/user/tokens` : `${CF}/accounts/${account}/tokens`;
}

export const cloudflareR2: ProviderDefinition = {
  id: "cloudflare-r2-access-key",
  name: "Cloudflare R2 access key",
  category: "cloud",
  color: "#F38020",
  description: "S3-compatible access key pairs for R2 buckets (backed by Cloudflare API tokens), with old and new overlapping.",
  docsUrl: "https://developers.cloudflare.com/r2/api/tokens/",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "accountId", label: "Account ID", required: true, placeholder: "32 hex characters" },
    { key: "token", label: "Token-management API token", type: "password", secret: true, required: true },
    {
      key: "tokenOwner",
      label: "Create keys as",
      type: "select",
      default: "account",
      options: [
        { value: "account", label: "Account-owned tokens (recommended)" },
        { value: "user", label: "User-owned tokens" },
      ],
    },
  ],
  secretFields: [
    { key: "buckets", label: "Buckets", placeholder: "my-bucket, assets", help: "Comma separated. Leave empty for every bucket in the account." },
    { key: "access", label: "Access", type: "select", default: "write", options: [{ value: "write", label: "Object read & write" }, { value: "read", label: "Object read only" }] },
    { key: "jurisdiction", label: "Jurisdiction", type: "select", default: "default", options: ["default", "eu", "fedramp"].map((v) => ({ value: v, label: v })) },
  ],
  outputs: [
    { key: "accessKeyId", label: "Access key ID", defaultEnv: "R2_ACCESS_KEY_ID" },
    { key: "secretAccessKey", label: "Secret access key", defaultEnv: "R2_SECRET_ACCESS_KEY" },
    { key: "endpoint", label: "S3 endpoint", defaultEnv: "R2_ENDPOINT" },
  ],
  setup: [
    "Create an API token for Keysquid with only Account → Account API Tokens → Edit (or User → API Tokens → Edit if you pick user-owned tokens).",
    "Copy your account ID from the R2 overview page.",
    "Each rotation creates a new token limited to the buckets you list, then deletes the old one after the grace period.",
  ],
  async validate({ credential, config }) {
    await http(`${r2Tokens(config)}/permission_groups`, { headers: bearer(requireField(credential, "token")) });
    return { account: config.accountId };
  },
  async create({ credential, config, secretConfig, newKeyName, limits = {} }) {
    const auth = bearer(requireField(credential, "token"));
    const account = requireField(config, "accountId");
    const groupName = R2_GROUPS[secretConfig.access === "read" ? "read" : "write"];
    const { data: groups } = await http<{ result?: { id: string; name: string }[] }>(`${r2Tokens(config)}/permission_groups`, { headers: auth });
    const group = groups.result?.find((g) => g.name === groupName);
    if (!group) throw new IntegrationError(`Cloudflare has no “${groupName}” permission group for this token.`);
    const jur = ["eu", "fedramp"].includes(secretConfig.jurisdiction ?? "") ? secretConfig.jurisdiction! : "default";
    const buckets = csv(secretConfig.buckets);
    for (const b of buckets) if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(b)) throw new IntegrationError(`“${b}” isn't a valid R2 bucket name.`);
    const resources: Record<string, unknown> = buckets.length
      ? Object.fromEntries(buckets.map((b) => [`com.cloudflare.edge.r2.bucket.${account}_${jur}_${b}`, "*"]))
      : { [`com.cloudflare.api.account.${account}`]: { "com.cloudflare.edge.r2.bucket.*": "*" } };
    const ttl = hoursToSeconds(limits.expireHours);
    const { data } = await http<{ result: { id: string; value: string } }>(r2Tokens(config), {
      method: "POST",
      headers: auth,
      json: { name: newKeyName.slice(0, 120), policies: [{ effect: "allow", resources, permission_groups: [{ id: group.id }] }], ...(ttl ? { expires_on: isoIn(ttl) } : {}) },
    });
    if (!data?.result?.id || !data.result.value) throw new IntegrationError("Cloudflare didn't return the new token.");
    const host = jur === "default" ? `${account}.r2.cloudflarestorage.com` : `${account}.${jur}.r2.cloudflarestorage.com`;
    return {
      values: { accessKeyId: data.result.id, secretAccessKey: createHash("sha256").update(data.result.value).digest("hex"), endpoint: `https://${host}` },
      externalId: data.result.id,
    };
  },
  async revoke({ credential, config }, { externalId }) {
    await http(`${r2Tokens(config)}/${idSeg(externalId, "Token ID", /^[A-Za-z0-9]+$/)}`, { method: "DELETE", headers: bearer(requireField(credential, "token")), okStatuses: [404] });
  },
  limits: {
    summary: "Cloudflare can expire each R2 token on its own.",
    fields: [{ ...EXPIRY_FIELD, createOnly: true }],
    async apply() {
      // Expiry is set at creation.
    },
  },
  async listKeys({ credential, config }) {
    const out: ProviderKey[] = [];
    for (let page = 1; page <= 10; page++) {
      const { data } = await http<{ result?: { id: string; name: string; status: string; issued_on?: string; last_used_on?: string | null; expires_on?: string | null; policies?: { resources?: Record<string, unknown> }[] }[]; result_info?: { total_pages?: number } }>(
        `${r2Tokens(config)}?per_page=50&page=${page}`,
        { headers: bearer(requireField(credential, "token")) },
      );
      for (const t of data.result ?? []) {
        // Only tokens that touch R2 are relevant here.
        if (!JSON.stringify(t.policies ?? []).includes("com.cloudflare.edge.r2.")) continue;
        out.push({ externalId: t.id, name: t.name, hint: idHint(t.id), createdAt: t.issued_on, lastUsedAt: t.last_used_on ?? null, status: t.status === "active" ? "active" : t.status === "expired" ? "expired" : "disabled", meta: {} });
      }
      if (!data.result_info?.total_pages || page >= data.result_info.total_pages) break;
    }
    return out;
  },
};

// ── Databricks service principal OAuth secrets ───────────────────────────────
const DBX_DOMAINS = ["cloud.databricks.com", "gcp.databricks.com", "azuredatabricks.net", "databricks.azure.cn", "databricks.azure.us"];
const dbxHost = (config: Record<string, string>) => vendorOrigin(config.workspaceUrl, "Workspace URL", DBX_DOMAINS);

async function dbxAuth(credential: Record<string, string>, config: Record<string, string>) {
  const secret = requireField(credential, "clientSecret", "Rotator OAuth secret");
  const { data } = await http<{ access_token: string }>(`${dbxHost(config)}/oidc/v1/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", scope: "all-apis" },
    headers: basic(requireField(config, "clientId", "Rotator client ID"), secret),
    retry: true,
    untrustedHost: true,
    redact: [secret],
  });
  return bearer(data.access_token);
}
const dbxSecrets = (config: Record<string, string>, spId: string) => `${dbxHost(config)}/api/2.0/accounts/servicePrincipals/${idSeg(spId, "Service principal ID", /^\d+$/)}/credentials/secrets`;

export const databricksSpSecret: ProviderDefinition = {
  id: "databricks-service-principal-secret",
  name: "Databricks service principal secret",
  category: "cloud",
  color: "#FF3621",
  description: "OAuth (M2M) secrets for a Databricks service principal, managed from the workspace. Up to five per principal, so old and new overlap.",
  docsUrl: "https://docs.databricks.com/api/workspace/serviceprincipalsecretsproxy/create",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "workspaceUrl", label: "Workspace URL", required: true, placeholder: "https://dbc-1234abcd-5678.cloud.databricks.com" },
    { key: "clientId", label: "Rotator service principal client ID", required: true, help: "The application ID of a workspace-admin service principal used only by Keysquid." },
    { key: "clientSecret", label: "Rotator OAuth secret", type: "password", secret: true, required: true },
  ],
  secretFields: [
    { key: "servicePrincipalId", label: "Service principal ID to rotate", required: true, placeholder: "e.g. 7426102394761234", help: "The numeric ID from Settings → Identity and access → Service principals (not the application ID)." },
  ],
  outputs: [
    { key: "clientId", label: "Client ID", defaultEnv: "DATABRICKS_CLIENT_ID" },
    { key: "clientSecret", label: "Client secret", defaultEnv: "DATABRICKS_CLIENT_SECRET" },
    { key: "host", label: "Workspace URL", defaultEnv: "DATABRICKS_HOST" },
  ],
  setup: [
    "Create a service principal “keysquid-rotator”, add it to the workspace and make it a workspace admin (needed to manage other principals' secrets).",
    "Generate an OAuth secret for keysquid-rotator and paste its application ID and secret here.",
    "The principal you rotate must also be added to this workspace.",
  ],
  async validate({ credential, config }) {
    const auth = await dbxAuth(credential, config);
    const { data } = await http<{ userName?: string; displayName?: string }>(`${dbxHost(config)}/api/2.0/preview/scim/v2/Me`, { headers: auth, untrustedHost: true });
    return { account: data?.displayName ?? data?.userName };
  },
  async create({ credential, config, secretConfig, limits = {} }) {
    const spId = requireField(secretConfig, "servicePrincipalId", "Service principal ID");
    const auth = await dbxAuth(credential, config);
    const { data: sp } = await http<{ applicationId?: string }>(`${dbxHost(config)}/api/2.0/preview/scim/v2/ServicePrincipals/${idSeg(spId, "Service principal ID", /^\d+$/)}`, { headers: auth, untrustedHost: true });
    if (!sp?.applicationId) throw new IntegrationError("Couldn't find that service principal in this workspace.");
    if (sp.applicationId === config.clientId) throw new IntegrationError("That's Keysquid's own service principal.");
    const ttl = hoursToSeconds(limits.expireHours);
    const { data } = await http<{ id: string; secret: string }>(dbxSecrets(config, spId), { method: "POST", headers: auth, json: ttl ? { lifetime: `${ttl}s` } : {}, untrustedHost: true });
    if (!data?.id || !data.secret) throw new IntegrationError("Databricks didn't return the new secret.");
    return { values: { clientId: sp.applicationId, clientSecret: data.secret, host: dbxHost(config) }, externalId: data.id, meta: { servicePrincipalId: spId } };
  },
  async revoke({ credential, config }, { externalId, meta }) {
    const auth = await dbxAuth(credential, config);
    await http(`${dbxSecrets(config, need(meta, "servicePrincipalId"))}/${idSeg(externalId, "Secret ID")}`, { method: "DELETE", headers: auth, okStatuses: [404], untrustedHost: true });
  },
  limits: {
    summary: "Databricks expires each secret on its own (default 730 days).",
    fields: [{ ...EXPIRY_FIELD, createOnly: true }],
    async apply() {
      // Lifetime is set at creation.
    },
  },
  async listKeys({ credential, config, secretConfig }) {
    const spId = requireField(secretConfig, "servicePrincipalId", "Service principal ID");
    const auth = await dbxAuth(credential, config);
    const out: ProviderKey[] = [];
    let pageToken = "";
    for (let i = 0; i < 10; i++) {
      const { data } = await http<{ secrets?: { id: string; status?: string; create_time?: string; expire_time?: string }[]; next_page_token?: string }>(
        `${dbxSecrets(config, spId)}${pageToken ? `?page_token=${encodeURIComponent(pageToken)}` : ""}`,
        { headers: auth, untrustedHost: true },
      );
      for (const s of data.secrets ?? []) out.push({ externalId: s.id, hint: idHint(s.id), createdAt: s.create_time, status: s.status === "ACTIVE" ? "active" : s.expire_time && new Date(s.expire_time).getTime() < Date.now() ? "expired" : "disabled", scope: s.expire_time ? `expires ${s.expire_time.slice(0, 10)}` : undefined, meta: { servicePrincipalId: spId } });
      if (!data.next_page_token) break;
      pageToken = data.next_page_token;
    }
    return out;
  },
};

// ── Convex deploy keys ───────────────────────────────────────────────────────
const CONVEX = "https://api.convex.dev/v1";
const deploymentSeg = (v: string | undefined) => idSeg(v, "Deployment name", /^[a-z0-9-]+$/);

export const convexDeployKey: ProviderDefinition = {
  id: "convex-access-key",
  name: "Convex deploy key",
  category: "devtools",
  color: "#EE342F",
  description: "Deploy keys for a Convex deployment, created and deleted through the Management API.",
  docsUrl: "https://docs.convex.dev/management-api/create-deploy-key",
  mode: "automatic",
  beta: true,
  connectFields: [{ key: "token", label: "Team access token", type: "password", secret: true, required: true, help: "Team settings → Access tokens, or a personal access token." }],
  secretFields: [
    { key: "deployment", label: "Deployment name", required: true, placeholder: "happy-animal-123" },
    { key: "allowedActions", label: "Allowed actions", placeholder: "Optional, e.g. deployment:deploy", help: "Comma separated. Leave empty for a full deploy key." },
  ],
  outputs: [{ key: "deployKey", label: "Deploy key", defaultEnv: "CONVEX_DEPLOY_KEY" }],
  setup: [
    "In the Convex dashboard → Team settings → Access tokens, create a token for Keysquid.",
    "Copy the deployment name (e.g. happy-animal-123) of each deployment whose deploy key Keysquid should rotate.",
  ],
  async validate({ credential }) {
    const { data } = await http<{ teamId?: number | string; name?: string }>(`${CONVEX}/token_details`, { headers: bearer(requireField(credential, "token")) });
    return { account: data?.name ?? (data?.teamId !== undefined ? `team ${data.teamId}` : undefined) };
  },
  async create({ credential, secretConfig, newKeyName }) {
    const dep = deploymentSeg(secretConfig.deployment);
    const allowed = csv(secretConfig.allowedActions);
    const { data } = await http<{ deployKey: string }>(`${CONVEX}/deployments/${dep}/create_deploy_key`, {
      method: "POST",
      headers: bearer(requireField(credential, "token")),
      json: { name: newKeyName, ...(allowed.length ? { allowedActions: allowed } : {}) },
    });
    if (!data?.deployKey) throw new IntegrationError("Convex didn't return the new deploy key.");
    return { values: { deployKey: data.deployKey }, externalId: newKeyName, meta: { deployment: decodeURIComponent(dep) } };
  },
  async revoke({ credential }, { externalId, meta }) {
    // Convex deletes by the key's unique name (or value; we never keep the value around for this).
    await http(`${CONVEX}/deployments/${deploymentSeg(need(meta, "deployment"))}/delete_deploy_key`, {
      method: "POST",
      headers: bearer(requireField(credential, "token")),
      json: { id: externalId },
      retry: true,
      okStatuses: [404],
    });
  },
  async listKeys({ credential, secretConfig }) {
    const dep = deploymentSeg(secretConfig.deployment);
    const { data } = await http<{ id: string; name: string; creationTime?: number; lastUsedTime?: number | null; expiresAt?: number | null }[]>(`${CONVEX}/deployments/${dep}/list_deploy_keys`, {
      headers: bearer(requireField(credential, "token")),
    });
    const iso = (ms?: number | null) => (typeof ms === "number" ? new Date(ms).toISOString() : undefined);
    return (Array.isArray(data) ? data : []).map((k): ProviderKey => ({
      externalId: k.name,
      name: k.name,
      createdAt: iso(k.creationTime),
      lastUsedAt: iso(k.lastUsedTime) ?? null,
      status: k.expiresAt && k.expiresAt < Date.now() ? "expired" : "active",
      meta: { deployment: decodeURIComponent(dep) },
    }));
  },
};

// ── dbt Cloud service tokens ─────────────────────────────────────────────────
const DBT_DOMAINS = ["getdbt.com", "dbt.com"];
type DbtPermission = { permission_set?: string; project_id?: number | null; all_projects?: boolean; writable_environment_categories?: string[] };

function dbtBase(config: Record<string, string>) {
  const origin = vendorOrigin(config.host || "cloud.getdbt.com", "Access URL", DBT_DOMAINS);
  return `${origin}/api/v3/accounts/${idSeg(config.accountId, "Account ID", /^\d+$/)}/service-tokens`;
}
const dbtAuth = (credential: Record<string, string>) => bearer(requireField(credential, "token", "Admin service token"));

export const dbtServiceToken: ProviderDefinition = {
  id: "dbt-service-token",
  name: "dbt Cloud service token",
  category: "devtools",
  color: "#FF694B",
  description: "Service account tokens, recreated with the same permission sets so old and new overlap.",
  docsUrl: "https://docs.getdbt.com/docs/dbt-apis/service-tokens",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "host", label: "Access URL", default: "cloud.getdbt.com", placeholder: "cloud.getdbt.com or ab123.us1.dbt.com" },
    { key: "accountId", label: "Account ID", required: true, placeholder: "12345" },
    { key: "token", label: "Admin service token", type: "password", secret: true, required: true, help: "A service token with Account Admin (or Security Admin on Enterprise) that Keysquid uses to manage other tokens." },
  ],
  secretFields: [{ key: "sourceTokenId", label: "ID of the token to rotate", required: true, help: "From Account settings → Service tokens. New tokens copy its permission sets." }],
  outputs: [{ key: "token", label: "Service token", defaultEnv: "DBT_CLOUD_API_TOKEN" }],
  setup: [
    "In dbt Cloud → Account settings → Service tokens, create a token for Keysquid with the Security Admin permission set (Account Admin on Team plans).",
    "Note the numeric ID of the token your app uses (in its URL). New tokens copy its permissions.",
  ],
  async validate({ credential, config }) {
    await http(`${dbtBase(config)}/`, { headers: dbtAuth(credential), untrustedHost: true });
    return { account: config.accountId };
  },
  async create({ credential, config, secretConfig, previous, newKeyName }) {
    const base = dbtBase(config);
    const auth = dbtAuth(credential);
    const templateId = idSeg(previous?.externalId ?? secretConfig.sourceTokenId, "Token ID", /^\d+$/);
    const { data: perms } = await http<{ data?: DbtPermission[] }>(`${base}/${templateId}/permissions/`, { headers: auth, untrustedHost: true });
    const accountId = Number(config.accountId);
    const { data } = await http<{ data: { id: number; token_string?: string } }>(`${base}/`, {
      method: "POST",
      headers: auth,
      json: { account_id: accountId, name: newKeyName.slice(0, 250), state: 1 },
      untrustedHost: true,
    });
    if (!data?.data?.id || !data.data.token_string) throw new IntegrationError("dbt Cloud didn't return the new token.");
    const id = data.data.id;
    const copy = (perms.data ?? []).map((p) => ({
      account_id: accountId,
      service_token_id: id,
      permission_set: p.permission_set,
      all_projects: !!p.all_projects,
      ...(p.project_id ? { project_id: p.project_id } : {}),
      ...(p.writable_environment_categories?.length ? { writable_environment_categories: p.writable_environment_categories } : {}),
    }));
    try {
      if (copy.length) await http(`${base}/${id}/permissions/`, { method: "POST", headers: auth, json: copy, untrustedHost: true });
    } catch (e) {
      // Never leave a half-configured token behind.
      await http(`${base}/${id}/`, { method: "DELETE", headers: auth, okStatuses: [404], untrustedHost: true }).catch(() => {});
      throw e;
    }
    return { values: { token: data.data.token_string }, externalId: String(id) };
  },
  async revoke({ credential, config }, { externalId }) {
    await http(`${dbtBase(config)}/${idSeg(externalId, "Token ID", /^\d+$/)}/`, { method: "DELETE", headers: dbtAuth(credential), okStatuses: [404], untrustedHost: true });
  },
  async listKeys({ credential, config }) {
    const { data } = await http<{ data?: { id: number; name?: string; state?: number; created_at?: string; last_used?: string | null }[] }>(`${dbtBase(config)}/`, { headers: dbtAuth(credential), untrustedHost: true });
    return (data.data ?? []).filter((t) => t.state === undefined || t.state === 1).map((t): ProviderKey => ({ externalId: String(t.id), name: t.name, createdAt: t.created_at, lastUsedAt: t.last_used ?? null, meta: {} }));
  },
};
