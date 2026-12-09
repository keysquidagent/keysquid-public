import sodium from "libsodium-wrappers";
import { Agent, fetch as undiciFetch } from "undici";
import { SecretsManagerClient, GetSecretValueCommand, PutSecretValueCommand } from "@aws-sdk/client-secrets-manager";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { http, bearer, requireField, redact } from "../http";
import { googleAccessToken } from "../google-auth";
import { assertHttpsPublicUrl, safeLookup } from "../ssrf";
import { IntegrationError, type DestinationDefinition } from "../types";

// ── GitHub Actions secrets ───────────────────────────────────────────────────
/** owner/name, never "." or ".." as either part (they would change the API path). */
const GH_REPO = /^(?!\.{1,2}\/)[\w.-]+\/(?!\.{1,2}$)[\w.-]+$/;
const GH = { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" };
async function sealForGithub(publicKeyB64: string, value: string) {
  await sodium.ready;
  const pk = sodium.from_base64(publicKeyB64, sodium.base64_variants.ORIGINAL);
  return sodium.to_base64(sodium.crypto_box_seal(sodium.from_string(value), pk), sodium.base64_variants.ORIGINAL);
}

export const githubActions: DestinationDefinition = {
  id: "github-actions",
  name: "GitHub Actions",
  color: "#2088FF",
  description: "Repository or environment secrets, encrypted with the repo's public key.",
  docsUrl: "https://docs.github.com/en/rest/actions/secrets",
  connectFields: [{ key: "token", label: "Fine-grained personal access token", type: "password", secret: true, required: true, help: "Repository permission “Secrets: Read and write” (and “Environments” for environment secrets)." }],
  targetFields: [
    { key: "repo", label: "Repository", required: true, placeholder: "owner/name" },
    { key: "environment", label: "Environment", placeholder: "Optional, e.g. production" },
  ],
  setup: ["Create a fine-grained token limited to the repositories Keysquid should update, with Secrets: read and write."],
  async validate(c) {
    const { data } = await http<{ login: string }>("https://api.github.com/user", { headers: { ...GH, ...bearer(requireField(c.credential, "token")) } });
    return { account: data.login };
  },
  async discover(c) {
    const { data } = await http<{ full_name: string; owner?: { login?: string } }[]>("https://api.github.com/user/repos?per_page=100&sort=updated", { headers: { ...GH, ...bearer(requireField(c.credential, "token")) } });
    return (data ?? []).map((r) => ({ label: r.full_name, group: r.owner?.login, target: { repo: r.full_name } }));
  },
  async readVariables(c, target) {
    // Actions secrets are write-only: GitHub lists names and dates only.
    const repo = requireField(target, "repo");
    if (!GH_REPO.test(repo)) throw new IntegrationError("Repository must look like owner/name.");
    const base = target.environment ? `https://api.github.com/repos/${repo}/environments/${encodeURIComponent(target.environment)}/secrets` : `https://api.github.com/repos/${repo}/actions/secrets`;
    const { data } = await http<{ secrets?: { name: string }[] }>(`${base}?per_page=100`, { headers: { ...GH, ...bearer(requireField(c.credential, "token")) } });
    return (data.secrets ?? []).map((x) => ({ key: x.name, value: null }));
  },
  async setVariables(c, target, vars) {
    const repo = requireField(target, "repo");
    if (!GH_REPO.test(repo)) throw new IntegrationError("Repository must look like owner/name.");
    const base = target.environment
      ? `https://api.github.com/repos/${repo}/environments/${encodeURIComponent(target.environment)}/secrets`
      : `https://api.github.com/repos/${repo}/actions/secrets`;
    const headers = { ...GH, ...bearer(c.credential.token!) };
    const { data: pk } = await http<{ key_id: string; key: string }>(`${base}/public-key`, { headers });
    for (const [name, value] of Object.entries(vars)) {
      await http(`${base}/${encodeURIComponent(name)}`, { method: "PUT", headers, json: { encrypted_value: await sealForGithub(pk.key, value), key_id: pk.key_id } });
    }
  },
};

// ── Cloudflare Workers secrets ───────────────────────────────────────────────
export const cloudflareWorkers: DestinationDefinition = {
  id: "cloudflare-workers",
  name: "Cloudflare Workers",
  color: "#F6821F",
  description: "Worker secrets. Cloudflare deploys a new version immediately.",
  docsUrl: "https://developers.cloudflare.com/api/resources/workers/subresources/scripts/subresources/secrets/methods/update",
  autoDeploysOnChange: true,
  connectFields: [
    { key: "token", label: "API token", type: "password", secret: true, required: true, help: "Permission: Account → Workers Scripts → Edit." },
    { key: "accountId", label: "Account ID", required: true },
  ],
  targetFields: [{ key: "script", label: "Worker name", required: true }],
  setup: ["Create a Cloudflare API token with only Account → Workers Scripts → Edit."],
  async validate(c) {
    await http("https://api.cloudflare.com/client/v4/user/tokens/verify", { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ result: { id: string }[] }>(`https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(requireField(c.config, "accountId"))}/workers/scripts`, { headers: bearer(c.credential.token!) });
    return data.result.map((s) => ({ label: s.id, target: { script: s.id } }));
  },
  async setVariables(c, target, vars) {
    const url = `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(requireField(c.config, "accountId"))}/workers/scripts/${encodeURIComponent(requireField(target, "script"))}/secrets`;
    for (const [name, text] of Object.entries(vars)) {
      await http(url, { method: "PUT", headers: bearer(c.credential.token!), json: { name, text, type: "secret_text" }, redact: [text] });
    }
  },
};

// ── Supabase Edge Function secrets ───────────────────────────────────────────
export const supabaseFunctions: DestinationDefinition = {
  id: "supabase-functions",
  name: "Supabase Edge Functions",
  color: "#3ECF8E",
  description: "Project secrets read by Edge Functions at invocation time.",
  docsUrl: "https://supabase.com/docs/reference/api/v1-bulk-create-secrets",
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true, placeholder: "sbp_…" }],
  targetFields: [{ key: "projectRef", label: "Project ref", required: true }],
  setup: ["Create a Supabase personal access token in Account → Access tokens."],
  async validate(c) {
    await http("https://api.supabase.com/v1/projects", { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ id: string; ref?: string; name: string }[]>("https://api.supabase.com/v1/projects", { headers: bearer(c.credential.token!) });
    return data.map((p) => ({ label: p.name, target: { projectRef: p.ref ?? p.id } }));
  },
  async readVariables(c, target) {
    // The API returns a SHA-256 digest in place of each value, so only names are imported.
    const { data } = await http<{ name: string }[]>(`https://api.supabase.com/v1/projects/${encodeURIComponent(requireField(target, "projectRef"))}/secrets`, { headers: bearer(requireField(c.credential, "token")) });
    return (data ?? []).filter((x) => x?.name).map((x) => ({ key: x.name, value: null }));
  },
  async setVariables(c, target, vars) {
    await http(`https://api.supabase.com/v1/projects/${encodeURIComponent(requireField(target, "projectRef"))}/secrets`, {
      method: "POST",
      headers: bearer(c.credential.token!),
      json: Object.entries(vars).map(([name, value]) => ({ name, value })),
      redact: Object.values(vars),
    });
  },
};

// ── Doppler ──────────────────────────────────────────────────────────────────
export const doppler: DestinationDefinition = {
  id: "doppler",
  name: "Doppler",
  color: "#3391FF",
  description: "Keep a Doppler config in sync, for teams that already read secrets from Doppler.",
  docsUrl: "https://docs.doppler.com/reference/secrets-update",
  connectFields: [{ key: "token", label: "Service token (read/write)", type: "password", secret: true, required: true }],
  targetFields: [
    { key: "project", label: "Project", required: true },
    { key: "config", label: "Config", required: true, placeholder: "prd" },
  ],
  setup: ["Create a read/write service token scoped to the one config Keysquid should update."],
  async validate(c) {
    await http("https://api.doppler.com/v3/me", { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async setVariables(c, target, vars) {
    await http("https://api.doppler.com/v3/configs/config/secrets", {
      method: "POST",
      headers: bearer(c.credential.token!),
      json: { project: requireField(target, "project"), config: requireField(target, "config"), secrets: vars },
      redact: Object.values(vars),
    });
  },
};

// ── AWS Secrets Manager ──────────────────────────────────────────────────────
function sm(c: { credential: Record<string, string>; config: Record<string, string> }) {
  return new SecretsManagerClient({
    region: requireField(c.config, "region"),
    credentials: { accessKeyId: requireField(c.credential, "accessKeyId"), secretAccessKey: requireField(c.credential, "secretAccessKey") },
  });
}
export const awsSecretsManager: DestinationDefinition = {
  id: "aws-secrets-manager",
  name: "AWS Secrets Manager",
  color: "#DD344C",
  description: "Writes a new secret version. JSON secrets are merged key by key.",
  docsUrl: "https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html",
  connectFields: [
    { key: "accessKeyId", label: "Access key ID", secret: true, required: true },
    { key: "secretAccessKey", label: "Secret access key", type: "password", secret: true, required: true },
    { key: "region", label: "Region", required: true, placeholder: "eu-west-1" },
  ],
  targetFields: [
    { key: "secretId", label: "Secret name or ARN", required: true },
    { key: "format", label: "Format", type: "select", default: "json", options: [{ value: "json", label: "JSON object (merge keys)" }, { value: "raw", label: "Plain value (one variable)" }] },
  ],
  setup: ["Use an IAM user allowed only secretsmanager:GetSecretValue and secretsmanager:PutSecretValue on the target secret."],
  async validate(c) {
    const out = await new STSClient({ region: c.config.region, credentials: { accessKeyId: c.credential.accessKeyId!, secretAccessKey: c.credential.secretAccessKey! } }).send(new GetCallerIdentityCommand({}));
    return { account: out.Account };
  },
  async setVariables(c, target, vars) {
    const client = sm(c);
    const SecretId = requireField(target, "secretId");
    let SecretString: string;
    if (target.format === "raw") {
      const vals = Object.values(vars);
      if (vals.length !== 1) throw new IntegrationError("Plain-value secrets hold exactly one variable. Use JSON format for more.");
      SecretString = vals[0]!;
    } else {
      let current: Record<string, unknown> = {};
      try {
        const got = await client.send(new GetSecretValueCommand({ SecretId }));
        if (got.SecretString) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(got.SecretString);
          } catch {
            throw new IntegrationError(`${SecretId} isn't a JSON object. Use the plain-value format, or convert the secret to JSON first.`);
          }
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new IntegrationError(`${SecretId} isn't a JSON object. Use the plain-value format instead.`);
          current = parsed as Record<string, unknown>;
        }
      } catch (e) {
        if (e instanceof IntegrationError) throw e;
        if ((e as { name?: string }).name !== "ResourceNotFoundException") throw new IntegrationError(redact(`Could not read ${SecretId}: ${(e as Error).message}`));
      }
      SecretString = JSON.stringify({ ...current, ...vars });
    }
    await client.send(new PutSecretValueCommand({ SecretId, SecretString }));
  },
};

// ── Google Cloud Secret Manager ──────────────────────────────────────────────
export const googleSecretManager: DestinationDefinition = {
  id: "google-secret-manager",
  name: "Google Secret Manager",
  color: "#34A853",
  description: "Adds a new version to one secret per variable (the variable name is the secret ID).",
  docsUrl: "https://cloud.google.com/secret-manager/docs/reference/rest/v1/projects.secrets/addVersion",
  connectFields: [
    { key: "serviceAccountJson", label: "Service account key (JSON)", type: "textarea", secret: true, required: true, help: "Role: Secret Manager Secret Version Adder." },
    { key: "projectId", label: "Project ID", required: true },
  ],
  targetFields: [],
  setup: ["Create secrets named exactly like the variables you map, then grant a service account roles/secretmanager.secretVersionAdder on them."],
  async validate(c) {
    await googleAccessToken(requireField(c.credential, "serviceAccountJson"));
    return {};
  },
  async setVariables(c, _target, vars) {
    const token = await googleAccessToken(requireField(c.credential, "serviceAccountJson"));
    const project = encodeURIComponent(requireField(c.config, "projectId"));
    for (const [name, value] of Object.entries(vars)) {
      await http(`https://secretmanager.googleapis.com/v1/projects/${project}/secrets/${encodeURIComponent(name)}:addVersion`, {
        method: "POST",
        headers: bearer(token),
        json: { payload: { data: Buffer.from(value).toString("base64") } },
        redact: [value],
      });
    }
  },
};

// ── Kubernetes ───────────────────────────────────────────────────────────────
async function kube(c: { credential: Record<string, string>; config: Record<string, string> }, path: string, init: { method?: string; body?: unknown; contentType?: string } = {}) {
  const base = assertHttpsPublicUrl(requireField(c.config, "apiServer")).toString().replace(/\/+$/, "");
  const ca = c.config.caCert?.trim();
  const dispatcher = new Agent({ connect: { lookup: safeLookup as never, ...(ca ? { ca } : {}) } });
  const res = await undiciFetch(`${base}${path}`, {
    method: init.method ?? "GET",
    headers: { authorization: `Bearer ${requireField(c.credential, "token")}`, accept: "application/json", ...(init.body ? { "content-type": init.contentType ?? "application/json" } : {}) },
    body: init.body ? JSON.stringify(init.body) : undefined,
    dispatcher,
    redirect: "manual",
  } as never);
  const text = await res.text();
  if (!res.ok) throw new IntegrationError(`Kubernetes ${init.method ?? "GET"} ${path} → ${res.status}: ${redact(text.slice(0, 300), [c.credential.token!])}`, res.status, res.status >= 500);
  return text ? JSON.parse(text) : null;
}
export const kubernetes: DestinationDefinition = {
  id: "kubernetes",
  name: "Kubernetes",
  color: "#326CE5",
  description: "Patches keys into a Secret (other keys untouched) and restarts a Deployment.",
  docsUrl: "https://kubernetes.io/docs/reference/kubernetes-api/config-and-storage-resources/secret-v1/",
  connectFields: [
    { key: "apiServer", label: "API server URL", type: "url", required: true, placeholder: "https://k8s.example.com:6443" },
    { key: "caCert", label: "Cluster CA certificate (PEM)", type: "textarea", help: "Only needed if the API server uses a private CA." },
    { key: "token", label: "Service account token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "namespace", label: "Namespace", required: true, default: "default" },
    { key: "secretName", label: "Secret name", required: true },
    { key: "deployment", label: "Deployment to restart", placeholder: "Optional" },
  ],
  setup: ["Create a ServiceAccount with a Role allowing get/patch on the one Secret (and patch on the Deployment to restart).", "The API server must be reachable from the internet over HTTPS."],
  async validate(c) {
    await kube(c, "/version");
    return {};
  },
  async setVariables(c, target, vars, { redeploy }) {
    const ns = encodeURIComponent(requireField(target, "namespace"));
    await kube(c, `/api/v1/namespaces/${ns}/secrets/${encodeURIComponent(requireField(target, "secretName"))}`, {
      method: "PATCH",
      body: { stringData: vars },
      contentType: "application/strategic-merge-patch+json",
    });
    if (redeploy && target.deployment) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    if (!target.deployment) return;
    await kube(c, `/apis/apps/v1/namespaces/${encodeURIComponent(target.namespace!)}/deployments/${encodeURIComponent(target.deployment)}`, {
      method: "PATCH",
      body: { spec: { template: { metadata: { annotations: { "keysquid.com/restartedAt": new Date().toISOString() } } } } },
      contentType: "application/strategic-merge-patch+json",
    });
  },
};

// ── HashiCorp Vault (KV v2) ──────────────────────────────────────────────────
// PATCH with JSON merge-patch updates only the keys we send (Vault ≥ 1.9, token
// needs the "patch" capability). A path that doesn't exist yet is created with
// cas=0 so we never clobber a secret someone else wrote at the same moment.
function vaultBase(c: { config: Record<string, string> }) {
  return requireField(c.config, "address", "Vault address").replace(/\/+$/, "");
}
function vaultHeaders(c: { credential: Record<string, string>; config: Record<string, string> }) {
  return { "X-Vault-Token": requireField(c.credential, "token"), ...(c.config.namespace ? { "X-Vault-Namespace": c.config.namespace } : {}) };
}
const kvPath = (t: Record<string, string>) => {
  const mount = (t.mount || "secret").replace(/^\/+|\/+$/g, "");
  const path = requireField(t, "path", "Path").replace(/^\/+|\/+$/g, "");
  if (/\.\.|\/\//.test(path) || /\.\.|\//.test(mount)) throw new IntegrationError("Invalid Vault path");
  return `${encodeURI(mount)}/data/${path.split("/").map(encodeURIComponent).join("/")}`;
};

export const vault: DestinationDefinition = {
  id: "vault",
  name: "HashiCorp Vault",
  description: "Writes the new key into a KV v2 secret. Only the keys Keysquid manages change; everything else at that path stays.",
  docsUrl: "https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2",
  color: "#000000",
  connectFields: [
    { key: "address", label: "Vault address", type: "url", required: true, placeholder: "https://vault.example.com:8200" },
    { key: "namespace", label: "Namespace", placeholder: "Optional (Vault Enterprise / HCP), e.g. admin" },
    { key: "token", label: "Token", type: "password", secret: true, required: true, help: "A periodic token whose policy allows create, read, update and patch on the paths below." },
  ],
  targetFields: [
    { key: "mount", label: "KV v2 mount", default: "secret", placeholder: "secret" },
    { key: "path", label: "Secret path", required: true, placeholder: "apps/api/production" },
  ],
  setup: [
    "Write a policy with path \"secret/data/apps/api/*\" { capabilities = [\"create\", \"read\", \"update\", \"patch\"] }.",
    "Create a periodic token for it (vault token create -policy=keysquid -period=768h) and paste it here.",
    "Keysquid writes only the variables you map. Your apps keep reading from Vault as they do today.",
  ],
  async validate(c) {
    const { data } = await http<{ data?: { display_name?: string } }>(`${vaultBase(c)}/v1/auth/token/lookup-self`, { headers: vaultHeaders(c), untrustedHost: true });
    return { account: data.data?.display_name };
  },
  async setVariables(c, target, vars) {
    const url = `${vaultBase(c)}/v1/${kvPath(target)}`;
    const res = await http(url, {
      method: "PATCH",
      headers: { ...vaultHeaders(c), "content-type": "application/merge-patch+json" },
      body: JSON.stringify({ data: vars }),
      untrustedHost: true,
      okStatuses: [404],
      redact: Object.values(vars),
    });
    if (res.status === 404) {
      await http(url, { method: "POST", headers: vaultHeaders(c), json: { data: vars, options: { cas: 0 } }, untrustedHost: true, redact: Object.values(vars) });
    }
  },
};

// ── Infisical ────────────────────────────────────────────────────────────────
function infisicalBase(config: Record<string, string>) {
  if (config.region === "self-hosted") return requireField(config, "siteUrl", "Infisical URL").replace(/\/+$/, "");
  return config.region === "eu" ? "https://eu.infisical.com" : "https://us.infisical.com";
}
async function infisicalToken(c: { credential: Record<string, string>; config: Record<string, string> }) {
  const { data } = await http<{ accessToken: string }>(`${infisicalBase(c.config)}/api/v1/auth/universal-auth/login`, {
    method: "POST",
    json: { clientId: requireField(c.credential, "clientId"), clientSecret: requireField(c.credential, "clientSecret") },
    untrustedHost: c.config.region === "self-hosted",
    retry: true,
  });
  if (!data?.accessToken) throw new IntegrationError("Infisical login returned no access token");
  return data.accessToken;
}

export const infisical: DestinationDefinition = {
  id: "infisical",
  name: "Infisical",
  description: "Keeps secrets in an Infisical project and environment up to date, so everything that reads from Infisical gets the new key.",
  docsUrl: "https://infisical.com/docs/api-reference/endpoints/secrets/update",
  color: "#16181D",
  connectFields: [
    { key: "region", label: "Instance", type: "select", default: "us", options: [{ value: "us", label: "Infisical Cloud (US)" }, { value: "eu", label: "Infisical Cloud (EU)" }, { value: "self-hosted", label: "Self-hosted" }] },
    { key: "siteUrl", label: "Infisical URL (self-hosted only)", type: "url", placeholder: "https://infisical.example.com" },
    { key: "clientId", label: "Machine identity client ID", secret: true, required: true },
    { key: "clientSecret", label: "Client secret", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "projectId", label: "Project ID", required: true },
    { key: "environment", label: "Environment slug", required: true, placeholder: "prod" },
    { key: "secretPath", label: "Folder path", default: "/", placeholder: "/" },
  ],
  setup: [
    "In Infisical, create a machine identity with Universal Auth.",
    "Give it a project role that can edit secrets in the environment Keysquid should update, and nothing else.",
    "Create a client secret for it and paste the ID and secret here.",
  ],
  async validate(c) {
    await infisicalToken(c);
    return {};
  },
  async setVariables(c, target, vars) {
    const token = await infisicalToken(c);
    const base = infisicalBase(c.config);
    const self = c.config.region === "self-hosted";
    const scope = { projectId: requireField(target, "projectId"), environment: requireField(target, "environment"), secretPath: target.secretPath || "/" };
    for (const [name, value] of Object.entries(vars)) {
      const url = `${base}/api/v4/secrets/${encodeURIComponent(name)}`;
      const res = await http(url, { method: "PATCH", headers: bearer(token), json: { ...scope, secretValue: value, type: "shared" }, okStatuses: [404], untrustedHost: self, redact: [value, token] });
      if (res.status === 404) await http(url, { method: "POST", headers: bearer(token), json: { ...scope, secretValue: value, type: "shared" }, untrustedHost: self, redact: [value, token] });
    }
  },
};
