import { http, bearer, requireField } from "../../http";
import { IntegrationError, type DestinationContext, type DestinationDefinition } from "../../types";
import { assertVarName, enc, gql, optionalBase, selfHostedBase, upsertDotenv } from "./util";

// ── Hasura Cloud ─────────────────────────────────────────────────────────────
const HASURA = "https://data.pro.hasura.io/v1/graphql";
const hasuraH = (c: DestinationContext) => ({ authorization: `pat ${requireField(c.credential, "token", "Personal access token")}` });
export const hasuraCloud: DestinationDefinition = {
  id: "hasura-cloud",
  name: "Hasura Cloud",
  color: "#1EB4D4",
  beta: true,
  description: "Project environment variables. Hasura applies them with a rolling restart.",
  docsUrl: "https://hasura.io/docs/2.0/api-reference/cloud-api-reference/",
  autoDeploysOnChange: true,
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true }],
  targetFields: [{ key: "projectId", label: "Project ID", required: true }],
  setup: ["Hasura personal access tokens carry your user's access. Create one from an account that is a collaborator with “Manage env vars” on only this project."],
  async validate(c) {
    await gql(HASURA, `query { projects(limit: 1) { id } }`, {}, hasuraH(c));
    return {};
  },
  async discover(c) {
    const r = await gql<{ projects: { id: string; name: string }[] }>(HASURA, `query { projects { id name } }`, {}, hasuraH(c));
    return r.projects.map((p) => ({ label: p.name, target: { projectId: p.id } }));
  },
  async setVariables(c, target, vars) {
    const h = hasuraH(c);
    for (const k of Object.keys(vars)) if (k.startsWith("HASURA_")) throw new IntegrationError(`${k}: HASURA_* variables are reserved by Hasura Cloud.`);
    const r = await gql<{ projects: { id: string; tenant: { id: string } | null }[] }>(HASURA, `query($id: uuid!) { projects(where: { id: { _eq: $id } }) { id tenant { id } } }`, { id: requireField(target, "projectId") }, h);
    const tenantId = r.projects[0]?.tenant?.id;
    if (!tenantId) throw new IntegrationError("Hasura Cloud project not found (or it has no tenant).");
    const env = await gql<{ getTenantEnv: { hash: string } }>(HASURA, `query($t: uuid!) { getTenantEnv(tenantId: $t) { hash } }`, { t: tenantId }, h);
    // updateTenantEnv upserts the listed keys; deletes go through a separate mutation we never call.
    await gql(
      HASURA,
      `mutation($t: uuid!, $h: String!, $e: [UpdateEnvObject!]!) { updateTenantEnv(tenantId: $t, currentHash: $h, envs: $e) { hash } }`,
      { t: tenantId, h: env.getTenantEnv.hash, e: Object.entries(vars).map(([key, value]) => ({ key, value })) },
      h,
      { redact: Object.values(vars) },
    );
  },
};

// ── Humanitec ────────────────────────────────────────────────────────────────
export const humanitec: DestinationDefinition = {
  id: "humanitec",
  name: "Humanitec",
  color: "#2B2BD9",
  beta: true,
  description: "Secret shared values at app level, or an environment override.",
  docsUrl: "https://api-docs.humanitec.com/#tag/Value",
  connectFields: [
    { key: "token", label: "Service user token", type: "password", secret: true, required: true },
    { key: "org", label: "Organization ID", required: true },
  ],
  targetFields: [
    { key: "app", label: "Application ID", required: true },
    { key: "env", label: "Environment ID", placeholder: "Optional, app-level if empty" },
  ],
  setup: ["Create a service user (Organization → Service users) with the Developer role on only this application, then generate an API token for it."],
  async validate(c) {
    await http(`https://api.humanitec.io/orgs/${enc(requireField(c.config, "org"))}/apps`, { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ id: string; name: string; envs?: { id: string; name: string }[] }[]>(`https://api.humanitec.io/orgs/${enc(requireField(c.config, "org"))}/apps`, { headers: bearer(requireField(c.credential, "token")) });
    return data.flatMap((a) => [{ group: a.name, label: "App-level values", target: { app: a.id } }, ...(a.envs ?? []).map((e) => ({ group: a.name, label: e.name, target: { app: a.id, env: e.id } }))]);
  },
  async setVariables(c, target, vars) {
    const app = `https://api.humanitec.io/orgs/${enc(requireField(c.config, "org"))}/apps/${enc(requireField(target, "app"))}`;
    const base = target.env?.trim() ? `${app}/envs/${enc(target.env.trim())}/values` : `${app}/values`;
    const headers = bearer(requireField(c.credential, "token"));
    for (const [key, value] of Object.entries(vars)) {
      assertVarName(key, /^[A-Za-z0-9_.-]+$/);
      const res = await http(`${base}/${enc(key)}`, { method: "PATCH", headers, json: { value }, okStatuses: [404], redact: [value] });
      if (res.status === 404) await http(base, { method: "POST", headers, json: { key, value, is_secret: true, description: "Managed by Keysquid" }, redact: [value] });
    }
  },
};

// ── Northflank secret groups ─────────────────────────────────────────────────
export const northflank: DestinationDefinition = {
  id: "northflank",
  name: "Northflank",
  color: "#0B1530",
  beta: true,
  description: "Variables in a project secret group (read, merged, written back; other keys are kept).",
  docsUrl: "https://northflank.com/docs/v1/api/secrets/update-secret",
  connectFields: [{ key: "token", label: "API token", type: "password", secret: true, required: true }],
  targetFields: [
    { key: "projectId", label: "Project ID", required: true },
    { key: "secretGroupId", label: "Secret group ID", required: true },
  ],
  setup: ["Create an API role with only Project → Secrets: Read + Update (and read secret values) restricted to this project, then an API token for it."],
  async validate(c) {
    await http("https://api.northflank.com/v1/projects", { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async setVariables(c, target, vars) {
    const url = `https://api.northflank.com/v1/projects/${enc(requireField(target, "projectId"))}/secrets/${enc(requireField(target, "secretGroupId"))}`;
    const headers = bearer(requireField(c.credential, "token"));
    const { data } = await http<{ data: { secrets?: { variables?: Record<string, string> } } }>(`${url}/details`, { headers });
    const current = data.data.secrets?.variables ?? {};
    const merged = { ...current, ...vars };
    await http(url, { method: "PATCH", headers, json: { secrets: { variables: merged } }, redact: [...Object.values(vars), ...Object.values(current)] });
  },
};

// ── Qovery ───────────────────────────────────────────────────────────────────
type QVar = { id: string; key: string; scope?: string; variable_type?: string };
export const qovery: DestinationDefinition = {
  id: "qovery",
  name: "Qovery",
  color: "#642DFF",
  beta: true,
  description: "Secrets at project, environment or application scope (existing secrets updated in place).",
  docsUrl: "https://api-doc.qovery.com/#tag/Environment-Secret",
  note: "Redeploy the application in Qovery for new values to take effect.",
  connectFields: [{ key: "token", label: "API token", type: "password", secret: true, required: true, help: "Organization settings → API token." }],
  targetFields: [
    { key: "scope", label: "Scope", type: "select", default: "environment", options: [{ value: "project", label: "Project" }, { value: "environment", label: "Environment" }, { value: "application", label: "Application" }] },
    { key: "id", label: "Project / environment / application ID", required: true },
  ],
  setup: ["Create an organization API token with a custom role that has only “Manage” on the one project Keysquid should update."],
  async validate(c) {
    await http("https://api.qovery.com/organization", { headers: { authorization: `Token ${requireField(c.credential, "token")}` } });
    return {};
  },
  async setVariables(c, target, vars) {
    const scope = ["project", "environment", "application"].includes(target.scope ?? "") ? target.scope! : "environment";
    const base = `https://api.qovery.com/${scope}/${enc(requireField(target, "id"))}/secret`;
    const headers = { authorization: `Token ${requireField(c.credential, "token")}` };
    const existing: QVar[] = [];
    for (let page = 1; page <= 50; page++) {
      const { data } = await http<{ results?: QVar[]; pagination?: { total_pages?: number } }>(`${base}?page=${page}&page_size=100`, { headers });
      existing.push(...(data.results ?? []));
      if (page >= (data.pagination?.total_pages ?? 1)) break;
    }
    const own = (v: QVar) => (v.scope ?? "").toUpperCase() === scope.toUpperCase() && (!v.variable_type || v.variable_type === "VALUE");
    for (const [key, value] of Object.entries(vars)) {
      const found = existing.find((v) => v.key === key && own(v));
      if (found) await http(`${base}/${enc(found.id)}`, { method: "PUT", headers, json: { key, value }, redact: [value] });
      else await http(base, { method: "POST", headers, json: { key, value }, redact: [value] });
    }
  },
};

// ── Laravel Forge ────────────────────────────────────────────────────────────
export const laravelForge: DestinationDefinition = {
  id: "laravel-forge",
  name: "Laravel Forge",
  color: "#19B69B",
  beta: true,
  description: "Edits only the given keys in a site's .env file; comments and every other line stay as they are.",
  docsUrl: "https://forge.laravel.com/docs/api-reference/sites/update-site-environment",
  note: "Run a deployment (or php artisan config:cache) for the app to pick up new values.",
  connectFields: [
    { key: "token", label: "API token", type: "password", secret: true, required: true },
    { key: "org", label: "Organization slug", required: true },
  ],
  targetFields: [
    { key: "serverId", label: "Server ID", required: true },
    { key: "siteId", label: "Site ID", required: true },
  ],
  setup: ["Create a Forge API token (Account → API tokens) with only the site:manage-environment scope (plus server:view to list servers)."],
  async validate(c) {
    await http(`https://forge.laravel.com/api/orgs/${enc(requireField(c.config, "org"))}/servers`, { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async setVariables(c, target, vars) {
    for (const k of Object.keys(vars)) assertVarName(k, /^[A-Za-z_][A-Za-z0-9_.]*$/);
    const url = `https://forge.laravel.com/api/orgs/${enc(requireField(c.config, "org"))}/servers/${enc(requireField(target, "serverId"))}/sites/${enc(requireField(target, "siteId"))}/environment`;
    const headers = bearer(requireField(c.credential, "token"));
    const { data } = await http<{ data?: { attributes?: { content?: string } } }>(url, { headers });
    const current = data?.data?.attributes?.content;
    if (typeof current !== "string") throw new IntegrationError("Forge returned no .env content for this site.");
    await http(url, { method: "PUT", headers, json: { environment: upsertDotenv(current, vars) }, redact: Object.values(vars) });
  },
};

// ── Windmill ─────────────────────────────────────────────────────────────────
export const windmill: DestinationDefinition = {
  id: "windmill",
  name: "Windmill",
  color: "#3B82F6",
  beta: true,
  description: "Secret variables at <folder or user path>/<NAME> in a workspace. Windmill Cloud or self-hosted.",
  docsUrl: "https://app.windmill.dev/openapi.html#tag/variable",
  connectFields: [
    { key: "baseUrl", label: "Windmill URL", type: "url", placeholder: "https://app.windmill.dev", help: "Only for self-hosted." },
    { key: "token", label: "Token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "workspace", label: "Workspace ID", required: true },
    { key: "path", label: "Path prefix", required: true, placeholder: "f/production/", help: "f/<folder>/ or u/<user>/" },
  ],
  setup: ["Create a dedicated Windmill user (or group) with write access to only the target folder, then a token for that user scoped to the workspace."],
  async validate(c) {
    const { base, untrusted } = optionalBase(c.config, "baseUrl", "Windmill URL", "https://app.windmill.dev");
    const { data } = await http<{ email?: string }>(`${base}/api/users/whoami`, { headers: bearer(requireField(c.credential, "token")), untrustedHost: untrusted });
    return { account: data?.email };
  },
  async setVariables(c, target, vars) {
    const { base, untrusted } = optionalBase(c.config, "baseUrl", "Windmill URL", "https://app.windmill.dev");
    const headers = bearer(requireField(c.credential, "token"));
    const ws = `${base}/api/w/${enc(requireField(target, "workspace"))}/variables`;
    let prefix = requireField(target, "path");
    if (!prefix.endsWith("/")) prefix += "/";
    if (!/^[ufg]\/[A-Za-z0-9_-]+\/([A-Za-z0-9_-]+\/)*$/.test(prefix)) throw new IntegrationError("Path prefix must look like f/folder/ or u/username/");
    for (const [name, value] of Object.entries(vars)) {
      const path = `${prefix}${assertVarName(name, /^[A-Za-z0-9_-]+$/, "letters, digits, _ and -")}`;
      const p = path.split("/").map(enc).join("/");
      const { data: exists } = await http<boolean>(`${ws}/exists/${p}`, { headers, untrustedHost: untrusted });
      if (exists === true) await http(`${ws}/update/${p}`, { method: "POST", headers, json: { value, is_secret: true }, untrustedHost: untrusted, retry: true, redact: [value] });
      else await http(`${ws}/create`, { method: "POST", headers, json: { path, value, is_secret: true, description: "Managed by Keysquid" }, untrustedHost: untrusted, redact: [value] });
    }
  },
};

// ── Checkly ──────────────────────────────────────────────────────────────────
const checklyH = (c: DestinationContext) => ({ ...bearer(requireField(c.credential, "token", "API key")), "x-checkly-account": requireField(c.config, "accountId", "Account ID") });
export const checkly: DestinationDefinition = {
  id: "checkly",
  name: "Checkly",
  color: "#0075FF",
  description: "Secret, locked global environment variables for checks.",
  docsUrl: "https://developers.checklyhq.com/reference/putv1variableskey",
  connectFields: [
    { key: "token", label: "API key", type: "password", secret: true, required: true },
    { key: "accountId", label: "Account ID", required: true },
  ],
  targetFields: [],
  setup: ["Create a Checkly user API key from a member with the Read & Write role on only this account (Checkly keys can't be scoped further)."],
  async validate(c) {
    await http("https://api.checklyhq.com/v1/variables?limit=1", { headers: checklyH(c) });
    return {};
  },
  async setVariables(c, _target, vars) {
    const headers = checklyH(c);
    for (const [key, value] of Object.entries(vars)) {
      if (!value) throw new IntegrationError(`${key}: Checkly doesn't accept empty values.`);
      assertVarName(key, /^[A-Za-z_][A-Za-z0-9_]*$/);
      const body = { key, value, secret: true, locked: true };
      const res = await http(`https://api.checklyhq.com/v1/variables/${enc(key)}`, { method: "PUT", headers, json: body, okStatuses: [404], redact: [value] });
      if (res.status === 404) await http("https://api.checklyhq.com/v1/variables", { method: "POST", headers, json: body, redact: [value] });
    }
  },
};

// ── Zabbix user macros ───────────────────────────────────────────────────────
async function zabbix<T>(c: DestinationContext, method: string, params: unknown, secrets: string[] = []) {
  const url = `${selfHostedBase(c.config, "baseUrl", "Zabbix URL")}/api_jsonrpc.php`;
  const { data } = await http<{ result?: T; error?: { message: string; data?: string } }>(url, {
    method: "POST",
    headers: { ...bearer(requireField(c.credential, "token", "API token")), "content-type": "application/json-rpc" },
    body: JSON.stringify({ jsonrpc: "2.0", method, params, id: 1 }),
    untrustedHost: true,
    retry: method.endsWith(".get"),
    redact: secrets,
  });
  if (data?.error) throw new IntegrationError(`Zabbix ${method}: ${data.error.message} ${data.error.data ?? ""}`.trim());
  return data.result as T;
}
export const zabbixDest: DestinationDefinition = {
  id: "zabbix",
  name: "Zabbix",
  color: "#D40000",
  beta: true,
  description: "Secret-text user macros ({$NAME}), global or on one host. Zabbix 6.4+ (API token auth).",
  docsUrl: "https://www.zabbix.com/documentation/current/en/manual/api/reference/usermacro",
  connectFields: [
    { key: "baseUrl", label: "Zabbix frontend URL", type: "url", required: true, placeholder: "https://zabbix.example.com" },
    { key: "token", label: "API token", type: "password", secret: true, required: true },
  ],
  targetFields: [{ key: "hostId", label: "Host ID", placeholder: "Optional, global macros if empty" }],
  setup: [
    "Host macros: create a user whose role grants read-write on only the target host group, and an API token for it.",
    "Global macros need a Super admin user — prefer host macros.",
  ],
  async validate(c) {
    // host.get works for any authenticated user and returns only hosts they may see.
    await zabbix(c, "host.get", { output: ["hostid"], limit: 1 });
    return {};
  },
  async setVariables(c, target, vars) {
    const hostId = target.hostId?.trim();
    const macros = Object.fromEntries(Object.keys(vars).map((k) => [k, `{$${assertVarName(k.toUpperCase(), /^[A-Z0-9_.]+$/, "letters, digits, _ and .")}}`]));
    const existing = await zabbix<{ macro: string; hostmacroid?: string; globalmacroid?: string }[]>(
      c,
      "usermacro.get",
      hostId ? { output: ["macro", "hostmacroid"], hostids: hostId, filter: { macro: Object.values(macros) } } : { output: ["macro", "globalmacroid"], globalmacro: true, filter: { macro: Object.values(macros) } },
    );
    for (const [key, value] of Object.entries(vars)) {
      const macro = macros[key]!;
      const found = existing.find((m) => m.macro === macro);
      if (hostId) {
        if (found) await zabbix(c, "usermacro.update", { hostmacroid: found.hostmacroid, value, type: 1 }, [value]);
        else await zabbix(c, "usermacro.create", { hostid: hostId, macro, value, type: 1, description: "Managed by Keysquid" }, [value]);
      } else {
        if (found) await zabbix(c, "usermacro.updateglobal", { globalmacroid: found.globalmacroid, value, type: 1 }, [value]);
        else await zabbix(c, "usermacro.createglobal", { macro, value, type: 1, description: "Managed by Keysquid" }, [value]);
      }
    }
  },
};

// ── Camunda 8 SaaS connector secrets ─────────────────────────────────────────
async function camundaToken(c: DestinationContext) {
  const clientSecret = requireField(c.credential, "clientSecret", "Client secret");
  const { data } = await http<{ access_token?: string }>("https://login.cloud.camunda.io/oauth/token", {
    method: "POST",
    json: { grant_type: "client_credentials", client_id: requireField(c.config, "clientId", "Client ID"), client_secret: clientSecret, audience: "api.cloud.camunda.io" },
    retry: true,
    redact: [clientSecret],
  });
  if (!data?.access_token) throw new IntegrationError("Camunda returned no access token");
  return data.access_token;
}
export const camunda: DestinationDefinition = {
  id: "camunda",
  name: "Camunda",
  color: "#FC5D0D",
  beta: true,
  description: "Connector secrets on a Camunda 8 SaaS cluster.",
  docsUrl: "https://console.cloud.camunda.io/customer-api/openapi/docs/#/Secrets",
  connectFields: [
    { key: "clientId", label: "Administration API client ID", required: true },
    { key: "clientSecret", label: "Client secret", type: "password", secret: true, required: true },
  ],
  targetFields: [{ key: "clusterId", label: "Cluster ID", required: true }],
  setup: ["In Console → Organization → Administration API, create a client with only the “Cluster secrets” scope."],
  async validate(c) {
    await camundaToken(c);
    return {};
  },
  async discover(c) {
    const { data } = await http<{ uuid: string; name: string }[]>("https://api.cloud.camunda.io/clusters", { headers: bearer(await camundaToken(c)) });
    return data.map((x) => ({ label: x.name, target: { clusterId: x.uuid } }));
  },
  async setVariables(c, target, vars) {
    const token = await camundaToken(c);
    const base = `https://api.cloud.camunda.io/clusters/${enc(requireField(target, "clusterId"))}/secrets`;
    const { data: names } = await http<Record<string, string>>(base, { headers: bearer(token) });
    const existing = new Set(Object.keys(names ?? {}));
    for (const [key, value] of Object.entries(vars)) {
      assertVarName(key, /^[A-Za-z0-9_-]+$/);
      if (existing.has(key)) await http(`${base}/${enc(key)}`, { method: "PUT", headers: bearer(token), json: { secretValue: value }, redact: [value] });
      else await http(base, { method: "POST", headers: bearer(token), json: { secretName: key, secretValue: value }, redact: [value] });
    }
  },
};

// ── Portainer stacks ─────────────────────────────────────────────────────────
type PStack = {
  Id: number;
  Name: string;
  Type: number;
  EndpointId: number;
  Env?: { name: string; value: string }[] | null;
  GitConfig?: { ReferenceName?: string; TLSSkipVerify?: boolean; Authentication?: { Username?: string; GitCredentialID?: number; AuthorizationType?: number; Provider?: string } | null } | null;
  GitSourceId?: number;
  AutoUpdate?: { Webhook?: string; Interval?: string } | null;
  Option?: { Prune?: boolean } | null;
  Registries?: number[] | null;
  Webhook?: string;
};
/** Compose stacks go through a dotenv file: escape $ and quote anything the parser would alter. */
export function encodePortainerValue(value: string, type: number) {
  if (type !== 2) return value;
  const dollar = value.replace(/\$/g, "$$$$");
  if (!/[\r\n]|^\s|\s$|\s#|^["']/.test(value)) return dollar;
  return `"${dollar.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r/g, "\\r").replace(/\n/g, "\\n")}"`;
}
export const portainer: DestinationDefinition = {
  id: "portainer",
  name: "Portainer",
  color: "#13BEF9",
  beta: true,
  description: "Environment variables of a Docker Compose or Swarm stack. Other stack variables are kept.",
  docsUrl: "https://app.swaggerhub.com/apis/portainer/portainer-ce/",
  note: "Updating a file-based stack redeploys it; Git-based stacks store the values and use them on the next pull/redeploy.",
  autoDeploysOnChange: true,
  connectFields: [
    { key: "baseUrl", label: "Portainer URL", type: "url", required: true, placeholder: "https://portainer.example.com" },
    { key: "token", label: "Access token", type: "password", secret: true, required: true },
  ],
  targetFields: [{ key: "stackId", label: "Stack ID", required: true }],
  setup: ["Create a Portainer user with the Standard user role on only the environment that runs this stack (and ownership/team access to the stack), then an access token (My account → Access tokens)."],
  async validate(c) {
    const { data } = await http<{ Username?: string }>(`${selfHostedBase(c.config, "baseUrl", "Portainer URL")}/api/users/me`, { headers: { "x-api-key": requireField(c.credential, "token") }, untrustedHost: true });
    return { account: data.Username };
  },
  async discover(c) {
    const { data } = await http<PStack[]>(`${selfHostedBase(c.config, "baseUrl", "Portainer URL")}/api/stacks`, { headers: { "x-api-key": requireField(c.credential, "token") }, untrustedHost: true });
    return data.filter((s) => s.Type !== 3).map((s) => ({ label: s.Name, target: { stackId: String(s.Id) } }));
  },
  async setVariables(c, target, vars) {
    const base = `${selfHostedBase(c.config, "baseUrl", "Portainer URL")}/api`;
    const headers = { "x-api-key": requireField(c.credential, "token") };
    const id = requireField(target, "stackId");
    if (!/^\d+$/.test(id)) throw new IntegrationError("Stack ID must be a number");
    const { data: stack } = await http<PStack>(`${base}/stacks/${id}`, { headers, untrustedHost: true });
    if (stack.Type === 3) throw new IntegrationError("Portainer ignores env on Kubernetes stacks; use the Kubernetes destination instead.");
    const env = [...(stack.Env ?? [])];
    for (const [name, value] of Object.entries(vars)) {
      const v = encodePortainerValue(value, stack.Type);
      const found = env.find((e) => e.name === name);
      if (found) found.value = v;
      else env.push({ name, value: v });
    }
    const secrets = Object.values(vars);
    const q = `?endpointId=${stack.EndpointId}`;
    if (stack.GitConfig) {
      const auth = stack.GitConfig.Authentication;
      const auto = stack.AutoUpdate && (stack.AutoUpdate.Webhook || stack.AutoUpdate.Interval) ? stack.AutoUpdate : null;
      await http(`${base}/stacks/${id}/git${q}`, {
        method: "POST",
        headers,
        json: {
          env,
          prune: stack.Option?.Prune ?? false,
          repositoryReferenceName: stack.GitConfig.ReferenceName ?? "",
          autoUpdate: auto,
          ...(stack.Registries ? { registries: stack.Registries } : {}),
          ...(stack.GitSourceId
            ? { sourceID: stack.GitSourceId }
            : {
                repositoryAuthentication: Boolean(auth),
                repositoryUsername: auth?.Username ?? "",
                ...(auth?.GitCredentialID ? { repositoryGitCredentialID: auth.GitCredentialID } : {}),
                ...(auth?.AuthorizationType !== undefined ? { repositoryAuthorizationType: auth.AuthorizationType } : {}),
                ...(auth?.Provider ? { repositoryProvider: auth.Provider } : {}),
                tlsSkipVerify: stack.GitConfig.TLSSkipVerify ?? false,
              }),
        },
        untrustedHost: true,
        retry: false,
        redact: secrets,
      });
      return;
    }
    const { data: file } = await http<{ StackFileContent: string }>(`${base}/stacks/${id}/file`, { headers, untrustedHost: true });
    await http(`${base}/stacks/${id}${q}`, {
      method: "PUT",
      headers,
      json: { env, stackFileContent: file.StackFileContent, prune: stack.Option?.Prune ?? false, ...(stack.Registries ? { registries: stack.Registries } : {}), ...(stack.Webhook ? { webhook: stack.Webhook } : {}) },
      untrustedHost: true,
      retry: false,
      timeoutMs: 240_000,
      redact: secrets,
    });
  },
};

// ── Cloud 66 ─────────────────────────────────────────────────────────────────
export const cloud66: DestinationDefinition = {
  id: "cloud66",
  name: "Cloud 66",
  color: "#2F80ED",
  beta: true,
  description: "Stack environment variables (system-generated variables can't be changed).",
  docsUrl: "https://developers.cloud66.com/#stack-environment-variables",
  note: "Cloud 66 applies changed variables on the next deployment.",
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true, help: "Scopes: public, redeploy." }],
  targetFields: [{ key: "stackId", label: "Stack UID", required: true }],
  setup: ["Create a personal access token (Account → Settings → Access tokens) with only the public and redeploy scopes, from a user that is a member of just this stack."],
  async validate(c) {
    await http("https://app.cloud66.com/api/3/stacks", { headers: bearer(requireField(c.credential, "token")) });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ response: { uid: string; name: string; environment?: string }[] }>("https://app.cloud66.com/api/3/stacks", { headers: bearer(requireField(c.credential, "token")) });
    return data.response.map((s) => ({ label: `${s.name}${s.environment ? ` (${s.environment})` : ""}`, target: { stackId: s.uid } }));
  },
  async setVariables(c, target, vars) {
    const base = `https://app.cloud66.com/api/3/stacks/${enc(requireField(target, "stackId"))}/environments`;
    const headers = bearer(requireField(c.credential, "token"));
    for (const [key, value] of Object.entries(vars)) {
      assertVarName(key, /^[A-Za-z_][A-Za-z0-9_]*$/, "letters, digits and _ (no dashes)");
      const res = await http(`${base}/${enc(key)}`, { method: "PUT", headers, json: { value }, okStatuses: [404], redact: [value] });
      if (res.status === 404) await http(base, { method: "POST", headers, json: { key, value }, redact: [value] });
    }
  },
};

// ── Trigger.dev ──────────────────────────────────────────────────────────────
export const triggerDev: DestinationDefinition = {
  id: "trigger-dev",
  name: "Trigger.dev",
  color: "#A3E635",
  description: "Project environment variables (dev, staging, prod or preview), upserted in one import.",
  docsUrl: "https://trigger.dev/docs/management/envvars/import",
  connectFields: [
    { key: "baseUrl", label: "API URL", type: "url", placeholder: "https://api.trigger.dev", help: "Only for self-hosted." },
    { key: "token", label: "Personal access token", type: "password", secret: true, required: true, placeholder: "tr_pat_…" },
  ],
  targetFields: [
    { key: "projectRef", label: "Project ref", required: true, placeholder: "proj_…" },
    { key: "environment", label: "Environment", type: "select", default: "prod", options: ["dev", "staging", "prod", "preview"].map((v) => ({ value: v, label: v })) },
  ],
  setup: ["Create a personal access token from a user that is a member of only the organization that owns this project (Trigger.dev PATs can't be scoped further)."],
  async validate(c) {
    requireField(c.credential, "token");
    return {};
  },
  async setVariables(c, target, vars) {
    const { base, untrusted } = optionalBase(c.config, "baseUrl", "API URL", "https://api.trigger.dev");
    const env = ["dev", "staging", "prod", "preview"].includes(target.environment ?? "") ? target.environment! : "prod";
    await http(`${base}/api/v1/projects/${enc(requireField(target, "projectRef"))}/envvars/${env}/import`, {
      method: "POST",
      headers: bearer(requireField(c.credential, "token")),
      // override: true replaces values of the listed keys only; nothing else is removed.
      json: { variables: vars, override: true, isSecret: true },
      untrustedHost: untrusted,
      retry: true,
      redact: Object.values(vars),
    });
  },
};
