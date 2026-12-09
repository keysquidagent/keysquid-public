import { http, bearer, basic, requireField } from "../../http";
import { IntegrationError, type DestinationContext, type DestinationDefinition } from "../../types";
import { assertVarName, enc, gql, optionalBase, selfHostedBase } from "./util";

// ── Azure DevOps variable groups ─────────────────────────────────────────────
type AdoGroup = {
  id: number;
  name: string;
  description?: string;
  type: string;
  providerData?: unknown;
  variables: Record<string, { value?: string | null; isSecret?: boolean; isReadOnly?: boolean }>;
  variableGroupProjectReferences?: unknown[];
};
const adoHeaders = (c: DestinationContext) => basic("", requireField(c.credential, "token", "Personal access token"));
const adoOrg = (c: DestinationContext) => {
  const org = requireField(c.config, "organization", "Organization");
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,49}$/.test(org)) throw new IntegrationError("Organization must be the name from dev.azure.com/<organization>");
  return enc(org);
};
export const azureDevOps: DestinationDefinition = {
  id: "azure-devops",
  name: "Azure DevOps",
  color: "#0078D7",
  beta: true,
  description: "Secret variables in a Library variable group. Other variables in the group keep their values.",
  docsUrl: "https://learn.microsoft.com/en-us/rest/api/azure/devops/distributedtask/variablegroups/update",
  note: "Azure DevOps never returns secret values; Keysquid sends existing secrets back without a value, which keeps them unchanged.",
  connectFields: [
    { key: "organization", label: "Organization", required: true, placeholder: "contoso" },
    { key: "token", label: "Personal access token", type: "password", secret: true, required: true, help: "Scope: Variable Groups (Read, create & manage) only." },
  ],
  targetFields: [
    { key: "project", label: "Project name or ID", required: true },
    { key: "group", label: "Variable group name", required: true, help: "Created if it doesn't exist." },
  ],
  setup: [
    "Create a personal access token limited to this organization with only the “Variable Groups: Read, create & manage” scope.",
    "Give the PAT's user the Administrator role on just the variable group (Library → group → Security).",
  ],
  async validate(c) {
    const { data } = await http<{ authenticatedUser?: { providerDisplayName?: string } }>(`https://dev.azure.com/${adoOrg(c)}/_apis/connectionData?api-version=7.1`, { headers: adoHeaders(c) });
    return { account: data.authenticatedUser?.providerDisplayName };
  },
  async setVariables(c, target, vars) {
    const org = adoOrg(c);
    const project = requireField(target, "project");
    const groupName = requireField(target, "group", "Variable group name");
    const headers = adoHeaders(c);
    const { data: list } = await http<{ value: AdoGroup[] }>(`https://dev.azure.com/${org}/${enc(project)}/_apis/distributedtask/variablegroups?groupName=${enc(groupName)}&api-version=7.1`, { headers });
    const group = list.value.find((g) => g.name === groupName);
    const ours = Object.fromEntries(Object.entries(vars).map(([k, value]) => [k, { value, isSecret: true }]));
    if (!group) {
      const { data: proj } = await http<{ id: string; name: string }>(`https://dev.azure.com/${org}/_apis/projects/${enc(project)}?api-version=7.1`, { headers });
      await http(`https://dev.azure.com/${org}/_apis/distributedtask/variablegroups?api-version=7.1`, {
        method: "POST",
        headers,
        json: { name: groupName, description: "Managed by Keysquid", type: "Vsts", variables: ours, variableGroupProjectReferences: [{ name: groupName, description: "Managed by Keysquid", projectReference: { id: proj.id, name: proj.name } }] },
        redact: Object.values(vars),
      });
      return;
    }
    if (group.type !== "Vsts") throw new IntegrationError(`Variable group ${groupName} is linked to ${group.type}; Keysquid can only write to plain variable groups.`);
    // Round-trip every variable exactly as returned (secret ones have value null, which Azure DevOps keeps as-is).
    const variables = { ...group.variables, ...ours };
    await http(`https://dev.azure.com/${org}/_apis/distributedtask/variablegroups/${group.id}?api-version=7.1`, {
      method: "PUT",
      headers,
      json: { name: group.name, description: group.description, type: group.type, providerData: group.providerData, variables, variableGroupProjectReferences: group.variableGroupProjectReferences },
      redact: Object.values(vars),
    });
  },
};

// ── GitLab CI/CD variables ───────────────────────────────────────────────────
function gitlab(c: DestinationContext) {
  const { base, untrusted } = optionalBase(c.config, "baseUrl", "GitLab URL", "https://gitlab.com");
  return { api: `${base}/api/v4`, untrusted, headers: { "PRIVATE-TOKEN": requireField(c.credential, "token", "Access token") } };
}
export const gitlabCi: DestinationDefinition = {
  id: "gitlab",
  name: "GitLab CI/CD",
  color: "#FC6D26",
  description: "Project or group CI/CD variables (masked, raw), per environment scope. GitLab.com or self-managed.",
  docsUrl: "https://docs.gitlab.com/api/project_level_variables/",
  connectFields: [
    { key: "baseUrl", label: "GitLab URL", type: "url", placeholder: "https://gitlab.com", help: "Only for self-managed GitLab." },
    { key: "token", label: "Project/group access token", type: "password", secret: true, required: true, help: "Role Maintainer (Owner for groups), scope: api." },
  ],
  targetFields: [
    { key: "scope", label: "Level", type: "select", default: "project", options: [{ value: "project", label: "Project" }, { value: "group", label: "Group" }] },
    { key: "id", label: "Project or group ID / full path", required: true, placeholder: "mygroup/myproject" },
    { key: "environmentScope", label: "Environment scope", default: "*" },
    { key: "masked", label: "Mask in job logs", type: "select", default: "true", options: [{ value: "true", label: "Masked (values must be 8+ chars)" }, { value: "false", label: "Not masked" }] },
    { key: "protected", label: "Protected branches only", type: "select", default: "false", options: [{ value: "false", label: "All branches" }, { value: "true", label: "Protected only" }] },
  ],
  setup: [
    "Create a project (or group) access token on the one project/group Keysquid should update: role Maintainer (Owner for group variables), scope api.",
    "Personal tokens work too, but a project token can't touch anything else.",
  ],
  async validate(c) {
    const g = gitlab(c);
    const { data } = await http<{ username?: string }>(`${g.api}/user`, { headers: g.headers, untrustedHost: g.untrusted });
    return { account: data.username };
  },
  async setVariables(c, target, vars) {
    const g = gitlab(c);
    const kind = target.scope === "group" ? "groups" : "projects";
    const base = `${g.api}/${kind}/${enc(requireField(target, "id"))}/variables`;
    const envScope = target.environmentScope?.trim() || "*";
    for (const [key, value] of Object.entries(vars)) {
      assertVarName(key, /^[A-Za-z0-9_]{1,255}$/, "letters, digits and _");
      const filter = kind === "projects" ? `?filter[environment_scope]=${enc(envScope)}` : "";
      const res = await http(`${base}/${enc(key)}${filter}`, { method: "PUT", headers: g.headers, json: { value }, okStatuses: [404], untrustedHost: g.untrusted, redact: [value] });
      if (res.status === 404) {
        await http(base, {
          method: "POST",
          headers: g.headers,
          json: { key, value, environment_scope: envScope, masked: target.masked !== "false", protected: target.protected === "true", raw: true, variable_type: "env_var", description: "Managed by Keysquid" },
          untrustedHost: g.untrusted,
          redact: [value],
        });
      }
    }
  },
};

// ── Bitbucket Pipelines ──────────────────────────────────────────────────────
function bbHeaders(c: DestinationContext) {
  const token = requireField(c.credential, "token", "API token");
  return c.config.email?.trim() ? basic(c.config.email.trim(), token) : bearer(token);
}
const bbSlug = (s: string, label: string) => {
  if (!/^[A-Za-z0-9_.-]+$/.test(s)) throw new IntegrationError(`${label} must be a slug`);
  return s;
};
export const bitbucket: DestinationDefinition = {
  id: "bitbucket",
  name: "Bitbucket Pipelines",
  color: "#0052CC",
  description: "Secured repository variables, or deployment variables for one environment.",
  docsUrl: "https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pipelines/#api-repositories-workspace-repo-slug-pipelines-config-variables-post",
  connectFields: [
    { key: "email", label: "Atlassian account email", placeholder: "Only for API tokens tied to a user" },
    { key: "token", label: "Repository access token or API token", type: "password", secret: true, required: true, help: "Repository access token with Pipelines: Edit variables." },
  ],
  targetFields: [
    { key: "workspace", label: "Workspace", required: true },
    { key: "repo", label: "Repository slug", required: true },
    { key: "environment", label: "Deployment environment UUID", placeholder: "Optional, {…}" },
  ],
  setup: ["Create a repository access token (Repository settings → Access tokens) with only “Pipelines: Edit variables” and leave the email empty."],
  async validate(c) {
    // Repository access tokens can't call /user; they are verified on the first write instead.
    if (!c.config.email?.trim()) {
      requireField(c.credential, "token", "API token");
      return {};
    }
    const { data } = await http<{ display_name?: string }>("https://api.bitbucket.org/2.0/user", { headers: bbHeaders(c) });
    return { account: data.display_name };
  },
  async setVariables(c, target, vars) {
    const repo = `https://api.bitbucket.org/2.0/repositories/${enc(bbSlug(requireField(target, "workspace"), "Workspace"))}/${enc(bbSlug(requireField(target, "repo"), "Repository"))}`;
    const env = target.environment?.trim();
    const base = env ? `${repo}/deployments_config/environments/${enc(env)}/variables` : `${repo}/pipelines_config/variables`;
    const headers = bbHeaders(c);
    const existing = new Map<string, string>();
    let next: string | undefined = `${base}?pagelen=100`;
    for (let i = 0; next && i < 50; i++) {
      const { data }: { data: { values: { key: string; uuid: string }[]; next?: string } } = await http(next, { headers });
      for (const v of data.values ?? []) existing.set(v.key, v.uuid);
      next = data.next && data.next.startsWith("https://api.bitbucket.org/") ? data.next : undefined;
    }
    for (const [key, value] of Object.entries(vars)) {
      const uuid = existing.get(key);
      if (uuid) await http(`${base}/${enc(uuid)}`, { method: "PUT", headers, json: { key, value, secured: true }, redact: [value] });
      else await http(base, { method: "POST", headers, json: { key, value, secured: true }, redact: [value] });
    }
  },
};

// ── CircleCI ─────────────────────────────────────────────────────────────────
const CIRCLE = "https://circleci.com/api/v2";
export const circleci: DestinationDefinition = {
  id: "circleci",
  name: "CircleCI",
  color: "#343434",
  description: "Project environment variables or a context's variables (create-or-replace, one key at a time).",
  docsUrl: "https://circleci.com/docs/api/v2/index.html#operation/createEnvVar",
  connectFields: [{ key: "token", label: "API token", type: "password", secret: true, required: true }],
  targetFields: [
    { key: "kind", label: "Write to", type: "select", default: "project", options: [{ value: "project", label: "Project" }, { value: "context", label: "Context" }] },
    { key: "projectSlug", label: "Project slug", placeholder: "gh/my-org/my-repo (projects)" },
    { key: "contextId", label: "Context ID", placeholder: "UUID (contexts)" },
  ],
  setup: [
    "CircleCI personal API tokens carry your user's access. Create them from a dedicated machine user that is only a member of the projects/contexts Keysquid should write.",
    "For contexts, restrict the context to a security group that the machine user belongs to.",
  ],
  async validate(c) {
    const { data } = await http<{ login?: string }>(`${CIRCLE}/me`, { headers: { "Circle-Token": requireField(c.credential, "token") } });
    return { account: data.login };
  },
  async setVariables(c, target, vars) {
    const headers = { "Circle-Token": requireField(c.credential, "token") };
    if (target.kind === "context") {
      const id = requireField(target, "contextId", "Context ID");
      for (const [name, value] of Object.entries(vars)) {
        await http(`${CIRCLE}/context/${enc(id)}/environment-variable/${enc(assertVarName(name, /^[A-Za-z_][A-Za-z0-9_]*$/))}`, { method: "PUT", headers, json: { value }, redact: [value] });
      }
      return;
    }
    const slug = requireField(target, "projectSlug", "Project slug");
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(slug)) throw new IntegrationError("Project slug must look like gh/org/repo or circleci/<org-id>/<project-id>");
    for (const [name, value] of Object.entries(vars)) {
      // POST replaces an existing variable of the same name and touches nothing else.
      await http(`${CIRCLE}/project/${slug.split("/").map(enc).join("/")}/envvar`, { method: "POST", headers, json: { name: assertVarName(name, /^[A-Za-z_][A-Za-z0-9_]*$/), value }, retry: true, redact: [value] });
    }
  },
};

// ── Travis CI ────────────────────────────────────────────────────────────────
const TRAVIS = "https://api.travis-ci.com";
export const travisCi: DestinationDefinition = {
  id: "travis-ci",
  name: "Travis CI",
  color: "#3EAAAF",
  beta: true,
  description: "Private repository settings variables (optionally for one branch).",
  docsUrl: "https://developer.travis-ci.com/resource/env_vars",
  connectFields: [{ key: "token", label: "API token", type: "password", secret: true, required: true, help: "travis token --com, or Settings → API authentication." }],
  targetFields: [
    { key: "repo", label: "Repository", required: true, placeholder: "owner/name or numeric ID" },
    { key: "branch", label: "Branch", placeholder: "Optional, all branches if empty" },
  ],
  setup: ["Travis tokens act as your user. Use a machine user that only has admin access to the repositories Keysquid updates."],
  async validate(c) {
    const { data } = await http<{ login?: string }>(`${TRAVIS}/user`, { headers: { authorization: `token ${requireField(c.credential, "token")}`, "travis-api-version": "3" } });
    return { account: data.login };
  },
  async setVariables(c, target, vars) {
    const headers = { authorization: `token ${requireField(c.credential, "token")}`, "travis-api-version": "3" };
    const repo = enc(requireField(target, "repo"));
    const branch = target.branch?.trim() || null;
    const { data } = await http<{ env_vars: { id: string; name: string; branch: string | null }[] }>(`${TRAVIS}/repo/${repo}/env_vars`, { headers });
    for (const [name, value] of Object.entries(vars)) {
      const existing = data.env_vars.find((v) => v.name === name && (v.branch ?? null) === branch);
      if (existing) await http(`${TRAVIS}/repo/${repo}/env_var/${enc(existing.id)}`, { method: "PATCH", headers, json: { "env_var.value": value, "env_var.public": false }, redact: [value] });
      else await http(`${TRAVIS}/repo/${repo}/env_vars`, { method: "POST", headers, json: { "env_var.name": name, "env_var.value": value, "env_var.public": false, ...(branch ? { "env_var.branch": branch } : {}) }, redact: [value] });
    }
  },
};

// ── TeamCity ─────────────────────────────────────────────────────────────────
export const teamcity: DestinationDefinition = {
  id: "teamcity",
  name: "TeamCity",
  color: "#000000",
  beta: true,
  description: "Password-type parameters on a project or build configuration (env.NAME by default).",
  docsUrl: "https://www.jetbrains.com/help/teamcity/rest/manage-typed-parameters.html",
  connectFields: [
    { key: "baseUrl", label: "TeamCity URL", type: "url", required: true, placeholder: "https://teamcity.example.com" },
    { key: "token", label: "Access token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "project", label: "Project ID", required: true },
    { key: "buildType", label: "Build configuration ID", placeholder: "Optional, project-level if empty" },
    { key: "kind", label: "Parameter kind", type: "select", default: "env", options: [{ value: "env", label: "Environment variable (env.)" }, { value: "config", label: "Configuration parameter" }, { value: "system", label: "System property (system.)" }] },
  ],
  setup: [
    "Create a dedicated TeamCity user with the Project Administrator role on only this project (needed to edit parameters).",
    "Generate an access token for that user (Profile → Access Tokens) scoped to the project.",
  ],
  async validate(c) {
    const { data } = await http<{ username?: string }>(`${selfHostedBase(c.config, "baseUrl", "TeamCity URL")}/app/rest/users/current`, { headers: bearer(requireField(c.credential, "token")), untrustedHost: true });
    return { account: data.username };
  },
  async setVariables(c, target, vars) {
    const base = selfHostedBase(c.config, "baseUrl", "TeamCity URL");
    const url = target.buildType?.trim()
      ? `${base}/app/rest/buildTypes/id:${enc(target.buildType.trim())}/parameters`
      : `${base}/app/rest/projects/id:${enc(requireField(target, "project"))}/parameters`;
    const prefix = { env: "env.", config: "", system: "system." }[target.kind || "env"];
    if (prefix === undefined) throw new IntegrationError("Unknown parameter kind");
    for (const [name, value] of Object.entries(vars)) {
      assertVarName(name);
      // POST to /parameters creates or replaces the one named parameter.
      await http(url, { method: "POST", headers: bearer(c.credential.token!), json: { name: `${prefix}${name}`, value, type: { rawValue: "password display='hidden'" } }, untrustedHost: true, redact: [value] });
    }
  },
};

// ── Terraform Cloud / HCP Terraform / Terraform Enterprise ───────────────────
type TfVar = { id: string; attributes: { key: string; category: string } };
const TFC_H = { "content-type": "application/vnd.api+json", accept: "application/vnd.api+json" };
export const terraformCloud: DestinationDefinition = {
  id: "terraform-cloud",
  name: "HCP Terraform",
  color: "#7B42BC",
  description: "Sensitive workspace variables or variable-set variables (environment or Terraform category).",
  docsUrl: "https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspace-variables",
  connectFields: [
    { key: "baseUrl", label: "Hostname", type: "url", placeholder: "https://app.terraform.io", help: "Only for Terraform Enterprise." },
    { key: "token", label: "Team API token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "kind", label: "Write to", type: "select", default: "workspace", options: [{ value: "workspace", label: "Workspace" }, { value: "varset", label: "Variable set" }] },
    { key: "id", label: "Workspace ID or variable set ID", required: true, placeholder: "ws-… or varset-…" },
    { key: "category", label: "Category", type: "select", default: "env", options: [{ value: "env", label: "Environment variable" }, { value: "terraform", label: "Terraform variable" }] },
  ],
  setup: [
    "Create a team with “Read variables” + “Write variables” on only the target workspace (or “Manage variable sets” for variable sets), then a team API token.",
  ],
  async validate(c) {
    const { base, untrusted } = optionalBase(c.config, "baseUrl", "Hostname", "https://app.terraform.io");
    await http(`${base}/api/v2/account/details`, { headers: { ...TFC_H, ...bearer(requireField(c.credential, "token")) }, untrustedHost: untrusted, okStatuses: [404] });
    return {};
  },
  async setVariables(c, target, vars) {
    const { base, untrusted } = optionalBase(c.config, "baseUrl", "Hostname", "https://app.terraform.io");
    const headers = { ...TFC_H, ...bearer(requireField(c.credential, "token")) };
    const id = enc(requireField(target, "id"));
    const category = target.category === "terraform" ? "terraform" : "env";
    const coll = target.kind === "varset" ? `${base}/api/v2/varsets/${id}/relationships/vars` : `${base}/api/v2/workspaces/${id}/vars`;
    const existing: TfVar[] = [];
    for (let page = 1; page <= 50; page++) {
      const { data } = await http<{ data: TfVar[]; meta?: { pagination?: { "total-pages"?: number } } }>(`${coll}?page%5Bnumber%5D=${page}&page%5Bsize%5D=100`, { headers, untrustedHost: untrusted });
      existing.push(...data.data);
      if (page >= (data.meta?.pagination?.["total-pages"] ?? 1)) break;
    }
    for (const [key, value] of Object.entries(vars)) {
      const found = existing.find((v) => v.attributes.key === key && v.attributes.category === category);
      if (found) {
        await http(`${coll}/${enc(found.id)}`, { method: "PATCH", headers, body: JSON.stringify({ data: { id: found.id, type: "vars", attributes: { value, sensitive: true } } }), untrustedHost: untrusted, redact: [value] });
      } else {
        await http(coll, { method: "POST", headers, body: JSON.stringify({ data: { type: "vars", attributes: { key, value, category, hcl: false, sensitive: true, description: "Managed by Keysquid" } } }), untrustedHost: untrusted, redact: [value] });
      }
    }
  },
};

// ── Spacelift ────────────────────────────────────────────────────────────────
async function spacelift(c: DestinationContext) {
  const base = selfHostedBase(c.config, "baseUrl", "Spacelift URL");
  const secret = requireField(c.credential, "apiKeySecret", "API key secret");
  const r = await gql<{ apiKeyUser: { jwt: string } | null }>(`${base}/graphql`, `mutation($id: ID!, $secret: String!) { apiKeyUser(id: $id, secret: $secret) { jwt } }`, { id: requireField(c.config, "apiKeyId", "API key ID"), secret }, {}, { untrusted: true, redact: [secret] });
  if (!r.apiKeyUser?.jwt) throw new IntegrationError("Spacelift rejected the API key");
  return { base, jwt: r.apiKeyUser.jwt };
}
export const spaceliftDest: DestinationDefinition = {
  id: "spacelift",
  name: "Spacelift",
  color: "#4F46E5",
  beta: true,
  description: "Write-only environment variables on a context or a stack.",
  docsUrl: "https://docs.spacelift.io/integrations/api",
  connectFields: [
    { key: "baseUrl", label: "Spacelift URL", type: "url", required: true, placeholder: "https://myaccount.app.spacelift.io" },
    { key: "apiKeyId", label: "API key ID", required: true },
    { key: "apiKeySecret", label: "API key secret", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "kind", label: "Write to", type: "select", default: "context", options: [{ value: "context", label: "Context" }, { value: "stack", label: "Stack" }] },
    { key: "id", label: "Context or stack ID", required: true },
  ],
  setup: ["Create an API key (Organization settings → API keys) with a Writer role on only the space that holds the context or stack."],
  async validate(c) {
    await spacelift(c);
    return {};
  },
  async setVariables(c, target, vars) {
    const { base, jwt } = await spacelift(c);
    const stack = target.kind === "stack";
    const m = stack
      ? `mutation($t: ID!, $c: ConfigInput!) { stackConfigAdd(stack: $t, config: $c) { id } }`
      : `mutation($t: ID!, $c: ConfigInput!) { contextConfigAdd(context: $t, config: $c) { id } }`;
    for (const [name, value] of Object.entries(vars)) {
      assertVarName(name, /^[A-Za-z_][A-Za-z0-9_]*$/);
      await gql(`${base}/graphql`, m, { t: requireField(target, "id"), c: { id: name, value, type: "ENVIRONMENT_VARIABLE", writeOnly: true, description: "Managed by Keysquid" } }, bearer(jwt), { untrusted: true, redact: [value] });
    }
  },
};

// ── Octopus Deploy ───────────────────────────────────────────────────────────
type OctoVar = { Id?: string; Name: string; Value: string | null; Type: string; IsSensitive: boolean; Scope: Record<string, string[]>; [k: string]: unknown };
const sameScope = (a: Record<string, string[]> | undefined, envs: string[]) => {
  const keys = Object.keys(a ?? {}).filter((k) => (a![k] ?? []).length);
  if (!envs.length) return keys.length === 0;
  return keys.length === 1 && keys[0] === "Environment" && [...a!.Environment!].sort().join(",") === [...envs].sort().join(",");
};
export const octopusDeploy: DestinationDefinition = {
  id: "octopus-deploy",
  name: "Octopus Deploy",
  color: "#2F93E0",
  beta: true,
  description: "Sensitive project variables, optionally scoped to environments. All other variables are sent back unchanged.",
  docsUrl: "https://octopus.com/docs/octopus-rest-api/examples/variables/update-variable-value",
  connectFields: [
    { key: "baseUrl", label: "Octopus URL", type: "url", required: true, placeholder: "https://mycompany.octopus.app" },
    { key: "apiKey", label: "API key", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "spaceId", label: "Space ID", required: true, default: "Spaces-1" },
    { key: "projectId", label: "Project ID", required: true, placeholder: "Projects-123" },
    { key: "environments", label: "Environment IDs", placeholder: "Optional, e.g. Environments-1,Environments-2" },
  ],
  setup: ["Create a service account with a team role that grants only VariableView and VariableEdit on this project, then create an API key for it."],
  async validate(c) {
    const { data } = await http<{ Username?: string }>(`${selfHostedBase(c.config, "baseUrl", "Octopus URL")}/api/users/me`, { headers: { "X-Octopus-ApiKey": requireField(c.credential, "apiKey") }, untrustedHost: true });
    return { account: data.Username };
  },
  async setVariables(c, target, vars) {
    const base = selfHostedBase(c.config, "baseUrl", "Octopus URL");
    const headers = { "X-Octopus-ApiKey": requireField(c.credential, "apiKey") };
    const url = `${base}/api/${enc(requireField(target, "spaceId"))}/projects/${enc(requireField(target, "projectId"))}/variables`;
    const envs = (target.environments ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    const { data: set } = await http<{ Variables: OctoVar[] } & Record<string, unknown>>(url, { headers, untrustedHost: true });
    for (const [name, value] of Object.entries(vars)) {
      const existing = set.Variables.find((v) => v.Name === name && sameScope(v.Scope, envs));
      if (existing) Object.assign(existing, { Value: value, Type: "Sensitive", IsSensitive: true });
      else set.Variables.push({ Name: name, Value: value, Type: "Sensitive", IsSensitive: true, Description: "Managed by Keysquid", Scope: envs.length ? { Environment: envs } : {} });
    }
    // Sensitive variables come back with Value null; Octopus keeps their stored value when null is sent back.
    await http(url, { method: "PUT", headers, json: set, untrustedHost: true, redact: Object.values(vars) });
  },
};

// ── Rundeck Key Storage ──────────────────────────────────────────────────────
const RD_API = "41";
export const rundeck: DestinationDefinition = {
  id: "rundeck",
  name: "Rundeck",
  color: "#F73F39",
  beta: true,
  description: "Password entries in Rundeck Key Storage under keys/project/<project>/<path>/.",
  docsUrl: "https://docs.rundeck.com/docs/api/#key-storage",
  connectFields: [
    { key: "baseUrl", label: "Rundeck URL", type: "url", required: true, placeholder: "https://rundeck.example.com" },
    { key: "token", label: "API token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "project", label: "Project", required: true },
    { key: "path", label: "Sub-path", placeholder: "Optional, e.g. app/prod" },
  ],
  setup: ["Create a token for a user whose ACL policy allows only create/update on storage path keys/project/<project>/* (context: application)."],
  async validate(c) {
    const { data } = await http<{ login?: string }>(`${selfHostedBase(c.config, "baseUrl", "Rundeck URL")}/api/${RD_API}/user/info`, { headers: { "X-Rundeck-Auth-Token": requireField(c.credential, "token") }, untrustedHost: true });
    return { account: data.login };
  },
  async setVariables(c, target, vars) {
    const base = selfHostedBase(c.config, "baseUrl", "Rundeck URL");
    const segs = [requireField(target, "project"), ...(target.path ?? "").split("/").filter(Boolean)];
    if (segs.some((s) => s === ".." || s === ".")) throw new IntegrationError("Invalid Key Storage path");
    const dir = `${base}/api/${RD_API}/storage/keys/project/${segs.map(enc).join("/")}`;
    const headers = { "X-Rundeck-Auth-Token": requireField(c.credential, "token"), "content-type": "application/x-rundeck-data-password" };
    for (const [name, value] of Object.entries(vars)) {
      const url = `${dir}/${enc(assertVarName(name))}`;
      const res = await http(url, { method: "PUT", headers, body: value, okStatuses: [404], untrustedHost: true, redact: [value] });
      if (res.status === 404) await http(url, { method: "POST", headers, body: value, untrustedHost: true, redact: [value] });
    }
  },
};
