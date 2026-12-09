import { http, bearer, graphql, requireField } from "../http";
import { IntegrationError, type DestinationContext, type DestinationDefinition, type TargetOption } from "../types";

// ── Railway (GraphQL v2) ─────────────────────────────────────────────────────
const RAILWAY = "https://backboard.railway.com/graphql/v2";
function railwayHeaders(c: DestinationContext) {
  const token = requireField(c.credential, "token");
  return c.config.tokenType === "project" ? { "Project-Access-Token": token } : bearer(token);
}
async function rw<T>(c: DestinationContext, query: string, variables: Record<string, unknown> = {}) {
  return graphql<T>(RAILWAY, query, variables, railwayHeaders(c));
}

export const railway: DestinationDefinition = {
  id: "railway",
  name: "Railway",
  color: "#7B3FE4",
  description: "Service or shared variables in any project environment.",
  docsUrl: "https://docs.railway.com/integrations/api/manage-variables",
  connectFields: [
    {
      key: "tokenType",
      label: "Token type",
      type: "select",
      default: "project",
      options: [
        { value: "project", label: "Project token (one environment, safest)" },
        { value: "workspace", label: "Workspace token" },
        { value: "account", label: "Account token" },
      ],
    },
    { key: "token", label: "Token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "projectId", label: "Project ID", required: true },
    { key: "environmentId", label: "Environment ID", required: true },
    { key: "serviceId", label: "Service ID", help: "Leave empty to write a shared variable for the whole environment." },
  ],
  setup: [
    "Safest: open your app's project in Railway, click the gear icon in the left sidebar (Project Settings), then Tokens. Pick the environment (usually production), name it Keysquid and click Create. Keep Token type on \u201cProject token\u201d.",
    "Use a workspace or account token (railway.com/account/tokens) only if one Keysquid connection should cover several projects: it can see every project in the workspace.",
  ],
  async validate(c) {
    if (c.config.tokenType === "project") {
      const r = await rw<{ projectToken: { projectId: string; environmentId: string } }>(c, `query { projectToken { projectId environmentId } }`);
      return { account: `project ${r.projectToken.projectId}` };
    }
    if (c.config.tokenType === "account") {
      const r = await rw<{ me: { email: string } }>(c, `query { me { email } }`);
      return { account: r.me.email };
    }
    await rw(c, `query { projects(first: 1) { edges { node { id } } } }`);
    return {};
  },
  async discover(c) {
    const out: TargetOption[] = [];
    type P = { id: string; name: string; environments: { edges: { node: { id: string; name: string } }[] }; services: { edges: { node: { id: string; name: string } }[] } };
    const shape = `id name environments { edges { node { id name } } } services { edges { node { id name } } }`;
    let projects: P[];
    let onlyEnv: string | undefined;
    if (c.config.tokenType === "project") {
      const t = await rw<{ projectToken: { projectId: string; environmentId: string } }>(c, `query { projectToken { projectId environmentId } }`);
      onlyEnv = t.projectToken.environmentId;
      const r = await rw<{ project: P }>(c, `query($id: String!) { project(id: $id) { ${shape} } }`, { id: t.projectToken.projectId });
      projects = [r.project];
    } else {
      const r = await rw<{ projects: { edges: { node: P }[] } }>(c, `query { projects { edges { node { ${shape} } } } }`);
      projects = r.projects.edges.map((e) => e.node);
    }
    for (const p of projects) {
      for (const { node: env } of p.environments.edges) {
        if (onlyEnv && env.id !== onlyEnv) continue;
        out.push({ group: p.name, label: `${env.name} · shared variables`, env: env.name, target: { projectId: p.id, environmentId: env.id } });
        for (const { node: s } of p.services.edges) {
          out.push({ group: p.name, label: `${env.name} · ${s.name}`, env: env.name, target: { projectId: p.id, environmentId: env.id, serviceId: s.id } });
        }
      }
    }
    return out;
  },
  async readVariables(c, target) {
    // Rendered values of the service (or the environment's shared variables when no service is given).
    const vars = { p: requireField(target, "projectId"), e: requireField(target, "environmentId"), s: target.serviceId || null };
    const r = await rw<{ variables: Record<string, unknown> | null }>(c, `query($p: String!, $e: String!, $s: String) { variables(projectId: $p, environmentId: $e, serviceId: $s) }`, vars);
    // References (${{Postgres.DATABASE_URL}}) must stay references: import their names only, never the
    // rendered value (a later sync would freeze it). Railway's own RAILWAY_* variables are skipped.
    const raw = await rw<{ variables: Record<string, unknown> | null }>(c, `query($p: String!, $e: String!, $s: String) { variables(projectId: $p, environmentId: $e, serviceId: $s, unrendered: true) }`, vars);
    const refs = new Set(Object.entries(raw.variables ?? {}).filter(([, v]) => typeof v === "string" && v.includes("${{")).map(([k]) => k));
    return Object.entries(r.variables ?? {})
      .filter(([key]) => !key.startsWith("RAILWAY_"))
      .map(([key, value]) => (refs.has(key) ? { key, value: null, reference: true } : { key, value: typeof value === "string" ? value : null }));
  },
  async setVariables(c, target, vars, { redeploy }) {
    const input: Record<string, unknown> = {
      projectId: requireField(target, "projectId"),
      environmentId: requireField(target, "environmentId"),
      variables: vars,
      // NEVER send replace: true — it deletes every variable not listed.
      replace: false,
      // Write first, then deploy once, as Railway's own rotation guide recommends.
      skipDeploys: true,
    };
    if (target.serviceId) input.serviceId = target.serviceId;
    await rw(c, `mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }`, { input });
    if (redeploy) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    let services = target.serviceId ? [target.serviceId] : [];
    if (!services.length) {
      const r = await rw<{ project: { services: { edges: { node: { id: string } }[] } } }>(c, `query($id: String!) { project(id: $id) { services { edges { node { id } } } } }`, { id: target.projectId });
      services = r.project.services.edges.map((e) => e.node.id);
    }
    for (const serviceId of services) {
      await rw(c, `mutation($s: String!, $e: String!) { serviceInstanceRedeploy(serviceId: $s, environmentId: $e) }`, { s: serviceId, e: target.environmentId });
    }
  },
};

// ── Render ───────────────────────────────────────────────────────────────────
const RENDER = "https://api.render.com/v1";
export const render: DestinationDefinition = {
  id: "render",
  name: "Render",
  color: "#4F46E5",
  description: "Service environment variables, set one key at a time (never the replace-all endpoint).",
  docsUrl: "https://api-docs.render.com/reference/update-env-var",
  connectFields: [{ key: "apiKey", label: "API key", type: "password", secret: true, required: true, help: "Account settings → API keys. Pick a scoped key with only the services Keysquid should update." }],
  targetFields: [{ key: "serviceId", label: "Service ID", required: true, placeholder: "srv-…" }],
  setup: [
    "Create an API key in Render → Account settings → API keys.",
    "Choose a scoped key for one workspace, limited to the services Keysquid should touch, with permission to set environment variable values.",
  ],
  async validate(c) {
    const { data } = await http<{ email?: string }>(`${RENDER}/users`, { headers: bearer(requireField(c.credential, "apiKey")) });
    return { account: data.email };
  },
  async discover(c) {
    const { data } = await http<{ service: { id: string; name: string; type: string } }[]>(`${RENDER}/services?limit=100`, { headers: bearer(requireField(c.credential, "apiKey")) });
    return data.map(({ service }) => ({ label: `${service.name} (${service.type.replace(/_/g, " ")})`, target: { serviceId: service.id } }));
  },
  async readVariables(c, target) {
    const sid = encodeURIComponent(requireField(target, "serviceId"));
    const out: { key: string; value: string | null }[] = [];
    let cursor = "";
    for (let page = 0; page < 10; page++) {
      const { data } = await http<{ envVar: { key: string; value?: string }; cursor?: string }[]>(`${RENDER}/services/${sid}/env-vars?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`, { headers: bearer(requireField(c.credential, "apiKey")) });
      for (const e of data ?? []) if (e?.envVar?.key) out.push({ key: e.envVar.key, value: typeof e.envVar.value === "string" ? e.envVar.value : null });
      const next = data?.[data.length - 1]?.cursor;
      if (!data || data.length < 100 || !next) break;
      cursor = next;
    }
    return out;
  },
  async setVariables(c, target, vars, { redeploy }) {
    const sid = encodeURIComponent(requireField(target, "serviceId"));
    for (const [k, v] of Object.entries(vars)) {
      await http(`${RENDER}/services/${sid}/env-vars/${encodeURIComponent(k)}`, { method: "PUT", headers: bearer(c.credential.apiKey!), json: { value: v }, redact: [v] });
    }
    if (redeploy) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    await http(`${RENDER}/services/${encodeURIComponent(target.serviceId!)}/deploys`, { method: "POST", headers: bearer(c.credential.apiKey!), json: { clearCache: "do_not_clear" } });
  },
};

// ── Vercel ───────────────────────────────────────────────────────────────────
const VERCEL = "https://api.vercel.com";
function vq(c: DestinationContext, extra = "") {
  const team = c.config.teamId ? `teamId=${encodeURIComponent(c.config.teamId)}` : "";
  const parts = [team, extra].filter(Boolean).join("&");
  return parts ? `?${parts}` : "";
}
export const vercel: DestinationDefinition = {
  id: "vercel",
  name: "Vercel",
  color: "#111111",
  description: "Project environment variables (encrypted) plus a production redeploy.",
  docsUrl: "https://vercel.com/docs/rest-api/projects/create-one-or-more-environment-variables",
  connectFields: [
    { key: "token", label: "Access token", type: "password", secret: true, required: true, help: "Account settings → Tokens. Scope it to one team or project if you can." },
    { key: "teamId", label: "Team ID", placeholder: "team_… (only for full-account tokens)" },
  ],
  targetFields: [
    { key: "projectId", label: "Project ID or name", required: true },
    { key: "targets", label: "Environments", default: "production,preview", help: "Comma separated: production, preview, development." },
  ],
  setup: ["Create a token in Vercel → Account settings → Tokens, scoped to the team that owns the project."],
  async validate(c) {
    const { data } = await http<{ user?: { email?: string } }>(`${VERCEL}/v2/user`, { headers: bearer(requireField(c.credential, "token")) });
    return { account: data.user?.email };
  },
  async discover(c) {
    const { data } = await http<{ projects: { id: string; name: string }[] }>(`${VERCEL}/v10/projects${vq(c, "limit=100")}`, { headers: bearer(c.credential.token!) });
    return data.projects.map((p) => ({ label: p.name, target: { projectId: p.id, targets: "production,preview" } }));
  },
  async readVariables(c, target) {
    // Production only: a value set just for preview or development must never be imported as prod.
    // Sensitive (and legacy "secret") variables are write-only: their names come back, never their values.
    const { data } = await http<{ envs?: { key: string; value?: string; type?: string; target?: string[] | string }[] }>(
      `${VERCEL}/v9/projects/${encodeURIComponent(requireField(target, "projectId"))}/env${vq(c, "decrypt=true")}`,
      { headers: bearer(requireField(c.credential, "token")) },
    );
    const byKey = new Map<string, string | null>();
    for (const e of data.envs ?? []) {
      if (!e?.key || byKey.has(e.key)) continue;
      const targets = Array.isArray(e.target) ? e.target : e.target ? [e.target] : [];
      if (!targets.includes("production")) continue;
      // Only a value Vercel says is readable: plain, or explicitly decrypted. Never ciphertext.
      const plain = e.type === "plain" || (e as { decrypted?: boolean }).decrypted === true;
      byKey.set(e.key, plain && typeof e.value === "string" ? e.value : null);
    }
    return [...byKey.entries()].map(([key, value]) => ({ key, value }));
  },

  async setVariables(c, target, vars, { redeploy }) {
    const targets = (target.targets || "production,preview").split(",").map((s) => s.trim()).filter((s) => ["production", "preview", "development"].includes(s));
    const body = Object.entries(vars).map(([key, value]) => ({ key, value, type: "encrypted", target: targets, comment: "Managed by Keysquid" }));
    const { data } = await http<{ failed?: { error?: { message?: string } }[] }>(
      `${VERCEL}/v10/projects/${encodeURIComponent(requireField(target, "projectId"))}/env${vq(c, "upsert=true")}`,
      { method: "POST", headers: bearer(c.credential.token!), json: body, retry: true, redact: Object.values(vars) },
    );
    // A 201 can still contain per-variable failures.
    if (data.failed?.length) throw new IntegrationError(`Vercel rejected ${data.failed.length} variable(s): ${data.failed.map((f) => f.error?.message).join("; ")}`);
    if (redeploy) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    const { data } = await http<{ deployments: { uid: string; name: string }[] }>(
      `${VERCEL}/v6/deployments${vq(c, `projectId=${encodeURIComponent(target.projectId!)}&target=production&state=READY&limit=1`)}`,
      { headers: bearer(c.credential.token!) },
    );
    const last = data.deployments[0];
    if (!last) throw new IntegrationError("No production deployment to redeploy yet.");
    await http(`${VERCEL}/v13/deployments${vq(c, "forceNew=1")}`, {
      method: "POST",
      headers: bearer(c.credential.token!),
      json: { name: last.name, project: target.projectId, deploymentId: last.uid, target: "production" },
    });
  },
};

// ── Netlify ──────────────────────────────────────────────────────────────────
const NETLIFY = "https://api.netlify.com/api/v1";
export const netlify: DestinationDefinition = {
  id: "netlify",
  name: "Netlify",
  color: "#00AD9F",
  description: "Site environment variables for all deploy contexts, then a new build.",
  docsUrl: "https://open-api.netlify.com/",
  note: "Values set in netlify.toml override anything set through the API.",
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true }],
  targetFields: [
    { key: "accountId", label: "Team slug", required: true },
    { key: "siteId", label: "Site ID", required: true },
  ],
  setup: ["Create a personal access token in Netlify → User settings → Applications."],
  async validate(c) {
    const { data } = await http<{ email?: string }>(`${NETLIFY}/user`, { headers: bearer(requireField(c.credential, "token")) });
    return { account: data.email };
  },
  async discover(c) {
    const { data } = await http<{ id: string; name: string; account_slug: string }[]>(`${NETLIFY}/sites?filter=all&per_page=100`, { headers: bearer(c.credential.token!) });
    return data.map((s) => ({ label: s.name, group: s.account_slug, target: { accountId: s.account_slug, siteId: s.id } }));
  },
  async readVariables(c, target) {
    // Values marked secret are masked by Netlify, so only their names are imported.
    const { data } = await http<{ key: string; is_secret?: boolean; values?: { value?: string; context?: string }[] }[]>(
      `${NETLIFY}/accounts/${encodeURIComponent(requireField(target, "accountId"))}/env?site_id=${encodeURIComponent(requireField(target, "siteId"))}`,
      { headers: bearer(requireField(c.credential, "token")) },
    );
    // Production (or "all") context only: a dev or branch-deploy value is never imported as prod.
    const out: { key: string; value: string | null }[] = [];
    for (const e of data ?? []) {
      if (!e?.key) continue;
      const vals = e.values ?? [];
      const v = vals.find((x) => x.context === "production") ?? vals.find((x) => x.context === "all");
      if (!v) continue;
      out.push({ key: e.key, value: !e.is_secret && typeof v.value === "string" ? v.value : null });
    }
    return out;
  },
  async setVariables(c, target, vars, { redeploy }) {
    const acct = encodeURIComponent(requireField(target, "accountId"));
    const site = encodeURIComponent(requireField(target, "siteId"));
    for (const [key, value] of Object.entries(vars)) {
      const res = await http(`${NETLIFY}/accounts/${acct}/env/${encodeURIComponent(key)}?site_id=${site}`, {
        method: "PATCH",
        headers: bearer(c.credential.token!),
        json: { context: "all", value },
        okStatuses: [404],
        redact: [value],
      });
      if (res.status === 404) {
        await http(`${NETLIFY}/accounts/${acct}/env?site_id=${site}`, {
          method: "POST",
          headers: bearer(c.credential.token!),
          json: [{ key, scopes: ["builds", "functions", "runtime"], values: [{ value, context: "all" }] }],
          redact: [value],
        });
      }
    }
    if (redeploy) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    await http(`${NETLIFY}/sites/${encodeURIComponent(target.siteId!)}/builds`, { method: "POST", headers: bearer(c.credential.token!), json: {} });
  },
};

// ── Fly.io (Machines API) ────────────────────────────────────────────────────
const FLY = "https://api.machines.dev/v1";
function flyAuth(c: DestinationContext) {
  const t = requireField(c.credential, "token");
  return { authorization: t.startsWith("FlyV1 ") ? t : `Bearer ${t}` };
}
export const fly: DestinationDefinition = {
  id: "fly",
  name: "Fly.io",
  color: "#8B5CF6",
  beta: true,
  description: "App secrets, then each Machine is updated so it picks them up.",
  docsUrl: "https://docs.fly.io/machines/api/apps-resource",
  connectFields: [
    { key: "app", label: "App name", required: true, placeholder: "my-app", help: "The app this deploy token belongs to." },
    { key: "token", label: "Deploy token", type: "password", secret: true, required: true, help: "fly tokens create deploy -a <app>" },
  ],
  targetFields: [{ key: "app", label: "App name", required: true }],
  setup: ["Create an app-scoped deploy token: fly tokens create deploy -a <app>."],
  async validate(c) {
    // Deploy tokens are app-scoped, so the only meaningful check is reading that app.
    const app = requireField(c.config, "app", "App name");
    const { data } = await http<{ name?: string; organization?: { slug?: string } }>(`${FLY}/apps/${encodeURIComponent(app)}`, { headers: flyAuth(c) });
    return { account: data?.organization?.slug ? `${data.organization.slug}/${data.name ?? app}` : (data?.name ?? app) };
  },
  async discover(c) {
    const app = c.config.app;
    return app ? [{ label: app, target: { app } }] : [];
  },
  async readVariables(c, target) {
    // Fly secrets are write-only (names and digests only).
    const { data } = await http<{ name?: string; label?: string }[] | { secrets?: { name?: string; label?: string }[] }>(`${FLY}/apps/${encodeURIComponent(requireField(target, "app"))}/secrets`, { headers: flyAuth(c) });
    const list = Array.isArray(data) ? data : (data?.secrets ?? []);
    return list.map((x) => x.name ?? x.label ?? "").filter(Boolean).map((key) => ({ key, value: null }));
  },
  async setVariables(c, target, vars, { redeploy }) {
    const app = encodeURIComponent(requireField(target, "app"));
    let version: number | undefined;
    for (const [k, v] of Object.entries(vars)) {
      const { data } = await http<{ version?: number }>(`${FLY}/apps/${app}/secrets/${encodeURIComponent(k)}`, { method: "POST", headers: flyAuth(c), json: { value: v }, retry: true, redact: [v] });
      if (typeof data?.version === "number") version = data.version;
    }
    if (redeploy) await rolloutFly(c, app, version);
  },
  async redeploy(c, target) {
    await rolloutFly(c, encodeURIComponent(target.app!), undefined);
  },
};
async function rolloutFly(c: DestinationContext, app: string, version?: number) {
  const { data: machines } = await http<{ id: string; config: Record<string, unknown> }[]>(`${FLY}/apps/${app}/machines`, { headers: flyAuth(c) });
  for (const m of machines) {
    await http(`${FLY}/apps/${app}/machines/${m.id}`, {
      method: "POST",
      headers: flyAuth(c),
      json: { config: m.config, ...(version !== undefined ? { min_secrets_version: version } : {}) },
      retry: true,
    });
  }
}

// ── Heroku ───────────────────────────────────────────────────────────────────
const HEROKU_H = { accept: "application/vnd.heroku+json; version=3" };
export const heroku: DestinationDefinition = {
  id: "heroku",
  name: "Heroku",
  color: "#430098",
  description: "Config vars (merged, never replaced). Heroku restarts dynos automatically.",
  docsUrl: "https://devcenter.heroku.com/articles/platform-api-reference#config-vars",
  autoDeploysOnChange: true,
  connectFields: [{ key: "token", label: "API token", type: "password", secret: true, required: true, help: "heroku authorizations:create -d keysquid" }],
  targetFields: [{ key: "app", label: "App name or ID", required: true }],
  setup: ["Create a dedicated authorization: heroku authorizations:create -d keysquid -s write"],
  async validate(c) {
    const { data } = await http<{ email?: string }>("https://api.heroku.com/account", { headers: { ...HEROKU_H, ...bearer(requireField(c.credential, "token")) } });
    return { account: data.email };
  },
  async discover(c) {
    const { data } = await http<{ id: string; name: string }[]>("https://api.heroku.com/apps", { headers: { ...HEROKU_H, ...bearer(c.credential.token!) } });
    return data.map((a) => ({ label: a.name, target: { app: a.name } }));
  },
  async readVariables(c, target) {
    const app = encodeURIComponent(requireField(target, "app"));
    const headers = { ...HEROKU_H, ...bearer(requireField(c.credential, "token")) };
    const { data } = await http<Record<string, string | null>>(`https://api.heroku.com/apps/${app}/config-vars`, { headers });
    // Add-ons (Heroku Postgres, Redis…) manage and rotate their own variables: leave those alone.
    const { data: addons } = await http<{ config_vars?: string[] }[]>(`https://api.heroku.com/apps/${app}/addons`, { headers });
    const managed = new Set((addons ?? []).flatMap((a) => a.config_vars ?? []));
    return Object.entries(data ?? {}).filter(([key]) => !managed.has(key)).map(([key, value]) => ({ key, value: typeof value === "string" ? value : null }));
  },
  async setVariables(c, target, vars) {
    // PATCH merges; we never send null, so nothing else is removed.
    await http(`https://api.heroku.com/apps/${encodeURIComponent(requireField(target, "app"))}/config-vars`, {
      method: "PATCH",
      headers: { ...HEROKU_H, ...bearer(c.credential.token!) },
      json: vars,
      redact: Object.values(vars),
    });
  },
};

// ── DigitalOcean App Platform ────────────────────────────────────────────────
type DoEnv = { key: string; value?: string; type?: string; scope?: string };
export const digitalocean: DestinationDefinition = {
  id: "digitalocean",
  name: "DigitalOcean App Platform",
  color: "#0080FF",
  beta: true,
  description: "App-level environment variables (SECRET type). Updating the spec triggers a deploy.",
  docsUrl: "https://docs.digitalocean.com/reference/api/",
  autoDeploysOnChange: true,
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true, help: "Custom scopes: app:read, app:update." }],
  targetFields: [
    { key: "appId", label: "App ID", required: true },
    { key: "component", label: "Component name", help: "Leave empty for app-level variables." },
  ],
  setup: ["Create a token with custom scopes app:read and app:update only."],
  async validate(c) {
    const { data } = await http<{ account?: { email?: string } }>("https://api.digitalocean.com/v2/account", { headers: bearer(requireField(c.credential, "token")) });
    return { account: data.account?.email };
  },
  async discover(c) {
    const { data } = await http<{ apps?: { id: string; spec: { name: string } }[] }>("https://api.digitalocean.com/v2/apps?per_page=100", { headers: bearer(c.credential.token!) });
    return (data.apps ?? []).map((a) => ({ label: a.spec.name, target: { appId: a.id } }));
  },
  async setVariables(c, target, vars) {
    const id = encodeURIComponent(requireField(target, "appId"));
    const { data } = await http<{ app: { spec: Record<string, unknown> } }>(`https://api.digitalocean.com/v2/apps/${id}`, { headers: bearer(c.credential.token!) });
    const spec = data.app.spec;
    let holder: { envs?: DoEnv[] } = spec as { envs?: DoEnv[] };
    if (target.component) {
      const kinds = ["services", "workers", "jobs", "static_sites", "functions"];
      const found = kinds.flatMap((k) => ((spec[k] as { name: string; envs?: DoEnv[] }[]) ?? [])).find((x) => x.name === target.component);
      if (!found) throw new IntegrationError(`No component named ${target.component} in this app.`);
      holder = found;
    }
    const envs = holder.envs ?? [];
    for (const [key, value] of Object.entries(vars)) {
      const existing = envs.find((e) => e.key === key);
      if (existing) Object.assign(existing, { value, type: "SECRET" });
      else envs.push({ key, value, type: "SECRET", scope: "RUN_AND_BUILD_TIME" });
    }
    holder.envs = envs;
    // Whole spec is round-tripped untouched apart from our keys.
    await http(`https://api.digitalocean.com/v2/apps/${id}`, { method: "PUT", headers: bearer(c.credential.token!), json: { spec }, redact: Object.values(vars) });
  },
};

// ── Coolify (self-hosted) ────────────────────────────────────────────────────
export const coolify: DestinationDefinition = {
  id: "coolify",
  name: "Coolify",
  color: "#6B16ED",
  beta: true,
  description: "Application environment variables on your own Coolify instance.",
  docsUrl: "https://coolify.io/docs/api-reference/api/operations/update-envs-by-application-uuid",
  connectFields: [
    { key: "baseUrl", label: "Coolify URL", type: "url", required: true, placeholder: "https://coolify.example.com" },
    { key: "token", label: "API token", type: "password", secret: true, required: true, help: "Keys & Tokens → API tokens. Enable API access in Settings first." },
  ],
  targetFields: [{ key: "appUuid", label: "Application UUID", required: true }],
  setup: ["In Coolify, enable the API in Settings, then create a token under Keys & Tokens."],
  async validate(c) {
    await http(`${requireField(c.config, "baseUrl").replace(/\/+$/, "")}/api/v1/version`, { headers: bearer(requireField(c.credential, "token")), untrustedHost: true });
    return {};
  },
  async setVariables(c, target, vars, { redeploy }) {
    const base = `${requireField(c.config, "baseUrl").replace(/\/+$/, "")}/api/v1/applications/${encodeURIComponent(requireField(target, "appUuid"))}`;
    for (const [key, value] of Object.entries(vars)) {
      const res = await http(`${base}/envs`, { method: "PATCH", headers: bearer(c.credential.token!), json: { key, value }, untrustedHost: true, okStatuses: [404], redact: [value] });
      if (res.status === 404) await http(`${base}/envs`, { method: "POST", headers: bearer(c.credential.token!), json: { key, value }, untrustedHost: true, redact: [value] });
    }
    if (redeploy) await this.redeploy!(c, target);
  },
  async redeploy(c, target) {
    await http(`${requireField(c.config, "baseUrl").replace(/\/+$/, "")}/api/v1/applications/${encodeURIComponent(target.appUuid!)}/restart`, { headers: bearer(c.credential.token!), untrustedHost: true });
  },
};
