import { createHash, createHmac, createSign, pbkdf2Sync, randomBytes } from "node:crypto";
import { IAMClient, CreateAccessKeyCommand, DeleteAccessKeyCommand, ListAccessKeysCommand, UpdateAccessKeyCommand } from "@aws-sdk/client-iam";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import postgres from "postgres";
import { http, bearer, basic, need, requireField } from "../http";
import { isIP } from "node:net";
import { isPublicIp } from "../ssrf";
import { ipInAny } from "../../lib/net";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../types";
import { EXPIRY_FIELD, IP_FIELD, hoursToSeconds, ipList, isoIn } from "../limits-util";

// ── AWS IAM access keys ──────────────────────────────────────────────────────
function iam(credential: Record<string, string>) {
  return new IAMClient({
    region: "us-east-1",
    credentials: { accessKeyId: requireField(credential, "accessKeyId"), secretAccessKey: requireField(credential, "secretAccessKey") },
  });
}

export const awsIam: ProviderDefinition = {
  id: "aws-iam",
  name: "AWS IAM",
  category: "cloud",
  color: "#FF9900",
  description: "Access key pairs for an IAM user (2 keys max per user, handled for you).",
  docsUrl: "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html",
  mode: "automatic",
  connectFields: [
    { key: "accessKeyId", label: "Rotator access key ID", required: true, secret: true, placeholder: "AKIA…" },
    { key: "secretAccessKey", label: "Rotator secret access key", type: "password", secret: true, required: true },
  ],
  secretFields: [{ key: "userName", label: "IAM user to rotate", required: true, help: "The app's IAM user. Not the rotator user above." }],
  outputs: [
    { key: "accessKeyId", label: "Access key ID", defaultEnv: "AWS_ACCESS_KEY_ID" },
    { key: "secretAccessKey", label: "Secret access key", defaultEnv: "AWS_SECRET_ACCESS_KEY" },
  ],
  setup: [
    "Create a dedicated IAM user “keysquid-rotator” with no console access.",
    "Attach a policy allowing only iam:ListAccessKeys, iam:CreateAccessKey, iam:UpdateAccessKey and iam:DeleteAccessKey on arn:aws:iam::<account>:user/<your-app-user>.",
    "Create an access key for the rotator user and paste it here.",
  ],
  async validate({ credential }) {
    const out = await new STSClient({ region: "us-east-1", credentials: { accessKeyId: credential.accessKeyId!, secretAccessKey: credential.secretAccessKey! } }).send(new GetCallerIdentityCommand({}));
    return { account: out.Account };
  },
  async create({ credential, secretConfig, previous, log }) {
    const client = iam(credential);
    const UserName = requireField(secretConfig, "userName", "IAM user");
    const list = await client.send(new ListAccessKeysCommand({ UserName }));
    const keys = list.AccessKeyMetadata ?? [];
    if (keys.length >= 2) {
      // Make room only by deleting an INACTIVE key. An active key may be another
      // service's, or our previous key still inside its grace period.
      const victim = keys.find((k) => k.Status === "Inactive" && k.AccessKeyId !== previous?.externalId);
      if (!victim?.AccessKeyId) {
        throw new IntegrationError(`${UserName} already has two active access keys. AWS allows two per user. Deactivate the one Keysquid doesn't manage (or shorten the grace period), then retry.`);
      }
      await client.send(new DeleteAccessKeyCommand({ UserName, AccessKeyId: victim.AccessKeyId }));
      log("make-room", `Deleted inactive access key ${victim.AccessKeyId}`);
    }
    const out = await client.send(new CreateAccessKeyCommand({ UserName }));
    const k = out.AccessKey!;
    return { values: { accessKeyId: k.AccessKeyId!, secretAccessKey: k.SecretAccessKey! }, externalId: k.AccessKeyId!, meta: { userName: UserName } };
  },
  async revoke({ credential }, { externalId, meta }) {
    const client = iam(credential);
    const UserName = need(meta, "userName");
    try {
      await client.send(new UpdateAccessKeyCommand({ UserName, AccessKeyId: externalId, Status: "Inactive" }));
      await client.send(new DeleteAccessKeyCommand({ UserName, AccessKeyId: externalId }));
    } catch (e) {
      if ((e as { name?: string }).name === "NoSuchEntityException") return;
      throw e;
    }
  },
  async verify(_c, values) {
    await new STSClient({ region: "us-east-1", credentials: { accessKeyId: values.accessKeyId!, secretAccessKey: values.secretAccessKey! } }).send(new GetCallerIdentityCommand({}));
  },
  manualLimits: [
    { title: "Lock the user to your network", body: "Add a Deny statement with an aws:SourceIp (or aws:SourceVpc) condition to the app user's policy. A leaked key then fails anywhere else.", url: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip", cta: "AWS docs" },
  ],
};

// ── Cloudflare API tokens ────────────────────────────────────────────────────
const CF = "https://api.cloudflare.com/client/v4";
type CfPolicy = { effect: string; resources: Record<string, unknown>; permission_groups: { id: string }[] };

export const cloudflare: ProviderDefinition = {
  id: "cloudflare",
  name: "Cloudflare",
  category: "cloud",
  color: "#F38020",
  description: "API tokens, recreated with the same permissions so old and new overlap.",
  docsUrl: "https://developers.cloudflare.com/api/resources/user/subresources/tokens/",
  mode: "automatic",
  connectFields: [
    { key: "token", label: "Token-management API token", type: "password", secret: true, required: true, help: "A token with the “API Tokens: Edit” permission." },
    { key: "sourceToken", label: "The token your app uses", type: "password", secret: true, help: "Optional. New tokens copy its permissions, so you don't need its ID. Smart setup fills this in from CLOUDFLARE_API_TOKEN." },
  ],
  secretFields: [
    { key: "sourceTokenId", label: "ID of the token to rotate", help: "Only needed without “The token your app uses”. Find it in My Profile → API Tokens. New tokens copy its permissions." },
  ],
  outputs: [{ key: "token", label: "API token", defaultEnv: "CLOUDFLARE_API_TOKEN" }],
  setup: [
    "In Cloudflare, create a token from the “Create Custom Token” template with only User → API Tokens → Edit.",
    "Copy the ID of the token your app uses. Put it in “Also revoke this existing key” when adding the key so the original is retired too.",
  ],
  async validate({ credential }) {
    await http(`${CF}/user/tokens/verify`, { headers: bearer(requireField(credential, "token")) });
    if (credential.sourceToken) await cfTokenId(credential.sourceToken);
    return {};
  },
  async create({ credential, secretConfig, previous, newKeyName, limits = {} }) {
    const auth = bearer(requireField(credential, "token"));
    // The token to copy: the last one we made, the ID given, or the app's own token looked up by verify.
    const templateId =
      previous?.externalId ?? (secretConfig.sourceTokenId?.trim() || (credential.sourceToken ? await cfTokenId(credential.sourceToken) : requireField(secretConfig, "sourceTokenId", "ID of the token to rotate")));
    const { data: tpl } = await http<{ result: { policies: CfPolicy[]; condition?: unknown } }>(`${CF}/user/tokens/${encodeURIComponent(templateId)}`, { headers: auth });
    const policies = tpl.result.policies.map((p) => ({ effect: p.effect, resources: p.resources, permission_groups: p.permission_groups.map((g) => ({ id: g.id })) }));
    const extra = cfLimits(limits, tpl.result.condition);
    const { data } = await http<{ result: { id: string; value: string } }>(`${CF}/user/tokens`, {
      method: "POST",
      headers: auth,
      json: { name: newKeyName.slice(0, 120), policies, ...extra },
    });
    return { values: { token: data.result.value }, externalId: data.result.id };
  },
  limits: {
    summary: "An expiry date and a client IP allowlist on every token.",
    fields: [EXPIRY_FIELD, IP_FIELD],
    async apply({ credential }, { externalId }, limits) {
      const auth = bearer(requireField(credential, "token"));
      const { data: cur } = await http<{ result: { name: string; policies: CfPolicy[]; not_before?: string | null; condition?: unknown; status?: string } }>(`${CF}/user/tokens/${encodeURIComponent(externalId)}`, { headers: auth });
      const policies = cur.result.policies.map((p) => ({ effect: p.effect, resources: p.resources, permission_groups: p.permission_groups.map((g) => ({ id: g.id })) }));
      await http(`${CF}/user/tokens/${encodeURIComponent(externalId)}`, {
        method: "PUT",
        headers: auth,
        json: { name: cur.result.name, policies, ...(cur.result.not_before ? { not_before: cur.result.not_before } : {}), ...(cur.result.status ? { status: cur.result.status } : {}), ...cfLimits(limits, cur.result.condition) },
      });
    },
  },
  async listKeys({ credential }) {
    const out: ProviderKey[] = [];
    for (let page = 1; page <= 10; page++) {
      const { data } = await http<{ result: { id: string; name: string; status: string; issued_on?: string; last_used_on?: string | null; expires_on?: string | null }[]; result_info?: { total_pages?: number } }>(
        `${CF}/user/tokens?per_page=50&page=${page}`,
        { headers: bearer(requireField(credential, "token")) },
      );
      for (const t of data.result ?? []) out.push({ externalId: t.id, name: t.name, createdAt: t.issued_on, lastUsedAt: t.last_used_on ?? null, status: t.status === "active" ? "active" : t.status === "expired" ? "expired" : "disabled", scope: t.expires_on ? `expires ${t.expires_on.slice(0, 10)}` : undefined, meta: {} });
      if (!data.result_info?.total_pages || page >= data.result_info.total_pages) break;
    }
    return out;
  },
  async revoke({ credential }, { externalId }) {
    await http(`${CF}/user/tokens/${encodeURIComponent(externalId)}`, { method: "DELETE", headers: bearer(requireField(credential, "token")), okStatuses: [404] });
  },
  async verify(_c, values) {
    await http(`${CF}/user/tokens/verify`, { headers: bearer(values.token!) });
  },
};

/** The ID of a Cloudflare API token, from the token itself (GET /user/tokens/verify). */
async function cfTokenId(token: string): Promise<string> {
  const { data } = await http<{ result?: { id?: string } }>(`${CF}/user/tokens/verify`, { headers: bearer(token), redact: [token] });
  const id = data.result?.id;
  if (!id) throw new IntegrationError("Cloudflare didn't return the ID of your app's token.");
  return id;
}

/** Cloudflare token fields for expiry and IP allowlist (keeps an existing condition when no IPs are set). */
function cfLimits(limits: Record<string, string>, existingCondition?: unknown) {
  const out: Record<string, unknown> = {};
  const expires = hoursToSeconds(limits.expireHours);
  if (expires) out.expires_on = isoIn(expires);
  const ips = ipList(limits.allowedIps);
  if (ips.length) out.condition = { request_ip: { in: ips } };
  else if (existingCondition) out.condition = existingCondition;
  return out;
}

// ── GitHub App installation tokens ───────────────────────────────────────────
function githubAppJwt(appId: string, pem: string) {
  const now = Math.floor(Date.now() / 1000);
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const c = Buffer.from(JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId })).toString("base64url");
  const s = createSign("RSA-SHA256").update(`${h}.${c}`).sign(pem).toString("base64url");
  return `${h}.${c}.${s}`;
}
const GH = { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" };

export const githubApp: ProviderDefinition = {
  id: "github-app",
  name: "GitHub App token",
  category: "devtools",
  color: "#24292F",
  description: "Short-lived installation tokens instead of a long-lived personal access token.",
  docsUrl: "https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app",
  mode: "automatic",
  connectFields: [
    { key: "appId", label: "App ID or client ID", required: true },
    { key: "privateKey", label: "App private key (PEM)", type: "textarea", secret: true, required: true },
  ],
  secretFields: [{ key: "installationId", label: "Installation ID", required: true, help: "From the URL of the app's installation settings page." }],
  outputs: [{ key: "token", label: "Installation token", defaultEnv: "GITHUB_TOKEN" }],
  setup: ["Create a GitHub App with only the permissions your service needs and install it on the repositories.", "Generate a private key for the app and paste it here."],
  minIntervalMinutes: 30,
  maxIntervalMinutes: 50,
  caution: "Installation tokens expire after one hour, so this key rotates every 30–50 minutes.",
  async validate({ credential, config }) {
    await http("https://api.github.com/app", { headers: { ...GH, ...bearer(githubAppJwt(requireField({ ...credential, ...config }, "appId", "App ID"), requireField(credential, "privateKey"))) } });
    return {};
  },
  async create({ credential, config, secretConfig }) {
    const jwt = githubAppJwt(requireField({ ...credential, ...config }, "appId", "App ID"), requireField(credential, "privateKey"));
    const { data } = await http<{ token: string; expires_at: string }>(
      `https://api.github.com/app/installations/${encodeURIComponent(requireField(secretConfig, "installationId"))}/access_tokens`,
      { method: "POST", headers: { ...GH, ...bearer(jwt) }, json: {} },
    );
    return { values: { token: data.token }, externalId: `installation-token:${data.expires_at}`, meta: { expiresAt: data.expires_at } };
  },
  async revoke() {
    // Installation tokens expire within the hour on their own; revoking needs the token itself, which we shred instead.
  },
  async verify(_c, values) {
    await http("https://api.github.com/installation/repositories?per_page=1", { headers: { ...GH, ...bearer(values.token!) } });
  },
};

// ── Supabase (new secret API keys) ───────────────────────────────────────────
export const supabase: ProviderDefinition = {
  id: "supabase",
  name: "Supabase",
  category: "database",
  color: "#3ECF8E",
  description: "New-style secret API keys (sb_secret_…) via the Management API.",
  docsUrl: "https://supabase.com/docs/reference/api/v1-create-project-api-key",
  mode: "automatic",
  connectFields: [{ key: "token", label: "Personal access token", type: "password", secret: true, required: true, placeholder: "sbp_…", help: "Account → Access tokens." }],
  secretFields: [{ key: "projectRef", label: "Project ref", required: true, placeholder: "abcdefghijklmnopqrst" }],
  outputs: [{ key: "apiKey", label: "Secret key", defaultEnv: "SUPABASE_SECRET_KEY" }],
  setup: ["Create a personal access token (or a fine-grained one with API gateway keys write).", "The legacy anon/service_role JWT keys can't be rotated this way. Switch your server to a secret key first."],
  async validate({ credential }) {
    await http("https://api.supabase.com/v1/projects", { headers: bearer(requireField(credential, "token")) });
    return {};
  },
  async create({ credential, secretConfig, newKeyName }) {
    const ref = requireField(secretConfig, "projectRef");
    const { data } = await http<{ id: string; api_key: string }>(`https://api.supabase.com/v1/projects/${encodeURIComponent(ref)}/api-keys?reveal=true`, {
      method: "POST",
      headers: bearer(requireField(credential, "token")),
      json: { type: "secret", name: newKeyName.replace(/-/g, "_").slice(0, 60), description: "Managed by Keysquid" },
    });
    if (!data.api_key) throw new IntegrationError("Supabase didn't return the new key value.");
    return { values: { apiKey: data.api_key }, externalId: data.id, meta: { projectRef: ref } };
  },
  async revoke({ credential }, { externalId, meta }) {
    await http(`https://api.supabase.com/v1/projects/${encodeURIComponent(need(meta, "projectRef"))}/api-keys/${encodeURIComponent(externalId)}?reason=rotation`, {
      method: "DELETE",
      headers: bearer(requireField(credential, "token")),
      okStatuses: [404],
    });
  },
};

// ── MongoDB Atlas (new database user per rotation) ───────────────────────────
const ATLAS = "https://cloud.mongodb.com/api/atlas/v2";
const ATLAS_ACCEPT = { accept: "application/vnd.atlas.2025-03-12+json" };
async function atlasToken(credential: Record<string, string>) {
  const { data } = await http<{ access_token: string }>("https://cloud.mongodb.com/api/oauth/token", {
    method: "POST",
    headers: basic(requireField(credential, "clientId"), requireField(credential, "clientSecret")),
    form: { grant_type: "client_credentials" },
    retry: true,
  });
  return data.access_token;
}

export const mongodbAtlas: ProviderDefinition = {
  id: "mongodb-atlas",
  name: "MongoDB Atlas",
  category: "database",
  color: "#00684A",
  beta: true,
  description: "Creates a fresh database user with the same roles each rotation, then deletes the old one.",
  docsUrl: "https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/",
  mode: "automatic",
  connectFields: [
    { key: "clientId", label: "Service account client ID", required: true, secret: true },
    { key: "clientSecret", label: "Service account client secret", type: "password", secret: true, required: true },
  ],
  secretFields: [
    { key: "groupId", label: "Project (group) ID", required: true },
    { key: "templateUser", label: "Existing user to copy roles from", required: true },
    { key: "clusterHost", label: "Cluster host", required: true, placeholder: "cluster0.abcde.mongodb.net" },
    { key: "database", label: "Database name for the connection string", placeholder: "app" },
  ],
  outputs: [
    { key: "uri", label: "Connection string", defaultEnv: "MONGODB_URI" },
    { key: "username", label: "Username", defaultEnv: "MONGODB_USER" },
    { key: "password", label: "Password", defaultEnv: "MONGODB_PASSWORD" },
  ],
  setup: ["In Atlas, create an organization service account with Project Owner on the project.", "Add the worker's egress IP to the service account's API access list."],
  async validate({ credential }) {
    const t = await atlasToken(credential);
    await http(`${ATLAS}/groups?itemsPerPage=1`, { headers: { ...ATLAS_ACCEPT, ...bearer(t) } });
    return {};
  },
  async create({ credential, secretConfig }) {
    const t = await atlasToken(credential);
    const groupId = requireField(secretConfig, "groupId");
    const tpl = requireField(secretConfig, "templateUser");
    const { data: user } = await http<{ roles: unknown[]; scopes?: unknown[] }>(`${ATLAS}/groups/${encodeURIComponent(groupId)}/databaseUsers/admin/${encodeURIComponent(tpl)}`, { headers: { ...ATLAS_ACCEPT, ...bearer(t) } });
    const username = `ks_${tpl.replace(/[^A-Za-z0-9]/g, "").slice(0, 20)}_${Date.now().toString(36)}`;
    const password = randomBytes(24).toString("base64url");
    await http(`${ATLAS}/groups/${encodeURIComponent(groupId)}/databaseUsers`, {
      method: "POST",
      headers: { ...ATLAS_ACCEPT, ...bearer(t), "content-type": "application/vnd.atlas.2025-03-12+json" },
      json: { databaseName: "admin", groupId, username, password, roles: user.roles, ...(user.scopes ? { scopes: user.scopes } : {}) },
    });
    const host = requireField(secretConfig, "clusterHost").replace(/^mongodb(\+srv)?:\/\//, "");
    const uri = `mongodb+srv://${encodeURIComponent(username)}:${encodeURIComponent(password)}@${host}/${secretConfig.database ?? ""}?retryWrites=true&w=majority`;
    return { values: { uri, username, password }, externalId: username, meta: { groupId } };
  },
  async revoke({ credential }, { externalId, meta }) {
    const t = await atlasToken(credential);
    await http(`${ATLAS}/groups/${encodeURIComponent(need(meta, "groupId"))}/databaseUsers/admin/${encodeURIComponent(externalId)}`, {
      method: "DELETE",
      headers: { ...ATLAS_ACCEPT, ...bearer(t) },
      okStatuses: [404],
    });
  },
};

// ── PostgreSQL (any host: Neon, Supabase, RDS, Railway, self-hosted) ─────────
// Zero-downtime pattern: each rotation creates a NEW login role that is a
// member of your app's group role, and the previous login role is dropped
// after the grace period. No password is ever changed in place.
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

/**
 * TLS per connection (the "TLS" connect field, sealed with the credential):
 * - verify (default): full certificate verification;
 * - require: encrypted, but the certificate isn't checked (self-signed
 *   certificates, like Railway's Postgres on its public proxy);
 * - off: no TLS, only for a private network the AGENT's own environment has
 *   opted into (see privateDbOptIn);
 * - auto (or unset): off for *.railway.internal when that network is opted in,
 *   verify everywhere else.
 * Private and internal addresses are refused unless the agent opts in: the
 * opt-in lives in the agent's environment, never in config the server sends
 * (a hostile control plane can seal any credential to an agent's public key).
 */
export type PgTls = "auto" | "verify" | "require" | "off";

/**
 * The agent's own opt-in to private database hosts:
 * KEYSQUID_ALLOW_PRIVATE_DB_HOSTS="railway.internal,10.0.0.0/8,fd00::/8"
 * (domain suffixes and/or CIDRs), or the older blanket ALLOW_PRIVATE_DB_HOSTS=true.
 * Set by the customer on their agent. Never set it on a shared or hosted agent.
 */
export function privateDbOptIn(env: Record<string, string | undefined> = process.env) {
  const raw = (env.KEYSQUID_ALLOW_PRIVATE_DB_HOSTS ?? "").split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
  const isCidr = (x: string) => x.includes("/") || isIP(x) !== 0;
  return {
    any: env.ALLOW_PRIVATE_DB_HOSTS === "true",
    domains: raw.filter((x) => !isCidr(x)).map((d) => d.replace(/^\*?\./, "")).filter((d) => /^[a-z0-9.-]+$/.test(d) && d.includes(".")),
    cidrs: raw.filter(isCidr),
  };
}

const PRIVATE_HINT = "If this database is on your own private network, set KEYSQUID_ALLOW_PRIVATE_DB_HOSTS on your agent (for example railway.internal, or 10.0.0.0/8) and restart it.";

/**
 * Resolve the database host and pin the connection to one address. Public
 * addresses are always fine; a private one only within the agent's opt-in.
 * `privateOk`: every address is private and opted in (the only case where
 * TLS may be off).
 */
export async function resolveDbHost(
  hostname: string,
  env: Record<string, string | undefined> = process.env,
  lookupAll: (h: string) => Promise<string[]> = async (h) => (await (await import("node:dns/promises")).lookup(h, { all: true })).map((a) => a.address),
): Promise<{ host: string; privateOk: boolean }> {
  const o = privateDbOptIn(env);
  if (o.any) return { host: hostname, privateOk: true };
  const h = hostname.toLowerCase();
  const byDomain = isIP(h) === 0 && o.domains.some((d) => h === d || h.endsWith(`.${d}`));
  let addrs: string[];
  try {
    addrs = isIP(h) !== 0 ? [h] : await lookupAll(h);
  } catch {
    throw new IntegrationError(`Couldn't find ${hostname}.${/\.internal$/.test(h) ? ` ${PRIVATE_HINT}` : ""}`);
  }
  if (!addrs.length) throw new IntegrationError(`Couldn't find ${hostname}.`);
  const priv = addrs.filter((a) => !isPublicIp(a));
  for (const a of priv) {
    if (!byDomain && !ipInAny(a, o.cidrs)) throw new IntegrationError(`That host resolves to a private address, which Keysquid can't reach by default. ${PRIVATE_HINT}`);
  }
  return { host: addrs[0]!, privateOk: priv.length === addrs.length };
}

export function pgTlsMode(mode: string | undefined, hostname: string, privateOk = false): Exclude<PgTls, "auto"> {
  const m = mode === "verify" || mode === "require" || mode === "off" ? mode : "auto";
  if (m === "off" && !privateOk) {
    throw new IntegrationError(`TLS can only be off for a private network your agent has opted into (KEYSQUID_ALLOW_PRIVATE_DB_HOSTS), not ${hostname}. For a self-signed certificate, set TLS to “Require, don't verify”.`);
  }
  if (m === "auto") return privateOk && /\.railway\.internal$/i.test(hostname) ? "off" : "verify";
  return m;
}

/** Turn a certificate failure into what to do about it. */
function tlsHint(e: unknown): never {
  const msg = String((e as Error)?.message ?? e);
  if (/self[- ]signed|SELF_SIGNED|unable to verify|UNABLE_TO_GET_ISSUER|certificate/i.test(msg)) {
    throw new IntegrationError(`The database's TLS certificate couldn't be verified (${msg.slice(0, 120)}). Railway's Postgres and some self-hosted servers use a self-signed one: set TLS to “Require, don't verify” on this connection, or paste the server's CA certificate.`);
  }
  throw e;
}

/**
 * Connect to a DNS-pinned address (so the host can't rebind to an internal IP
 * between check and connect), public unless the agent opted into a private
 * network, with the connection's TLS setting.
 */
async function pgConnect(url: string, config: Record<string, string> = {}) {
  const u = new URL(url);
  if (!/^postgres(ql)?:$/.test(u.protocol)) throw new IntegrationError("Connection must be a postgres:// URL.");
  const hostname = u.hostname.replace(/^\[|\]$/g, "");
  const { host, privateOk } = await resolveDbHost(hostname);
  const tls = pgTlsMode(config.tls, hostname, privateOk);
  const servername = /^[\d.:]+$/.test(hostname) ? undefined : hostname;
  const sql = postgres({
    host,
    port: Number(u.port || 5432),
    database: decodeURIComponent(u.pathname.replace(/^\//, "")) || "postgres",
    username: decodeURIComponent(u.username),
    password: decodeURIComponent(u.password),
    ssl: tls === "off" ? false : { rejectUnauthorized: tls === "verify", servername, ...(config.caCert ? { ca: config.caCert } : {}) },
    max: 1,
    connect_timeout: 10,
    idle_timeout: 5,
    prepare: false,
  });
  return Object.assign(sql, { tlsMode: tls });
}

/** Run one statement batch, turning a certificate failure into a clear next step. */
async function withPg<T>(url: string, config: Record<string, string>, fn: (sql: Awaited<ReturnType<typeof pgConnect>>) => Promise<T>): Promise<T> {
  const sql = await pgConnect(url, config);
  try {
    return await fn(sql);
  } catch (e) {
    return tlsHint(e);
  } finally {
    await sql.end({ timeout: 2 });
  }
}

/** Pre-hashed SCRAM-SHA-256 verifier, so the plaintext password never reaches the server (or its logs). */
function scramVerifier(password: string): string {
  const salt = randomBytes(16);
  const iterations = 4096;
  const salted = pbkdf2Sync(password, salt, iterations, 32, "sha256");
  const clientKey = createHmac("sha256", salted).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest();
  const serverKey = createHmac("sha256", salted).update("Server Key").digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey.toString("base64")}:${serverKey.toString("base64")}`;
}

export const postgresRole: ProviderDefinition = {
  id: "postgres",
  name: "PostgreSQL",
  category: "database",
  color: "#336791",
  description: "Database passwords for Neon, Supabase, RDS, Railway or any Postgres, rotated by swapping login roles.",
  docsUrl: "https://www.postgresql.org/docs/current/sql-createrole.html",
  mode: "automatic",
  connectFields: [
    { key: "adminUrl", label: "Admin connection string", type: "password", secret: true, required: true, placeholder: "postgres://admin:…@host:5432/db", help: "A role with CREATEROLE." },
    {
      key: "tls",
      label: "TLS",
      type: "select",
      default: "auto",
      options: [
        { value: "auto", label: "Automatic: verify (off on *.railway.internal only if your agent allows it)" },
        { value: "verify", label: "Verify the certificate (safest)" },
        { value: "require", label: "Require, don't verify (self-signed, e.g. Railway's public proxy)" },
        { value: "off", label: "Off, private network your agent allows (KEYSQUID_ALLOW_PRIVATE_DB_HOSTS)" },
      ],
      help: "Railway's Postgres uses a self-signed certificate: on its public address (*.rlwy.net) choose “Require, don't verify”.",
    },
    { key: "caCert", label: "Server CA certificate (PEM)", type: "textarea", help: "Only if your database uses a private CA (e.g. some RDS or self-hosted setups)." },
    { key: "appHosts", label: "Other hosts your app connects through", placeholder: "pooler.example.com:6543", help: "Optional, comma separated (e.g. a connection pooler). New passwords are only ever put in URLs for these hosts or the admin host." },
  ],
  secretFields: [
    { key: "groupRole", label: "Group role your app's tables belong to", placeholder: "Defaults to the admin user", help: "New logins join this role and get its access. Leave empty to use the user in the admin connection string (e.g. Neon's acme_owner)." },
    { key: "appHost", label: "Host for the app's connection string", placeholder: "Defaults to the admin host" },
    { key: "database", label: "Database", placeholder: "Defaults to the admin database" },
  ],
  outputs: [
    { key: "url", label: "Connection string", defaultEnv: "DATABASE_URL" },
    { key: "username", label: "Username", defaultEnv: "PGUSER" },
    { key: "password", label: "Password", defaultEnv: "PGPASSWORD" },
  ],
  setup: [
    "Create a group role that owns or has privileges on your tables: CREATE ROLE app NOLOGIN; GRANT … TO app;",
    "Create an admin role for Keysquid: CREATE ROLE keysquid LOGIN CREATEROLE PASSWORD '…'; GRANT app TO keysquid WITH ADMIN OPTION;",
    "Paste the admin connection string. Keysquid connects only during rotations, over verified TLS unless you choose otherwise under TLS.",
  ],
  async validate({ credential, config }) {
    return withPg(requireField(credential, "adminUrl"), config, async (sql) => {
      const [r] = await sql`select current_user as u, (select rolcreaterole from pg_roles where rolname = current_user) as cr`;
      if (!r?.cr) throw new IntegrationError(`Role ${r?.u} lacks CREATEROLE.`);
      return { account: String(r.u) };
    });
  },
  async create({ credential, config, secretConfig }) {
    const adminUrl = requireField(credential, "adminUrl");
    // Default: the admin user itself (on Neon, the *_owner role that owns the tables).
    const group = secretConfig.groupRole?.trim() || decodeURIComponent(new URL(adminUrl).username);
    if (!IDENT.test(group)) throw new IntegrationError("Group role must be a plain identifier.");
    const username = `${group.slice(0, 30)}_r8_${Date.now().toString(36)}`.toLowerCase();
    const password = randomBytes(24).toString("hex");
    const verifier = scramVerifier(password); // base64 + "$:" only: safe inside a SQL literal
    if (!/^SCRAM-SHA-256\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/.test(verifier)) throw new IntegrationError("Internal error building password verifier");
    const tls = await withPg(adminUrl, config, async (sql) => {
      await sql.unsafe(`CREATE ROLE "${username}" LOGIN PASSWORD '${verifier}' IN ROLE "${group}"`);
      return sql.tlsMode;
    });
    const app = new URL(adminUrl);
    app.username = username;
    app.password = password;
    if (secretConfig.appHost && secretConfig.appHost !== app.host) {
      // The per-key host isn't sealed with the admin credential, so only allow
      // hosts the connection itself lists (those are).
      const allowed = (config.appHosts ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
      if (!allowed.includes(secretConfig.appHost.trim().toLowerCase())) throw new IntegrationError(`App host ${secretConfig.appHost} isn't listed under “Other hosts your app connects through” on the PostgreSQL connection.`);
      app.host = secretConfig.appHost;
    }
    if (secretConfig.database) app.pathname = `/${secretConfig.database}`;
    // The app connects the way Keysquid does: verified TLS is spelled out; otherwise the URL keeps its own sslmode
    // (adding sslmode=require would make node-postgres verify anyway and break a self-signed server).
    if (tls === "verify" && !app.searchParams.get("sslmode")) app.searchParams.set("sslmode", "verify-full");
    return { values: { url: app.toString(), username, password }, externalId: username };
  },
  async revoke({ credential, config }, { externalId }) {
    if (!/^[a-z_][a-z0-9_]*_r8_[a-z0-9]+$/.test(externalId)) throw new IntegrationError("Refusing to drop a role Keysquid didn't create.");
    await withPg(requireField(credential, "adminUrl"), config, async (sql) => {
      await sql.unsafe(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '${externalId}'`);
      await sql.unsafe(`DROP ROLE IF EXISTS "${externalId}"`);
    });
  },
  async verify({ credential, config }, values) {
    // Log in as the new role against the ADMIN host (part of the sealed
    // credential), never a host from per-key settings.
    const check = new URL(requireField(credential, "adminUrl"));
    check.username = values.username!;
    check.password = values.password!;
    await withPg(check.toString(), config, async (sql) => {
      await sql`select 1`;
    });
  },
};

// ── Generated secrets (JWT_SECRET, SESSION_SECRET, webhook signing keys…) ────
export const generated: ProviderDefinition = {
  id: "generated",
  name: "Generated secret",
  category: "generated",
  color: "#8792A0",
  description: "A random value Keysquid generates itself, for signing keys, encryption salts and internal tokens.",
  docsUrl: "https://keysquid.com/docs/generated",
  mode: "automatic",
  connectFields: [],
  secretFields: [
    { key: "bytes", label: "Length in bytes", type: "number", default: "32" },
    { key: "encoding", label: "Format", type: "select", default: "base64url", options: [{ value: "base64url", label: "base64url" }, { value: "hex", label: "hex" }] },
    { key: "prefix", label: "Prefix", placeholder: "Optional, e.g. whsec_" },
  ],
  outputs: [{ key: "value", label: "Value", defaultEnv: "APP_SECRET" }],
  setup: ["Nothing to connect. Keysquid generates the value."],
  caution: "Rotating a signing secret invalidates anything signed with the old one (sessions, tokens). Keep the grace period long or rotate less often.",
  async validate() {
    return {};
  },
  async create({ secretConfig }) {
    const n = Math.min(Math.max(Number(secretConfig.bytes) || 32, 16), 128);
    const raw = randomBytes(n);
    const value = `${(secretConfig.prefix ?? "").slice(0, 20)}${secretConfig.encoding === "hex" ? raw.toString("hex") : raw.toString("base64url")}`;
    return { values: { value }, externalId: `generated:${Date.now()}` };
  },
  async revoke() {},
};

// ── Assisted: Stripe and anything else ───────────────────────────────────────
export const stripeAssisted: ProviderDefinition = {
  id: "stripe",
  name: "Stripe",
  category: "devtools",
  color: "#635BFF",
  description: "Stripe only lets you create restricted keys in the Dashboard. Paste a new key and Keysquid distributes it everywhere.",
  docsUrl: "https://docs.stripe.com/keys/restricted-api-keys",
  mode: "assisted",
  connectFields: [],
  secretFields: [],
  outputs: [{ key: "secretKey", label: "Secret or restricted key", defaultEnv: "STRIPE_SECRET_KEY" }],
  setup: ["When reminded, create a restricted key in Stripe → Developers → API keys and paste it.", "Use Stripe's “expire old key” option with a short delay so the previous key dies on its own."],
  minIntervalMinutes: 60 * 24 * 7,
  async validate() {
    return {};
  },
  async create() {
    throw new IntegrationError("Stripe keys are created in the Dashboard.");
  },
  async revoke() {},
  async verify(_c, values) {
    await http("https://api.stripe.com/v1/balance", { headers: bearer(values.secretKey!) });
  },
  manualLimits: [
    { title: "Restricted permissions, IP allowlist and expiry", body: "Use a restricted key with only the permissions your app needs, add an IP allowlist, and set the old key to expire when you roll it. Stripe only offers these in the Dashboard.", url: "https://dashboard.stripe.com/apikeys", cta: "Open API keys" },
  ],
};

export const customAssisted: ProviderDefinition = {
  id: "custom",
  name: "Any other secret",
  category: "devtools",
  color: "#B4BCC6",
  description: "Paste any value (a Telegram bot token, a Groq key…) and Keysquid keeps every platform in sync and reminds you to rotate it.",
  docsUrl: "https://keysquid.com/docs/custom",
  mode: "assisted",
  connectFields: [{ key: "label", label: "What is it?", placeholder: "e.g. Groq" }],
  secretFields: [],
  outputs: [{ key: "value", label: "Value", defaultEnv: "MY_SECRET" }],
  setup: ["Keysquid will remind you on schedule. Paste the new value and it's pushed to every platform you mapped."],
  minIntervalMinutes: 60 * 24,
  async validate() {
    return {};
  },
  async create() {
    throw new IntegrationError("Paste the new value manually.");
  },
  async revoke() {},
};
