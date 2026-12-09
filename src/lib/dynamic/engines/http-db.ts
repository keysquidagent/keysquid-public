/**
 * Databases and brokers managed over an HTTP API. Base URLs are user
 * supplied, so they go through the SSRF policy ("selfhosted": public-only
 * unless the lease runs on an agent with ALLOW_PRIVATE_DB_HOSTS=true).
 */
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { dynamicDeps } from "../deps";
import { basicAuth, checkUrl, request, signJwtRs256 } from "../net";
import type { DynamicEngine, DynamicField, LeaseCtx } from "../types";
import { DynamicError, VAR_RULES, addSeconds, assertGenerated, assertTtl, field, generatePassword, generateUsername, isoUtc, list, log, renderTemplate, req, splitSql, sqlUtc } from "../util";

type Ctx = Pick<LeaseCtx, "config" | "credential">;
const caOf = (c: Ctx) => c.config.ca?.trim() || undefined;
const caField: DynamicField = { key: "ca", label: "CA certificate (PEM)", type: "textarea", help: "Only if the server uses a private CA." };
const NOT_FOUND = (u: string) => new DynamicError(`${u} no longer exists; issue a new lease.`, 404, "NOT_FOUND");

// ── ClickHouse (HTTP interface) ───────────────────────────────────────────

const chFields: DynamicField[] = [
  { key: "url", label: "HTTPS endpoint", required: true, placeholder: "https://clickhouse.example.com:8443" },
  { key: "username", label: "Admin username", default: "default" },
  { key: "password", label: "Admin password", type: "password", secret: true, required: true },
  { key: "database", label: "Database", default: "default", help: "Available in statements as {{database}}." },
  caField,
  { key: "creationStatements", label: "Creation statements", type: "textarea", default: "CREATE USER {{username}} IDENTIFIED WITH sha256_password BY '{{password}}';\nGRANT SELECT ON {{database}}.* TO {{username}};", help: "Placeholders: {{username}}, {{password}}, {{expiration}} (e.g. VALID UNTIL '{{expiration}}' on ClickHouse 23.9+), {{database}}." },
  { key: "revocationStatements", label: "Revocation statements", type: "textarea", default: "DROP USER IF EXISTS {{username}};" },
];
const chRules = { username: VAR_RULES.username, password: VAR_RULES.password, expiration: VAR_RULES.expiration, database: VAR_RULES.ident };

async function chQuery(ctx: Ctx, sql: string, params: Record<string, string> = {}): Promise<string> {
  const base = checkUrl(req(ctx.config, "url", "HTTPS endpoint"), "selfhosted", "ClickHouse endpoint");
  const q = new URLSearchParams(Object.entries(params).map(([k, v]) => [`param_${k}`, v]));
  const pass = req(ctx.credential, "password", "Admin password");
  const r = await request<string>(`${base}/${q.size ? `?${q}` : ""}`, {
    method: "POST",
    policy: "selfhosted",
    ca: caOf(ctx),
    headers: { "x-clickhouse-user": field(chFields, ctx.config, "username"), "x-clickhouse-key": pass, "content-type": "text/plain; charset=utf-8", accept: "*/*" },
    body: sql,
    redact: [pass],
  });
  return typeof r.data === "string" ? r.data : r.text;
}

const chExists = async (ctx: Ctx, u: string) => (await chQuery(ctx, "SELECT count() FROM system.users WHERE name = {u:String} FORMAT TabSeparated", { u })).trim() !== "0";

export const clickhouseDynamic: DynamicEngine = {
  id: "clickhouse",
  name: "ClickHouse",
  category: "database",
  description: "Temporary ClickHouse users via the HTTPS interface, dropped when the lease ends.",
  docsUrl: "https://clickhouse.com/docs/en/sql-reference/statements/create/user",
  color: "#FFCC01",
  configFields: chFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Create an admin user with access management: CREATE USER keysquid_admin IDENTIFIED WITH sha256_password BY '…'; GRANT ACCESS MANAGEMENT ON *.* TO keysquid_admin; plus the privileges your template grants WITH GRANT OPTION.",
    "Enable the HTTPS interface (port 8443). ClickHouse Cloud works with its default HTTPS endpoint.",
    "For a cluster, add ON CLUSTER '{cluster}' to the statements or use replicated access storage.",
  ],
  async validate(ctx) {
    const sample = { username: "kw_sample_abcdefgh", password: generatePassword(), expiration: sqlUtc(ctx.now), database: field(chFields, ctx.config, "database") };
    renderTemplate(field(chFields, ctx.config, "creationStatements"), sample, chRules);
    renderTemplate(field(chFields, ctx.config, "revocationStatements"), sample, chRules);
    await chQuery(ctx, "SELECT 1");
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const vars = { username, password, expiration: sqlUtc(expiresAt), database: field(chFields, ctx.config, "database") };
    const stmts = splitSql(renderTemplate(field(chFields, ctx.config, "creationStatements"), vars, chRules));
    try {
      for (const s of stmts) await chQuery(ctx, s);
    } catch (e) {
      await clickhouseDynamic.revoke({ ...ctx }, { externalId: username, meta: {} }).catch(() => {});
      throw e;
    }
    return { values: { username, password }, externalId: username, meta: {}, expiresAt };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    if (!(await chExists(ctx, username))) return log(ctx, `${username} is already gone.`);
    const vars = { username, password: "", expiration: "", database: field(chFields, ctx.config, "database") };
    for (const s of splitSql(renderTemplate(field(chFields, ctx.config, "revocationStatements"), vars, chRules))) {
      try {
        await chQuery(ctx, s);
      } catch (e) {
        if (!/UNKNOWN_USER|Code: 192/.test((e as Error).message)) throw e;
      }
    }
  },
  async renew(ctx, lease) {
    if (!(await chExists(ctx, assertGenerated(lease.externalId)))) throw NOT_FOUND(lease.externalId);
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

// ── Couchbase Server (REST management API) ───────────────────────────────

const cbFields: DynamicField[] = [
  { key: "url", label: "Management URL", required: true, placeholder: "https://couchbase.example.com:18091" },
  { key: "username", label: "Admin username", required: true },
  { key: "password", label: "Admin password", type: "password", secret: true, required: true },
  { key: "roles", label: "Roles", default: "data_reader[*]", help: "Comma separated, e.g. data_reader[travel-sample], query_select[*]." },
  caField,
];
const cbUserUrl = (ctx: Ctx, u: string) => `${checkUrl(req(ctx.config, "url", "Management URL"), "selfhosted", "Couchbase URL")}/settings/rbac/users/local/${encodeURIComponent(u)}`;
const cbAuth = (ctx: Ctx) => ({ authorization: basicAuth(req(ctx.config, "username", "Admin username"), req(ctx.credential, "password", "Admin password")) });

export const couchbaseDynamic: DynamicEngine = {
  id: "couchbase",
  name: "Couchbase",
  category: "database",
  description: "Temporary local Couchbase Server users with RBAC roles, deleted when the lease ends.",
  docsUrl: "https://docs.couchbase.com/server/current/rest-api/rbac.html",
  color: "#EA2328",
  beta: true,
  configFields: cbFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Create a Keysquid user with the “User Admin (Local)” role (security_admin_local) — enough to create local users — plus any role it must hand out.",
    "Use the TLS management port (18091). Couchbase Capella isn't covered (it has its own management API).",
  ],
  async validate(ctx) {
    const base = checkUrl(req(ctx.config, "url", "Management URL"), "selfhosted", "Couchbase URL");
    await request(`${base}/settings/rbac/whoami`, { policy: "selfhosted", ca: caOf(ctx), headers: cbAuth(ctx) });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const roles = list(field(cbFields, ctx.config, "roles"));
    if (!roles.length || roles.some((r) => !/^[A-Za-z0-9_]+(\[[A-Za-z0-9_*%:.\-]+\])?$/.test(r))) throw new DynamicError("Roles must look like data_reader[bucket] or query_select[*].");
    await request(cbUserUrl(ctx, username), {
      method: "PUT",
      policy: "selfhosted",
      ca: caOf(ctx),
      headers: cbAuth(ctx),
      form: { password, roles: roles.join(","), name: `Keysquid lease ${ctx.leaseId.slice(0, 32)}` },
      redact: [password],
    });
    return { values: { username, password }, externalId: username, meta: {}, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const r = await request(cbUserUrl(ctx, assertGenerated(lease.externalId)), { method: "DELETE", policy: "selfhosted", ca: caOf(ctx), headers: cbAuth(ctx), okStatuses: [404] });
    if (r.status === 404) log(ctx, `${lease.externalId} is already gone.`);
  },
};

// ── Elasticsearch (security API native users) ─────────────────────────────

const esFields: DynamicField[] = [
  { key: "url", label: "Elasticsearch URL", required: true, placeholder: "https://my-deployment.es.us-east-1.aws.found.io:443" },
  { key: "username", label: "Admin username", placeholder: "Leave empty when using an API key" },
  { key: "password", label: "Admin password", type: "password", secret: true },
  { key: "apiKey", label: "Admin API key (encoded)", type: "password", secret: true, help: "Alternative to username/password." },
  { key: "roles", label: "Roles", default: "viewer", help: "Comma separated roles for lease users." },
  caField,
];
function esAuth(ctx: Ctx): Record<string, string> {
  if (ctx.credential.apiKey?.trim()) return { authorization: `ApiKey ${ctx.credential.apiKey.trim()}` };
  return { authorization: basicAuth(req(ctx.config, "username", "Admin username"), req(ctx.credential, "password", "Admin password")) };
}
const esUserUrl = (ctx: Ctx, u: string) => `${checkUrl(req(ctx.config, "url", "Elasticsearch URL"), "selfhosted", "Elasticsearch URL")}/_security/user/${encodeURIComponent(u)}`;

export const elasticsearchDynamic: DynamicEngine = {
  id: "elasticsearch",
  name: "Elasticsearch",
  category: "database",
  description: "Temporary native-realm Elasticsearch users with the roles you choose, deleted when the lease ends.",
  docsUrl: "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-api-put-user.html",
  color: "#00BFB3",
  configFields: esFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Create a role for Keysquid with the manage_security cluster privilege (needed to create native users), and a user or API key with that role.",
    "Make sure the roles you hand out exist (built-in: viewer, editor; or your own).",
  ],
  async validate(ctx) {
    const base = checkUrl(req(ctx.config, "url", "Elasticsearch URL"), "selfhosted", "Elasticsearch URL");
    await request(`${base}/_security/_authenticate`, { policy: "selfhosted", ca: caOf(ctx), headers: esAuth(ctx) });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const roles = list(field(esFields, ctx.config, "roles"));
    await request(esUserUrl(ctx, username), {
      method: "PUT",
      policy: "selfhosted",
      ca: caOf(ctx),
      headers: esAuth(ctx),
      json: { password, roles, full_name: "Keysquid dynamic lease", metadata: { keysquid_lease_id: ctx.leaseId, keysquid_expires_at: isoUtc(expiresAt) } },
      redact: [password],
    });
    return { values: { username, password }, externalId: username, meta: {}, expiresAt };
  },
  async revoke(ctx, lease) {
    const r = await request(esUserUrl(ctx, assertGenerated(lease.externalId)), { method: "DELETE", policy: "selfhosted", ca: caOf(ctx), headers: esAuth(ctx), okStatuses: [404] });
    if (r.status === 404) log(ctx, `${lease.externalId} is already gone.`);
  },
  async renew(ctx, lease) {
    const r = await request(esUserUrl(ctx, assertGenerated(lease.externalId)), { policy: "selfhosted", ca: caOf(ctx), headers: esAuth(ctx), okStatuses: [404] });
    if (r.status === 404) throw NOT_FOUND(lease.externalId);
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

// ── RabbitMQ (management HTTP API) ────────────────────────────────────────

const rmqFields: DynamicField[] = [
  { key: "url", label: "Management URL", required: true, placeholder: "https://rabbitmq.example.com:15671" },
  { key: "username", label: "Admin username", required: true },
  { key: "password", label: "Admin password", type: "password", secret: true, required: true },
  { key: "vhost", label: "Virtual host", default: "/" },
  { key: "configure", label: "Configure permission (regex)", default: "^$" },
  { key: "write", label: "Write permission (regex)", default: "^$" },
  { key: "read", label: "Read permission (regex)", default: ".*" },
  { key: "tags", label: "User tags", default: "", help: "Comma separated (e.g. monitoring). Leave empty for a plain client user." },
  caField,
];
const rmqBase = (ctx: Ctx) => `${checkUrl(req(ctx.config, "url", "Management URL"), "selfhosted", "RabbitMQ URL")}/api`;
const rmqAuth = (ctx: Ctx) => ({ authorization: basicAuth(req(ctx.config, "username", "Admin username"), req(ctx.credential, "password", "Admin password")) });

export const rabbitmqDynamic: DynamicEngine = {
  id: "rabbitmq",
  name: "RabbitMQ",
  category: "messaging",
  description: "Temporary RabbitMQ users with per-vhost permissions; their connections are closed and the user deleted when the lease ends.",
  docsUrl: "https://www.rabbitmq.com/docs/http-api-reference",
  color: "#FF6600",
  configFields: rmqFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
    { key: "vhost", label: "Virtual host" },
  ],
  setup: [
    "Create a Keysquid user with the administrator tag (the management API requires it to manage users and permissions): rabbitmqctl add_user keysquid_admin '…' && rabbitmqctl set_user_tags keysquid_admin administrator",
    "Enable the management plugin over TLS (port 15671).",
  ],
  async validate(ctx) {
    await request(`${rmqBase(ctx)}/whoami`, { policy: "selfhosted", ca: caOf(ctx), headers: rmqAuth(ctx) });
    await request(`${rmqBase(ctx)}/vhosts/${encodeURIComponent(field(rmqFields, ctx.config, "vhost"))}`, { policy: "selfhosted", ca: caOf(ctx), headers: rmqAuth(ctx) });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const vhost = field(rmqFields, ctx.config, "vhost");
    const tags = field(rmqFields, ctx.config, "tags");
    if (!/^[A-Za-z0-9_,\- ]*$/.test(tags)) throw new DynamicError("Tags may only contain letters, digits, underscores and commas.");
    const opts = { policy: "selfhosted" as const, ca: caOf(ctx), headers: rmqAuth(ctx), redact: [password] };
    await request(`${rmqBase(ctx)}/users/${encodeURIComponent(username)}`, { ...opts, method: "PUT", json: { password, tags } });
    try {
      await request(`${rmqBase(ctx)}/permissions/${encodeURIComponent(vhost)}/${encodeURIComponent(username)}`, {
        ...opts,
        method: "PUT",
        json: { configure: field(rmqFields, ctx.config, "configure"), write: field(rmqFields, ctx.config, "write"), read: field(rmqFields, ctx.config, "read") },
      });
    } catch (e) {
      await rabbitmqDynamic.revoke(ctx, { externalId: username, meta: {} }).catch(() => {});
      throw e;
    }
    return { values: { username, password, vhost }, externalId: username, meta: { vhost }, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const u = encodeURIComponent(assertGenerated(lease.externalId));
    const opts = { policy: "selfhosted" as const, ca: caOf(ctx), headers: rmqAuth(ctx), okStatuses: [404] };
    await request(`${rmqBase(ctx)}/connections/username/${u}`, { ...opts, method: "DELETE" }).catch((e) => log(ctx, `Couldn't close connections: ${(e as Error).message.slice(0, 120)}`));
    const r = await request(`${rmqBase(ctx)}/users/${u}`, { ...opts, method: "DELETE" });
    if (r.status === 404) log(ctx, `${lease.externalId} is already gone.`);
  },
  async renew(ctx, lease) {
    const r = await request(`${rmqBase(ctx)}/users/${encodeURIComponent(assertGenerated(lease.externalId))}`, { policy: "selfhosted", ca: caOf(ctx), headers: rmqAuth(ctx), okStatuses: [404] });
    if (r.status === 404) throw NOT_FOUND(lease.externalId);
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

// ── Snowflake (SQL API, key-pair JWT; lease users are key-pair SERVICE users) ──

const sfFields: DynamicField[] = [
  { key: "account", label: "Account identifier", required: true, placeholder: "myorg-myaccount" },
  { key: "username", label: "Admin user", required: true, placeholder: "KEYSQUID_ADMIN" },
  { key: "privateKey", label: "Admin private key (PKCS#8 PEM, unencrypted)", type: "textarea", secret: true, required: true },
  { key: "adminRole", label: "Role to run as", default: "USERADMIN" },
  { key: "warehouse", label: "Warehouse", placeholder: "Optional" },
  { key: "role", label: "Role granted to lease users", required: true, placeholder: "ANALYST", help: "Available in statements as {{role}}." },
  {
    key: "creationStatements",
    label: "Creation statements",
    type: "textarea",
    default: "CREATE USER {{username}} TYPE = SERVICE RSA_PUBLIC_KEY = '{{public_key}}' DEFAULT_ROLE = {{role}} COMMENT = 'Keysquid lease, expires {{expiration}}';\nGRANT ROLE {{role}} TO USER {{username}};",
    help: "Placeholders: {{username}}, {{public_key}}, {{role}}, {{expiration}}, {{days_to_expiry}}. Lease users get a fresh RSA key pair (Snowflake blocks passwords for service users).",
  },
  { key: "revocationStatements", label: "Revocation statements", type: "textarea", default: "DROP USER IF EXISTS {{username}};" },
];
const sfRules = { username: VAR_RULES.username, public_key: VAR_RULES.base64, role: VAR_RULES.ident, expiration: VAR_RULES.expiration, days_to_expiry: VAR_RULES.number };

function sfAccount(ctx: Ctx) {
  const account = req(ctx.config, "account", "Account identifier");
  if (!/^[A-Za-z0-9_.-]{3,255}$/.test(account)) throw new DynamicError("Account identifier looks wrong (expected e.g. myorg-myaccount).");
  // JWT account: uppercase, without any region/cloud suffix of a legacy locator.
  const jwtAccount = account.split(".")[0]!.toUpperCase();
  const host = `${account.toLowerCase().replace(/_/g, "-")}.snowflakecomputing.com`;
  return { jwtAccount, host };
}

export function snowflakeJwt(account: string, user: string, privateKeyPem: string, now: Date): string {
  let der: Buffer;
  try {
    der = createPublicKey(privateKeyPem.replace(/\\n/g, "\n")).export({ type: "spki", format: "der" });
  } catch {
    throw new DynamicError("Admin private key isn't a valid PEM private key.");
  }
  const fp = `SHA256:${createHash("sha256").update(der).digest("base64")}`;
  const qualified = `${account}.${user.toUpperCase()}`;
  const iat = Math.floor(now.getTime() / 1000);
  return signJwtRs256({ iss: `${qualified}.${fp}`, sub: qualified, iat, exp: iat + 3600 }, privateKeyPem);
}

async function sfRun(ctx: Ctx & { now: Date }, statement: string): Promise<void> {
  const { jwtAccount, host } = sfAccount(ctx);
  const jwt = snowflakeJwt(jwtAccount, req(ctx.config, "username", "Admin user"), req(ctx.credential, "privateKey", "Admin private key"), ctx.now);
  const headers = { authorization: `Bearer ${jwt}`, "x-snowflake-authorization-token-type": "KEYPAIR_JWT" };
  const warehouse = ctx.config.warehouse?.trim();
  const r = await request<{ statementHandle?: string; message?: string }>(`https://${host}/api/v2/statements`, {
    method: "POST",
    headers,
    json: { statement, timeout: 30, role: field(sfFields, ctx.config, "adminRole"), ...(warehouse ? { warehouse } : {}) },
    timeoutMs: 35_000,
  });
  // 202 = still running; poll briefly (DDL normally completes synchronously).
  let status = r.status;
  for (let i = 0; status === 202 && i < 10; i++) {
    await dynamicDeps.sleep(1000);
    status = (await request(`https://${host}/api/v2/statements/${encodeURIComponent(r.data.statementHandle ?? "")}`, { headers })).status;
  }
  if (status === 202) throw new DynamicError("Snowflake statement is still running after 30s.", 202, "TIMEOUT", true);
}

export const snowflakeDynamic: DynamicEngine = {
  id: "snowflake",
  name: "Snowflake",
  category: "database",
  description: "Temporary key-pair SERVICE users in Snowflake via the SQL API, dropped when the lease ends.",
  docsUrl: "https://docs.snowflake.com/en/developer-guide/sql-api/authenticating",
  color: "#29B5E8",
  configFields: sfFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "privateKey", label: "Private key (PKCS#8 PEM)" },
    { key: "account", label: "Account identifier" },
  ],
  setup: [
    "Generate a key pair: openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt -out keysquid.p8 && openssl rsa -in keysquid.p8 -pubout",
    "CREATE USER KEYSQUID_ADMIN TYPE = SERVICE RSA_PUBLIC_KEY = '<public key body>' DEFAULT_ROLE = USERADMIN; GRANT ROLE USERADMIN TO USER KEYSQUID_ADMIN;",
    "Let it hand out the lease role: GRANT OWNERSHIP or GRANT ROLE <lease role> TO ROLE USERADMIN (a role can only grant roles it owns or holds WITH GRANT OPTION).",
    "Lease users get their own RSA key pair; Snowflake no longer allows password sign-in for service users.",
  ],
  async validate(ctx) {
    renderTemplate(field(sfFields, ctx.config, "creationStatements"), { username: "KW_SAMPLE_ABCDEFGH", public_key: "QUJD", role: req(ctx.config, "role", "Role"), expiration: isoUtc(ctx.now), days_to_expiry: "1" }, sfRules);
    await sfRun(ctx, "SELECT CURRENT_USER()");
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId, { upper: true });
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const vars = { username, public_key: pub, role: req(ctx.config, "role", "Role"), expiration: isoUtc(expiresAt), days_to_expiry: String(Math.max(1, Math.ceil(ttl / 86400))) };
    const stmts = splitSql(renderTemplate(field(sfFields, ctx.config, "creationStatements"), vars, sfRules));
    try {
      for (const s of stmts) await sfRun(ctx, s);
    } catch (e) {
      await snowflakeDynamic.revoke(ctx, { externalId: username, meta: {} }).catch(() => {});
      throw e;
    }
    return { values: { username, privateKey: pem, account: req(ctx.config, "account") }, externalId: username, meta: {}, expiresAt };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const vars = { username, public_key: "QQ==", role: ctx.config.role?.trim() || "PUBLIC", expiration: isoUtc(ctx.now), days_to_expiry: "0" };
    for (const s of splitSql(renderTemplate(field(sfFields, ctx.config, "revocationStatements"), vars, sfRules))) {
      try {
        await sfRun(ctx, s);
      } catch (e) {
        if (!/does not exist|002003/.test((e as Error).message)) throw e;
      }
    }
  },
};

// ── Milvus / Zilliz (REST v2 user API) ────────────────────────────────────

const milvusFields: DynamicField[] = [
  { key: "url", label: "Endpoint", required: true, placeholder: "https://milvus.example.com:19530" },
  { key: "token", label: "Admin token", type: "password", secret: true, required: true, help: "username:password of a root/admin user, or a Zilliz Cloud API key." },
  { key: "roles", label: "Roles", default: "public", help: "Comma separated roles granted to lease users." },
  caField,
];
type MilvusRes<T = unknown> = { code: number; message?: string; data?: T };
async function milvus<T>(ctx: Ctx, path: string, body: unknown, redactValues: string[] = []): Promise<MilvusRes<T>> {
  const base = checkUrl(req(ctx.config, "url", "Endpoint"), "selfhosted", "Milvus endpoint");
  const token = req(ctx.credential, "token", "Admin token");
  const r = await request<MilvusRes<T>>(`${base}/v2/vectordb/${path}`, { method: "POST", policy: "selfhosted", ca: caOf(ctx), headers: { authorization: `Bearer ${token}` }, json: body, redact: [token, ...redactValues] });
  return r.data;
}
const milvusOk = (r: MilvusRes, what: string) => {
  if (r.code !== 0 && r.code !== 200) throw new DynamicError(`Milvus ${what} failed: ${String(r.message ?? r.code).slice(0, 200)}`, undefined, String(r.code));
};
const milvusExists = async (ctx: Ctx, u: string) => {
  const r = await milvus<string[]>(ctx, "users/list", {});
  milvusOk(r, "list users");
  return (r.data ?? []).includes(u);
};

export const milvusDynamic: DynamicEngine = {
  id: "milvus",
  name: "Milvus",
  category: "database",
  description: "Temporary Milvus (or Zilliz Cloud) users with RBAC roles, dropped when the lease ends.",
  docsUrl: "https://milvus.io/api-reference/restful/v2.5.x/v2/User%20(v2)/Create.md",
  color: "#00A1EA",
  beta: true,
  configFields: milvusFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
    { key: "token", label: "Token (username:password)" },
  ],
  setup: ["Enable authentication (common.security.authorizationEnabled: true).", "Use the root user or a user with the admin role; only admins can create users and grant roles."],
  async validate(ctx) {
    await milvusExists(ctx, "kw_sample_abcdefgh");
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    milvusOk(await milvus(ctx, "users/create", { userName: username, password }, [password]), "create user");
    try {
      for (const role of list(field(milvusFields, ctx.config, "roles"))) milvusOk(await milvus(ctx, "users/grant_role", { userName: username, roleName: role }), `grant role ${role}`);
    } catch (e) {
      await milvusDynamic.revoke(ctx, { externalId: username, meta: {} }).catch(() => {});
      throw e;
    }
    return { values: { username, password, token: `${username}:${password}` }, externalId: username, meta: {}, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    if (!(await milvusExists(ctx, username))) return log(ctx, `${username} is already gone.`);
    milvusOk(await milvus(ctx, "users/drop", { userName: username }), "drop user");
  },
};

export const httpDbEngines = [clickhouseDynamic, couchbaseDynamic, elasticsearchDynamic, rabbitmqDynamic, snowflakeDynamic, milvusDynamic];
