import { dynamicDeps, driverError, type MongoConn, type RedisConn, type TlsMode } from "../deps";
import { digestRequest } from "../net";
import type { DynamicEngine, DynamicField, LeaseCtx } from "../types";
import { DynamicError, VAR_RULES, addSeconds, assertGenerated, assertTtl, field, generatePassword, generateUsername, intIn, isoUtc, log, parseJson, renderTemplate, req } from "../util";

const TIMEOUT_MS = 15_000;
const tlsField = (def = "verify"): DynamicField => ({
  key: "tls",
  label: "TLS",
  type: "select",
  default: def,
  options: [
    { value: "verify", label: "Require TLS and verify the certificate" },
    { value: "require", label: "Require TLS, don't verify the certificate" },
    { value: "disable", label: "No TLS (private network only)" },
  ],
});
const tlsOf = (fields: DynamicField[], config: Record<string, string>): TlsMode => {
  const t = field(fields, config, "tls");
  if (!["verify", "require", "disable"].includes(t)) throw new DynamicError("TLS must be verify, require or disable.");
  return t as TlsMode;
};
const HOSTS = /^[A-Za-z0-9.\-:,[\]]{1,1024}$/;

// ── MongoDB (self-hosted) ─────────────────────────────────────────────────

const mongoFields: DynamicField[] = [
  { key: "host", label: "Host(s)", required: true, placeholder: "mongo-0.internal:27017,mongo-1.internal:27017", help: "One host, a comma-separated replica set, or the SRV name when using mongodb+srv." },
  { key: "port", label: "Default port", type: "number", default: "27017" },
  { key: "srv", label: "Use mongodb+srv://", type: "select", default: "no", options: [{ value: "no", label: "No" }, { value: "yes", label: "Yes" }] },
  { key: "replicaSet", label: "Replica set name", placeholder: "Optional" },
  { key: "username", label: "Admin username", required: true },
  { key: "password", label: "Admin password", type: "password", secret: true, required: true },
  { key: "authSource", label: "Admin auth database", default: "admin" },
  { key: "database", label: "Database to create users in", required: true, default: "admin", help: "Users authenticate against this database ({{database}} in roles)." },
  { key: "roles", label: "Roles (JSON)", type: "textarea", default: '[{ "role": "read", "db": "{{database}}" }]', help: "Passed to createUser. Placeholders: {{database}}." },
  tlsField(),
  { key: "ca", label: "CA certificate (PEM)", type: "textarea" },
];

function mongoUri(config: Record<string, string>, user: string, pass: string, authSource: string): { uri: string; hosts: string } {
  const raw = req(config, "host", "Host(s)");
  if (!HOSTS.test(raw)) throw new DynamicError("Host(s) may only contain host names, ports and commas.");
  const srv = field(mongoFields, config, "srv") === "yes";
  const port = intIn(config.port, 27017, 1, 65535, "Port");
  const hosts = srv ? raw : raw.split(",").map((h) => (/:\d+$/.test(h.trim()) ? h.trim() : `${h.trim()}:${port}`)).join(",");
  const tls = tlsOf(mongoFields, config);
  const q = new URLSearchParams({ authSource });
  if (tls !== "disable") q.set("tls", "true");
  if (tls === "require") q.set("tlsAllowInvalidCertificates", "true");
  if (config.replicaSet?.trim()) q.set("replicaSet", config.replicaSet.trim());
  return { uri: `mongodb${srv ? "+srv" : ""}://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${hosts}/?${q}`, hosts };
}

async function withMongo<T>(ctx: Pick<LeaseCtx, "config" | "credential">, fn: (m: MongoConn) => Promise<T>): Promise<T> {
  const pass = req(ctx.credential, "password", "Admin password");
  const { uri } = mongoUri(ctx.config, req(ctx.config, "username", "Admin username"), pass, field(mongoFields, ctx.config, "authSource"));
  let m: MongoConn;
  try {
    m = await dynamicDeps.mongo(uri, { timeoutMs: TIMEOUT_MS, ca: ctx.config.ca?.trim() || undefined });
  } catch (e) {
    throw driverError(e, "Couldn't connect to MongoDB", [pass]);
  }
  try {
    return await fn(m);
  } catch (e) {
    throw driverError(e, "MongoDB command failed", [pass]);
  } finally {
    await m.close().catch(() => {});
  }
}

function mongoRoles(config: Record<string, string>, database: string): unknown[] {
  const roles = parseJson<unknown>(renderTemplate(field(mongoFields, config, "roles"), { database }, { database: VAR_RULES.ident }), "Roles");
  if (!Array.isArray(roles)) throw new DynamicError("Roles must be a JSON array.");
  return roles;
}

const isUserNotFound = (e: unknown) => {
  const x = e as { code?: number | string; codeName?: string; message?: string };
  return x.code === 11 || x.code === "11" || x.codeName === "UserNotFound" || /UserNotFound|could not find user/i.test(String(x.message));
};

export const mongodbDynamic: DynamicEngine = {
  id: "mongodb",
  name: "MongoDB",
  category: "database",
  description: "Temporary users on a self-managed MongoDB deployment, dropped when the lease ends.",
  docsUrl: "https://www.mongodb.com/docs/manual/reference/command/createUser/",
  color: "#47A248",
  configFields: mongoFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
    { key: "database", label: "Auth database" },
    { key: "uri", label: "Connection string" },
  ],
  setup: [
    "Create an admin user for Keysquid with the userAdmin role on the database leases are created in (e.g. db.createUser({ user: 'keysquid_admin', pwd: '…', roles: [{ role: 'userAdmin', db: 'admin' }] })).",
    "It can only grant roles it is allowed to grant: give it grantRole on the roles in your template (userAdminAnyDatabase covers all).",
    "For replica sets list every member or use a mongodb+srv:// name.",
  ],
  async validate(ctx) {
    const database = req(ctx.config, "database", "Database");
    mongoRoles(ctx.config, database);
    await withMongo(ctx, async (m) => {
      await m.command(database, { usersInfo: 1 });
    });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const database = req(ctx.config, "database", "Database");
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const roles = mongoRoles(ctx.config, database);
    await withMongo(ctx, (m) => m.command(database, { createUser: username, pwd: password, roles, customData: { createdBy: "keysquid", leaseId: ctx.leaseId, expiresAt: isoUtc(expiresAt) } }));
    log(ctx, `Created MongoDB user ${username} in ${database}.`);
    const { uri } = mongoUri(ctx.config, username, password, database);
    return { values: { username, password, database, uri }, externalId: username, meta: { database }, expiresAt };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const database = lease.meta.database || req(ctx.config, "database", "Database");
    await withMongo(ctx, async (m) => {
      try {
        await m.command(database, { dropUser: username });
      } catch (e) {
        if (!isUserNotFound(e)) throw e;
        log(ctx, `${username} is already gone.`);
      }
    });
  },
  async renew(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const database = lease.meta.database || req(ctx.config, "database", "Database");
    const r = await withMongo(ctx, (m) => m.command(database, { usersInfo: username }));
    if (!(r.users as unknown[] | undefined)?.length) throw new DynamicError(`${username} no longer exists; issue a new lease.`, 404, "NOT_FOUND");
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

// ── MongoDB Atlas (Admin API v2, temporary users with deleteAfterDate) ───

const ATLAS = "https://cloud.mongodb.com/api/atlas/v2";
const ATLAS_ACCEPT = "application/vnd.atlas.2023-01-01+json";
const ATLAS_MAX_TTL = 7 * 24 * 3600;

const atlasFields: DynamicField[] = [
  { key: "groupId", label: "Project ID", required: true, placeholder: "5f1a…(24 hex chars)" },
  { key: "publicKey", label: "API public key", required: true },
  { key: "privateKey", label: "API private key", type: "password", secret: true, required: true },
  { key: "roles", label: "Roles (JSON)", type: "textarea", default: '[{ "roleName": "read", "databaseName": "app" }]', help: "Atlas databaseUser roles: [{ roleName, databaseName, collectionName? }]." },
  { key: "scopes", label: "Scopes (JSON)", type: "textarea", placeholder: '[{ "name": "Cluster0", "type": "CLUSTER" }]', help: "Optional. Limit the user to specific clusters / Data Lakes." },
  { key: "clusterHost", label: "Cluster SRV host", placeholder: "cluster0.abcde.mongodb.net", help: "Optional: used to build a connection string output." },
];

function atlasCtx(ctx: Pick<LeaseCtx, "config" | "credential">) {
  const groupId = req(ctx.config, "groupId", "Project ID");
  if (!/^[a-f0-9]{24}$/i.test(groupId)) throw new DynamicError("Project ID must be the 24-character hex id from Atlas → Project Settings.");
  return { groupId, user: req(ctx.config, "publicKey", "API public key"), pass: req(ctx.credential, "privateKey", "API private key") };
}

const atlasHeaders = { accept: ATLAS_ACCEPT, "content-type": ATLAS_ACCEPT };

export const mongodbAtlasDynamic: DynamicEngine = {
  id: "mongodb-atlas",
  name: "MongoDB Atlas",
  category: "database",
  description: "Temporary Atlas database users that Atlas itself deletes at the lease expiry (deleteAfterDate), and Keysquid revokes early on demand.",
  docsUrl: "https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/operation/operation-createdatabaseuser",
  color: "#00ED64",
  configFields: atlasFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
    { key: "uri", label: "Connection string" },
  ],
  setup: [
    "Atlas → Project → Access Manager → API Keys → Create API Key with the Project Owner role (needed to manage database users; scope it to this project only).",
    "Add the Keysquid egress IPs (or your agent's IP) to the key's API access list.",
    "Atlas temporary users can live at most 7 days; longer TTLs are rejected.",
  ],
  async validate(ctx) {
    const a = atlasCtx(ctx);
    if (ctx.config.roles) parseJson(ctx.config.roles, "Roles");
    if (ctx.config.scopes?.trim()) parseJson(ctx.config.scopes, "Scopes");
    await digestRequest(`${ATLAS}/groups/${a.groupId}/databaseUsers?itemsPerPage=1`, a.user, a.pass, { headers: { accept: ATLAS_ACCEPT } });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    if (ttl > ATLAS_MAX_TTL) throw new DynamicError("MongoDB Atlas temporary users can live at most 7 days.");
    const a = atlasCtx(ctx);
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const roles = parseJson<unknown[]>(field(atlasFields, ctx.config, "roles"), "Roles");
    const scopes = ctx.config.scopes?.trim() ? parseJson<unknown[]>(ctx.config.scopes, "Scopes") : undefined;
    await digestRequest(`${ATLAS}/groups/${a.groupId}/databaseUsers`, a.user, a.pass, {
      method: "POST",
      headers: atlasHeaders,
      json: { databaseName: "admin", groupId: a.groupId, username, password, roles, ...(scopes ? { scopes } : {}), deleteAfterDate: isoUtc(expiresAt) },
      redact: [password],
    });
    log(ctx, `Created Atlas user ${username}; Atlas deletes it at ${isoUtc(expiresAt)}. It can take a minute to reach every cluster.`);
    const host = ctx.config.clusterHost?.trim();
    const uri = host && /^[A-Za-z0-9.-]+$/.test(host) ? `mongodb+srv://${username}:${password}@${host}/?authSource=admin` : "";
    return { values: { username, password, uri }, externalId: username, meta: { groupId: a.groupId }, expiresAt };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const a = atlasCtx(ctx);
    const r = await digestRequest(`${ATLAS}/groups/${a.groupId}/databaseUsers/admin/${encodeURIComponent(username)}`, a.user, a.pass, { method: "DELETE", headers: { accept: ATLAS_ACCEPT }, okStatuses: [404] });
    if (r.status === 404) log(ctx, `${username} is already gone.`);
  },
  async renew(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const ttl = assertTtl(ctx.ttlSeconds);
    if (ttl > ATLAS_MAX_TTL) throw new DynamicError("MongoDB Atlas temporary users can live at most 7 days.");
    const a = atlasCtx(ctx);
    const expiresAt = addSeconds(ctx.now, ttl);
    await digestRequest(`${ATLAS}/groups/${a.groupId}/databaseUsers/admin/${encodeURIComponent(username)}`, a.user, a.pass, { method: "PATCH", headers: atlasHeaders, json: { deleteAfterDate: isoUtc(expiresAt) } });
    return { expiresAt };
  },
};

// ── Redis (ACL users) ─────────────────────────────────────────────────────

const redisFields: DynamicField[] = [
  { key: "host", label: "Host(s)", required: true, placeholder: "redis.internal:6379", help: "For Redis Cluster or replicas list every node (comma separated): ACL changes aren't propagated between nodes." },
  { key: "port", label: "Default port", type: "number", default: "6379" },
  { key: "username", label: "Admin username", default: "default" },
  { key: "password", label: "Admin password", type: "password", secret: true, required: true },
  tlsField(),
  { key: "ca", label: "CA certificate (PEM)", type: "textarea" },
  { key: "aclRules", label: "ACL rules", type: "textarea", default: "~* &* +@read", help: "Space-separated ACL SETUSER rules (keys, channels, commands). Password rules aren't allowed here." },
  { key: "persist", label: "Run ACL SAVE after changes", type: "select", default: "no", options: [{ value: "no", label: "No" }, { value: "yes", label: "Yes (server uses an aclfile)" }] },
];

/** ACL rules as separate arguments (no string concatenation), minus any that would set/clear passwords. */
export function redisAclRules(raw: string): string[] {
  const rules = raw.split(/\s+/).filter(Boolean);
  for (const r of rules) {
    if (/^[<>#!]/.test(r) || /^(nopass|resetpass|reset|off)$/i.test(r)) throw new DynamicError(`ACL rule "${r.slice(0, 20)}" isn't allowed: Keysquid sets the user's password and state itself.`);
  }
  return rules;
}

function redisNodes(config: Record<string, string>): { host: string; port: number }[] {
  const raw = req(config, "host", "Host(s)");
  if (!HOSTS.test(raw)) throw new DynamicError("Host(s) may only contain host names, ports and commas.");
  const def = intIn(config.port, 6379, 1, 65535, "Port");
  return raw.split(",").map((h) => {
    const m = /^(.*?)(?::(\d+))?$/.exec(h.trim())!;
    return { host: m[1]!.replace(/^\[|\]$/g, ""), port: m[2] ? Number(m[2]) : def };
  });
}

async function forEachRedis(ctx: Pick<LeaseCtx, "config" | "credential">, fn: (r: RedisConn, node: string) => Promise<void>) {
  const password = req(ctx.credential, "password", "Admin password");
  for (const n of redisNodes(ctx.config)) {
    let r: RedisConn;
    try {
      r = await dynamicDeps.redis({ host: n.host, port: n.port, username: field(redisFields, ctx.config, "username"), password, tls: tlsOf(redisFields, ctx.config), ca: ctx.config.ca?.trim() || undefined, timeoutMs: TIMEOUT_MS });
    } catch (e) {
      throw driverError(e, `Couldn't connect to Redis at ${n.host}:${n.port}`, [password]);
    }
    try {
      await fn(r, `${n.host}:${n.port}`);
    } catch (e) {
      throw driverError(e, `Redis ${n.host}:${n.port}`, [password]);
    } finally {
      await r.close().catch(() => {});
    }
  }
}

export const redisDynamic: DynamicEngine = {
  id: "redis",
  name: "Redis",
  category: "database",
  description: "Temporary Redis ACL users (Redis 6+, Valkey), deleted — and disconnected — when the lease ends.",
  docsUrl: "https://redis.io/docs/latest/commands/acl-setuser/",
  color: "#DC382D",
  configFields: redisFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Create an admin ACL user for Keysquid that can only manage ACLs: ACL SETUSER keysquid_admin on >… -@all +acl +ping (it needs every permission it grants, so add e.g. ~* &* +@read).",
    "If your server loads users from an aclfile, also allow ACL SAVE and turn on “Run ACL SAVE”.",
    "For Redis Cluster list every node: ACL changes are per node.",
  ],
  async validate(ctx) {
    redisAclRules(field(redisFields, ctx.config, "aclRules"));
    await forEachRedis(ctx, async (r) => {
      await r.call("ACL", "WHOAMI");
    });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const rules = redisAclRules(field(redisFields, ctx.config, "aclRules"));
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const persist = field(redisFields, ctx.config, "persist") === "yes";
    const done: string[] = [];
    try {
      await forEachRedis(ctx, async (r, node) => {
        await r.call("ACL", "SETUSER", username, "reset", "on", `>${password}`, ...rules);
        if (persist) await r.call("ACL", "SAVE");
        done.push(node);
      });
    } catch (e) {
      if (done.length) await redisDynamic.revoke(ctx, { externalId: username, meta: {} }).catch(() => {});
      throw driverError(e, "Redis", [password]);
    }
    return { values: { username, password }, externalId: username, meta: {}, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const persist = field(redisFields, ctx.config, "persist") === "yes";
    await forEachRedis(ctx, async (r, node) => {
      // DELUSER returns 0 for unknown users and disconnects the user's clients.
      const n = await r.call("ACL", "DELUSER", username);
      if (Number(n) === 0) log(ctx, `${username} was already gone on ${node}.`);
      if (persist) await r.call("ACL", "SAVE");
    });
  },
  async renew(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    await forEachRedis(ctx, async (r) => {
      if ((await r.call("ACL", "GETUSER", username)) == null) throw new DynamicError(`${username} no longer exists; issue a new lease.`, 404, "NOT_FOUND");
    });
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

export const nosqlEngines = [mongodbDynamic, mongodbAtlasDynamic, redisDynamic];
