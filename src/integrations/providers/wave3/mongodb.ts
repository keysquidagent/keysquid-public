import { requireField } from "../../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { wave3Deps, type MongoClientLike, type MongoConnectOpts } from "./drivers";
import { assertSafePassword, caField, generatePassword, parseHost, redactError, rotatedName, strictName, tlsField, tlsOn } from "./util";

// ── MongoDB (self-managed / any MongoDB 4.0+) ────────────────────────────────
// Same zero-downtime pattern as PostgreSQL: each rotation creates a NEW user
// holding only your app's role; the previous user is dropped after the grace
// period. Commands are BSON documents, so there is no string interpolation.

const MONGO_ROLE = /^[A-Za-z0-9_.-]{1,64}$/;
const MONGO_DB = /^[A-Za-z0-9_-]{1,63}$/;
const MONGO_R8 = /^[a-z0-9_.-]+_r8_[a-z0-9]+$/;
/** Query options that may stay on the URI. TLS / auth options are Keysquid's to set. */
const ALLOWED_PARAMS = new Set(["replicaSet", "retryWrites", "w", "readPreference", "directConnection", "loadBalanced", "appName", "compressors"]);

export type MongoUri = { scheme: "mongodb" | "mongodb+srv"; hosts: { host: string; port?: number }[]; params: URLSearchParams };

/** Parse a credential-free mongodb:// or mongodb+srv:// URI. */
export function parseMongoUri(raw: string | undefined): MongoUri {
  const v = (raw ?? "").trim();
  const m = /^(mongodb|mongodb\+srv):\/\/([^/?#]+)\/?([^?#]*)(?:\?([^#]*))?$/.exec(v);
  if (!m) throw new IntegrationError("Connection URI must look like mongodb://host1:27017,host2:27017/?replicaSet=rs0 or mongodb+srv://cluster.example.com");
  const [, scheme, hostPart, path, query] = m;
  if (hostPart!.includes("@")) throw new IntegrationError("Leave credentials out of the URI; enter them in the admin user fields.");
  if (path) throw new IntegrationError("Leave the database out of the URI; set it in “Database the users live in”.");
  const hosts = hostPart!.split(",").map((h) => {
    const hm = /^(\[[0-9A-Fa-f:.]+\]|[^:]+)(?::(\d{1,5}))?$/.exec(h.trim());
    if (!hm) throw new IntegrationError(`Bad host in URI: ${h}`);
    const port = hm[2] ? Number(hm[2]) : undefined;
    if (port !== undefined && (port < 1 || port > 65535)) throw new IntegrationError("Port must be 1–65535.");
    return { host: parseHost(hm[1], "URI host"), port };
  });
  if (scheme === "mongodb+srv" && (hosts.length !== 1 || hosts[0]!.port)) throw new IntegrationError("mongodb+srv:// takes exactly one host name and no port.");
  const params = new URLSearchParams(query ?? "");
  for (const k of params.keys()) if (!ALLOWED_PARAMS.has(k)) throw new IntegrationError(`URI option ${k} isn't allowed (TLS and auth options are set by Keysquid).`);
  return { scheme: scheme as MongoUri["scheme"], hosts, params };
}

function formatHosts(u: MongoUri) {
  return u.hosts.map((h) => `${h.host.includes(":") ? `[${h.host}]` : h.host}${h.port ? `:${h.port}` : ""}`).join(",");
}

/** Every host (and SRV target) must be public unless private DB hosts are allowed. */
async function checkHosts(u: MongoUri) {
  for (const h of u.hosts) {
    await wave3Deps.resolve(h.host);
    if (u.scheme === "mongodb+srv") for (const t of await wave3Deps.resolveSrv(`_mongodb._tcp.${h.host}`)) await wave3Deps.resolve(t);
  }
}

const userDb = (v: string | undefined) => strictName(v || "admin", MONGO_DB, "Database the users live in", "may only contain letters, digits, _ and -.");

async function withMongo<T>(opts: MongoConnectOpts, fn: (c: MongoClientLike) => Promise<T>, extraSecrets: string[] = []): Promise<T> {
  let c: MongoClientLike;
  try {
    c = await wave3Deps.mongo(opts);
  } catch (e) {
    throw redactError(e, [opts.password, ...extraSecrets], "Couldn't connect to MongoDB");
  }
  try {
    return await fn(c);
  } catch (e) {
    throw redactError(e, [opts.password, ...extraSecrets], "MongoDB error");
  } finally {
    await c.close().catch(() => {});
  }
}

async function adminOpts(credential: Record<string, string>, config: Record<string, string>): Promise<MongoConnectOpts> {
  const u = parseMongoUri(config.uri);
  await checkHosts(u);
  const q = u.params.toString();
  return {
    uri: `${u.scheme}://${formatHosts(u)}/${q ? `?${q}` : ""}`,
    username: requireField(credential, "adminUser", "Admin user"),
    password: requireField(credential, "adminPassword", "Admin password"),
    authSource: userDb(config.adminAuthDb),
    tls: tlsOn(config),
    ca: config.caCert?.trim() || undefined,
  };
}

const isNotFound = (e: unknown) => {
  const err = e as { code?: number; codeName?: string; message?: string };
  return err?.code === 11 || err?.codeName === "UserNotFound";
};

export const mongodbCredentials: ProviderDefinition = {
  id: "mongodb-credentials",
  name: "MongoDB (self-managed)",
  category: "database",
  color: "#47A248",
  description: "Database users for any MongoDB deployment — rotated by swapping users that hold your app's role.",
  docsUrl: "https://www.mongodb.com/docs/manual/reference/command/createUser/",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "uri", label: "Connection URI (no credentials)", required: true, placeholder: "mongodb://db1.example.com:27017,db2.example.com:27017/?replicaSet=rs0" },
    tlsField,
    caField,
    { key: "adminAuthDb", label: "Admin user's auth database", default: "admin" },
    { key: "adminUser", label: "Admin user", secret: true, required: true, placeholder: "keysquid" },
    { key: "adminPassword", label: "Admin password", type: "password", secret: true, required: true },
  ],
  secretFields: [
    { key: "role", label: "Role your app's privileges are granted to", required: true, placeholder: "appReadWrite", help: "A built-in role (readWrite) or a custom role." },
    { key: "roleDb", label: "Database the role applies to", required: true, placeholder: "app" },
    { key: "userDb", label: "Database the users live in", default: "admin", help: "The app's authSource." },
  ],
  outputs: [
    { key: "url", label: "Connection URI", defaultEnv: "MONGODB_URI" },
    { key: "username", label: "Username", defaultEnv: "MONGODB_USERNAME" },
    { key: "password", label: "Password", defaultEnv: "MONGODB_PASSWORD" },
  ],
  setup: [
    "Grant your app's privileges to a role (built-in readWrite on the app database, or db.createRole for something narrower).",
    "Create a user for Keysquid in admin that can only manage users: db.getSiblingDB('admin').createUser({ user: 'keysquid', pwd: '…', roles: [{ role: 'userAdmin', db: 'admin' }, { role: 'userAdmin', db: 'app' }] }). userAdmin on a database can grant any role there, so keep its password in Keysquid only.",
    "Optional, so revoke can end old sessions: also grant a role with the killAnySession action on the cluster.",
  ],
  async validate({ credential, config }) {
    const status = await withMongo(await adminOpts(credential, config), (c) => c.command("admin", { connectionStatus: 1 }));
    const users = (status.authInfo as { authenticatedUsers?: { user?: string; db?: string }[] } | undefined)?.authenticatedUsers ?? [];
    return { account: users[0]?.user ? `${users[0].user}@${users[0].db}` : undefined };
  },
  async create({ credential, config, secretConfig }) {
    const opts = await adminOpts(credential, config);
    const role = strictName(secretConfig.role, MONGO_ROLE, "Role", "may only contain letters, digits and _ . -");
    const roleDb = strictName(secretConfig.roleDb, MONGO_DB, "Database the role applies to", "may only contain letters, digits, _ and -.");
    const db = userDb(secretConfig.userDb);
    const username = rotatedName(role.replace(/[^A-Za-z0-9_]/g, "_"), 64);
    const password = assertSafePassword(generatePassword(40));
    await withMongo(opts, (c) =>
      c.command(db, { createUser: username, pwd: password, roles: [{ role, db: roleDb }], mechanisms: ["SCRAM-SHA-256"], writeConcern: { w: "majority" } }),
    [password]);
    const u = parseMongoUri(config.uri);
    u.params.set("authSource", db);
    if (tlsOn(config)) u.params.set("tls", "true");
    const url = `${u.scheme}://${encodeURIComponent(username)}:${encodeURIComponent(password)}@${formatHosts(u)}/${roleDb}?${u.params.toString()}`;
    return { values: { url, username, password }, externalId: username, meta: { db } };
  },
  async revoke({ credential, config, secretConfig, log }, { externalId, meta }) {
    if (!MONGO_R8.test(externalId)) throw new IntegrationError("Refusing to drop a user Keysquid didn't create.");
    const db = userDb(meta.db || secretConfig.userDb);
    await withMongo(await adminOpts(credential, config), async (c) => {
      await c.command("admin", { killAllSessions: [{ user: externalId, db }] }).catch(() => log("revoke", "Couldn't end the old user's sessions (needs killAnySession); dropping it anyway."));
      try {
        await c.command(db, { dropUser: externalId, writeConcern: { w: "majority" } });
      } catch (e) {
        if (!isNotFound(e)) throw e;
      }
    });
  },
  adoptMeta: (m) => ({ db: m.db ?? "admin" }),
  async verify({ config, credential, secretConfig }, values) {
    const opts = await adminOpts(credential, config);
    await withMongo({ ...opts, username: values.username!, password: values.password!, authSource: userDb(secretConfig.userDb) }, (c) => c.command("admin", { ping: 1 }));
  },
  async listKeys({ credential, config, secretConfig }) {
    const db = userDb(secretConfig.userDb);
    const reply = await withMongo(await adminOpts(credential, config), (c) => c.command(db, { usersInfo: 1 }));
    const users = (reply.users as { user?: string; roles?: { role: string; db: string }[] }[] | undefined) ?? [];
    return users
      .filter((u): u is { user: string; roles?: { role: string; db: string }[] } => typeof u.user === "string" && MONGO_R8.test(u.user))
      .map((u): ProviderKey => ({ externalId: u.user, name: u.user, status: "active", scope: (u.roles ?? []).map((r) => `${r.role}@${r.db}`).join(", "), meta: { db } }));
  },
};
