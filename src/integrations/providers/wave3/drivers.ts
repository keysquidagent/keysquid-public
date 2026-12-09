/**
 * Every network touch of the wave 3 providers goes through `wave3Deps`, so
 * tests swap in fake clients without module mocking. Drivers are imported
 * lazily: loading the provider list never pulls in mysql2, mssql, mongodb,
 * oracledb or ldapts.
 */
import net from "node:net";
import tls from "node:tls";
import { resolvePublic } from "../../ssrf";
import { IntegrationError } from "../../types";
import type { DbTarget } from "./util";

export type SqlParams = unknown[] | Record<string, string | number>;

/** Minimal SQL surface. Placeholders use the driver's own syntax (?, @name, :name). */
export interface SqlClient {
  query(sql: string, params?: SqlParams): Promise<Record<string, unknown>[]>;
  close(): Promise<void>;
}

export type SqlConnectOpts = DbTarget & { user: string; password: string; database?: string };

export interface MongoClientLike {
  command(db: string, cmd: Record<string, unknown>): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}
export type MongoConnectOpts = { uri: string; username: string; password: string; authSource: string; tls: boolean; ca?: string };

export type LdapEntry = { dn: string } & Record<string, unknown>;
export type LdapChange = { operation: "add" | "delete" | "replace"; type: string; values: (string | Buffer)[] };
export interface LdapClientLike {
  bind(dn: string, password: string): Promise<void>;
  search(base: string, opts: { scope: "base" | "sub" | "one"; filter: string; attributes: string[]; sizeLimit?: number }): Promise<LdapEntry[]>;
  modify(dn: string, changes: LdapChange[]): Promise<void>;
  exop(oid: string, value: Buffer): Promise<void>;
  close(): Promise<void>;
}
export type LdapConnectOpts = { url: URL; ip: string; ca?: string };

const TIMEOUT_MS = 15_000;

/** Pin to a public address unless ALLOW_PRIVATE_DB_HOSTS=true (as the Postgres provider does). */
async function defaultResolve(host: string): Promise<string> {
  if (process.env.ALLOW_PRIVATE_DB_HOSTS === "true") return host;
  return resolvePublic(host).catch((e: Error) => {
    throw new IntegrationError(e.message);
  });
}

async function defaultResolveSrv(name: string): Promise<string[]> {
  const { resolveSrv } = await import("node:dns/promises");
  return (await resolveSrv(name)).map((r) => r.name);
}

const servername = (host: string) => (net.isIP(host) ? undefined : host);

const mysqlConnect = async (o: SqlConnectOpts): Promise<SqlClient> => {
  const mysql = await import("mysql2/promise");
  const conn = await mysql.createConnection({
    // host stays the name so mysql2 verifies the certificate against it; the socket goes to the pinned IP.
    host: o.host,
    port: o.port,
    stream: net.connect({ host: o.ip, port: o.port }),
    user: o.user,
    password: o.password,
    database: o.database || undefined,
    ssl: o.tls ? { rejectUnauthorized: true, verifyIdentity: true, minVersion: "TLSv1.2", ...(o.ca ? { ca: o.ca } : {}) } : undefined,
    connectTimeout: TIMEOUT_MS,
    multipleStatements: false,
  } as never);
  return {
    async query(sql, params) {
      const [rows] = await conn.query({ sql, values: params as unknown[] | undefined, timeout: TIMEOUT_MS });
      return (Array.isArray(rows) ? rows : []) as Record<string, unknown>[];
    },
    close: () => conn.end(),
  };
};

const mssqlConnect = async (o: SqlConnectOpts): Promise<SqlClient> => {
  const mssql = (await import("mssql")).default;
  const pool = new mssql.ConnectionPool({
    server: o.ip,
    port: o.port,
    database: o.database || undefined,
    user: o.user,
    password: o.password,
    connectionTimeout: TIMEOUT_MS,
    requestTimeout: TIMEOUT_MS,
    pool: { max: 1, min: 0 },
    options: {
      encrypt: o.tls,
      trustServerCertificate: false,
      serverName: servername(o.host),
      ...(o.ca ? { cryptoCredentialsDetails: { ca: o.ca } } : {}),
    },
  });
  await pool.connect();
  return {
    async query(sql, params) {
      const r = pool.request();
      for (const [k, v] of Object.entries((params ?? {}) as Record<string, string | number>)) {
        r.input(k, typeof v === "number" ? mssql.BigInt : mssql.NVarChar(4000), v);
      }
      return ((await r.query(sql)).recordset ?? []) as Record<string, unknown>[];
    },
    close: () => pool.close(),
  };
};

const oracleConnect = async (o: SqlConnectOpts): Promise<SqlClient> => {
  const oracledb = (await import("oracledb")).default; // thin mode: no Instant Client needed
  const service = o.database;
  if (!service) throw new IntegrationError("Missing required field: Service name");
  // Thin mode verifies the certificate against the host in the connect string, so connect by name (validated public by resolve()).
  const conn = await oracledb.getConnection({
    user: o.user,
    password: o.password,
    connectString: `${o.tls ? "tcps" : "tcp"}://${o.host.includes(":") ? `[${o.host}]` : o.host}:${o.port}/${service}?connect_timeout=15`,
    ...(o.tls ? { sslServerDNMatch: true } : {}),
    ...(o.ca ? { walletContent: o.ca } : {}),
  } as never);
  conn.callTimeout = TIMEOUT_MS;
  return {
    async query(sql, params) {
      const r = await conn.execute(sql, (params ?? {}) as never, { outFormat: oracledb.OUT_FORMAT_OBJECT, autoCommit: true });
      return (r.rows ?? []) as Record<string, unknown>[];
    },
    close: () => conn.close(),
  };
};

const mongoConnect = async (o: MongoConnectOpts): Promise<MongoClientLike> => {
  const { MongoClient } = await import("mongodb");
  const client = new MongoClient(o.uri, {
    auth: { username: o.username, password: o.password },
    authSource: o.authSource,
    tls: o.tls,
    ...(o.ca ? { ca: o.ca } : {}),
    serverSelectionTimeoutMS: TIMEOUT_MS,
    connectTimeoutMS: TIMEOUT_MS,
    socketTimeoutMS: TIMEOUT_MS,
    appName: "keysquid",
  } as never);
  await client.connect();
  return {
    command: (db, cmd) => client.db(db).command(cmd) as Promise<Record<string, unknown>>,
    close: () => client.close(),
  };
};

const ldapConnect = async (o: LdapConnectOpts): Promise<LdapClientLike> => {
  const { Client, Change, Attribute } = await import("ldapts");
  const host = o.url.hostname.replace(/^\[|\]$/g, "");
  const tlsOptions: tls.ConnectionOptions = { rejectUnauthorized: true, minVersion: "TLSv1.2", servername: servername(host), ...(o.ca ? { ca: o.ca } : {}) };
  const client = new Client({
    url: o.url.toString(),
    timeout: TIMEOUT_MS,
    connectTimeout: TIMEOUT_MS,
    tlsOptions,
    strictDN: true,
    // New sockets go to the pinned address; TLS still verifies the host name.
    createConnection: ((port: number) => net.connect({ port, host: o.ip })) as unknown as typeof net.connect,
    createSecureConnection: ((...args: unknown[]) =>
      typeof args[0] === "number" ? tls.connect({ ...tlsOptions, port: args[0], host: o.ip }) : tls.connect(args[0] as tls.ConnectionOptions)) as unknown as typeof tls.connect,
  });
  if (o.url.protocol === "ldap:") await client.startTLS(tlsOptions);
  return {
    bind: (dn, pw) => client.bind(dn, pw),
    async search(base, opts) {
      const r = await client.search(base, { scope: opts.scope, filter: opts.filter, attributes: opts.attributes, sizeLimit: opts.sizeLimit ?? 0 });
      return r.searchEntries as LdapEntry[];
    },
    modify: (dn, changes) =>
      client.modify(
        dn,
        changes.map((c) => new Change({ operation: c.operation, modification: new Attribute({ type: c.type, values: c.values as string[] }) })),
      ),
    async exop(oid, value) {
      await client.exop(oid, value);
    },
    close: () => client.unbind().catch(() => {}),
  };
};

/** Swappable in tests. */
export const wave3Deps = {
  resolve: defaultResolve,
  resolveSrv: defaultResolveSrv,
  mysql: mysqlConnect,
  mssql: mssqlConnect,
  oracle: oracleConnect,
  mongo: mongoConnect,
  ldap: ldapConnect,
};
