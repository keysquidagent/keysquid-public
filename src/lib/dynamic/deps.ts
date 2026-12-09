/**
 * Everything that touches the network goes through `dynamicDeps`, so tests
 * (and the agent) can swap the transport or a database driver without
 * module mocking. Drivers are imported lazily: loading the engine list never
 * pulls in oracledb, mssql, etc.
 */
import { DynamicError, withTimeout } from "./util";

export type FetchInit = RequestInit & { dispatcher?: unknown };
export type FetchLike = (url: string, init: FetchInit) => Promise<Response>;

export type TlsMode = "verify" | "require" | "disable";

export type SqlConnectOpts = {
  host: string;
  port: number;
  database: string;
  username: string;
  password: string;
  tls: TlsMode;
  ca?: string;
  /** Oracle service name, SQL Server instance name, etc. */
  extra: Record<string, string>;
  timeoutMs: number;
};

/** Minimal surface every SQL driver adapter exposes. */
export interface SqlConn {
  /** Run one statement (no parameters). */
  exec(statement: string): Promise<void>;
  /** Parameterised query, placeholders in the driver's own syntax ($1, ?, @p1, :1). */
  query(sql: string, params: unknown[]): Promise<Record<string, unknown>[]>;
  close(): Promise<void>;
}
export type SqlConnector = (o: SqlConnectOpts) => Promise<SqlConn>;

export interface MongoConn {
  command(db: string, cmd: Record<string, unknown>): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}
export interface RedisConn {
  call(...args: string[]): Promise<unknown>;
  close(): Promise<void>;
}
export type LdapAttrs = Record<string, (string | Buffer)[]>;
export type LdapChange = { operation: "add" | "delete" | "replace"; type: string; values: (string | Buffer)[] };
export interface LdapConn {
  add(dn: string, attrs: LdapAttrs): Promise<void>;
  modify(dn: string, changes: LdapChange[]): Promise<void>;
  del(dn: string): Promise<void>;
  exists(dn: string): Promise<boolean>;
  close(): Promise<void>;
}

const tlsFor = (o: SqlConnectOpts) => (o.tls === "disable" ? undefined : { rejectUnauthorized: o.tls === "verify", ...(o.ca ? { ca: o.ca } : {}), ...(/^[\d.:]+$/.test(o.host) ? {} : { servername: o.host }) });

// ── Default driver adapters ────────────────────────────────────────────────

const postgresConnector: SqlConnector = async (o) => {
  const { default: postgres } = await import("postgres");
  const sql = postgres({
    host: o.host,
    port: o.port,
    database: o.database,
    username: o.username,
    password: o.password,
    ssl: tlsFor(o) ?? false,
    max: 1,
    prepare: false,
    connect_timeout: Math.ceil(o.timeoutMs / 1000),
    idle_timeout: 5,
    connection: { statement_timeout: o.timeoutMs, application_name: "keysquid-dynamic" } as never,
    onnotice: () => {},
  });
  await withTimeout(sql`select 1`, o.timeoutMs, "PostgreSQL connect");
  return {
    async exec(s) {
      await sql.unsafe(s);
    },
    async query(q, params) {
      return [...(await sql.unsafe(q, params as never[]))] as Record<string, unknown>[];
    },
    close: () => sql.end({ timeout: 2 }),
  };
};

const mysqlConnector: SqlConnector = async (o) => {
  const mysql = await import("mysql2/promise");
  const conn = await mysql.createConnection({
    host: o.host,
    port: o.port,
    user: o.username,
    password: o.password,
    database: o.database || undefined,
    ssl: tlsFor(o) as never,
    connectTimeout: o.timeoutMs,
    multipleStatements: false,
  });
  return {
    async exec(s) {
      await conn.query({ sql: s, timeout: o.timeoutMs });
    },
    async query(q, params) {
      const [rows] = await conn.query({ sql: q, values: params, timeout: o.timeoutMs });
      return rows as Record<string, unknown>[];
    },
    close: () => conn.end(),
  };
};

const mssqlConnector: SqlConnector = async (o) => {
  const mssql = (await import("mssql")).default;
  const pool = new mssql.ConnectionPool({
    server: o.host,
    port: o.extra.instanceName ? undefined : o.port,
    database: o.database || undefined,
    user: o.username,
    password: o.password,
    connectionTimeout: o.timeoutMs,
    requestTimeout: o.timeoutMs,
    pool: { max: 1, min: 0 },
    options: {
      encrypt: o.tls !== "disable",
      trustServerCertificate: o.tls === "require",
      instanceName: o.extra.instanceName || undefined,
      ...(o.ca ? { cryptoCredentialsDetails: { ca: o.ca } } : {}),
    },
  });
  await pool.connect();
  return {
    async exec(s) {
      await pool.request().batch(s);
    },
    async query(q, params) {
      const r = pool.request();
      params.forEach((p, i) => r.input(`p${i + 1}`, p));
      return (await r.query(q)).recordset as Record<string, unknown>[];
    },
    close: () => pool.close(),
  };
};

const oracleConnector: SqlConnector = async (o) => {
  const oracledb = (await import("oracledb")).default; // thin mode by default (no Instant Client)
  const service = o.extra.serviceName || o.database;
  const proto = o.tls === "disable" ? "tcp" : "tcps";
  const conn = await oracledb.getConnection({
    user: o.username,
    password: o.password,
    connectString: `${proto}://${o.host}:${o.port}/${service}?connect_timeout=${Math.ceil(o.timeoutMs / 1000)}`,
    ...(o.tls === "require" ? { sslServerDNMatch: false } : {}),
    ...(o.ca ? { walletContent: o.ca } : {}),
  } as never);
  conn.callTimeout = o.timeoutMs;
  return {
    async exec(s) {
      await conn.execute(s, [], { autoCommit: true });
    },
    async query(q, params) {
      const r = await conn.execute(q, params as never[], { outFormat: oracledb.OUT_FORMAT_OBJECT });
      return (r.rows ?? []) as Record<string, unknown>[];
    },
    close: () => conn.close(),
  };
};

async function mongoConnect(uri: string, opts: { timeoutMs: number; ca?: string }): Promise<MongoConn> {
  const { MongoClient } = await import("mongodb");
  const client = new MongoClient(uri, {
    serverSelectionTimeoutMS: opts.timeoutMs,
    connectTimeoutMS: opts.timeoutMs,
    socketTimeoutMS: opts.timeoutMs,
    appName: "keysquid-dynamic",
    ...(opts.ca ? { ca: opts.ca } : {}),
  } as never);
  await client.connect();
  return {
    command: (db, cmd) => client.db(db).command(cmd, { timeoutMS: opts.timeoutMs } as never) as Promise<Record<string, unknown>>,
    close: () => client.close(),
  };
}

async function redisConnect(o: { host: string; port: number; username?: string; password: string; tls: TlsMode; ca?: string; timeoutMs: number }): Promise<RedisConn> {
  const { default: Redis } = await import("ioredis");
  const r = new Redis({
    host: o.host,
    port: o.port,
    username: o.username || undefined,
    password: o.password,
    tls: o.tls === "disable" ? undefined : { rejectUnauthorized: o.tls === "verify", ...(o.ca ? { ca: o.ca } : {}), servername: o.host },
    connectTimeout: o.timeoutMs,
    commandTimeout: o.timeoutMs,
    lazyConnect: true,
    maxRetriesPerRequest: 0,
    enableOfflineQueue: false,
    retryStrategy: () => null,
  });
  await r.connect();
  return {
    call: (...args) => r.call(args[0]!, ...args.slice(1)),
    close: async () => {
      r.disconnect();
    },
  };
}

async function ldapConnect(o: { url: string; bindDn: string; bindPassword: string; ca?: string; tls: TlsMode; timeoutMs: number }): Promise<LdapConn> {
  const { Client, Change, Attribute } = await import("ldapts");
  const u = new URL(o.url);
  const tlsOptions = { rejectUnauthorized: o.tls === "verify", ...(o.ca ? { ca: [o.ca] } : {}), servername: u.hostname };
  const client = new Client({ url: o.url, timeout: o.timeoutMs, connectTimeout: o.timeoutMs, ...(u.protocol === "ldaps:" ? { tlsOptions } : {}) });
  if (u.protocol === "ldap:" && o.tls !== "disable") await client.startTLS(tlsOptions);
  await client.bind(o.bindDn, o.bindPassword);
  return {
    add: (dn, attrs) => client.add(dn, attrs as never),
    modify: (dn, changes) =>
      client.modify(
        dn,
        changes.map((c) => new Change({ operation: c.operation, modification: new Attribute({ type: c.type, values: c.values as never }) })),
      ),
    del: (dn) => client.del(dn),
    async exists(dn) {
      try {
        await client.search(dn, { scope: "base", attributes: ["1.1"] });
        return true;
      } catch (e) {
        if ((e as { code?: number }).code === 32) return false;
        throw e;
      }
    },
    close: () => client.unbind(),
  };
}

async function defaultFetch(url: string, init: FetchInit): Promise<Response> {
  if (init.dispatcher) {
    const { fetch } = await import("undici");
    return (await fetch(url, init as never)) as unknown as Response;
  }
  return fetch(url, init);
}

export const defaultDeps = {
  fetch: defaultFetch as FetchLike,
  sql: {
    postgres: postgresConnector,
    mysql: mysqlConnector,
    mssql: mssqlConnector,
    oracle: oracleConnector,
  } as Record<"postgres" | "mysql" | "mssql" | "oracle", SqlConnector>,
  mongo: mongoConnect,
  redis: redisConnect,
  ldap: ldapConnect,
  /** Waits between polls of eventually-consistent APIs (ElastiCache, MemoryDB, Snowflake). */
  sleep: (ms: number) => new Promise<void>((r) => setTimeout(r, ms)),
};

/** Mutable on purpose: tests replace members, `resetDynamicDeps()` restores them. */
export const dynamicDeps: typeof defaultDeps = { ...defaultDeps, sql: { ...defaultDeps.sql } };

export function resetDynamicDeps() {
  Object.assign(dynamicDeps, { ...defaultDeps, sql: { ...defaultDeps.sql } });
}

export function driverError(e: unknown, what: string, secrets: string[] = []): DynamicError {
  if (e instanceof DynamicError) return e;
  let msg = String((e as Error)?.message ?? e);
  for (const s of secrets) if (s && s.length >= 4) msg = msg.split(s).join("[redacted]");
  const code = (e as { code?: string | number }).code;
  return new DynamicError(`${what}: ${msg.slice(0, 400)}`, undefined, code === undefined ? undefined : String(code));
}
