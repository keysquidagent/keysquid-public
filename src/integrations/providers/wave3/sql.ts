import { requireField } from "../../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { wave3Deps, type SqlClient, type SqlConnectOpts } from "./drivers";
import { assertSafePassword, caField, generatePassword, likeEscape, parseHost, parsePort, redactError, rotatedName, strictName, tlsField, tlsOn, type DbTarget } from "./util";

// All three SQL providers use the PostgreSQL provider's zero-downtime pattern:
// each rotation creates a NEW login that only gets your app's role, and the
// previous login is dropped after the grace period. No password is changed in
// place, and revoke refuses to drop anything that isn't a Keysquid-made login.

export async function dbTarget(config: Record<string, string>, defPort: number): Promise<DbTarget> {
  const host = parseHost(config.host);
  return { host, ip: await wave3Deps.resolve(host), port: parsePort(config.port, defPort), tls: tlsOn(config), ca: config.caCert?.trim() || undefined };
}

async function withSql<T>(
  connect: (o: SqlConnectOpts) => Promise<SqlClient>,
  opts: SqlConnectOpts,
  label: string,
  fn: (c: SqlClient) => Promise<T>,
  extraSecrets: (string | undefined)[] = [],
): Promise<T> {
  let c: SqlClient;
  try {
    c = await connect(opts);
  } catch (e) {
    throw redactError(e, [opts.password, ...extraSecrets], `Couldn't connect to ${label}`);
  }
  try {
    return await fn(c);
  } catch (e) {
    throw redactError(e, [opts.password, ...extraSecrets], `${label} error`);
  } finally {
    await c.close().catch(() => {});
  }
}

const admin = (credential: Record<string, string>) => ({ user: requireField(credential, "adminUser", "Admin user"), password: requireField(credential, "adminPassword", "Admin password") });

function hostPortUrl(scheme: string, t: DbTarget, user: string, password: string, path = "") {
  const u = new URL(`${scheme}://localhost`);
  u.hostname = t.host.includes(":") ? `[${t.host}]` : t.host;
  u.port = String(t.port);
  // Encode everything (incl. + = ^), which some URL parsers would otherwise misread in userinfo.
  u.username = encodeURIComponent(user);
  u.password = encodeURIComponent(password);
  if (path) u.pathname = `/${encodeURIComponent(path)}`;
  return u.toString();
}

const adminFields = (defPort: string) => [
  { key: "host", label: "Host", required: true, placeholder: "db.example.com" },
  { key: "port", label: "Port", type: "number" as const, default: defPort },
  tlsField,
  caField,
  { key: "adminUser", label: "Admin user", secret: true, required: true, placeholder: "keysquid" },
  { key: "adminPassword", label: "Admin password", type: "password" as const, secret: true, required: true },
];

// ── MySQL 8+ ─────────────────────────────────────────────────────────────────
// mysql2's query() substitutes ? (values, as quoted literals) client-side with
// proper escaping; user names are also held to a strict pattern.

const MYSQL_ROLE = /^[A-Za-z0-9_]{1,32}$/;
const MYSQL_ACCOUNT_HOST = /^[A-Za-z0-9.%_:-]{1,255}$/;
const MYSQL_R8 = /^[a-z0-9_]+_r8_[a-z0-9]+$/;

const mysqlRole = (v: string | undefined) => strictName(v, MYSQL_ROLE, "Role", "may only contain letters, digits and _ (max 32).");
const mysqlAccountHost = (v: string | undefined) => strictName(v || "%", MYSQL_ACCOUNT_HOST, "Account host", "may only contain letters, digits and . % _ : -");

export const mysqlCredentials: ProviderDefinition = {
  id: "mysql-credentials",
  name: "MySQL",
  category: "database",
  color: "#00758F",
  description: "Database passwords for MySQL 8+ (RDS, Cloud SQL, PlanetScale-compatible, self-hosted) — rotated by swapping login users that share a role.",
  docsUrl: "https://dev.mysql.com/doc/refman/8.0/en/roles.html",
  mode: "automatic",
  beta: true,
  connectFields: [...adminFields("3306"), { key: "database", label: "Database", placeholder: "app", help: "Optional; put in the app's connection URL." }],
  secretFields: [
    { key: "role", label: "Role your app's privileges are granted to", required: true, placeholder: "app_role", help: "Users Keysquid creates get this role as their default role." },
    { key: "accountHost", label: "Account host", default: "%", placeholder: "%", help: "The host part of the new 'user'@'host' accounts." },
    { key: "requireTls", label: "Require TLS for the app user", type: "select", default: "on", options: [{ value: "on", label: "Yes (REQUIRE SSL)" }, { value: "off", label: "No" }] },
  ],
  outputs: [
    { key: "url", label: "Connection URL", defaultEnv: "DATABASE_URL" },
    { key: "username", label: "Username", defaultEnv: "MYSQL_USER" },
    { key: "password", label: "Password", defaultEnv: "MYSQL_PASSWORD" },
  ],
  setup: [
    "Create a role with your app's privileges: CREATE ROLE app_role; GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO app_role;",
    "Create an admin user for Keysquid: CREATE USER 'keysquid'@'%' IDENTIFIED BY '…' REQUIRE SSL; GRANT CREATE USER ON *.* TO 'keysquid'@'%'; GRANT app_role TO 'keysquid'@'%' WITH ADMIN OPTION;",
    "Optional, so revoke can disconnect old sessions: GRANT CONNECTION_ADMIN, PROCESS ON *.* TO 'keysquid'@'%';",
  ],
  async validate({ credential, config }) {
    const t = await dbTarget(config, 3306);
    const rows = await withSql(wave3Deps.mysql, { ...t, ...admin(credential) }, "MySQL", (c) => c.query("SELECT CURRENT_USER() AS u"));
    return { account: rows[0]?.u ? String(rows[0].u) : undefined };
  },
  async create({ credential, config, secretConfig }) {
    const t = await dbTarget(config, 3306);
    const role = mysqlRole(secretConfig.role);
    const host = mysqlAccountHost(secretConfig.accountHost);
    const username = rotatedName(role, 32);
    const password = assertSafePassword(generatePassword(40));
    const requireTls = secretConfig.requireTls !== "off";
    await withSql(wave3Deps.mysql, { ...t, ...admin(credential) }, "MySQL", async (c) => {
      await c.query(`CREATE USER ?@? IDENTIFIED BY ?${requireTls ? " REQUIRE SSL" : ""}`, [username, host, password]);
      try {
        await c.query("GRANT ? TO ?@?", [role, username, host]);
        await c.query("SET DEFAULT ROLE ? TO ?@?", [role, username, host]);
      } catch (e) {
        await c.query("DROP USER IF EXISTS ?@?", [username, host]).catch(() => {});
        throw e;
      }
    }, [password]);
    return { values: { url: hostPortUrl("mysql", t, username, password, config.database?.trim()), username, password }, externalId: username, meta: { host } };
  },
  async revoke({ credential, config, secretConfig, log }, { externalId, meta }) {
    if (!MYSQL_R8.test(externalId)) throw new IntegrationError("Refusing to drop a user Keysquid didn't create.");
    const host = mysqlAccountHost(meta.host || secretConfig.accountHost);
    const t = await dbTarget(config, 3306);
    await withSql(wave3Deps.mysql, { ...t, ...admin(credential) }, "MySQL", async (c) => {
      try {
        const sessions = await c.query("SELECT ID AS id FROM information_schema.PROCESSLIST WHERE USER = ?", [externalId]);
        for (const s of sessions) {
          const id = Number(s.id);
          if (Number.isSafeInteger(id) && id > 0) await c.query("KILL ?", [id]).catch(() => {});
        }
      } catch {
        log("revoke", "Couldn't list sessions to disconnect (needs PROCESS); dropping the user anyway.");
      }
      await c.query("DROP USER IF EXISTS ?@?", [externalId, host]);
    });
  },
  adoptMeta: (m) => ({ host: m.host ?? "%" }),
  async verify({ config }, values) {
    const t = await dbTarget(config, 3306);
    await withSql(wave3Deps.mysql, { ...t, user: values.username!, password: values.password! }, "MySQL", (c) => c.query("SELECT 1"));
  },
  async listKeys({ credential, config, secretConfig }) {
    const role = mysqlRole(secretConfig.role);
    const t = await dbTarget(config, 3306);
    const prefix = rotatedName(role, 32).replace(/_r8_.*$/, "");
    const rows = await withSql(wave3Deps.mysql, { ...t, ...admin(credential) }, "MySQL", (c) =>
      c.query("SELECT User AS u, Host AS h FROM mysql.user WHERE User LIKE ?", [`${likeEscape(prefix)}\\_r8\\_%`]),
    );
    return rows.map((r): ProviderKey => ({ externalId: String(r.u), name: `'${r.u}'@'${r.h}'`, status: "active", scope: role, meta: { host: String(r.h) } }));
  },
};

// ── Microsoft SQL Server / Azure SQL ─────────────────────────────────────────
// Every name and password is passed as a typed parameter and quoted
// server-side with QUOTENAME before it reaches dynamic DDL.

const MSSQL_ROLE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const MSSQL_R8 = /^[a-z_][a-z0-9_]*_r8_[a-z0-9]+$/;
const mssqlRole = (v: string | undefined) => strictName(v, MSSQL_ROLE, "Database role", "must start with a letter or _ and contain only letters, digits and _.");

/** Wrap a DDL template in a parameterised dynamic-SQL batch; throws if any QUOTENAME came back NULL. */
const mssqlDyn = (expr: string) => `DECLARE @s nvarchar(max) = ${expr}; IF @s IS NULL THROW 50000, 'invalid input', 1; EXEC (@s);`;

export const MSSQL = {
  createLogin: mssqlDyn("N'CREATE LOGIN ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''') + N', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = ' + QUOTENAME(DB_NAME())"),
  createUserForLogin: mssqlDyn("N'CREATE USER ' + QUOTENAME(@login) + N' FOR LOGIN ' + QUOTENAME(@login)"),
  createContainedUser: mssqlDyn("N'CREATE USER ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''')"),
  addRoleMember: mssqlDyn("N'ALTER ROLE ' + QUOTENAME(@role) + N' ADD MEMBER ' + QUOTENAME(@login)"),
  sessions: "SELECT session_id AS id FROM sys.dm_exec_sessions WHERE login_name = @login",
  kill: mssqlDyn("N'KILL ' + CAST(CAST(@id AS int) AS nvarchar(12))"),
  dropUser: mssqlDyn("N'DROP USER IF EXISTS ' + QUOTENAME(@login)"),
  dropLogin: `IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = @login) BEGIN ${mssqlDyn("N'DROP LOGIN ' + QUOTENAME(@login)")} END`,
};

export const mssqlCredentials: ProviderDefinition = {
  id: "mssql-credentials",
  name: "Microsoft SQL Server",
  category: "database",
  color: "#CC2927",
  description: "Logins for SQL Server or Azure SQL — rotated by swapping logins that share a database role.",
  docsUrl: "https://learn.microsoft.com/en-us/sql/t-sql/statements/create-login-transact-sql",
  mode: "automatic",
  beta: true,
  connectFields: [
    ...adminFields("1433"),
    { key: "database", label: "Database", required: true, placeholder: "app", help: "Keysquid creates the app's database user here." },
    {
      key: "userMode",
      label: "User type",
      type: "select",
      default: "login",
      options: [
        { value: "login", label: "Server login + database user (SQL Server)" },
        { value: "contained", label: "Contained database user (Azure SQL Database)" },
      ],
    },
  ],
  secretFields: [{ key: "role", label: "Database role your app's permissions are granted to", required: true, placeholder: "app_role" }],
  outputs: [
    { key: "connectionString", label: "Connection string", defaultEnv: "MSSQL_CONNECTION_STRING" },
    { key: "username", label: "Username", defaultEnv: "MSSQL_USER" },
    { key: "password", label: "Password", defaultEnv: "MSSQL_PASSWORD" },
  ],
  setup: [
    "In your database: CREATE ROLE app_role; GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo TO app_role;",
    "Server logins: CREATE LOGIN keysquid WITH PASSWORD = '…'; GRANT ALTER ANY LOGIN TO keysquid; then in the database: CREATE USER keysquid FOR LOGIN keysquid; GRANT ALTER ANY USER TO keysquid; GRANT ALTER ON ROLE::app_role TO keysquid;",
    "Azure SQL Database (contained users): CREATE USER keysquid WITH PASSWORD = '…'; GRANT ALTER ANY USER TO keysquid; GRANT ALTER ON ROLE::app_role TO keysquid;",
    "Optional, so revoke can disconnect old sessions: GRANT ALTER ANY CONNECTION TO keysquid; (server) — otherwise old sessions end on their own.",
  ],
  async validate({ credential, config }) {
    const t = await dbTarget(config, 1433);
    const rows = await withSql(wave3Deps.mssql, { ...t, ...admin(credential), database: requireField(config, "database", "Database") }, "SQL Server", (c) =>
      c.query("SELECT SUSER_SNAME() AS u, DB_NAME() AS db"),
    );
    return { account: rows[0]?.u ? `${rows[0].u} @ ${rows[0].db}` : undefined };
  },
  async create({ credential, config, secretConfig }) {
    const t = await dbTarget(config, 1433);
    const database = requireField(config, "database", "Database");
    const role = mssqlRole(secretConfig.role);
    const login = rotatedName(role, 128);
    const password = assertSafePassword(generatePassword(40));
    const contained = config.userMode === "contained";
    await withSql(wave3Deps.mssql, { ...t, ...admin(credential), database }, "SQL Server", async (c) => {
      if (contained) {
        await c.query(MSSQL.createContainedUser, { login, password });
      } else {
        await c.query(MSSQL.createLogin, { login, password });
      }
      try {
        if (!contained) await c.query(MSSQL.createUserForLogin, { login });
        await c.query(MSSQL.addRoleMember, { role, login });
      } catch (e) {
        await c.query(MSSQL.dropUser, { login }).catch(() => {});
        if (!contained) await c.query(MSSQL.dropLogin, { login }).catch(() => {});
        throw e;
      }
    }, [password]);
    const server = `${t.host.includes(":") ? `[${t.host}]` : t.host},${t.port}`;
    const connectionString = `Server=${server};Database=${database};User Id=${login};Password=${password};Encrypt=${t.tls ? "True" : "False"};TrustServerCertificate=False;`;
    return { values: { connectionString, username: login, password }, externalId: login, meta: { mode: contained ? "contained" : "login" } };
  },
  async revoke({ credential, config, log }, { externalId, meta }) {
    if (!MSSQL_R8.test(externalId)) throw new IntegrationError("Refusing to drop a login Keysquid didn't create.");
    const t = await dbTarget(config, 1433);
    const contained = (meta.mode || config.userMode) === "contained";
    await withSql(wave3Deps.mssql, { ...t, ...admin(credential), database: requireField(config, "database", "Database") }, "SQL Server", async (c) => {
      try {
        for (const s of await c.query(MSSQL.sessions, { login: externalId })) {
          const id = Number(s.id);
          if (Number.isSafeInteger(id) && id > 0) await c.query(MSSQL.kill, { id }).catch(() => {});
        }
      } catch {
        log("revoke", "Couldn't list sessions to disconnect; dropping the login anyway.");
      }
      await c.query(MSSQL.dropUser, { login: externalId });
      if (!contained) await c.query(MSSQL.dropLogin, { login: externalId });
    });
  },
  adoptMeta: (m) => ({ mode: m.mode ?? "login" }),
  async verify({ config }, values) {
    const t = await dbTarget(config, 1433);
    await withSql(wave3Deps.mssql, { ...t, user: values.username!, password: values.password!, database: requireField(config, "database", "Database") }, "SQL Server", (c) => c.query("SELECT 1 AS ok"));
  },
  async listKeys({ credential, config, secretConfig }) {
    const role = mssqlRole(secretConfig.role);
    const t = await dbTarget(config, 1433);
    const prefix = rotatedName(role, 128).replace(/_r8_.*$/, "");
    const rows = await withSql(wave3Deps.mssql, { ...t, ...admin(credential), database: requireField(config, "database", "Database") }, "SQL Server", (c) =>
      c.query("SELECT name, create_date FROM sys.database_principals WHERE name LIKE @pattern ESCAPE '\\'", { pattern: `${likeEscape(prefix)}\\_r8\\_%` }),
    );
    return rows.map((r): ProviderKey => ({
      externalId: String(r.name),
      name: String(r.name),
      createdAt: r.create_date instanceof Date ? r.create_date.toISOString() : undefined,
      status: "active",
      scope: role,
      meta: { mode: config.userMode === "contained" ? "contained" : "login" },
    }));
  },
};

// ── Oracle Database 12.2+ ────────────────────────────────────────────────────
// Names go through DBMS_ASSERT.ENQUOTE_NAME server-side; the password is a
// bind value placed in a quoted literal, safe because its alphabet never
// contains a double quote (asserted before every use).

const ORACLE_ROLE = /^[A-Za-z][A-Za-z0-9_$#]{0,127}$/;
const ORACLE_R8 = /^[A-Z][A-Z0-9_$#]*_R8_[A-Z0-9]+$/;
const ORACLE_SERVICE = /^[A-Za-z0-9_.$#-]{1,128}$/;
const oracleRole = (v: string | undefined) => strictName(v, ORACLE_ROLE, "Role", "must start with a letter and contain only letters, digits and _ $ #.").toUpperCase();
const enq = (bind: string) => `DBMS_ASSERT.ENQUOTE_NAME(${bind}, FALSE)`;

export const ORACLE = {
  createUser: `BEGIN EXECUTE IMMEDIATE 'CREATE USER ' || ${enq(":u")} || ' IDENTIFIED BY "' || :p || '"'; END;`,
  grantSession: `BEGIN EXECUTE IMMEDIATE 'GRANT CREATE SESSION TO ' || ${enq(":u")}; END;`,
  grantRole: `BEGIN EXECUTE IMMEDIATE 'GRANT ' || ${enq(":r")} || ' TO ' || ${enq(":u")}; END;`,
  sessions: "SELECT SID AS SID, SERIAL# AS SERIAL FROM V$SESSION WHERE USERNAME = :u",
  kill: "BEGIN EXECUTE IMMEDIATE 'ALTER SYSTEM KILL SESSION ''' || TO_CHAR(TRUNC(:sid)) || ',' || TO_CHAR(TRUNC(:serial)) || ''' IMMEDIATE'; END;",
  // No CASCADE: refuses to drop a user that owns objects. ORA-01918 (no such user) means it's already gone.
  dropUser: `BEGIN EXECUTE IMMEDIATE 'DROP USER ' || ${enq(":u")}; EXCEPTION WHEN OTHERS THEN IF SQLCODE != -1918 THEN RAISE; END IF; END;`,
};

const oracleService = (config: Record<string, string>) => strictName(config.serviceName, ORACLE_SERVICE, "Service name", "may only contain letters, digits and _ . $ # -");

export const oracleCredentials: ProviderDefinition = {
  id: "oracledb-credentials",
  name: "Oracle Database",
  category: "database",
  color: "#C74634",
  description: "Database passwords for Oracle Database 12.2+ (Autonomous, RDS, on-prem) — rotated by swapping login users that share a role.",
  docsUrl: "https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/CREATE-USER.html",
  mode: "automatic",
  beta: true,
  connectFields: [...adminFields("2484"), { key: "serviceName", label: "Service name", required: true, placeholder: "ORCLPDB1" }],
  secretFields: [{ key: "role", label: "Role your app's privileges are granted to", required: true, placeholder: "APP_ROLE" }],
  outputs: [
    { key: "connectString", label: "Connect string", defaultEnv: "ORACLE_CONNECT_STRING" },
    { key: "username", label: "Username", defaultEnv: "ORACLE_USER" },
    { key: "password", label: "Password", defaultEnv: "ORACLE_PASSWORD" },
  ],
  setup: [
    "Create a role with your app's privileges: CREATE ROLE app_role; GRANT SELECT, INSERT, UPDATE, DELETE ON app_owner.orders TO app_role; …",
    "Create an admin user for Keysquid: CREATE USER keysquid IDENTIFIED BY \"…\"; GRANT CREATE SESSION, CREATE USER, DROP USER TO keysquid; GRANT CREATE SESSION TO keysquid WITH ADMIN OPTION; GRANT app_role TO keysquid WITH ADMIN OPTION;",
    "Optional, so revoke can disconnect old sessions: GRANT ALTER SYSTEM TO keysquid; GRANT SELECT ON V_$SESSION TO keysquid;",
    "Users Keysquid creates own no objects, so your app must qualify table names (app_owner.orders) or set CURRENT_SCHEMA, e.g. with a logon trigger or synonyms.",
    "Use TCPS (default port 2484). Passwords are 32 characters, which needs Oracle 12.2 or newer.",
  ],
  async validate({ credential, config }) {
    const t = await dbTarget(config, 2484);
    const rows = await withSql(wave3Deps.oracle, { ...t, ...admin(credential), database: oracleService(config) }, "Oracle", (c) => c.query("SELECT USER AS U FROM DUAL"));
    return { account: rows[0]?.U ? String(rows[0].U) : undefined };
  },
  async create({ credential, config, secretConfig }) {
    const t = await dbTarget(config, 2484);
    const service = oracleService(config);
    const role = oracleRole(secretConfig.role);
    const username = rotatedName(role, 128, true);
    const password = assertSafePassword(generatePassword(32));
    if (password.includes('"')) throw new IntegrationError("Internal error: unsafe password.");
    await withSql(wave3Deps.oracle, { ...t, ...admin(credential), database: service }, "Oracle", async (c) => {
      await c.query(ORACLE.createUser, { u: username, p: password });
      try {
        await c.query(ORACLE.grantSession, { u: username });
        await c.query(ORACLE.grantRole, { r: role, u: username });
      } catch (e) {
        await c.query(ORACLE.dropUser, { u: username }).catch(() => {});
        throw e;
      }
    }, [password]);
    const host = t.host.includes(":") ? `[${t.host}]` : t.host;
    return { values: { connectString: `${t.tls ? "tcps" : "tcp"}://${host}:${t.port}/${service}`, username, password }, externalId: username };
  },
  async revoke({ credential, config, log }, { externalId }) {
    if (!ORACLE_R8.test(externalId)) throw new IntegrationError("Refusing to drop a user Keysquid didn't create.");
    const t = await dbTarget(config, 2484);
    await withSql(wave3Deps.oracle, { ...t, ...admin(credential), database: oracleService(config) }, "Oracle", async (c) => {
      try {
        for (const s of await c.query(ORACLE.sessions, { u: externalId })) {
          const sid = Number(s.SID);
          const serial = Number(s.SERIAL);
          if (Number.isSafeInteger(sid) && Number.isSafeInteger(serial)) await c.query(ORACLE.kill, { sid, serial }).catch(() => {});
        }
      } catch {
        log("revoke", "Couldn't list sessions to disconnect (needs SELECT on V$SESSION); dropping the user anyway.");
      }
      await c.query(ORACLE.dropUser, { u: externalId });
    });
  },
  adoptMeta: () => ({}),
  async verify({ config }, values) {
    const t = await dbTarget(config, 2484);
    await withSql(wave3Deps.oracle, { ...t, user: values.username!, password: values.password!, database: oracleService(config) }, "Oracle", (c) => c.query("SELECT 1 AS OK FROM DUAL"));
  },
  async listKeys({ credential, config, secretConfig }) {
    const role = oracleRole(secretConfig.role);
    const t = await dbTarget(config, 2484);
    const prefix = rotatedName(role, 128, true).replace(/_R8_.*$/, "");
    const rows = await withSql(wave3Deps.oracle, { ...t, ...admin(credential), database: oracleService(config) }, "Oracle", (c) =>
      c.query("SELECT USERNAME, CREATED FROM ALL_USERS WHERE USERNAME LIKE :p ESCAPE '\\'", { p: `${likeEscape(prefix)}\\_R8\\_%` }),
    );
    return rows.map((r): ProviderKey => ({
      externalId: String(r.USERNAME),
      name: String(r.USERNAME),
      createdAt: r.CREATED instanceof Date ? r.CREATED.toISOString() : undefined,
      status: "active",
      scope: role,
      meta: {},
    }));
  },
};
