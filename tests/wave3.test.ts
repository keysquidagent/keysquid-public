/**
 * Wave 3 providers (MySQL, SQL Server, MongoDB, LDAP, Oracle) and LDAP
 * identity auth, against injected fake clients: exact statements and
 * parameters, escaping, and that revoke only touches what create made.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { format as mysqlFormat } from "mysql2";
import type { ProviderContext, ProviderDefinition } from "@/integrations/types";
import { wave3Providers, wave3Deps } from "@/integrations/providers/wave3";
import type { LdapChange, LdapClientLike, MongoConnectOpts, SqlClient, SqlConnectOpts, SqlParams } from "@/integrations/providers/wave3/drivers";
import { MSSQL, ORACLE } from "@/integrations/providers/wave3/sql";
import { parseMongoUri } from "@/integrations/providers/wave3/mongodb";
import { adUnicodePwd, nextAccount, passwdModifyValue, PASSWD_MODIFY_OID } from "@/integrations/providers/wave3/ldap";
import { generatePassword, PASSWORD_RE } from "@/integrations/providers/wave3/util";
import { verifyLogin } from "@/lib/identity-auth";
import { buildLdapFilter, escapeLdapFilter, LDAP_AVAILABLE, verifyLdap, type LdapAuthClient, type LdapAuthClientFactory } from "@/lib/identity-auth/ldap";

const P = (id: string): ProviderDefinition => {
  const p = wave3Providers.find((x) => x.id === id);
  if (!p) throw new Error(`no provider ${id}`);
  return p;
};
const ctx = (credential: Record<string, string>, config: Record<string, string>, secretConfig: Record<string, string> = {}, extra: Partial<ProviderContext> = {}): ProviderContext => ({
  credential,
  config,
  secretConfig,
  log: () => {},
  newKeyName: "keysquid-test",
  ...extra,
});

const orig = { ...wave3Deps };
beforeEach(() => {
  wave3Deps.resolve = async (h) => {
    if (h.endsWith(".test")) return "203.0.113.5";
    throw new Error(`unexpected host ${h}`);
  };
  wave3Deps.resolveSrv = async () => ["shard-00.mongo.test", "shard-01.mongo.test"];
});
afterEach(() => Object.assign(wave3Deps, orig));

type SqlCall = { sql: string; params?: SqlParams };
function fakeSql(reply: (c: SqlCall) => Record<string, unknown>[] | Error = () => []) {
  const calls: SqlCall[] = [];
  const conns: SqlConnectOpts[] = [];
  let closed = 0;
  const connect = async (o: SqlConnectOpts): Promise<SqlClient> => {
    conns.push(o);
    return {
      async query(sql, params) {
        const c = { sql, params };
        calls.push(c);
        const r = reply(c);
        if (r instanceof Error) throw r;
        return r;
      },
      async close() {
        closed++;
      },
    };
  };
  return { calls, conns, connect, closed: () => closed };
}

describe("wave 3 registry", () => {
  it("exports five database providers with unique ids", () => {
    expect(wave3Providers.map((p) => p.id)).toEqual(["mysql-credentials", "mssql-credentials", "mongodb-credentials", "ldap-password", "oracledb-credentials"]);
    for (const p of wave3Providers) {
      expect(p.mode).toBe("automatic");
      expect(p.outputs.length).toBeGreaterThan(0);
      for (const f of p.connectFields) if (/password/i.test(f.key)) expect(f.secret).toBe(true);
    }
  });
  it("never imports a driver statically", () => {
    const dir = path.resolve(import.meta.dirname, "../src/integrations/providers/wave3");
    for (const f of readdirSync(dir)) {
      const src = readFileSync(path.join(dir, f), "utf8");
      expect(src).not.toMatch(/^import [^;]*from "(mysql2|mssql|mongodb|oracledb|ldapts)/m);
    }
  });
});

describe("generatePassword", () => {
  it("is ≥32 chars, safe alphabet, all classes, unique", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const pw = generatePassword(40);
      expect(pw).toHaveLength(40);
      expect(pw).toMatch(PASSWORD_RE);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[0-9]/);
      expect(pw).toMatch(/[-_.~+=^]/);
      expect(pw).not.toMatch(/['"\\;`$ ]/);
      seen.add(pw);
    }
    expect(seen.size).toBe(200);
    expect(generatePassword(8)).toHaveLength(32);
  });
});

// ── MySQL ────────────────────────────────────────────────────────────────────
describe("mysql-credentials", () => {
  const p = P("mysql-credentials");
  const cred = { adminUser: "keysquid", adminPassword: "admin-pw" };
  const cfg = { host: "mysql.test", port: "3306", database: "app" };

  it("creates a user with the role via escaped placeholders, over pinned TLS", async () => {
    const f = fakeSql();
    wave3Deps.mysql = f.connect;
    const c = await p.create(ctx(cred, cfg, { role: "app_role" }));
    const user = c.values.username!;
    const pw = c.values.password!;
    expect(user).toMatch(/^app_role_r8_[a-z0-9]+$/);
    expect(user.length).toBeLessThanOrEqual(32);
    expect(pw).toHaveLength(40);
    expect(f.conns[0]).toMatchObject({ host: "mysql.test", ip: "203.0.113.5", port: 3306, tls: true, user: "keysquid", password: "admin-pw" });
    expect(f.calls.map((c) => c.sql)).toEqual(["CREATE USER ?@? IDENTIFIED BY ? REQUIRE SSL", "GRANT ? TO ?@?", "SET DEFAULT ROLE ? TO ?@?"]);
    expect(f.calls[0]!.params).toEqual([user, "%", pw]);
    // The password never appears in the statement text, only as a value.
    for (const call of f.calls) expect(call.sql).not.toContain(pw);
    expect(mysqlFormat(f.calls[0]!.sql, f.calls[0]!.params as string[])).toBe(`CREATE USER '${user}'@'%' IDENTIFIED BY '${pw}' REQUIRE SSL`);
    expect(mysqlFormat(f.calls[1]!.sql, f.calls[1]!.params as string[])).toBe(`GRANT 'app_role' TO '${user}'@'%'`);
    expect(c.externalId).toBe(user);
    expect(c.meta).toEqual({ host: "%" });
    expect(c.values.url).toBe(`mysql://${user}:${encodeURIComponent(pw)}@mysql.test:3306/app`);
    expect(f.closed()).toBe(1);
  });

  it("shows how the driver escapes hostile values (belt and braces)", () => {
    expect(mysqlFormat("CREATE USER ?@? IDENTIFIED BY ?", ["a'b", "%", "x\\'; DROP USER root; --"])).toBe("CREATE USER 'a\\'b'@'%' IDENTIFIED BY 'x\\\\\\'; DROP USER root; --'");
  });

  it("rejects hostile role / account host before connecting", async () => {
    const f = fakeSql();
    wave3Deps.mysql = f.connect;
    await expect(p.create(ctx(cred, cfg, { role: "app'; DROP USER root; --" }))).rejects.toThrow(/Role may only contain/);
    await expect(p.create(ctx(cred, cfg, { role: "app", accountHost: "%' OR 1=1" }))).rejects.toThrow(/Account host/);
    expect(f.conns).toHaveLength(0);
  });

  it("drops the half-made user if the grant fails", async () => {
    const f = fakeSql((c) => (c.sql.startsWith("GRANT") ? new Error("no ADMIN OPTION") : []));
    wave3Deps.mysql = f.connect;
    await expect(p.create(ctx(cred, cfg, { role: "app_role", requireTls: "off" }))).rejects.toThrow(/no ADMIN OPTION/);
    expect(f.calls.map((c) => c.sql)).toEqual(["CREATE USER ?@? IDENTIFIED BY ?", "GRANT ? TO ?@?", "DROP USER IF EXISTS ?@?"]);
  });

  it("revoke kills sessions and drops only Keysquid users", async () => {
    const f = fakeSql((c) => (c.sql.includes("PROCESSLIST") ? [{ id: 41 }, { id: "42; KILL 1" }] : []));
    wave3Deps.mysql = f.connect;
    await p.revoke(ctx(cred, cfg, { role: "app_role" }), { externalId: "app_role_r8_abc123", meta: { host: "10.0.%" } });
    expect(f.calls).toEqual([
      { sql: "SELECT ID AS id FROM information_schema.PROCESSLIST WHERE USER = ?", params: ["app_role_r8_abc123"] },
      { sql: "KILL ?", params: [41] },
      { sql: "DROP USER IF EXISTS ?@?", params: ["app_role_r8_abc123", "10.0.%"] },
    ]);
    await expect(p.revoke(ctx(cred, cfg, {}), { externalId: "root", meta: {} })).rejects.toThrow(/didn't create/);
  });

  it("redacts the admin password from driver errors", async () => {
    wave3Deps.mysql = async () => {
      throw new Error("Access denied for user 'keysquid' using password admin-pw");
    };
    await expect(p.validate({ credential: cred, config: cfg, log: () => {} })).rejects.toThrow(/\[redacted\]/);
  });

  it("refuses private hosts via the resolver", async () => {
    wave3Deps.resolve = orig.resolve;
    await expect(p.validate({ credential: cred, config: { host: "127.0.0.1" }, log: () => {} })).rejects.toThrow(/non-public/);
  });
});

// ── SQL Server ───────────────────────────────────────────────────────────────
describe("mssql-credentials", () => {
  const p = P("mssql-credentials");
  const cred = { adminUser: "keysquid", adminPassword: "admin-pw" };
  const cfg = { host: "sql.test", database: "app" };

  it("creates login + user + role membership with QUOTENAME'd parameters", async () => {
    const f = fakeSql();
    wave3Deps.mssql = f.connect;
    const c = await p.create(ctx(cred, cfg, { role: "app_role" }));
    const login = c.values.username!;
    const pw = c.values.password!;
    expect(f.conns[0]).toMatchObject({ host: "sql.test", ip: "203.0.113.5", port: 1433, database: "app", tls: true });
    expect(f.calls).toEqual([
      { sql: MSSQL.createLogin, params: { login, password: pw } },
      { sql: MSSQL.createUserForLogin, params: { login } },
      { sql: MSSQL.addRoleMember, params: { role: "app_role", login } },
    ]);
    expect(MSSQL.createLogin).toBe(
      "DECLARE @s nvarchar(max) = N'CREATE LOGIN ' + QUOTENAME(@login) + N' WITH PASSWORD = ' + QUOTENAME(@password, '''') + N', CHECK_POLICY = ON, CHECK_EXPIRATION = OFF, DEFAULT_DATABASE = ' + QUOTENAME(DB_NAME()); IF @s IS NULL THROW 50000, 'invalid input', 1; EXEC (@s);",
    );
    for (const call of f.calls) expect(call.sql).not.toContain(pw);
    expect(c.values.connectionString).toBe(`Server=sql.test,1433;Database=app;User Id=${login};Password=${pw};Encrypt=True;TrustServerCertificate=False;`);
    expect(c.meta).toEqual({ mode: "login" });
  });

  it("contained mode creates a database user with a password", async () => {
    const f = fakeSql();
    wave3Deps.mssql = f.connect;
    const c = await p.create(ctx(cred, { ...cfg, userMode: "contained" }, { role: "db_datareader" }));
    expect(f.calls.map((x) => x.sql)).toEqual([MSSQL.createContainedUser, MSSQL.addRoleMember]);
    expect(c.meta).toEqual({ mode: "contained" });
  });

  it("revoke kills sessions with an int-cast id, drops user and login", async () => {
    const f = fakeSql((c) => (c.sql === MSSQL.sessions ? [{ id: 77 }] : []));
    wave3Deps.mssql = f.connect;
    await p.revoke(ctx(cred, cfg, { role: "app_role" }), { externalId: "app_role_r8_xyz", meta: { mode: "login" } });
    expect(f.calls).toEqual([
      { sql: MSSQL.sessions, params: { login: "app_role_r8_xyz" } },
      { sql: MSSQL.kill, params: { id: 77 } },
      { sql: MSSQL.dropUser, params: { login: "app_role_r8_xyz" } },
      { sql: MSSQL.dropLogin, params: { login: "app_role_r8_xyz" } },
    ]);
    await expect(p.revoke(ctx(cred, cfg, {}), { externalId: "sa", meta: {} })).rejects.toThrow(/didn't create/);
    await expect(p.create(ctx(cred, cfg, { role: "x]; DROP LOGIN sa; --" }))).rejects.toThrow(/Database role/);
  });
});

// ── Oracle ───────────────────────────────────────────────────────────────────
describe("oracledb-credentials", () => {
  const p = P("oracledb-credentials");
  const cred = { adminUser: "keysquid", adminPassword: "admin-pw" };
  const cfg = { host: "ora.test", serviceName: "ORCLPDB1" };

  it("creates an upper-case user via ENQUOTE_NAME + binds", async () => {
    const f = fakeSql();
    wave3Deps.oracle = f.connect;
    const c = await p.create(ctx(cred, cfg, { role: "app_role" }));
    const u = c.values.username!;
    const pw = c.values.password!;
    expect(u).toMatch(/^APP_ROLE_R8_[A-Z0-9]+$/);
    expect(pw).toHaveLength(32);
    expect(pw).not.toContain('"');
    expect(f.conns[0]).toMatchObject({ host: "ora.test", port: 2484, database: "ORCLPDB1", tls: true });
    expect(f.calls).toEqual([
      { sql: ORACLE.createUser, params: { u, p: pw } },
      { sql: ORACLE.grantSession, params: { u } },
      { sql: ORACLE.grantRole, params: { r: "APP_ROLE", u } },
    ]);
    expect(ORACLE.createUser).toBe(`BEGIN EXECUTE IMMEDIATE 'CREATE USER ' || DBMS_ASSERT.ENQUOTE_NAME(:u, FALSE) || ' IDENTIFIED BY "' || :p || '"'; END;`);
    for (const call of f.calls) expect(call.sql).not.toContain(pw);
    expect(c.values.connectString).toBe("tcps://ora.test:2484/ORCLPDB1");
  });

  it("revoke kills sessions and drops without CASCADE", async () => {
    const f = fakeSql((c) => (c.sql === ORACLE.sessions ? [{ SID: 12, SERIAL: 345 }] : []));
    wave3Deps.oracle = f.connect;
    await p.revoke(ctx(cred, cfg, {}), { externalId: "APP_ROLE_R8_ABC", meta: {} });
    expect(f.calls).toEqual([
      { sql: ORACLE.sessions, params: { u: "APP_ROLE_R8_ABC" } },
      { sql: ORACLE.kill, params: { sid: 12, serial: 345 } },
      { sql: ORACLE.dropUser, params: { u: "APP_ROLE_R8_ABC" } },
    ]);
    expect(ORACLE.dropUser).not.toMatch(/CASCADE/);
    await expect(p.revoke(ctx(cred, cfg, {}), { externalId: "SYSTEM", meta: {} })).rejects.toThrow(/didn't create/);
    await expect(p.create(ctx(cred, { ...cfg, serviceName: "x/../y" }, { role: "APP" }))).rejects.toThrow(/Service name/);
  });
});

// ── MongoDB ──────────────────────────────────────────────────────────────────
describe("mongodb-credentials", () => {
  const p = P("mongodb-credentials");
  const cred = { adminUser: "keysquid", adminPassword: "admin-pw" };
  const cfg = { uri: "mongodb://db1.test:27017,db2.test:27017/?replicaSet=rs0" };

  function fakeMongo(reply: (db: string, cmd: Record<string, unknown>) => Record<string, unknown> | Error = () => ({ ok: 1 })) {
    const calls: { db: string; cmd: Record<string, unknown> }[] = [];
    const conns: MongoConnectOpts[] = [];
    wave3Deps.mongo = async (o) => {
      conns.push(o);
      return {
        async command(db, cmd) {
          calls.push({ db, cmd });
          const r = reply(db, cmd);
          if (r instanceof Error) throw r;
          return r;
        },
        async close() {},
      };
    };
    return { calls, conns };
  }

  it("creates a SCRAM-SHA-256 user with only the app role", async () => {
    const f = fakeMongo();
    const c = await p.create(ctx(cred, cfg, { role: "readWrite", roleDb: "app", userDb: "app" }));
    const u = c.values.username!;
    const pw = c.values.password!;
    expect(f.conns[0]).toEqual({ uri: "mongodb://db1.test:27017,db2.test:27017/?replicaSet=rs0", username: "keysquid", password: "admin-pw", authSource: "admin", tls: true, ca: undefined });
    expect(f.calls).toEqual([{ db: "app", cmd: { createUser: u, pwd: pw, roles: [{ role: "readWrite", db: "app" }], mechanisms: ["SCRAM-SHA-256"], writeConcern: { w: "majority" } } }]);
    expect(c.values.url).toBe(`mongodb://${u}:${encodeURIComponent(pw)}@db1.test:27017,db2.test:27017/app?replicaSet=rs0&authSource=app&tls=true`);
    expect(c.meta).toEqual({ db: "app" });
  });

  it("revoke ends sessions and drops; UserNotFound is fine", async () => {
    const f = fakeMongo((_db, cmd) => (cmd.dropUser ? Object.assign(new Error("not found"), { code: 11 }) : { ok: 1 }));
    await p.revoke(ctx(cred, cfg, { role: "readWrite", roleDb: "app" }), { externalId: "readwrite_r8_abc", meta: { db: "app" } });
    expect(f.calls).toEqual([
      { db: "admin", cmd: { killAllSessions: [{ user: "readwrite_r8_abc", db: "app" }] } },
      { db: "app", cmd: { dropUser: "readwrite_r8_abc", writeConcern: { w: "majority" } } },
    ]);
    await expect(p.revoke(ctx(cred, cfg, {}), { externalId: "root", meta: {} })).rejects.toThrow(/didn't create/);
  });

  it("rejects credentials, TLS overrides and private SRV targets in the URI", async () => {
    expect(() => parseMongoUri("mongodb://u:p@db.test")).toThrow(/credentials/);
    expect(() => parseMongoUri("mongodb://db.test/?tls=false")).toThrow(/tls isn't allowed/);
    expect(() => parseMongoUri("mongodb://db.test/?tlsAllowInvalidCertificates=true")).toThrow(/isn't allowed/);
    expect(parseMongoUri("mongodb+srv://cluster.mongo.test").hosts).toEqual([{ host: "cluster.mongo.test", port: undefined }]);
    fakeMongo();
    wave3Deps.resolveSrv = async () => ["internal.corp"];
    await expect(p.validate({ credential: cred, config: { uri: "mongodb+srv://cluster.mongo.test" }, log: () => {} })).rejects.toThrow(/unexpected host internal.corp/);
  });
});

// ── LDAP provider ────────────────────────────────────────────────────────────
describe("ldap-password", () => {
  const p = P("ldap-password");
  const cred = { bindPassword: "bind-pw" };
  const cfg = { url: "ldaps://ldap.test:636", bindDn: "cn=keysquid,ou=svc,dc=ex,dc=com", directory: "exop" };
  const A = "cn=app-a,ou=svc,dc=ex,dc=com";
  const B = "cn=app-b,ou=svc,dc=ex,dc=com";

  type Op = { op: string; args: unknown[] };
  function fakeLdap(marker = "20261030120000Z") {
    const ops: Op[] = [];
    wave3Deps.ldap = async (o) => {
      ops.push({ op: "connect", args: [o.url.toString(), o.ip] });
      const c: LdapClientLike = {
        async bind(dn, pw) {
          ops.push({ op: "bind", args: [dn, pw] });
        },
        async search(base, opts) {
          ops.push({ op: "search", args: [base, opts.filter] });
          return [{ dn: base, pwdChangedTime: [marker] }];
        },
        async modify(dn, changes: LdapChange[]) {
          ops.push({ op: "modify", args: [dn, changes] });
        },
        async exop(oid, value) {
          ops.push({ op: "exop", args: [oid, value] });
        },
        async close() {
          ops.push({ op: "close", args: [] });
        },
      };
      return c;
    };
    return ops;
  }

  it("encodes the RFC 3062 request and AD unicodePwd correctly", () => {
    expect(passwdModifyValue("cn=a", "pw").toString("hex")).toBe("300a8004636e3d61820270" + "77");
    const long = passwdModifyValue("cn=" + "x".repeat(200), "p");
    expect(long[0]).toBe(0x30);
    expect(long[1]).toBe(0x81); // long-form length
    expect(adUnicodePwd("Ab1").toString("hex")).toBe("2200410062003100" + "2200");
  });

  it("single account: sets the password via exop on the account", async () => {
    const ops = fakeLdap();
    const c = await p.create(ctx(cred, cfg, { accountDn: A }));
    expect(ops[0]).toEqual({ op: "connect", args: ["ldaps://ldap.test:636", "203.0.113.5"] });
    expect(ops[1]).toEqual({ op: "bind", args: [cfg.bindDn, "bind-pw"] });
    expect(ops[2]!.op).toBe("exop");
    expect(ops[2]!.args[0]).toBe(PASSWD_MODIFY_OID);
    expect((ops[2]!.args[1] as Buffer).equals(passwdModifyValue(A, c.values.password!))).toBe(true);
    expect(c.values.bindDn).toBe(A);
    expect(c.meta).toMatchObject({ dn: A, alternate: "false" });
    // Revoke is a no-op: the old password was already replaced.
    const before = ops.length;
    await p.revoke(ctx(cred, cfg, { accountDn: A }), { externalId: c.externalId, meta: c.meta! });
    expect(ops.length).toBe(before);
  });

  it("two accounts: alternates, and revoke scrambles the old one", async () => {
    expect(nextAccount(A, B, undefined)).toBe(B);
    expect(nextAccount(A, B, { externalId: "x", meta: { dn: B } })).toBe(A);
    expect(nextAccount(A, B, { externalId: "x", meta: { dn: A } })).toBe(B);
    const ops = fakeLdap();
    const c = await p.create(ctx(cred, { ...cfg, directory: "ad" }, { accountDn: A, secondaryDn: B }, { previous: { externalId: "old", meta: { dn: B } } }));
    expect(c.values.bindDn).toBe(A);
    const mod = ops.find((o) => o.op === "modify")!;
    expect(mod.args[0]).toBe(A);
    const change = (mod.args[1] as LdapChange[])[0]!;
    expect(change.operation).toBe("replace");
    expect(change.type).toBe("unicodePwd");
    expect((change.values[0] as Buffer).equals(adUnicodePwd(c.values.password!))).toBe(true);
    expect(c.meta).toEqual({ dn: A, alternate: "true", changed: "20261030120000Z" });

    ops.length = 0;
    await p.revoke(ctx(cred, { ...cfg, directory: "ad" }, { accountDn: A, secondaryDn: B }), { externalId: "old", meta: { dn: B, alternate: "true", changed: "20261030120000Z" } });
    const scramble = ops.find((o) => o.op === "modify")!;
    expect(scramble.args[0]).toBe(B);
    expect((scramble.args[1] as LdapChange[])[0]!.values[0]).not.toEqual(adUnicodePwd(c.values.password!));
  });

  it("revoke leaves an account alone if it was re-rotated since, and refuses foreign DNs", async () => {
    const ops = fakeLdap("20261031000000Z");
    await p.revoke(ctx(cred, cfg, { accountDn: A, secondaryDn: B }), { externalId: "x", meta: { dn: B, alternate: "true", changed: "20261030120000Z" } });
    expect(ops.some((o) => o.op === "exop" || o.op === "modify")).toBe(false);
    await expect(p.revoke(ctx(cred, cfg, { accountDn: A, secondaryDn: B }), { externalId: "x", meta: { dn: "cn=admin,dc=ex,dc=com", alternate: "true" } })).rejects.toThrow(/isn't configured/);
  });

  it("refuses Keysquid's own account, empty bind password and non-LDAP URLs", async () => {
    fakeLdap();
    await expect(p.create(ctx(cred, cfg, { accountDn: cfg.bindDn }))).rejects.toThrow(/own bind account/);
    await expect(p.validate({ credential: { bindPassword: "" }, config: cfg, log: () => {} })).rejects.toThrow(/Bind password/);
    await expect(p.validate({ credential: cred, config: { ...cfg, url: "http://ldap.test" }, log: () => {} })).rejects.toThrow(/LDAP URL/);
    await expect(p.validate({ credential: cred, config: { ...cfg, url: "ldap://u:p@ldap.test" }, log: () => {} })).rejects.toThrow(/LDAP URL/);
  });
});

// ── LDAP identity auth ───────────────────────────────────────────────────────
describe("identity-auth ldap", () => {
  const base = {
    url: "ldaps://ldap.example.com",
    bindDN: "cn=svc,dc=ex,dc=com",
    bindPass: "svc-pw",
    searchBase: "ou=people,dc=ex,dc=com",
    searchFilter: "(&(objectClass=person)(uid={{username}}))",
  };
  const USER_DN = "uid=alice,ou=people,dc=ex,dc=com";
  type Ev = { op: string; args: unknown[] };

  function fake(opts: { entries?: { dn: string; [k: string]: unknown }[]; userPw?: string; group?: boolean } = {}) {
    const ev: Ev[] = [];
    const factory: LdapAuthClientFactory = ({ url, tlsOptions }) => {
      ev.push({ op: "connect", args: [url, tlsOptions] });
      let bound = "";
      const c: LdapAuthClient = {
        async startTLS(o) {
          ev.push({ op: "startTLS", args: [o] });
        },
        async bind(dn, pw) {
          ev.push({ op: "bind", args: [dn, pw] });
          if (dn === base.bindDN && pw === base.bindPass) return void (bound = dn);
          if (dn === USER_DN && pw === (opts.userPw ?? "alice-pw")) return void (bound = dn);
          throw new Error("InvalidCredentials");
        },
        async search(b, o) {
          ev.push({ op: "search", args: [b, o.filter, o.scope] });
          if (bound !== base.bindDN) throw new Error("not bound as service");
          if (o.scope === "base") return { searchEntries: opts.group ? [{ dn: b }] : [] };
          return { searchEntries: opts.entries ?? [{ dn: USER_DN, memberOf: ["cn=eng,dc=ex,dc=com"], department: "eng" }] };
        },
        async unbind() {
          ev.push({ op: "unbind", args: [] });
        },
      };
      return c;
    };
    return { ev, factory };
  }
  const rejects = async (p: Promise<unknown>, code: string) => {
    await expect(p).rejects.toMatchObject({ name: "IdentityAuthError", code });
  };

  it("is available", () => expect(LDAP_AVAILABLE).toBe(true));

  it("escapes filter input per RFC 4515", () => {
    expect(escapeLdapFilter("*)(uid=*")).toBe("\\2a\\29\\28uid=\\2a");
    expect(escapeLdapFilter("a\\b\0c")).toBe("a\\5cb\\00c");
    expect(escapeLdapFilter("é")).toBe("\\c3\\a9");
    expect(buildLdapFilter("(uid={{username}})", "admin)(|(uid=*")).toBe("(uid=admin\\29\\28|\\28uid=\\2a)");
    expect(() => buildLdapFilter("uid={{username}}", "a")).toThrow(/parentheses/);
    expect(() => buildLdapFilter("(uid=bob)", "a")).toThrow(/\{\{username\}\}/);
  });

  it("logs in: service bind, escaped search, user bind on a fresh connection", async () => {
    const f = fake();
    const v = await verifyLdap(base, { username: "alice*", password: "alice-pw" }, { ldapClient: f.factory });
    expect(v).toEqual({ method: "ldap", subject: USER_DN, claims: { dn: USER_DN, username: "alice*" } });
    const ops = f.ev.map((e) => e.op);
    expect(ops).toEqual(["connect", "bind", "search", "unbind", "connect", "bind", "unbind"]);
    expect(f.ev[2]!.args[1]).toBe("(&(objectClass=person)(uid=alice\\2a))");
    expect(f.ev[5]!.args).toEqual([USER_DN, "alice-pw"]);
    const tlsOpts = f.ev[0]!.args[1] as Record<string, unknown>;
    expect(tlsOpts).toMatchObject({ rejectUnauthorized: true, servername: "ldap.example.com" });
  });

  it("works through verifyLogin", async () => {
    const f = fake();
    const v = await verifyLogin("ldap", base, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory } as never);
    expect(v.subject).toBe(USER_DN);
  });

  it("refuses empty passwords before touching the network (no unauthenticated bind)", async () => {
    const f = fake();
    await rejects(verifyLdap(base, { username: "alice", password: "" }, { ldapClient: f.factory }), "bad_request");
    await rejects(verifyLdap(base, { username: "alice" } as never, { ldapClient: f.factory }), "bad_request");
    await rejects(verifyLdap(base, { username: "", password: "x" }, { ldapClient: f.factory }), "bad_request");
    await rejects(verifyLdap({ ...base, bindPass: "" }, { username: "alice", password: "x" }, { ldapClient: f.factory }), "bad_config");
    await rejects(verifyLdap({ ...base, bindDN: "" }, { username: "alice", password: "x" }, { ldapClient: f.factory }), "bad_config");
    expect(f.ev).toHaveLength(0);
  });

  it("rejects a wrong password, an unknown user and an ambiguous match the same way", async () => {
    await rejects(verifyLdap(base, { username: "alice", password: "nope" }, { ldapClient: fake().factory }), "invalid_credentials");
    await rejects(verifyLdap(base, { username: "ghost", password: "x" }, { ldapClient: fake({ entries: [] }).factory }), "invalid_credentials");
    await rejects(verifyLdap(base, { username: "a", password: "x" }, { ldapClient: fake({ entries: [{ dn: USER_DN }, { dn: "uid=b" }] }).factory }), "invalid_credentials");
  });

  it("requires TLS: StartTLS on ldap://, plaintext only for localhost when explicitly allowed", async () => {
    let f = fake();
    await verifyLdap({ ...base, url: "ldap://ldap.example.com:389" }, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory });
    expect(f.ev.filter((e) => e.op === "startTLS")).toHaveLength(2);
    expect(f.ev[1]!.op).toBe("startTLS"); // before any bind

    f = fake();
    await verifyLdap({ ...base, url: "ldap://ldap.example.com", allowInsecureLocalhost: true }, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory });
    expect(f.ev.filter((e) => e.op === "startTLS")).toHaveLength(2);

    f = fake();
    await verifyLdap({ ...base, url: "ldap://127.0.0.1:389", allowInsecureLocalhost: true }, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory });
    expect(f.ev.filter((e) => e.op === "startTLS")).toHaveLength(0);

    await rejects(verifyLdap({ ...base, url: "http://ldap.example.com" }, { username: "alice", password: "alice-pw" }, { ldapClient: fake().factory }), "bad_config");
  });

  it("checks group membership (after the password) and allowedFields", async () => {
    const group = "cn=deployers,ou=groups,dc=ex,dc=com";
    let f = fake({ group: true });
    const v = await verifyLdap({ ...base, groupDN: group, allowedFields: { department: "eng,ops" } }, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory });
    expect(v.claims.department).toBe("eng");
    const gs = f.ev.find((e) => e.op === "search" && e.args[2] === "base")!;
    expect(gs.args[0]).toBe(group);
    expect(gs.args[1]).toBe("(|(member=uid=alice,ou=people,dc=ex,dc=com)(uniqueMember=uid=alice,ou=people,dc=ex,dc=com)(memberUid=alice))");

    f = fake({ group: false });
    await rejects(verifyLdap({ ...base, groupDN: group }, { username: "alice", password: "alice-pw" }, { ldapClient: f.factory }), "principal_not_allowed");
    // A wrong password never reaches the group check.
    f = fake({ group: true });
    await rejects(verifyLdap({ ...base, groupDN: group }, { username: "alice", password: "bad" }, { ldapClient: f.factory }), "invalid_credentials");
    expect(f.ev.some((e) => e.op === "search" && e.args[2] === "base")).toBe(false);

    await rejects(verifyLdap({ ...base, allowedFields: { department: "finance" } }, { username: "alice", password: "alice-pw" }, { ldapClient: fake().factory }), "claim_mismatch");
  });
});
