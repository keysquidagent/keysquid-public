/**
 * Dynamic secrets: every engine runs against fakes injected through
 * `dynamicDeps` (fetch + DB drivers). We assert the exact SQL / API calls,
 * TTL handling, idempotent revocation, and that generated values can't
 * escape statement templates.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHash, createHmac, createPublicKey, generateKeyPairSync, pbkdf2Sync } from "node:crypto";
import { SignatureV4 } from "@smithy/signature-v4";
import { dynamicEngines, dynamicDeps, getDynamicEngine, resetDynamicDeps, skippedDynamicEngines } from "@/lib/dynamic";
import type { DynamicEngine, LeaseCtx } from "@/lib/dynamic";
import type { LdapAttrs, LdapChange, SqlConnectOpts } from "@/lib/dynamic/deps";
import { digestHeader, request, sigv4 } from "@/lib/dynamic/net";
import { parseLdif } from "@/lib/dynamic/engines/identity";
import { splitOracle } from "@/lib/dynamic/engines/sql";
import { GENERATED_USER, generatePassword, generateUsername, openForRevoke, renderTemplate, sealForRevoke, splitSql, VAR_RULES } from "@/lib/dynamic/util";

// ── Harness ─────────────────────────────────────────────────────────────────

const NOW = new Date("2026-10-30T12:00:00Z");
const LEASE = "lease-1234-abcd";

type Call = { method: string; url: URL; headers: Record<string, string>; body: string; dispatcher?: unknown };
type Reply = { status?: number; json?: unknown; text?: string; headers?: Record<string, string> };
let calls: Call[] = [];
let routes: ((c: Call) => Reply | undefined)[] = [];

const on = (method: string, match: string | RegExp, reply: (c: Call) => Reply) =>
  routes.push((c) => (c.method === method && (typeof match === "string" ? c.url.href.startsWith(match) : match.test(c.url.href)) ? reply(c) : undefined));
const body = (c: Call) => JSON.parse(c.body || "null");
const form = (c: Call) => Object.fromEntries(new URLSearchParams(c.body));

beforeEach(() => {
  calls = [];
  routes = [];
  dynamicDeps.fetch = async (input, init) => {
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries((init.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
    const call: Call = { method: init.method ?? "GET", url: new URL(input), headers, body: typeof init.body === "string" ? init.body : "", dispatcher: init.dispatcher };
    calls.push(call);
    for (const r of routes) {
      const out = r(call);
      if (out) {
        const text = out.text ?? (out.json === undefined ? "" : JSON.stringify(out.json));
        return new Response(out.status === 204 ? null : text, { status: out.status ?? 200, headers: { "content-type": out.text !== undefined ? "text/xml" : "application/json", ...out.headers } });
      }
    }
    return new Response(JSON.stringify({ error: "no fake route", path: call.url.pathname }), { status: 599 });
  };
  dynamicDeps.sleep = async () => {};
});
afterEach(() => {
  resetDynamicDeps();
  delete process.env.ALLOW_PRIVATE_DB_HOSTS;
});

const ctx = (config: Record<string, string>, credential: Record<string, string>, ttlSeconds = 3600): LeaseCtx => ({ config, credential, ttlSeconds, leaseId: LEASE, now: NOW, log: () => {} });
const plus = (s: number) => new Date(NOW.getTime() + s * 1000);

function fakeSql(opts: { exists?: boolean | Error; failOn?: RegExp; failErr?: unknown } = {}) {
  const rec = { execs: [] as string[], queries: [] as { sql: string; params: unknown[] }[], connects: [] as SqlConnectOpts[] };
  const connector = async (o: SqlConnectOpts) => {
    rec.connects.push(o);
    return {
      async exec(s: string) {
        rec.execs.push(s);
        if (opts.failOn?.test(s)) throw opts.failErr ?? new Error("boom");
      },
      async query(sql: string, params: unknown[]) {
        rec.queries.push({ sql, params });
        if (/pg_roles|mysql\.user|principals|all_users/.test(sql)) {
          if (opts.exists instanceof Error) throw opts.exists;
          return opts.exists === false ? [] : [{ x: 1 }];
        }
        return [];
      },
      async close() {},
    };
  };
  return { rec, connector };
}

// ── Building blocks ────────────────────────────────────────────────────────

describe("generated identities and templates", () => {
  it("generates traceable usernames and strong alphanumeric passwords", () => {
    const u = generateUsername(LEASE);
    expect(u).toMatch(/^kw_lease123_[a-z0-9]{8}$/);
    expect(u.length).toBeLessThanOrEqual(20);
    expect(GENERATED_USER.test(u)).toBe(true);
    expect(generateUsername(LEASE, { sep: "-", upper: true })).toMatch(/^KW-LEASE123-[A-Z0-9]{8}$/);
    // Users created before the prefix rename (r8_…) stay revocable; nothing else does.
    expect(GENERATED_USER.test("r8_lease123_abcdefgh")).toBe(true);
    expect(GENERATED_USER.test("R8-LEASE123-ABCDEFGH")).toBe(true);
    for (const other of ["ks_lease123_abcdefgh", "admin", "kw_lease123_abcdefg", "xkw_lease123_abcdefgh", "kw_lease123_abcdefgh\n"]) expect(GENERATED_USER.test(other)).toBe(false);
    for (let i = 0; i < 200; i++) {
      const p = generatePassword();
      expect(p).toMatch(/^[A-Za-z][A-Za-z0-9]{39}$/);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[0-9]/);
    }
    expect(() => generatePassword(8)).toThrow();
  });

  it("refuses values that could break out of a template", () => {
    const rules = { username: VAR_RULES.username, password: VAR_RULES.password };
    const tpl = `CREATE ROLE "{{username}}" PASSWORD '{{password}}'`;
    expect(renderTemplate(tpl, { username: "kw_ab_cd", password: "Abcdefgh12345678" }, rules)).toBe(`CREATE ROLE "kw_ab_cd" PASSWORD 'Abcdefgh12345678'`);
    for (const evil of [`x"; DROP TABLE users; --`, "a b", "x'y", "r8\n", "名前"]) {
      expect(() => renderTemplate(tpl, { username: evil, password: "Abcdefgh12345678" }, rules)).toThrow(/aren't allowed/);
    }
    expect(() => renderTemplate(tpl, { username: "kw_a", password: "Abcdefgh1234567'; DROP" }, rules)).toThrow(/aren't allowed/);
    expect(() => renderTemplate("{{nope}}", { username: "a" }, rules)).toThrow(/Unknown placeholder/);
    // Vault-style aliases work.
    expect(renderTemplate("{{name}} {{ .Password }}", { username: "u1", password: "Abcdefgh12345678" }, rules)).toBe("u1 Abcdefgh12345678");
  });

  it("splits SQL on top-level semicolons only", () => {
    expect(splitSql(`CREATE ROLE "a;b"; -- c;d\nSELECT 'x;y'; DO $$ BEGIN PERFORM 1; END $$; /* ; */ SELECT 1`)).toEqual([`CREATE ROLE "a;b"`, `-- c;d\nSELECT 'x;y'`, `DO $$ BEGIN PERFORM 1; END $$`, `/* ; */ SELECT 1`]);
    expect(splitOracle("CREATE USER A IDENTIFIED BY \"x\";\nGRANT CREATE SESSION TO A;")).toEqual(["CREATE USER A IDENTIFIED BY \"x\"", "GRANT CREATE SESSION TO A"]);
    expect(splitOracle("BEGIN\n  EXECUTE IMMEDIATE 'X';\nEND;\n/\nGRANT A TO B;\n/")).toEqual(["BEGIN\n  EXECUTE IMMEDIATE 'X';\nEND;", "GRANT A TO B"]);
  });

  it("seals revoke-only secrets so they open only with the same admin credential and lease", () => {
    const s = sealForRevoke("admin-key", LEASE, "ghs_token");
    expect(s).not.toContain("ghs_token");
    expect(openForRevoke("admin-key", LEASE, s)).toBe("ghs_token");
    expect(openForRevoke("other-key", LEASE, s)).toBeNull();
    expect(openForRevoke("admin-key", "other-lease", s)).toBeNull();
  });

  it("times out network calls", async () => {
    dynamicDeps.fetch = (_u, init) => new Promise((_r, rej) => init.signal!.addEventListener("abort", () => rej(new Error("aborted"))));
    await expect(request("https://api.example.com/x", { timeoutMs: 20 })).rejects.toMatchObject({ code: "TIMEOUT" });
  });
});

describe("registry", () => {
  it("exposes well-formed engines and skips with reasons", () => {
    expect(new Set(dynamicEngines.map((e) => e.id)).size).toBe(dynamicEngines.length);
    for (const e of dynamicEngines) {
      expect(e.outputs.length).toBeGreaterThan(0);
      expect(e.setup.length).toBeGreaterThan(0);
      expect(e.docsUrl).toMatch(/^https:\/\//);
      for (const f of e.configFields) if (f.secret) expect(["password", "textarea"]).toContain(f.type);
      expect(getDynamicEngine(e.id)).toBe(e);
    }
    expect(dynamicEngines.map((e) => e.id).sort()).toEqual(
      ["aws-elasticache", "aws-iam", "aws-memorydb", "azure-entra-id", "azure-sql-database", "clickhouse", "couchbase", "elasticsearch", "gcp-iam", "github", "kubernetes", "ldap", "mariadb", "milvus", "mongodb", "mongodb-atlas", "mssql", "mysql", "oauth2", "oracle", "postgres", "rabbitmq", "redis", "snowflake", "tailscale", "totp"].sort(),
    );
    for (const s of skippedDynamicEngines) expect(s.reason.length).toBeGreaterThan(10);
    expect(getDynamicEngine("nope")).toBeUndefined();
  });
});

// ── SQL engines ─────────────────────────────────────────────────────────────

const pgCfg = { host: "10.0.0.5", database: "app", username: "keysquid_admin" };
const pgCred = { password: "admin-pw-123" };

describe("PostgreSQL", () => {
  const e = getDynamicEngine("postgres")!;

  it("creates a role with VALID UNTIL in a transaction, sending only a SCRAM verifier", async () => {
    const { rec, connector } = fakeSql();
    dynamicDeps.sql.postgres = connector;
    const lease = await e.create(ctx(pgCfg, pgCred, 3600));
    const { username, password } = lease.values;
    expect(username).toMatch(/^kw_lease123_[a-z0-9]{8}$/);
    expect(lease.expiresAt).toEqual(plus(3600));
    expect(rec.connects[0]).toMatchObject({ host: "10.0.0.5", port: 5432, database: "app", username: "keysquid_admin", tls: "verify" }); // private host allowed
    expect(rec.execs[0]).toBe("BEGIN");
    expect(rec.execs[1]).toMatch(new RegExp(`^CREATE ROLE "${username}" WITH LOGIN PASSWORD 'SCRAM-SHA-256\\$4096:[^']+' VALID UNTIL '2026-10-30T13:00:00Z'$`));
    expect(rec.execs[2]).toBe(`GRANT SELECT ON ALL TABLES IN SCHEMA public TO "${username}"`);
    expect(rec.execs[3]).toBe("COMMIT");
    expect(rec.execs.join("\n")).not.toContain(password!);
    // The verifier really is for the returned password.
    const m = /SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):/.exec(rec.execs[1]!)!;
    const salted = pbkdf2Sync(password!, Buffer.from(m[2]!, "base64"), Number(m[1]), 32, "sha256");
    const stored = createHash("sha256").update(createHmac("sha256", salted).update("Client Key").digest()).digest("base64");
    expect(stored).toBe(m[3]);
    expect(lease.values.url).toBe(`postgres://${username}:${password}@10.0.0.5:5432/app?sslmode=verify-full`);
    expect(lease).toMatchObject({ externalId: username, meta: { username, database: "app" } });
  });

  it("can send the plaintext password when hashing is off, and rolls back on failure", async () => {
    const { rec, connector } = fakeSql({ failOn: /^GRANT/ });
    dynamicDeps.sql.postgres = connector;
    await expect(e.create(ctx({ ...pgCfg, hashPassword: "no" }, pgCred))).rejects.toThrow(/statement failed: boom/);
    expect(rec.execs[1]).toMatch(/PASSWORD '[A-Za-z0-9]{40}'/);
    expect(rec.execs.at(-1)).toBe("ROLLBACK");
  });

  it("revokes: ends sessions, runs revocation statements with parameterised lookups", async () => {
    const { rec, connector } = fakeSql({ exists: true });
    dynamicDeps.sql.postgres = connector;
    await e.revoke(ctx(pgCfg, pgCred), { externalId: "kw_lease123_abcdefgh", meta: {} });
    expect(rec.queries).toEqual([
      { sql: "SELECT 1 FROM pg_roles WHERE rolname = $1", params: ["kw_lease123_abcdefgh"] },
      { sql: "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1", params: ["kw_lease123_abcdefgh"] },
    ]);
    expect(rec.execs).toEqual([
      `REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM "kw_lease123_abcdefgh"`,
      `REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM "kw_lease123_abcdefgh"`,
      `REVOKE USAGE ON SCHEMA public FROM "kw_lease123_abcdefgh"`,
      `DROP ROLE IF EXISTS "kw_lease123_abcdefgh"`,
    ]);
  });

  it("revoke is idempotent and refuses roles Keysquid didn't create", async () => {
    const { rec, connector } = fakeSql({ exists: false });
    dynamicDeps.sql.postgres = connector;
    await e.revoke(ctx(pgCfg, pgCred), { externalId: "kw_lease123_abcdefgh", meta: {} });
    await e.revoke(ctx(pgCfg, pgCred), { externalId: "kw_lease123_abcdefgh", meta: {} });
    expect(rec.execs).toEqual([]);
    await expect(e.revoke(ctx(pgCfg, pgCred), { externalId: `postgres"; DROP DATABASE app; --`, meta: {} })).rejects.toThrow(/isn't a user Keysquid generated/);
    await expect(e.revoke(ctx(pgCfg, pgCred), { externalId: "postgres", meta: {} })).rejects.toThrow(/isn't a user Keysquid generated/);
  });

  it("renews with ALTER ROLE … VALID UNTIL and fails for a vanished role", async () => {
    const { rec, connector } = fakeSql({ exists: true });
    dynamicDeps.sql.postgres = connector;
    const r = await e.renew!(ctx(pgCfg, pgCred, 7200), { externalId: "kw_lease123_abcdefgh", meta: {} });
    expect(r.expiresAt).toEqual(plus(7200));
    expect(rec.execs).toEqual([`ALTER ROLE "kw_lease123_abcdefgh" VALID UNTIL '2026-10-30T14:00:00Z'`]);
    dynamicDeps.sql.postgres = fakeSql({ exists: false }).connector;
    await expect(e.renew!(ctx(pgCfg, pgCred), { externalId: "kw_lease123_abcdefgh", meta: {} })).rejects.toThrow(/no longer exists/);
  });

  it("validates templates (unknown placeholders) and rejects bad TTLs", async () => {
    dynamicDeps.sql.postgres = fakeSql().connector;
    await expect(e.validate({ config: { ...pgCfg, creationStatements: "CREATE ROLE {{user}}" }, credential: pgCred, now: NOW })).rejects.toThrow(/Unknown placeholder \{\{user\}\}/);
    await expect(e.validate({ config: pgCfg, credential: pgCred, now: NOW })).resolves.toBeUndefined();
    await expect(e.create(ctx(pgCfg, pgCred, 0))).rejects.toThrow(/TTL/);
    await expect(e.create(ctx(pgCfg, pgCred, 1.5))).rejects.toThrow(/TTL/);
  });
});

describe("MySQL / MariaDB", () => {
  it("creates users and cleans up a half-created user", async () => {
    const e = getDynamicEngine("mysql")!;
    const { rec, connector } = fakeSql({ failOn: /^GRANT/ });
    dynamicDeps.sql.mysql = connector;
    await expect(e.create(ctx({ host: "db", database: "shop", username: "root" }, pgCred))).rejects.toThrow(/boom/);
    const u = /'(kw_[a-z0-9_]+)'/.exec(rec.execs[0]!)![1]!;
    expect(rec.execs[0]).toMatch(new RegExp(`^CREATE USER '${u}'@'%' IDENTIFIED BY '[A-Za-z0-9]{40}'$`));
    expect(rec.execs[1]).toBe(`GRANT SELECT ON \`shop\`.* TO '${u}'@'%'`);
    expect(rec.execs[2]).toBe(`DROP USER IF EXISTS '${u}'@'%'`); // cleanup
    expect(rec.connects[0]!.port).toBe(3306);
  });

  it("revoke works without mysql.user access and treats ER_CANNOT_USER as success", async () => {
    const e = getDynamicEngine("mariadb")!;
    const err = Object.assign(new Error("Operation DROP USER failed for 'kw_x'@'%'"), { code: "ER_CANNOT_USER", errno: 1396 });
    const { rec, connector } = fakeSql({ exists: new Error("SELECT command denied"), failOn: /^DROP USER/, failErr: err });
    dynamicDeps.sql.mysql = connector;
    await expect(e.revoke(ctx({ host: "db", database: "shop", username: "root" }, pgCred), { externalId: "kw_lease123_abcdefgh", meta: {} })).resolves.toBeUndefined();
    expect(rec.queries[0]).toEqual({ sql: "SELECT 1 FROM mysql.user WHERE User = ?", params: ["kw_lease123_abcdefgh"] });
    expect(rec.queries[1]!.sql).toContain("information_schema.PROCESSLIST WHERE USER = ?");
    expect(rec.execs).toEqual(["DROP USER IF EXISTS 'kw_lease123_abcdefgh'@'%'"]);
  });
});

describe("SQL Server / Azure SQL / Oracle", () => {
  it("SQL Server runs T-SQL batches split on GO and looks users up with @p1", async () => {
    const e = getDynamicEngine("mssql")!;
    const { rec, connector } = fakeSql();
    dynamicDeps.sql.mssql = connector;
    const tpl = "CREATE LOGIN [{{username}}] WITH PASSWORD = '{{password}}';\nGO\nCREATE USER [{{username}}] FOR LOGIN [{{username}}];";
    const lease = await e.create(ctx({ host: "sql", database: "app", username: "sa", creationStatements: tpl }, pgCred));
    expect(rec.execs).toEqual([`CREATE LOGIN [${lease.values.username}] WITH PASSWORD = '${lease.values.password}';`, `CREATE USER [${lease.values.username}] FOR LOGIN [${lease.values.username}];`]);
    const r2 = fakeSql({ exists: true });
    dynamicDeps.sql.mssql = r2.connector;
    await e.revoke(ctx({ host: "sql", database: "app", username: "sa" }, pgCred), { externalId: lease.externalId, meta: {} });
    expect(r2.rec.queries.map((q) => q.sql)).toEqual(["SELECT 1 AS x FROM sys.server_principals WHERE name = @p1", "SELECT session_id FROM sys.dm_exec_sessions WHERE login_name = @p1"]);
    expect(r2.rec.execs[0]).toContain(`DROP LOGIN [${lease.externalId}]`);
  });

  it("Azure SQL creates contained users", async () => {
    const { rec, connector } = fakeSql();
    dynamicDeps.sql.mssql = connector;
    const lease = await getDynamicEngine("azure-sql-database")!.create(ctx({ host: "x.database.windows.net", database: "app", username: "admin" }, pgCred));
    expect(rec.execs[0]).toBe(`CREATE USER [${lease.values.username}] WITH PASSWORD = '${lease.values.password}';\nALTER ROLE db_datareader ADD MEMBER [${lease.values.username}];`);
  });

  it("Oracle uses upper-case users, 30-char passwords and statements without trailing semicolons", async () => {
    const { rec, connector } = fakeSql();
    dynamicDeps.sql.oracle = connector;
    const lease = await getDynamicEngine("oracle")!.create(ctx({ host: "ora", database: "ORCLPDB1", username: "Keysquid" }, pgCred));
    expect(lease.values.username).toMatch(/^KW_LEASE123_[A-Z0-9]{8}$/);
    expect(lease.values.password).toHaveLength(30);
    expect(rec.execs).toEqual([`CREATE USER ${lease.values.username} IDENTIFIED BY "${lease.values.password}"`, `GRANT CREATE SESSION TO ${lease.values.username}`]);
    expect(rec.connects[0]).toMatchObject({ port: 2484, database: "ORCLPDB1" });
  });
});

// ── MongoDB, Atlas, Redis ──────────────────────────────────────────────────

describe("MongoDB", () => {
  const e = getDynamicEngine("mongodb")!;
  const cfg = { host: "mongo-0:27017,mongo-1", username: "admin", database: "app" };

  it("creates users with rendered roles and drops them idempotently", async () => {
    const cmds: [string, Record<string, unknown>][] = [];
    let uri = "";
    dynamicDeps.mongo = async (u) => {
      uri = u;
      return {
        async command(db, cmd) {
          cmds.push([db, cmd]);
          if ("dropUser" in cmd) throw Object.assign(new Error("User not found"), { code: 11, codeName: "UserNotFound" });
          return { ok: 1 };
        },
        async close() {},
      };
    };
    const lease = await e.create(ctx(cfg, { password: "p@ss" }));
    expect(uri).toBe("mongodb://admin:p%40ss@mongo-0:27017,mongo-1:27017/?authSource=admin&tls=true");
    expect(cmds[0]).toEqual(["app", { createUser: lease.values.username, pwd: lease.values.password, roles: [{ role: "read", db: "app" }], customData: { createdBy: "keysquid", leaseId: LEASE, expiresAt: "2026-10-30T13:00:00Z" } }]);
    expect(lease.values.uri).toContain("/?authSource=app&tls=true");
    await expect(e.revoke(ctx(cfg, { password: "p@ss" }), { externalId: lease.externalId, meta: lease.meta })).resolves.toBeUndefined();
    expect(cmds[1]).toEqual(["app", { dropUser: lease.externalId }]);
  });
});

describe("MongoDB Atlas", () => {
  const e = getDynamicEngine("mongodb-atlas")!;
  const cfg = { groupId: "5f1a2b3c4d5e6f7a8b9c0d1e", publicKey: "pub" };
  const base = `https://cloud.mongodb.com/api/atlas/v2/groups/${cfg.groupId}`;
  const challenge = 'Digest realm="MMS Public API", domain="", nonce="abc123", algorithm=MD5, qop="auth", stale=false';

  it("creates a temporary user with deleteAfterDate using HTTP Digest", async () => {
    on("POST", `${base}/databaseUsers`, (c) => (c.headers.authorization ? { status: 201, json: { username: body(c).username } } : { status: 401, headers: { "www-authenticate": challenge } }));
    const lease = await e.create(ctx(cfg, { privateKey: "priv" }, 7200));
    expect(calls).toHaveLength(2);
    expect(calls[1]!.headers.authorization).toMatch(/^Digest username="pub", realm="MMS Public API", nonce="abc123", uri="\/api\/atlas\/v2\/groups\/[0-9a-f]+\/databaseUsers", algorithm=MD5, response="[0-9a-f]{32}", qop=auth, nc=00000001, cnonce="[0-9a-f]+"$/);
    expect(calls[1]!.headers.accept).toBe("application/vnd.atlas.2023-01-01+json");
    expect(body(calls[1]!)).toMatchObject({ databaseName: "admin", username: lease.values.username, password: lease.values.password, roles: [{ roleName: "read", databaseName: "app" }], deleteAfterDate: "2026-10-30T14:00:00Z" });
    expect(lease.expiresAt).toEqual(plus(7200));
    await expect(e.create(ctx(cfg, { privateKey: "priv" }, 8 * 86400))).rejects.toThrow(/7 days/);
  });

  it("computes RFC 2617 digest responses correctly", () => {
    // RFC 2617 §3.5 example.
    const h = digestHeader("GET", "https://www.nowhere.org/dir/index.html", 'Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"', "Mufasa", "Circle Of Life", "0a4f113b");
    expect(h).toContain('response="6629fae49393a05397450978507c4ef1"');
  });

  it("revoke tolerates an already-deleted user", async () => {
    on("DELETE", `${base}/databaseUsers/admin/kw_lease123_abcdefgh`, (c) => (c.headers.authorization ? { status: 404, json: { errorCode: "USERNAME_NOT_FOUND" } } : { status: 401, headers: { "www-authenticate": challenge } }));
    await expect(e.revoke(ctx(cfg, { privateKey: "priv" }), { externalId: "kw_lease123_abcdefgh", meta: {} })).resolves.toBeUndefined();
  });
});

describe("Redis", () => {
  const e = getDynamicEngine("redis")!;

  it("sets ACL users on every node with rules as separate arguments", async () => {
    const seen: { node: string; args: string[] }[] = [];
    dynamicDeps.redis = async (o) => ({
      async call(...args) {
        seen.push({ node: `${o.host}:${o.port}`, args });
        return args[1] === "DELUSER" ? 0 : "OK";
      },
      async close() {},
    });
    const lease = await e.create(ctx({ host: "r1,r2:7000", aclRules: "~app:* +get +set" }, { password: "x" }));
    expect(seen).toEqual([
      { node: "r1:6379", args: ["ACL", "SETUSER", lease.values.username!, "reset", "on", `>${lease.values.password}`, "~app:*", "+get", "+set"] },
      { node: "r2:7000", args: ["ACL", "SETUSER", lease.values.username!, "reset", "on", `>${lease.values.password}`, "~app:*", "+get", "+set"] },
    ]);
    seen.length = 0;
    await e.revoke(ctx({ host: "r1,r2:7000" }, { password: "x" }), { externalId: lease.externalId, meta: {} }); // DELUSER → 0 = already gone
    expect(seen.map((s) => s.args)).toEqual([["ACL", "DELUSER", lease.externalId], ["ACL", "DELUSER", lease.externalId]]);
  });

  it("rejects ACL rules that touch passwords or state", async () => {
    for (const bad of ["+@all nopass", ">mypassword", "#abc", "resetpass", "off"]) await expect(e.create(ctx({ host: "r1", aclRules: bad }, { password: "x" }))).rejects.toThrow(/isn't allowed/);
  });
});

// ── HTTP databases ──────────────────────────────────────────────────────────

describe("Elasticsearch (and the SSRF policy for self-hosted HTTP APIs)", () => {
  const e = getDynamicEngine("elasticsearch")!;

  it("creates native users through the public-only agent and deletes idempotently", async () => {
    on("PUT", "https://es.example.com:9200/_security/user/", () => ({ json: { created: true } }));
    on("DELETE", "https://es.example.com:9200/_security/user/", () => ({ status: 404, json: { found: false } }));
    const lease = await e.create(ctx({ url: "https://es.example.com:9200", username: "elastic", roles: "viewer, logs_reader" }, { password: "pw" }));
    expect(calls[0]!.url.pathname).toBe(`/_security/user/${lease.values.username}`);
    expect(calls[0]!.headers.authorization).toBe(`Basic ${Buffer.from("elastic:pw").toString("base64")}`);
    expect(body(calls[0]!)).toMatchObject({ password: lease.values.password, roles: ["viewer", "logs_reader"], metadata: { keysquid_lease_id: LEASE, keysquid_expires_at: "2026-10-30T13:00:00Z" } });
    expect(calls[0]!.dispatcher).toBeDefined(); // SSRF-guarded connection
    await expect(e.revoke(ctx({ url: "https://es.example.com:9200", username: "elastic" }, { password: "pw" }), { externalId: lease.externalId, meta: {} })).resolves.toBeUndefined();
  });

  it("blocks private / non-HTTPS URLs unless the agent allows private hosts", async () => {
    await expect(e.create(ctx({ url: "https://10.0.0.5:9200", username: "e" }, { password: "p" }))).rejects.toThrow(/non-public/);
    await expect(e.create(ctx({ url: "https://169.254.169.254", username: "e" }, { password: "p" }))).rejects.toThrow(/non-public/);
    await expect(e.create(ctx({ url: "http://es.example.com", username: "e" }, { password: "p" }))).rejects.toThrow(/https/);
    process.env.ALLOW_PRIVATE_DB_HOSTS = "true";
    on("PUT", "https://10.0.0.5:9200/", () => ({ json: { created: true } }));
    await expect(e.create(ctx({ url: "https://10.0.0.5:9200", apiKey: "k" }, { apiKey: "k" }))).resolves.toBeTruthy();
    expect(calls.at(-1)!.headers.authorization).toBe("ApiKey k");
  });
});

describe("RabbitMQ", () => {
  it("creates a user with vhost permissions; revoke closes connections and deletes", async () => {
    const e = getDynamicEngine("rabbitmq")!;
    const cfg = { url: "https://mq.example.com:15671", username: "admin", vhost: "/" };
    on("PUT", "https://mq.example.com:15671/api/", () => ({ status: 201 }));
    on("DELETE", "https://mq.example.com:15671/api/", () => ({ status: 404 }));
    const lease = await e.create(ctx(cfg, { password: "pw" }));
    expect(calls.map((c) => `${c.method} ${c.url.pathname}`)).toEqual([`PUT /api/users/${lease.values.username}`, `PUT /api/permissions/%2F/${lease.values.username}`]);
    expect(body(calls[0]!)).toEqual({ password: lease.values.password, tags: "" });
    expect(body(calls[1]!)).toEqual({ configure: "^$", write: "^$", read: ".*" });
    calls = [];
    await e.revoke(ctx(cfg, { password: "pw" }), { externalId: lease.externalId, meta: {} });
    expect(calls.map((c) => `${c.method} ${c.url.pathname}`)).toEqual([`DELETE /api/connections/username/${lease.externalId}`, `DELETE /api/users/${lease.externalId}`]);
  });
});

describe("ClickHouse / Couchbase / Milvus", () => {
  it("ClickHouse sends statements over HTTPS with parameterised lookups", async () => {
    const e = getDynamicEngine("clickhouse")!;
    const cfg = { url: "https://ch.example.com:8443" };
    on("POST", "https://ch.example.com:8443/", (c) => (/system\.users/.test(c.body) ? { text: "1\n" } : { text: "" }));
    const lease = await e.create(ctx(cfg, { password: "pw" }));
    expect(calls.map((c) => c.body)).toEqual([`CREATE USER ${lease.values.username} IDENTIFIED WITH sha256_password BY '${lease.values.password}'`, `GRANT SELECT ON default.* TO ${lease.values.username}`]);
    expect(calls[0]!.headers).toMatchObject({ "x-clickhouse-user": "default", "x-clickhouse-key": "pw" });
    calls = [];
    await e.revoke(ctx(cfg, { password: "pw" }), { externalId: lease.externalId, meta: {} });
    expect(calls[0]!.url.searchParams.get("param_u")).toBe(lease.externalId);
    expect(calls[0]!.body).toContain("WHERE name = {u:String}");
    expect(calls[1]!.body).toBe(`DROP USER IF EXISTS ${lease.externalId}`);
  });

  it("Couchbase PUTs a local user with roles as a form", async () => {
    const e = getDynamicEngine("couchbase")!;
    on("PUT", "https://cb.example.com:18091/settings/rbac/users/local/", () => ({ text: "" }));
    on("DELETE", "https://cb.example.com:18091/settings/rbac/users/local/", () => ({ status: 404, text: "" }));
    const lease = await e.create(ctx({ url: "https://cb.example.com:18091", username: "Administrator", roles: "data_reader[travel-sample],query_select[*]" }, { password: "pw" }));
    expect(form(calls[0]!)).toMatchObject({ password: lease.values.password, roles: "data_reader[travel-sample],query_select[*]" });
    await expect(e.revoke(ctx({ url: "https://cb.example.com:18091", username: "Administrator" }, { password: "pw" }), { externalId: lease.externalId, meta: {} })).resolves.toBeUndefined();
  });

  it("Milvus creates, grants roles and skips drop for unknown users", async () => {
    const e = getDynamicEngine("milvus")!;
    on("POST", "https://milvus.example.com/v2/vectordb/users/list", () => ({ json: { code: 0, data: ["root"] } }));
    on("POST", "https://milvus.example.com/v2/vectordb/users/", () => ({ json: { code: 0, data: {} } }));
    const lease = await e.create(ctx({ url: "https://milvus.example.com", roles: "public,reader" }, { token: "root:Milvus" }));
    expect(calls.map((c) => [c.url.pathname, body(c)])).toEqual([
      ["/v2/vectordb/users/create", { userName: lease.values.username, password: lease.values.password }],
      ["/v2/vectordb/users/grant_role", { userName: lease.values.username, roleName: "public" }],
      ["/v2/vectordb/users/grant_role", { userName: lease.values.username, roleName: "reader" }],
    ]);
    expect(calls[0]!.headers.authorization).toBe("Bearer root:Milvus");
    calls = [];
    await e.revoke(ctx({ url: "https://milvus.example.com" }, { token: "root:Milvus" }), { externalId: lease.externalId, meta: {} });
    expect(calls.map((c) => c.url.pathname)).toEqual(["/v2/vectordb/users/list"]);
  });
});

describe("Snowflake", () => {
  it("authenticates with a key-pair JWT and creates key-pair service users", async () => {
    const e = getDynamicEngine("snowflake")!;
    const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const cfg = { account: "myorg-my_account", username: "keysquid_admin", role: "ANALYST" };
    on("POST", "https://myorg-my-account.snowflakecomputing.com/api/v2/statements", () => ({ json: { statementHandle: "h" } }));
    const lease = await e.create(ctx(cfg, { privateKey: pem }));
    expect(lease.values.username).toMatch(/^KW_LEASE123_[A-Z0-9]{8}$/);
    const jwt = calls[0]!.headers.authorization!.replace("Bearer ", "");
    const claims = JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString());
    const fp = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("base64");
    expect(claims).toMatchObject({ iss: `MYORG-MY_ACCOUNT.KEYSQUID_ADMIN.SHA256:${fp}`, sub: "MYORG-MY_ACCOUNT.KEYSQUID_ADMIN" });
    expect(claims.exp - claims.iat).toBe(3600);
    expect(calls[0]!.headers["x-snowflake-authorization-token-type"]).toBe("KEYPAIR_JWT");
    const stmt = body(calls[0]!);
    expect(stmt).toMatchObject({ role: "USERADMIN", timeout: 30 });
    const leasePub = createPublicKey(lease.values.privateKey!).export({ type: "spki", format: "der" }).toString("base64");
    expect(stmt.statement).toBe(`CREATE USER ${lease.values.username} TYPE = SERVICE RSA_PUBLIC_KEY = '${leasePub}' DEFAULT_ROLE = ANALYST COMMENT = 'Keysquid lease, expires 2026-10-30T13:00:00Z'`);
    expect(body(calls[1]!).statement).toBe(`GRANT ROLE ANALYST TO USER ${lease.values.username}`);
    calls = [];
    await e.revoke(ctx(cfg, { privateKey: pem }), { externalId: lease.externalId, meta: {} });
    expect(body(calls[0]!).statement).toBe(`DROP USER IF EXISTS ${lease.externalId}`);
  });
});

// ── AWS ─────────────────────────────────────────────────────────────────────

const awsCfg = { accessKeyId: "AKIDEXAMPLE", region: "eu-west-1" };
const awsCred = { secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };
const xmlErr = (code: string) => ({ status: 400, text: `<ErrorResponse><Error><Code>${code}</Code><Message>m</Message></Error></ErrorResponse>` });
const action = (c: Call) => form(c).Action;

describe("AWS SigV4", () => {
  it("matches the AWS SDK signer", async () => {
    const now = new Date("2026-10-30T12:34:56Z");
    const bodyStr = JSON.stringify({ UserName: "kw-x" });
    const headers = { "content-type": "application/x-amz-json-1.1", "x-amz-target": "AmazonMemoryDB.CreateUser" };
    const ours = sigv4({ method: "POST", url: "https://memory-db.eu-west-1.amazonaws.com/?b=2&a=1 x", region: "eu-west-1", service: "memorydb", headers, body: bodyStr, creds: { accessKeyId: "AKID", secretAccessKey: "SECRET", sessionToken: "TOKEN" }, now });
    class Sha256 {
      private h;
      constructor(secret?: Uint8Array | string) {
        this.h = secret ? createHmac("sha256", Buffer.from(secret as Uint8Array)) : createHash("sha256");
      }
      update(d: Uint8Array | string) {
        this.h.update(typeof d === "string" ? Buffer.from(d) : Buffer.from(d));
      }
      async digest() {
        return new Uint8Array(this.h.digest());
      }
    }
    const signer = new SignatureV4({ service: "memorydb", region: "eu-west-1", credentials: { accessKeyId: "AKID", secretAccessKey: "SECRET", sessionToken: "TOKEN" }, sha256: Sha256 as never, applyChecksum: false });
    const signed = await signer.sign({ method: "POST", protocol: "https:", hostname: "memory-db.eu-west-1.amazonaws.com", path: "/", query: { b: "2", a: "1 x" }, headers: { ...headers, host: "memory-db.eu-west-1.amazonaws.com" }, body: bodyStr } as never, { signingDate: now });
    expect(ours.authorization).toBe((signed as unknown as { headers: Record<string, string> }).headers.authorization);
  });
});

describe("AWS IAM", () => {
  const e = getDynamicEngine("aws-iam")!;

  it("IAM user mode: creates user, policies and access key; revoke deletes everything", async () => {
    on("POST", "https://iam.amazonaws.com/", (c) => {
      if (action(c) === "CreateAccessKey") return { text: "<CreateAccessKeyResponse><AccessKey><AccessKeyId>AKIANEW</AccessKeyId><SecretAccessKey>s3cr3t</SecretAccessKey></AccessKey></CreateAccessKeyResponse>" };
      return { text: `<${action(c)}Response/>` };
    });
    const cfg = { ...awsCfg, policyArns: "arn:aws:iam::aws:policy/ReadOnlyAccess", policyDocument: '{"Version":"2012-10-17","Statement":[]}', permissionsBoundary: "arn:aws:iam::123456789012:policy/keysquid-boundary" };
    const lease = await e.create(ctx(cfg, awsCred));
    expect(calls.map(action)).toEqual(["CreateUser", "AttachUserPolicy", "PutUserPolicy", "CreateAccessKey"]);
    expect(form(calls[0]!)).toMatchObject({ Version: "2010-05-08", Path: "/keywheel/", PermissionsBoundary: "arn:aws:iam::123456789012:policy/keysquid-boundary", "Tags.member.2.Value": "2026-10-30T13:00:00Z" });
    expect(calls[0]!.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/us-east-1\/iam\/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=[0-9a-f]{64}$/);
    expect(lease).toMatchObject({ values: { accessKeyId: "AKIANEW", secretAccessKey: "s3cr3t", sessionToken: "", region: "eu-west-1" }, meta: { mode: "iam-user" }, expiresAt: plus(3600) });

    calls = [];
    routes = [];
    on("POST", "https://iam.amazonaws.com/", (c) => {
      const a = action(c);
      if (a === "ListAccessKeys") return { text: "<r><AccessKeyMetadata><member><AccessKeyId>AKIANEW</AccessKeyId></member></AccessKeyMetadata></r>" };
      if (a === "ListAttachedUserPolicies") return { text: "<r><PolicyArn>arn:aws:iam::aws:policy/ReadOnlyAccess</PolicyArn></r>" };
      if (a === "ListUserPolicies") return { text: "<r><PolicyNames><member>keysquid-lease</member></PolicyNames></r>" };
      if (a === "ListGroupsForUser") return { text: "<r><Groups/></r>" };
      if (a === "DeleteLoginProfile") return xmlErr("NoSuchEntity");
      return { text: "<ok/>" };
    });
    await e.revoke(ctx(cfg, awsCred), { externalId: lease.externalId, meta: lease.meta });
    expect(calls.map(action)).toEqual(["ListAccessKeys", "DeleteAccessKey", "ListAttachedUserPolicies", "DetachUserPolicy", "ListUserPolicies", "DeleteUserPolicy", "ListGroupsForUser", "DeleteLoginProfile", "DeleteUser"]);
  });

  it("revoke of an already-deleted IAM user succeeds; failures during create clean up", async () => {
    on("POST", "https://iam.amazonaws.com/", (c) => (action(c) === "ListAccessKeys" ? xmlErr("NoSuchEntity") : action(c) === "AttachUserPolicy" ? xmlErr("AccessDenied") : { text: "<ok/>" }));
    await expect(e.revoke(ctx(awsCfg, awsCred), { externalId: "kw_lease123_abcdefgh", meta: { mode: "iam-user" } })).resolves.toBeUndefined();
    calls = [];
    await expect(e.create(ctx({ ...awsCfg, policyArns: "arn:aws:iam::aws:policy/ReadOnlyAccess" }, awsCred))).rejects.toThrow(/AccessDenied/);
    expect(calls.map(action)).toEqual(["CreateUser", "AttachUserPolicy", "ListAccessKeys"]);
  });

  it("assume-role mode clamps the duration and treats revoke as a no-op", async () => {
    on("POST", "https://sts.eu-west-1.amazonaws.com/", () => ({
      text: "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>sk</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2026-10-30T12:15:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA1:keysquid-lease123</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>",
    }));
    const cfg = { ...awsCfg, mode: "assume-role", roleArn: "arn:aws:iam::123456789012:role/app", externalId: "ext-1" };
    const lease = await e.create(ctx(cfg, awsCred, 300));
    expect(form(calls[0]!)).toMatchObject({ Action: "AssumeRole", RoleArn: cfg.roleArn, RoleSessionName: "keysquid-lease123", DurationSeconds: "900", ExternalId: "ext-1" });
    expect(calls[0]!.headers.authorization).toContain("/eu-west-1/sts/aws4_request");
    expect(lease).toMatchObject({ values: { accessKeyId: "ASIA1", sessionToken: "tok" }, expiresAt: new Date("2026-10-30T12:15:00Z"), meta: { mode: "assume-role" } });
    calls = [];
    await e.revoke(ctx(cfg, awsCred), { externalId: lease.externalId, meta: lease.meta });
    expect(calls).toHaveLength(0);
  });
});

describe("AWS ElastiCache / MemoryDB", () => {
  it("ElastiCache waits for the user group to settle and revokes idempotently", async () => {
    const e = getDynamicEngine("aws-elasticache")!;
    let modifies = 0;
    on("POST", "https://elasticache.eu-west-1.amazonaws.com/", (c) => {
      if (action(c) === "ModifyUserGroup" && form(c)["UserIdsToAdd.member.1"]) return ++modifies < 3 ? xmlErr("InvalidUserGroupState") : { text: "<ok/>" };
      if (action(c) === "DeleteUser") return { status: 404, text: "<ErrorResponse><Error><Code>UserNotFound</Code></Error></ErrorResponse>" };
      return { text: "<ok/>" };
    });
    const cfg = { ...awsCfg, userGroupId: "app-users" };
    const lease = await e.create(ctx(cfg, awsCred));
    expect(lease.values.username).toMatch(/^kw-lease123-[a-z0-9]{8}$/);
    expect(form(calls[0]!)).toMatchObject({ Action: "CreateUser", Version: "2015-02-02", UserId: lease.values.username, Engine: "redis", "Passwords.member.1": lease.values.password, AccessString: "on ~* +@read" });
    expect(calls.filter((c) => action(c) === "ModifyUserGroup")).toHaveLength(3);
    calls = [];
    await e.revoke(ctx(cfg, awsCred), { externalId: lease.externalId, meta: lease.meta });
    expect(calls.map((c) => [action(c), form(c)["UserIdsToRemove.member.1"] ?? form(c).UserId])).toEqual([["ModifyUserGroup", lease.externalId], ["DeleteUser", lease.externalId]]);
  });

  it("MemoryDB uses the JSON protocol and tolerates UserNotFoundFault", async () => {
    const e = getDynamicEngine("aws-memorydb")!;
    on("POST", "https://memory-db.eu-west-1.amazonaws.com/", (c) =>
      c.headers["x-amz-target"] === "AmazonMemoryDB.DeleteUser" ? { status: 400, json: { __type: "com.amazonaws.memorydb#UserNotFoundFault", message: "nope" } } : { json: {} },
    );
    const cfg = { ...awsCfg, aclName: "app-acl" };
    const lease = await e.create(ctx(cfg, awsCred));
    expect(calls[0]!.headers["x-amz-target"]).toBe("AmazonMemoryDB.CreateUser");
    expect(calls[0]!.headers.authorization).toContain("/eu-west-1/memorydb/aws4_request");
    expect(body(calls[0]!)).toMatchObject({ UserName: lease.values.username, AuthenticationMode: { Type: "password", Passwords: [lease.values.password] }, AccessString: "on ~* &* +@read" });
    expect(body(calls[1]!)).toEqual({ ACLName: "app-acl", UserNamesToAdd: [lease.values.username] });
    await expect(e.revoke(ctx(cfg, awsCred), { externalId: lease.externalId, meta: lease.meta })).resolves.toBeUndefined();
  });

  it("rejects region values that could change the endpoint host", async () => {
    await expect(getDynamicEngine("aws-memorydb")!.create(ctx({ ...awsCfg, region: "evil.com/x", aclName: "a" }, awsCred))).rejects.toThrow(/isn't an AWS region/);
  });
});

// ── Cloud / identity / devtools ─────────────────────────────────────────────

describe("GCP IAM", () => {
  it("impersonates the target and caps the lifetime", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const sa = JSON.stringify({ client_email: "keysquid@p.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }) });
    on("POST", "https://oauth2.googleapis.com/token", () => ({ json: { access_token: "ya29.admin" } }));
    on("POST", "https://iamcredentials.googleapis.com/", () => ({ json: { accessToken: "ya29.lease", expireTime: "2026-10-30T13:00:00Z" } }));
    const lease = await getDynamicEngine("gcp-iam")!.create(ctx({ targetServiceAccount: "app@p.iam.gserviceaccount.com" }, { serviceAccountJson: sa }, 7200));
    expect(calls[1]!.url.pathname).toBe("/v1/projects/-/serviceAccounts/app%40p.iam.gserviceaccount.com:generateAccessToken");
    expect(calls[1]!.headers.authorization).toBe("Bearer ya29.admin");
    expect(body(calls[1]!)).toEqual({ scope: ["https://www.googleapis.com/auth/cloud-platform"], lifetime: "3600s" });
    expect(lease).toMatchObject({ values: { accessToken: "ya29.lease" }, expiresAt: new Date("2026-10-30T13:00:00Z") });
  });
});

describe("Azure Entra ID", () => {
  const e = getDynamicEngine("azure-entra-id")!;
  const cfg = { tenantId: "11111111-2222-3333-4444-555555555555", clientId: "keysquid-app", targetAppId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" };
  const keyId = "99999999-8888-7777-6666-555555555555";
  beforeEach(() => {
    on("POST", "https://login.microsoftonline.com/", () => ({ json: { access_token: "graph-token" } }));
    on("GET", "https://graph.microsoft.com/v1.0/applications(appId=", () => ({ json: { id: "obj-1", appId: cfg.targetAppId } }));
  });

  it("adds a password with endDateTime", async () => {
    on("POST", "https://graph.microsoft.com/v1.0/applications/obj-1/addPassword", () => ({ json: { keyId, secretText: "s3cr3t~" } }));
    const lease = await e.create(ctx(cfg, { clientSecret: "cs" }, 1800));
    expect(form(calls[0]!)).toMatchObject({ grant_type: "client_credentials", scope: "https://graph.microsoft.com/.default", client_id: "keysquid-app" });
    expect(body(calls[2]!)).toEqual({ passwordCredential: { displayName: "keysquid-lease-lease123", endDateTime: "2026-10-30T12:30:00Z" } });
    expect(lease).toMatchObject({ values: { clientId: cfg.targetAppId, clientSecret: "s3cr3t~", tenantId: cfg.tenantId }, externalId: keyId, meta: { applicationObjectId: "obj-1" }, expiresAt: plus(1800) });
  });

  it("removePassword is idempotent but doesn't hide real failures", async () => {
    on("POST", "https://graph.microsoft.com/v1.0/applications/obj-1/removePassword", () => ({ status: 400, json: { error: { code: "Request_BadRequest" } } }));
    let present = false;
    on("GET", "https://graph.microsoft.com/v1.0/applications/obj-1?", () => ({ json: { passwordCredentials: present ? [{ keyId }] : [] } }));
    await expect(e.revoke(ctx(cfg, { clientSecret: "cs" }), { externalId: keyId, meta: { applicationObjectId: "obj-1" } })).resolves.toBeUndefined();
    present = true;
    await expect(e.revoke(ctx(cfg, { clientSecret: "cs" }), { externalId: keyId, meta: { applicationObjectId: "obj-1" } })).rejects.toThrow(/refused/);
  });
});

describe("Kubernetes", () => {
  const e = getDynamicEngine("kubernetes")!;
  const api = "https://k8s.example.com:6443";

  it("temporary mode: ServiceAccount + RoleBinding + TokenRequest (min 600s); revoke deletes both", async () => {
    on("POST", `${api}/api/v1/namespaces/apps/serviceaccounts/`, () => ({ status: 201, json: { status: { token: "eyJ.lease", expirationTimestamp: "2026-10-30T12:10:00Z" } } }));
    on("POST", `${api}/`, () => ({ status: 201, json: {} }));
    on("DELETE", `${api}/`, () => ({ status: 404, json: {} }));
    const cfg = { apiUrl: api, namespace: "apps", roleName: "view", ca: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----" };
    const lease = await e.create(ctx(cfg, { token: "admin-tok" }, 120));
    const name = lease.values.serviceAccount!;
    expect(name).toMatch(/^kw-lease123-[a-z0-9]{8}$/);
    expect(calls.map((c) => `${c.method} ${c.url.pathname}`)).toEqual([
      "POST /api/v1/namespaces/apps/serviceaccounts",
      "POST /apis/rbac.authorization.k8s.io/v1/namespaces/apps/rolebindings",
      `POST /api/v1/namespaces/apps/serviceaccounts/${name}/token`,
    ]);
    expect(body(calls[1]!)).toMatchObject({ kind: "RoleBinding", roleRef: { kind: "ClusterRole", name: "view" }, subjects: [{ kind: "ServiceAccount", name, namespace: "apps" }] });
    expect(body(calls[2]!).spec).toEqual({ expirationSeconds: 600 });
    expect(calls[0]!.headers.authorization).toBe("Bearer admin-tok");
    expect(lease.expiresAt).toEqual(plus(120)); // Keysquid deletes the SA at the lease TTL
    calls = [];
    await expect(e.revoke(ctx(cfg, { token: "admin-tok" }), { externalId: lease.externalId, meta: lease.meta })).resolves.toBeUndefined();
    expect(calls.map((c) => `${c.method} ${c.url.pathname}`)).toEqual([`DELETE /apis/rbac.authorization.k8s.io/v1/namespaces/apps/rolebindings/${name}`, `DELETE /api/v1/namespaces/apps/serviceaccounts/${name}`]);
  });

  it("existing mode returns the server-issued expiry and can't be revoked", async () => {
    on("POST", `${api}/api/v1/namespaces/default/serviceaccounts/ci/token`, () => ({ status: 201, json: { status: { token: "eyJ.x", expirationTimestamp: "2026-10-30T13:00:00Z" } } }));
    const lease = await e.create(ctx({ apiUrl: api, mode: "existing", serviceAccountName: "ci" }, { token: "t" }, 3600));
    expect(lease.expiresAt).toEqual(new Date("2026-10-30T13:00:00Z"));
    calls = [];
    await e.revoke(ctx({ apiUrl: api }, { token: "t" }), { externalId: lease.externalId, meta: lease.meta });
    expect(calls).toHaveLength(0);
  });
});

describe("LDAP", () => {
  it("parses LDIF (add, modify, base64)", () => {
    const recs = parseLdif("# c\ndn: cn=a,dc=x\nobjectClass: person\nobjectClass: top\nunicodePwd:: IgBhACIA\n\ndn: cn=a,dc=x\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 512\n-\n");
    expect(recs[0]).toMatchObject({ dn: "cn=a,dc=x", changetype: "add" });
    expect(recs[0]!.attrs.objectClass).toEqual(["person", "top"]);
    expect(Buffer.isBuffer(recs[0]!.attrs.unicodePwd![0])).toBe(true);
    expect(recs[1]!.changes).toEqual([{ operation: "replace", type: "userAccountControl", values: ["512"] }]);
  });

  it("creates the entry from the template and deletes it idempotently", async () => {
    const ops: { op: string; dn: string; attrs?: LdapAttrs; changes?: LdapChange[] }[] = [];
    let exists = true;
    dynamicDeps.ldap = async () => ({
      add: async (dn, attrs) => void ops.push({ op: "add", dn, attrs }),
      modify: async (dn, changes) => void ops.push({ op: "modify", dn, changes }),
      del: async (dn) => void ops.push({ op: "del", dn }),
      exists: async () => exists,
      close: async () => {},
    });
    const e = getDynamicEngine("ldap")!;
    const cfg = { url: "ldaps://ldap.internal:636", bindDn: "cn=keysquid,dc=example,dc=com", usersDn: "ou=users,dc=example,dc=com" };
    const lease = await e.create(ctx(cfg, { bindPassword: "pw" }));
    const u = lease.values.username!;
    expect(ops[0]).toEqual({ op: "add", dn: `cn=${u},ou=users,dc=example,dc=com`, attrs: { objectClass: ["inetOrgPerson"], cn: [u], sn: [u], uid: [u], userPassword: [lease.values.password] } });
    ops.length = 0;
    await e.revoke(ctx(cfg, { bindPassword: "pw" }), { externalId: lease.externalId, meta: lease.meta });
    expect(ops).toEqual([{ op: "del", dn: `cn=${u},ou=users,dc=example,dc=com` }]);
    ops.length = 0;
    exists = false;
    await e.revoke(ctx(cfg, { bindPassword: "pw" }), { externalId: lease.externalId, meta: lease.meta });
    expect(ops).toEqual([]);
    // A users DN with LDIF syntax can't inject extra attributes/records.
    await expect(e.create(ctx({ ...cfg, usersDn: "ou=x\nuserPassword: hack" }, { bindPassword: "pw" }))).rejects.toThrow(/aren't allowed/);
  });
});

describe("GitHub", () => {
  const e = getDynamicEngine("github")!;
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const cfg = { appId: "123", installationId: "456", repositories: "api, web", permissions: '{"contents":"read"}' };

  it("mints an installation token, never stores it in plaintext, and revokes it early", async () => {
    on("POST", "https://api.github.com/app/installations/456/access_tokens", () => ({ status: 201, json: { token: "ghs_lease", expires_at: "2026-10-30T13:00:00Z" } }));
    const lease = await e.create(ctx(cfg, { privateKey: pem }, 600));
    const claims = JSON.parse(Buffer.from(calls[0]!.headers.authorization!.split(".")[1]!, "base64url").toString());
    expect(claims).toMatchObject({ iss: "123" });
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(600);
    expect(body(calls[0]!)).toEqual({ repositories: ["api", "web"], permissions: { contents: "read" } });
    expect(lease.expiresAt).toEqual(plus(600));
    expect(JSON.stringify(lease.meta)).not.toContain("ghs_lease");

    on("DELETE", "https://api.github.com/installation/token", () => ({ status: 204 }));
    await e.revoke({ ...ctx(cfg, { privateKey: pem }) }, { externalId: lease.externalId, meta: lease.meta });
    expect(calls.at(-1)!.headers.authorization).toBe("Bearer ghs_lease");

    // After GitHub's own expiry there's nothing to do.
    const n = calls.length;
    await e.revoke({ ...ctx(cfg, { privateKey: pem }), now: new Date("2026-10-30T13:00:01Z") }, { externalId: lease.externalId, meta: lease.meta });
    expect(calls).toHaveLength(n);
  });

  it("caps leases at GitHub's 1-hour token lifetime", async () => {
    on("POST", "https://api.github.com/app/installations/456/access_tokens", () => ({ status: 201, json: { token: "ghs_x", expires_at: "2026-10-30T13:00:00Z" } }));
    const lease = await e.create(ctx({ appId: "123", installationId: "456" }, { privateKey: pem }, 86400));
    expect(lease.expiresAt).toEqual(new Date("2026-10-30T13:00:00Z"));
  });
});

describe("Tailscale", () => {
  it("creates an auth key with expirySeconds via OAuth and deletes it", async () => {
    const e = getDynamicEngine("tailscale")!;
    on("POST", "https://api.tailscale.com/api/v2/oauth/token", () => ({ json: { access_token: "tskey-api-oauth" } }));
    on("POST", "https://api.tailscale.com/api/v2/tailnet/-/keys", () => ({ json: { id: "kAbC123", key: "tskey-auth-xyz", expires: "2026-10-30T13:00:00Z" } }));
    on("DELETE", "https://api.tailscale.com/api/v2/tailnet/-/keys/kAbC123", () => ({ status: 404 }));
    const cfg = { oauthClientId: "cid", tags: "tag:ci" };
    const lease = await e.create(ctx(cfg, { oauthClientSecret: "csec" }));
    expect(body(calls[1]!)).toEqual({ capabilities: { devices: { create: { reusable: false, ephemeral: true, preauthorized: true, tags: ["tag:ci"] } } }, expirySeconds: 3600, description: "keysquid lease lease123" });
    expect(calls[1]!.headers.authorization).toBe("Bearer tskey-api-oauth");
    expect(lease).toMatchObject({ values: { authKey: "tskey-auth-xyz" }, externalId: "kAbC123" });
    await expect(e.revoke(ctx(cfg, { oauthClientSecret: "csec" }), { externalId: "kAbC123", meta: {} })).resolves.toBeUndefined();
  });
});

describe("TOTP", () => {
  it("generates RFC 6238 codes and ends the lease with the time step", async () => {
    const e = getDynamicEngine("totp")!;
    const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
    const c = { ...ctx({ digits: "8" }, { secret: seed }, 3600), now: new Date(59_000) };
    const lease = await e.create(c);
    expect(lease.values).toEqual({ code: "94287082", secondsRemaining: "1" });
    expect(lease.expiresAt).toEqual(new Date(60_000));
    await expect(e.revoke(c, { externalId: lease.externalId, meta: {} })).resolves.toBeUndefined();
  });
});

describe("OAuth 2.0 client credentials", () => {
  const e = getDynamicEngine("oauth2")!;
  const cfg = { tokenUrl: "https://auth.example.com/oauth/token", clientId: "my client", scope: "read:all", revocationUrl: "https://auth.example.com/oauth/revoke" };

  it("mints with Basic auth and revokes via RFC 7009", async () => {
    on("POST", cfg.tokenUrl, () => ({ json: { access_token: "at-123", token_type: "Bearer", expires_in: 86400 } }));
    on("POST", cfg.revocationUrl, () => ({ status: 200 }));
    const lease = await e.create(ctx(cfg, { clientSecret: "s&cret" }, 600));
    expect(calls[0]!.headers.authorization).toBe(`Basic ${Buffer.from("my+client:s%26cret").toString("base64")}`);
    expect(form(calls[0]!)).toEqual({ grant_type: "client_credentials", scope: "read:all" });
    expect(calls[0]!.dispatcher).toBeDefined();
    expect(lease.expiresAt).toEqual(plus(600)); // revocable, so the lease TTL wins
    expect(JSON.stringify(lease.meta)).not.toContain("at-123");
    await e.revoke(ctx(cfg, { clientSecret: "s&cret" }), { externalId: lease.externalId, meta: lease.meta });
    expect(form(calls[1]!)).toEqual({ token: "at-123", token_type_hint: "access_token" });
  });

  it("without a revocation endpoint the lease follows the token's own expiry; private URLs are blocked", async () => {
    on("POST", cfg.tokenUrl, () => ({ json: { access_token: "at", expires_in: 300 } }));
    const lease = await e.create(ctx({ ...cfg, revocationUrl: "" }, { clientSecret: "s" }, 3600));
    expect(lease.expiresAt).toEqual(plus(300));
    await expect(e.create(ctx({ ...cfg, tokenUrl: "https://127.0.0.1/token" }, { clientSecret: "s" }))).rejects.toThrow(/non-public/);
    await expect(e.create(ctx({ ...cfg, tokenUrl: "https://idp.internal/token" }, { clientSecret: "s" }))).rejects.toThrow(/non-public/);
  });
});

describe("every engine", () => {
  it.each(dynamicEngines.map((e) => [e.id, e] as [string, DynamicEngine]))("%s refuses to revoke identifiers it didn't generate", async (_id, e) => {
    if (["aws-iam", "gcp-iam", "github", "tailscale", "totp", "oauth2", "azure-entra-id"].includes(e.id)) return; // key ids, not usernames
    const c = ctx({ host: "h", database: "d", username: "u", url: "https://x.example.com", apiUrl: "https://x.example.com", region: "us-east-1", accessKeyId: "A", userGroupId: "g", aclName: "a", groupId: "5f1a2b3c4d5e6f7a8b9c0d1e", publicKey: "p", account: "acct", usersDn: "dc=x", bindDn: "cn=a", role: "R" }, { password: "p", privateKey: "k", secretAccessKey: "s", token: "t", bindPassword: "b" });
    await expect(e.revoke(c, { externalId: "admin", meta: {} })).rejects.toThrow(/isn't a user Keysquid generated/);
    expect(calls).toHaveLength(0);
  });
});
