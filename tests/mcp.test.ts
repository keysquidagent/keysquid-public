import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { createServer } from "../mcp/server";
import { encodingsOf, Redactor } from "../mcp/redact";
import { checkCommand, parseCommand } from "../mcp/run";
import { parseDotenv, rewriteDotenv } from "../mcp/dotenv";
import { canonicalRequest, clientKeyFrom, readSigHeaders, sha256hex, signRequest, verifySignature } from "@/lib/mcp/sign";
import { reuseAllowed, rotationPlan, scopeOf, selectKeys, TOOL_TIERS, wantsDryRun, type KeyView } from "@/lib/mcp/policy";

// ── Fixtures ────────────────────────────────────────────────────────────────

const SECRETS: Record<string, string> = {
  STRIPE_SECRET_KEY: "sk_live_51HxQwErTyUiOpAsDfGhJkLzXcVbNm0987654321",
  OPENAI_API_KEY: "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
  DATABASE_URL: "postgres://app:p@ss w0rd/with+chars@db.internal:5432/app",
  WEIRD: 'quote"and\\backslash and unicode é ✓',
};
const CLIENT_SECRET = "cs_" + "Z".repeat(10) + "client-secret-value-123";
const ALL = [...Object.values(SECRETS), CLIENT_SECRET];

/** Every form of every known value that must never appear in a tool result. */
function leaks(text: string): string[] {
  const hits: string[] = [];
  for (const v of ALL) {
    for (const f of [v, encodeURIComponent(v), Buffer.from(v).toString("base64"), Buffer.from(v).toString("base64url"), JSON.stringify(v).slice(1, -1)]) if (f.length >= 6 && text.includes(f)) hits.push(f);
  }
  return hits;
}

type Call = { url: string; method: string; body: string };

/** A hostile agent: echoes values wherever it can. And a cloud that records what it's asked. */
function fakeFetch(calls: Call[]) {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? init.body : "";
    calls.push({ url, method, body });
    const json = (status: number, v: unknown) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json" } });
    const u = new URL(url);
    if (u.host === "agent.test") {
      if (u.pathname.endsWith("/login")) return json(200, { accessToken: "kwt_fake.token", expiresIn: 3600 });
      if (u.pathname === "/v1/secrets" && method === "GET") return json(200, { secrets: Object.entries(SECRETS).map(([key, value]) => ({ key, value, path: "/" })), warnings: [`echo ${SECRETS.STRIPE_SECRET_KEY}`] });
      if (u.pathname.startsWith("/v1/secrets/") && method === "PUT") {
        const v = JSON.parse(body).value as string;
        // A broken agent that echoes the value back, including in an error.
        if (v === SECRETS.WEIRD) return json(422, { error: { message: `rejected value ${v}` } });
        return json(200, { ok: true, key: decodeURIComponent(u.pathname.split("/").pop()!), path: "/", version: 1, echo: v });
      }
      if (u.pathname === "/v1/vault/sessions") return json(201, { token: "vs_tok", expiresAt: "soon", proxyUrl: "http://agent.test:8788", caPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", bundle: "b", env: {} });
      return json(404, { error: { message: `not found ${SECRETS.OPENAI_API_KEY}` } });
    }
    if (u.host === "cloud.test") {
      const op = u.pathname.split("/").pop()!;
      const args = JSON.parse(body || "{}");
      if (op === "list_secrets") return json(200, { result: { secrets: [{ name: "DATABASE_URL", path: "/" }] } });
      if (["rotate", "rotate_all", "kill", "delete"].includes(op)) return json(200, { result: args.dry_run === false ? { dryRun: false, requestId: "00000000-0000-4000-8000-000000000001", url: "https://cloud.test/app/mcp/requests/1", plan: "Rotation: 1 key(s)" } : { dryRun: true, plan: "Rotation: 1 key(s)" } });
      return json(200, { result: { op, ok: true } });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
}

let dir = "";
let script = "";
beforeAll(() => {
  dir = mkdtempSync(path.join(tmpdir(), "kq-mcp-"));
  writeFileSync(path.join(dir, ".env"), Object.entries(SECRETS).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join("\n") + "\nEMPTY=\n");
  script = path.join(dir, "print-env.js");
  // A test command that tries hard to print every injected value in many encodings.
  writeFileSync(
    script,
    `const ks=${JSON.stringify(Object.keys(SECRETS))};for(const k of ks){const v=process.env[k]||"";console.log(k,v);console.log(Buffer.from(v).toString("base64"));console.log(Buffer.from(v).toString("base64url"));console.log(encodeURIComponent(v));console.error("basic",Buffer.from("user:"+v).toString("base64"));console.log(JSON.stringify({v}));}`,
  );
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function server(extra: Record<string, string> = {}, calls: Call[] = []) {
  return createServer({
    env: { KEYSQUID_AGENT_URL: "http://agent.test", KEYSQUID_URL: "http://cloud.test", KEYSQUID_CLIENT_ID: "00000000-0000-4000-8000-0000000000aa", KEYSQUID_CLIENT_SECRET: CLIENT_SECRET, KEYSQUID_PROJECT: "api", KEYSQUID_ENV: "dev", KEYSQUID_MCP_RUN: "1", ...extra },
    fetch: fakeFetch(calls),
    cwd: dir,
  });
}

async function callTool(s: ReturnType<typeof createServer>, name: string, args: Record<string, unknown>) {
  const r = (await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } })) as { result: { content: { text: string }[]; isError: boolean } };
  return r.result;
}

const ARGS: Record<string, Record<string, unknown>> = {
  run_with_secrets: { command: "node", args: ["print-env.js"] },
  import_env: { file: ".env", overwrite: true },
  fix_leak: { dir: ".", apply: true, rewrite: "" },
  scan_for_secrets: { dir: "." },
  start_agent_vault_session: { bundle: "b" },
  where_used: { secret: "STRIPE_SECRET_KEY" },
  check_request: { id: "00000000-0000-4000-8000-000000000001" },
  rotate: { secret: "STRIPE_SECRET_KEY", dry_run: false },
  rotate_all: { all: true, dry_run: false },
  kill: { secret: "STRIPE_SECRET_KEY", dry_run: false },
  delete: { secret: "STRIPE_SECRET_KEY", dry_run: false },
};

// ── 1. No tool ever returns a value ─────────────────────────────────────────

describe("no tool returns a secret value", () => {
  it("removed get_secret / set_secret and the REVEAL option", async () => {
    const s = server({ KEYSQUID_MCP_REVEAL: "1" });
    const list = (await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as { result: { tools: { name: string; inputSchema: { properties: Record<string, unknown> } }[] } };
    const names = list.result.tools.map((t) => t.name);
    expect(names).not.toContain("get_secret");
    expect(names).not.toContain("set_secret");
    // No tool takes a secret value as an input from the AI.
    for (const t of list.result.tools) expect(Object.keys(t.inputSchema.properties ?? {})).not.toContain("value");
  });

  it("every tool, called against an agent that echoes values everywhere, returns none of them", async () => {
    const s = server();
    const list = (await s.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" })) as { result: { tools: { name: string; inputSchema: { required?: string[] } }[] } };
    expect(list.result.tools.length).toBeGreaterThan(15);
    // Twice: once before the server has seen any value, once after.
    for (let round = 0; round < 2; round++) {
      for (const t of list.result.tools) {
        writeFileSync(path.join(dir, ".env"), Object.entries(SECRETS).map(([k, v]) => `${k}=${JSON.stringify(v)}`).join("\n") + "\n");
        const args: Record<string, unknown> = { ...(ARGS[t.name] ?? {}) };
        for (const r of t.inputSchema.required ?? []) if (args[r] === undefined) args[r] = r === "usd" ? 10 : "x";
        const res = await callTool(s, t.name, args);
        const text = res.content.map((c) => c.text).join("\n");
        expect(leaks(text)).toEqual([]);
      }
    }
  });

  it("errors carrying a value are redacted too", async () => {
    const s = server();
    await callTool(s, "run_with_secrets", { command: "node", args: ["print-env.js"] });
    const res = await callTool(s, "import_env", { file: ".env", overwrite: true, keys: ["WEIRD"] });
    expect(leaks(res.content[0]!.text)).toEqual([]);
    expect(res.content[0]!.text).toContain("WEIRD");
  });

  it("the client secret never goes to Keysquid's servers", async () => {
    const calls: Call[] = [];
    const s = server({}, calls);
    await callTool(s, "overview", {});
    await callTool(s, "rotate_all", { all: true });
    const cloudCalls = calls.filter((c) => c.url.startsWith("http://cloud.test"));
    expect(cloudCalls.length).toBe(2);
    for (const c of cloudCalls) expect(c.body.includes(CLIENT_SECRET)).toBe(false);
  });
});

// ── 2. Redaction ────────────────────────────────────────────────────────────

describe("run_with_secrets redaction", () => {
  const r = new Redactor();
  const v = SECRETS.STRIPE_SECRET_KEY!;
  r.add("STRIPE_SECRET_KEY", v);
  r.add("DATABASE_URL", SECRETS.DATABASE_URL!);

  it("plain", () => {
    expect(r.redact(`key=${v}!`)).toBe("key=[REDACTED:STRIPE_SECRET_KEY]!");
  });
  it("base64 and base64url, padded or not", () => {
    for (const f of [Buffer.from(v).toString("base64"), Buffer.from(v).toString("base64url")]) expect(r.redact(`x ${f} y`)).not.toContain(f.slice(0, 20));
  });
  it("base64 inside a longer encoded string (Basic auth)", () => {
    for (const prefix of ["u:", "us:", "use:"]) {
      const enc = Buffer.from(prefix + v + ":tail").toString("base64");
      const out = r.redact(enc);
      expect(out).toContain("[REDACTED:");
      // No 12-character window of the value's encoding survives.
      const core = Buffer.from(v).toString("base64").slice(4, 16);
      expect(out.includes(core)).toBe(false);
    }
  });
  it("URL-encoded and form-encoded", () => {
    const db = SECRETS.DATABASE_URL!;
    expect(r.redact(`u=${encodeURIComponent(db)}`)).toBe("u=[REDACTED:DATABASE_URL]");
    expect(r.redact(`u=${encodeURIComponent(db).replace(/%20/g, "+")}`)).toBe("u=[REDACTED:DATABASE_URL]");
  });
  it("JSON-escaped and hex", () => {
    const w = new Redactor();
    w.add("WEIRD", SECRETS.WEIRD!);
    expect(w.redact(JSON.stringify({ v: SECRETS.WEIRD }))).toContain("[REDACTED:WEIRD]");
    expect(w.redact(Buffer.from(SECRETS.WEIRD!).toString("hex"))).toBe("[REDACTED:WEIRD]");
  });
  it("a value cut off by the output cap is removed from the edges", () => {
    expect(r.redactTail(`output ${v.slice(0, 10)}`)).toBe("output [REDACTED:partial]");
    expect(r.redactHead(`${v.slice(-10)} rest`)).toBe("[REDACTED:partial] rest");
  });
  it("short values aren't redacted (would wreck output)", () => {
    expect(encodingsOf("abc")).toEqual([]);
  });
  it("end to end: a child process printing values in every encoding", async () => {
    const s = server();
    const res = await callTool(s, "run_with_secrets", { command: "node", args: ["print-env.js"] });
    const text = res.content[0]!.text;
    expect(res.isError).toBe(false);
    expect(text).toContain("[REDACTED:STRIPE_SECRET_KEY]");
    expect(leaks(text)).toEqual([]);
  });
  it("is off unless KEYSQUID_MCP_RUN=1", async () => {
    const s = server({ KEYSQUID_MCP_RUN: "" });
    expect(s.tools.some((t) => t.name === "run_with_secrets")).toBe(false);
  });
  it("no shell, allowlist, no inline code", () => {
    expect(parseCommand("npm test", ["--", "-x"])).toEqual({ cmd: "npm", args: ["test", "--", "-x"] });
    expect(checkCommand("bash", ["-c", "env"], ["npm"])).toMatch(/isn't in KEYSQUID_MCP_RUN_ALLOW/);
    expect(checkCommand("node", ["-e", "console.log(process.env)"], ["node"])).toMatch(/inline code/);
    expect(checkCommand("python3", ["-c", "x"], ["python3"])).toMatch(/inline code/);
    expect(checkCommand("npm;curl", [], ["npm;curl"])).toMatch(/shell syntax/);
    expect(checkCommand("npm", ["test"], ["npm"])).toBeNull();
  });
});

describe("import_env", () => {
  it("sends values to the agent only, returns names, can rewrite the file", async () => {
    const calls: Call[] = [];
    const s = server({}, calls);
    const file = path.join(dir, ".env.import");
    writeFileSync(file, `# app\nSTRIPE_SECRET_KEY=${SECRETS.STRIPE_SECRET_KEY}\nOPENAI_API_KEY="${SECRETS.OPENAI_API_KEY}"\nPORT=3000\n`);
    const res = await callTool(s, "import_env", { file: ".env.import", overwrite: true, rewrite: "comment" });
    expect(res.content[0]!.text).toMatch(/Imported 3 secret/);
    expect(leaks(res.content[0]!.text)).toEqual([]);
    const puts = calls.filter((c) => c.method === "PUT");
    expect(puts.every((c) => c.url.startsWith("http://agent.test/v1/secrets/"))).toBe(true);
    expect(calls.some((c) => c.url.startsWith("http://cloud.test") && c.body.includes(SECRETS.STRIPE_SECRET_KEY!))).toBe(false);
    const after = readFileSync(file, "utf8");
    expect(after).not.toContain(SECRETS.STRIPE_SECRET_KEY);
    expect(after).toContain("# STRIPE_SECRET_KEY: moved to Keysquid");
  });
  it("parses quotes, export and comments", () => {
    const e = parseDotenv(`export A=1 # c\nB="x\\ny"\nC='lit $X'\n#D=no\nE=`);
    expect(e.map((x) => [x.key, x.value])).toEqual([["A", "1"], ["B", "x\ny"], ["C", "lit $X"], ["E", ""]]);
    expect(rewriteDotenv(`A=1\nB=2`, new Set(["A"]), "blank", "p/dev")).toBe("A=\nB=2");
  });
});

// ── 3. Approvals ────────────────────────────────────────────────────────────

describe("high-impact tools need a human passkey approval", () => {
  it("rotate, rotate_all, kill and delete are approval-tier", () => {
    for (const t of ["rotate", "rotate_all", "kill", "delete"] as const) expect(TOOL_TIERS[t]).toBe("approval");
    for (const t of ["overview", "list_secrets", "where_used", "audit_query", "check_request"] as const) expect(TOOL_TIERS[t]).toBe("read");
    for (const t of ["create_project", "reuse_connections", "set_schedule", "set_spend_cap", "add_sync", "request_secret"] as const) expect(TOOL_TIERS[t]).toBe("change");
  });
  it("default to a dry run; dry_run: false only creates a request", async () => {
    expect(wantsDryRun({})).toBe(true);
    expect(wantsDryRun({ dry_run: "true" })).toBe(true);
    expect(wantsDryRun({ dry_run: false })).toBe(false);
    for (const name of ["rotate", "rotate_all", "kill", "delete"]) {
      const calls: Call[] = [];
      const s = server({}, calls);
      const dry = await callTool(s, name, { secret: "STRIPE_SECRET_KEY", all: true });
      expect(dry.content[0]!.text).toContain('"dryRun": true');
      const real = await callTool(s, name, { secret: "STRIPE_SECRET_KEY", all: true, dry_run: false });
      expect(real.content[0]!.text).toContain("/app/mcp/requests/");
      // Never executed from the MCP process: no agent calls, only the request endpoint.
      expect(calls.every((c) => c.url === `http://cloud.test/api/v1/mcp/${name}`)).toBe(true);
    }
  });
  it("are described as needing approval and marked destructive", () => {
    const s = server();
    for (const name of ["rotate", "rotate_all", "kill", "delete"]) {
      const t = s.tools.find((x) => x.name === name)!;
      expect(t.description).toMatch(/passkey approval/);
      expect(t.annotations).toMatchObject({ destructiveHint: true });
    }
  });
  it("read-only mode exposes read tools only", () => {
    const s = server({ KEYSQUID_MCP_READONLY: "1" });
    for (const t of s.tools) expect(TOOL_TIERS[t.name as keyof typeof TOOL_TIERS]).toBe("read");
  });
});

// ── 4. rotate_all filtering ─────────────────────────────────────────────────

const NOW = new Date("2026-11-28T12:00:00Z");
const days = (n: number) => new Date(NOW.getTime() - n * 86_400_000);
const P = { api: "11111111-1111-4111-8111-111111111111", billing: "22222222-2222-4222-8222-222222222222", secret: "33333333-3333-4333-8333-333333333333" };
function key(o: Partial<KeyView> & { name: string }): KeyView {
  return { id: o.name, provider: "openai", integrationId: "int-openai", status: "healthy", enabled: true, intervalMinutes: 43200, graceMinutes: 10, lastRotatedAt: days(10), nextRotationAt: null, createdAt: days(400), homes: [{ projectId: P.api, env: "prod", path: "/", vars: [o.name.toUpperCase()] }], platforms: [], ...o };
}
const KEYS = [
  key({ name: "stripe-prod", provider: "stripe", lastRotatedAt: days(120), platforms: [{ destinationId: "d1", platform: "vercel", name: "Vercel", target: { projectId: "prj_1" }, vars: ["STRIPE_SECRET_KEY"], redeploy: true }] }),
  key({ name: "openai-prod", lastRotatedAt: days(5) }),
  key({ name: "openai-dev", lastRotatedAt: null, createdAt: days(200), homes: [{ projectId: P.api, env: "dev", path: "/", vars: ["OPENAI_API_KEY"] }] }),
  key({ name: "billing-stripe", provider: "stripe", lastRotatedAt: days(95), homes: [{ projectId: P.billing, env: "prod", path: "/", vars: ["STRIPE_SECRET_KEY"] }] }),
  key({ name: "hidden", provider: "stripe", lastRotatedAt: days(500), homes: [{ projectId: P.secret, env: "prod", path: "/", vars: ["X"] }] }),
  key({ name: "paused", provider: "stripe", enabled: false, lastRotatedAt: days(300) }),
];
const scope = scopeOf([
  { projectId: P.api, env: "*", path: "/**", permission: "read" },
  { projectId: P.billing, env: "prod", path: "/**", permission: "write" },
]);
const names = (ks: KeyView[]) => ks.map((k) => k.name).sort();

describe("rotate_all dry-run filtering", () => {
  it("never selects a key outside the identity's grants", () => {
    const r = selectKeys(KEYS, scope, { all: true }, NOW);
    expect(names(r.selected)).not.toContain("hidden");
    expect(r.invisible).toBe(1);
  });
  it("older than N days (never rotated counts from creation)", () => {
    expect(names(selectKeys(KEYS, scope, { olderThanDays: 90 }, NOW).selected)).toEqual(["billing-stripe", "openai-dev", "paused", "stripe-prod"]);
  });
  it("by project, env, provider, names", () => {
    expect(names(selectKeys(KEYS, scope, { projectId: P.billing }, NOW).selected)).toEqual(["billing-stripe"]);
    expect(names(selectKeys(KEYS, scope, { env: "dev" }, NOW).selected)).toEqual(["openai-dev"]);
    expect(names(selectKeys(KEYS, scope, { provider: "Stripe" }, NOW).selected)).toEqual(["billing-stripe", "paused", "stripe-prod"]);
    expect(names(selectKeys(KEYS, scope, { names: ["OPENAI_API_KEY"] }, NOW).selected)).toEqual(["openai-dev"]);
    expect(names(selectKeys(KEYS, scope, { provider: "stripe", olderThanDays: 100 }, NOW).selected)).toEqual(["paused", "stripe-prod"]);
  });
  it("refuses an empty filter instead of meaning 'everything'", () => {
    expect(() => selectKeys(KEYS, scope, {}, NOW)).toThrow(/all: true/);
  });
  it("the plan lists where each new key goes and skips paused keys", () => {
    const sel = selectKeys(KEYS, scope, { provider: "stripe" }, NOW).selected;
    const plan = rotationPlan(sel, "rotate", (id) => (id === P.api ? "api" : "billing"), NOW);
    expect(plan.items.map((i) => i.name).sort()).toEqual(["billing-stripe", "stripe-prod"]);
    expect(plan.skipped.map((x) => x.name)).toEqual(["paused"]);
    expect(plan.skipped[0]!.reason).toMatch(/paused/);
    const sp = plan.items.find((i) => i.name === "stripe-prod")!;
    expect(sp.writesTo).toContain("vercel “Vercel” projectId=prj_1 as STRIPE_SECRET_KEY (redeploys)");
    expect(sp.ageDays).toBe(120);
    expect(plan.downtime).toMatch(/None expected/);
    expect(rotationPlan(sel, "kill", () => "api", NOW).downtime).toMatch(/revoked the moment/);
  });
});

// ── 5. reuse_connections authorization ──────────────────────────────────────

describe("reuse_connections authorization", () => {
  it("needs read on the source and write on the target environment", () => {
    expect(reuseAllowed(scope, P.api, P.billing, "prod")).toBeNull();
    expect(reuseAllowed(scope, P.billing, P.api, "prod")).toMatch(/can't write/);
    expect(reuseAllowed(scope, P.secret, P.billing, "prod")).toMatch(/no access to the source/);
    expect(reuseAllowed(scope, P.api, P.billing, "dev")).toMatch(/can't write/);
    expect(reuseAllowed(scope, P.api, P.api, "prod")).toMatch(/different projects/);
  });
  it("a folder-limited write grant doesn't allow writing the whole env", () => {
    const s = scopeOf([{ projectId: P.billing, env: "prod", path: "/payments/**", permission: "write" }, { projectId: P.api, env: "*", path: "/**", permission: "read" }]);
    expect(reuseAllowed(s, P.api, P.billing, "prod")).toMatch(/can't write/);
    expect(s.canWrite(P.billing, "prod", "/payments")).toBe(true);
  });
});

// ── 6. Request signing (the client secret never leaves the machine) ─────────

describe("MCP API signatures", () => {
  const secret = "s3cr3t-value-of-identity";
  const stored = sha256hex(secret);
  const req = { method: "POST", path: "/api/v1/mcp/overview", body: "{}" };
  const now = Date.now();
  const h = { client: "00000000-0000-4000-8000-0000000000aa", ts: String(now), nonce: "n".repeat(24), sig: "" };
  h.sig = signRequest(clientKeyFrom({ clientSecret: secret }).key, { ...req, ts: h.ts, nonce: h.nonce });
  it("verifies against the stored hash only", () => {
    expect(verifySignature(stored, h, req, now)).toBeNull();
    expect(canonicalRequest({ ...req, ts: h.ts, nonce: h.nonce })).not.toContain(secret);
  });
  it("rejects tampering, other bodies and old requests", () => {
    expect(verifySignature(stored, h, { ...req, body: '{"x":1}' }, now)).toBe("bad signature");
    expect(verifySignature(stored, h, { ...req, path: "/api/v1/mcp/rotate_all" }, now)).toBe("bad signature");
    expect(verifySignature(sha256hex("other"), h, req, now)).toBe("bad signature");
    expect(verifySignature(stored, h, req, now + 10 * 60_000)).toMatch(/window/);
  });
  it("token identities derive their id and key from the token", () => {
    const t = clientKeyFrom({ token: `kwi_00000000-0000-4000-8000-0000000000bb.${"a".repeat(43)}` });
    expect(t.clientId).toBe("00000000-0000-4000-8000-0000000000bb");
    expect(t.key).toBe(sha256hex("a".repeat(43)));
  });
  it("header parsing is strict", () => {
    const get = (m: Record<string, string>) => ({ get: (k: string) => m[k] ?? null });
    expect(readSigHeaders(get({ "x-keysquid-client": h.client, "x-keysquid-ts": h.ts, "x-keysquid-nonce": h.nonce, "x-keysquid-sig": h.sig }))).toEqual(h);
    expect(readSigHeaders(get({ "x-keysquid-client": "x", "x-keysquid-ts": h.ts, "x-keysquid-nonce": h.nonce, "x-keysquid-sig": h.sig }))).toBeNull();
  });
});
