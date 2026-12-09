import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { KeysquidAuthError, KeysquidClient, KeysquidError } from "../src/index.js";

type Call = { method: string; url: URL; headers: Record<string, string>; body: unknown };

/** A tiny in-memory agent behind a fake fetch. */
function mockAgent() {
  const calls: Call[] = [];
  let tokenN = 0;
  const state = {
    expiresIn: 3600,
    valid: new Set<string>(),
    store: new Map<string, string>([
      ["/:DB_URL", "postgres://x"],
      ["/:API_KEY", "k1"],
      ["/sub:NESTED", "n"],
    ]),
    failures: [] as (number | "network")[],
    loginStatus: 200,
  };
  const json = (status: number, data: unknown) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
  const fetchFn = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers = Object.fromEntries(Object.entries((init?.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]));
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method: init?.method ?? "GET", url, headers, body });
    const f = state.failures.shift();
    if (f === "network") throw new TypeError("fetch failed");
    if (f) return json(f, { error: { message: "boom" } });
    const login = /^\/v1\/auth\/([a-z-]+)\/login$/.exec(url.pathname);
    if (login) {
      if (state.loginStatus !== 200) return json(state.loginStatus, { error: { message: "invalid credentials" } });
      const t = `kwt_tok${++tokenN}`;
      state.valid.add(t);
      return json(200, { accessToken: t, expiresIn: state.expiresIn, tokenType: "Bearer" });
    }
    const tok = (headers.authorization ?? "").replace(/^Bearer /, "");
    if (!state.valid.has(tok)) return json(401, { error: { message: "missing or expired access token" } });
    const path = url.searchParams.get("path") ?? "/";
    const m = /^\/v1\/secrets(?:\/([^/]+))?$/.exec(url.pathname);
    if (!m) return json(404, { error: { message: "not found" } });
    const key = m[1] ? decodeURIComponent(m[1]) : null;
    if ((init?.method ?? "GET") === "PUT" && key) {
      state.store.set(`${path}:${key}`, (body as { value: string }).value);
      return json(200, { ok: true, key, path, version: 2 });
    }
    const all = [...state.store].map(([k, value]) => {
      const [p, kk] = k.split(":") as [string, string];
      return { key: kk, value, path: p };
    });
    if (key) {
      const s = all.find((x) => x.key === key && x.path === path);
      return s ? json(200, { secret: s }) : json(404, { error: { message: "secret not found" } });
    }
    const recursive = url.searchParams.get("recursive") === "true";
    return json(200, { secrets: all.filter((s) => (recursive ? s.path.startsWith(path) : s.path === path)), warnings: [] });
  });
  return { fetchFn, calls, state };
}

const base = { agentUrl: "https://agent.test", project: "backend", env: "dev", retryBaseDelayMs: 1, logger: {} };

describe("KeysquidClient", () => {
  let m: ReturnType<typeof mockAgent>;
  beforeEach(() => {
    m = mockAgent();
  });

  it("logs in with universal auth and lists secrets", async () => {
    const c = new KeysquidClient({ ...base, auth: { universal: { clientId: "id", clientSecret: "sec" } }, fetch: m.fetchFn });
    const r = await c.listSecrets();
    expect(r.secrets.map((s) => s.key).sort()).toEqual(["API_KEY", "DB_URL"]);
    expect(m.calls[0]!.url.pathname).toBe("/v1/auth/universal/login");
    expect(m.calls[0]!.body).toEqual({ clientId: "id", clientSecret: "sec" });
    const q = m.calls[1]!.url.searchParams;
    expect(Object.fromEntries(q)).toEqual({ project: "backend", env: "dev", path: "/", recursive: "false", expand: "true", imports: "true" });
    expect(m.calls[1]!.headers.authorization).toBe("Bearer kwt_tok1");
  });

  it("supports token auth, recursive listing and overriding scope per call", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_abc.def" }, fetch: m.fetchFn });
    const r = await c.listSecrets({ project: "other", env: "prod", recursive: true });
    expect(r.secrets).toHaveLength(3);
    expect(m.calls[0]!.url.pathname).toBe("/v1/auth/token/login");
    expect(m.calls[0]!.body).toEqual({ token: "kwi_abc.def" });
    expect(m.calls[1]!.url.searchParams.get("project")).toBe("other");
    expect(m.calls[1]!.url.searchParams.get("recursive")).toBe("true");
  });

  it("gets and sets a secret, invalidating the cache", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    expect((await c.getSecret({ key: "DB_URL" })).value).toBe("postgres://x");
    expect((await c.getSecret({ key: "DB_URL" })).value).toBe("postgres://x");
    expect(m.calls.filter((x) => x.url.pathname === "/v1/secrets/DB_URL")).toHaveLength(1); // cached
    const r = await c.setSecret({ key: "DB_URL", value: "postgres://y", comment: "rotate" });
    expect(r).toEqual({ key: "DB_URL", path: "/", version: 2 });
    const put = m.calls.find((x) => x.method === "PUT")!;
    expect(put.body).toEqual({ value: "postgres://y", comment: "rotate" });
    expect((await c.getSecret({ key: "DB_URL" })).value).toBe("postgres://y");
  });

  it("encodes keys and paths", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await c.getSecret({ key: "NESTED", path: "/sub" });
    const call = m.calls.at(-1)!;
    expect(call.url.searchParams.get("path")).toBe("/sub");
  });

  it("throws a 404 KeysquidError for a missing secret without retrying", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await expect(c.getSecret({ key: "NOPE" })).rejects.toMatchObject({ status: 404, name: "KeysquidError" });
    expect(m.calls).toHaveLength(2);
  });

  it("caches with a TTL and can be disabled", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const c = new KeysquidClient({ ...base, cacheTtlSeconds: 10, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
      await c.listSecrets();
      await c.listSecrets();
      expect(m.calls.filter((x) => x.url.pathname === "/v1/secrets")).toHaveLength(1);
      vi.setSystemTime(Date.now() + 11_000);
      await c.listSecrets();
      expect(m.calls.filter((x) => x.url.pathname === "/v1/secrets")).toHaveLength(2);
      const nc = new KeysquidClient({ ...base, cacheTtlSeconds: 0, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
      await nc.listSecrets();
      await nc.listSecrets();
      expect(m.calls.filter((x) => x.url.pathname === "/v1/secrets")).toHaveLength(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it("returns copies from the cache (callers can't corrupt it)", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    const a = await c.listSecrets();
    a.secrets[0]!.value = "mutated";
    const b = await c.listSecrets();
    expect(b.secrets.some((s) => s.value === "mutated")).toBe(false);
  });

  it("refreshes the token before it expires", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      m.state.expiresIn = 120;
      const c = new KeysquidClient({ ...base, cacheTtlSeconds: 0, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
      await c.listSecrets();
      vi.setSystemTime(Date.now() + 110_000); // past the refresh point (120s - 12s), before expiry
      await c.listSecrets();
      expect(m.calls.filter((x) => x.url.pathname.endsWith("/login"))).toHaveLength(2);
      expect(m.calls.at(-1)!.headers.authorization).toBe("Bearer kwt_tok2");
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-logs in once when the agent says the token expired", async () => {
    const c = new KeysquidClient({ ...base, cacheTtlSeconds: 0, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await c.listSecrets();
    m.state.valid.clear(); // agent restarted / token revoked
    await c.listSecrets();
    expect(m.calls.map((x) => x.url.pathname)).toEqual(["/v1/auth/token/login", "/v1/secrets", "/v1/secrets", "/v1/auth/token/login", "/v1/secrets"]);
  });

  it("shares one login between concurrent calls", async () => {
    const c = new KeysquidClient({ ...base, cacheTtlSeconds: 0, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await Promise.all([c.listSecrets(), c.getSecret({ key: "DB_URL" }), c.listSecrets({ recursive: true })]);
    expect(m.calls.filter((x) => x.url.pathname.endsWith("/login"))).toHaveLength(1);
  });

  it("retries 5xx and network errors with backoff, then succeeds", async () => {
    m.state.failures = [503, "network", 502];
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await c.listSecrets();
    expect(m.calls).toHaveLength(5);
  });

  it("gives up after maxRetries", async () => {
    m.state.failures = [500, 500, 500];
    const c = new KeysquidClient({ ...base, maxRetries: 2, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    await expect(c.listSecrets()).rejects.toMatchObject({ status: 500 });
    expect(m.calls).toHaveLength(3);
  });

  it("does not retry 4xx and raises KeysquidAuthError on bad credentials", async () => {
    m.state.loginStatus = 401;
    const c = new KeysquidClient({ ...base, auth: { universal: { clientId: "a", clientSecret: "b" } }, fetch: m.fetchFn });
    const err = await c.listSecrets().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeysquidAuthError);
    expect((err as Error).message).not.toContain("b"); // never echoes the secret
    expect(m.calls).toHaveLength(1);
  });

  it("times out slow requests", async () => {
    const slow = vi.fn((_u: string | URL | Request, init?: RequestInit) => new Promise<Response>((_, rej) => init?.signal?.addEventListener("abort", () => rej(new DOMException("aborted", "AbortError")))));
    const c = new KeysquidClient({ ...base, timeoutMs: 20, maxRetries: 1, auth: { token: "kwi_x.y" }, fetch: slow as unknown as typeof fetch });
    await expect(c.listSecrets()).rejects.toThrow(/timed out after 20ms/);
    expect(slow).toHaveBeenCalledTimes(2);
  });

  it("loadIntoEnv keeps existing variables unless overwrite is set", async () => {
    const c = new KeysquidClient({ ...base, auth: { token: "kwi_x.y" }, fetch: m.fetchFn });
    const target: Record<string, string | undefined> = { API_KEY: "local" };
    expect((await c.loadIntoEnv({ target })).sort()).toEqual(["DB_URL"]);
    expect(target.API_KEY).toBe("local");
    await c.loadIntoEnv({ target, overwrite: true });
    expect(target.API_KEY).toBe("k1");
  });

  it("kubernetes auth re-reads the projected token file at each login", async () => {
    const dir = mkdtempSync(join(tmpdir(), "keysquid-"));
    const f = join(dir, "token");
    writeFileSync(f, "jwt-one\n");
    const c = new KeysquidClient({ ...base, cacheTtlSeconds: 0, auth: { kubernetes: { clientId: "kid", tokenPath: f } }, fetch: m.fetchFn });
    await c.listSecrets();
    expect(m.calls[0]!.url.pathname).toBe("/v1/auth/kubernetes/login");
    expect(m.calls[0]!.body).toEqual({ clientId: "kid", jwt: "jwt-one" });
    writeFileSync(f, "jwt-two");
    c.logout();
    await c.listSecrets();
    expect(m.calls[2]!.body).toEqual({ clientId: "kid", jwt: "jwt-two" });
  });

  it("oidc auth uses a jwtProvider and a configurable method", async () => {
    const c = new KeysquidClient({ ...base, auth: { oidc: { clientId: "oid", method: "jwt", jwtProvider: async () => "ey.jwt" } }, fetch: m.fetchFn });
    await c.listSecrets();
    expect(m.calls[0]!.url.pathname).toBe("/v1/auth/jwt/login");
    expect(m.calls[0]!.body).toEqual({ clientId: "oid", jwt: "ey.jwt" });
  });

  it("aws auth sends a signed GetCallerIdentity", async () => {
    const c = new KeysquidClient({ ...base, auth: { aws: { clientId: "aid", region: "us-west-2", credentials: { accessKeyId: "AKID", secretAccessKey: "s" } } }, fetch: m.fetchFn });
    await c.listSecrets();
    const b = m.calls[0]!.body as Record<string, string>;
    expect(m.calls[0]!.url.pathname).toBe("/v1/auth/aws/login");
    expect(b.clientId).toBe("aid");
    expect(b.iamHttpRequestMethod).toBe("POST");
    const h = JSON.parse(Buffer.from(b.iamRequestHeaders!, "base64").toString()) as Record<string, string>;
    expect(h.Host).toBe("sts.us-west-2.amazonaws.com");
    expect(h.Authorization).toMatch(/Credential=AKID\/\d{8}\/us-west-2\/sts\/aws4_request/);
  });

  it("aws auth resolves credentials from the environment", async () => {
    const old = { ...process.env };
    process.env.AWS_ACCESS_KEY_ID = "AKENV";
    process.env.AWS_SECRET_ACCESS_KEY = "x";
    process.env.AWS_SESSION_TOKEN = "sess";
    try {
      const c = new KeysquidClient({ ...base, auth: { aws: { clientId: "aid", region: "eu-central-1" } }, fetch: m.fetchFn });
      await c.listSecrets();
      const h = JSON.parse(Buffer.from((m.calls[0]!.body as Record<string, string>).iamRequestHeaders!, "base64").toString()) as Record<string, string>;
      expect(h.Authorization).toContain("Credential=AKENV/");
      expect(h["X-Amz-Security-Token"]).toBe("sess");
    } finally {
      process.env = old;
    }
  });

  it("validates construction", () => {
    expect(() => new KeysquidClient({ agentUrl: "ftp://x", auth: { token: "t" } })).toThrow(KeysquidError);
    expect(() => new KeysquidClient({ agentUrl: "https://u:p@x", auth: { token: "t" } })).toThrow(/credentials/);
  });

  it("requires project and env", async () => {
    const c = new KeysquidClient({ agentUrl: "https://a", auth: { token: "t" }, fetch: m.fetchFn, logger: {} });
    const saved = [process.env.KEYSQUID_PROJECT, process.env.KEYSQUID_ENV];
    await expect(c.listSecrets()).rejects.toThrow(/project and env/);
    expect(saved).toBeDefined();
  });

  it("fromEnv reads the CLI's variables", () => {
    const old = { ...process.env };
    process.env.KEYSQUID_AGENT_URL = "https://agent.example";
    process.env.KEYSQUID_CLIENT_ID = "cid";
    process.env.KEYSQUID_CLIENT_SECRET = "cs";
    delete process.env.KEYSQUID_TOKEN;
    try {
      expect(KeysquidClient.fromEnv({ logger: {} }).agentUrl).toBe("https://agent.example");
    } finally {
      process.env = old;
    }
  });
});
