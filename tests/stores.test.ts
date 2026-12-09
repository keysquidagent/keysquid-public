/** Secrets-manager destinations: HashiCorp Vault (KV v2) and Infisical. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getDestination } from "@/integrations/registry";

type Call = { method: string; url: string; headers: Record<string, string>; body: string };
let calls: Call[] = [];
let reply: (c: Call) => { status?: number; json?: unknown };

// Self-hosted URLs go through undici with the SSRF-safe agent; route both paths to the same fake.
const fake = async (input: string | URL, init: RequestInit = {}) => {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries((init.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
  const c: Call = { method: init.method ?? "GET", url: String(input), headers, body: typeof init.body === "string" ? init.body : "" };
  calls.push(c);
  const r = reply(c);
  return new Response(r.json === undefined ? "" : JSON.stringify(r.json), { status: r.status ?? 200, headers: { "content-type": "application/json" } });
};
vi.mock("undici", async (orig) => ({ ...(await orig<typeof import("undici")>()), fetch: (...a: Parameters<typeof fake>) => fake(...a) }));

beforeEach(() => {
  calls = [];
  vi.stubGlobal("fetch", fake);
});
afterEach(() => vi.unstubAllGlobals());

const ctx = (credential: Record<string, string>, config: Record<string, string>) => ({ credential, config, log: () => {} });

describe("HashiCorp Vault", () => {
  const d = getDestination("vault")!;
  const c = ctx({ token: "hvs.x" }, { address: "https://vault.example.com:8200/", namespace: "admin" });

  it("merge-patches only the managed keys", async () => {
    reply = () => ({ json: { data: { version: 4 } } });
    await d.setVariables(c, { mount: "secret", path: "apps/api/prod" }, { OPENAI_API_KEY: "sk-new" }, { redeploy: false });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ method: "PATCH", url: "https://vault.example.com:8200/v1/secret/data/apps/api/prod" });
    expect(calls[0]!.headers["content-type"]).toBe("application/merge-patch+json");
    expect(calls[0]!.headers["x-vault-token"]).toBe("hvs.x");
    expect(calls[0]!.headers["x-vault-namespace"]).toBe("admin");
    expect(JSON.parse(calls[0]!.body)).toEqual({ data: { OPENAI_API_KEY: "sk-new" } });
  });

  it("creates a missing path with cas=0 instead of overwriting", async () => {
    reply = (x) => (x.method === "PATCH" ? { status: 404, json: { errors: [] } } : { json: {} });
    await d.setVariables(c, { path: "apps/new" }, { K: "v" }, { redeploy: false });
    expect(calls.map((x) => x.method)).toEqual(["PATCH", "POST"]);
    expect(JSON.parse(calls[1]!.body)).toEqual({ data: { K: "v" }, options: { cas: 0 } });
  });

  it("rejects path traversal and private addresses", async () => {
    reply = () => ({ json: {} });
    await expect(d.setVariables(c, { path: "../sys/policy" }, { K: "v" }, { redeploy: false })).rejects.toThrow(/Invalid Vault path/);
    await expect(d.setVariables(ctx({ token: "t" }, { address: "https://127.0.0.1:8200" }), { path: "a" }, { K: "v" }, { redeploy: false })).rejects.toThrow(/non-public/);
  });
});

describe("Infisical", () => {
  const d = getDestination("infisical")!;
  it("logs in with Universal Auth, updates existing secrets and creates missing ones", async () => {
    reply = (x) => {
      if (x.url.endsWith("/universal-auth/login")) return { json: { accessToken: "inf-at", expiresIn: 7200, tokenType: "Bearer" } };
      if (x.method === "PATCH" && x.url.endsWith("/NEW_ONE")) return { status: 404, json: { message: "Secret not found" } };
      return { json: { secret: {} } };
    };
    await d.setVariables(ctx({ clientId: "cid", clientSecret: "cs" }, { region: "eu" }), { projectId: "p1", environment: "prod" }, { OPENAI_API_KEY: "sk-1", NEW_ONE: "v2" }, { redeploy: false });
    expect(calls[0]).toMatchObject({ method: "POST", url: "https://eu.infisical.com/api/v1/auth/universal-auth/login" });
    expect(JSON.parse(calls[0]!.body)).toEqual({ clientId: "cid", clientSecret: "cs" });
    expect(calls.slice(1).map((x) => `${x.method} ${new URL(x.url).pathname}`)).toEqual(["PATCH /api/v4/secrets/OPENAI_API_KEY", "PATCH /api/v4/secrets/NEW_ONE", "POST /api/v4/secrets/NEW_ONE"]);
    expect(calls[1]!.headers.authorization).toBe("Bearer inf-at");
    expect(JSON.parse(calls[1]!.body)).toEqual({ projectId: "p1", environment: "prod", secretPath: "/", secretValue: "sk-1", type: "shared" });
  });
});
