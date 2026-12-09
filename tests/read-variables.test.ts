/**
 * Smart setup's import: readVariables per platform against fakes of their
 * documented APIs. Platforms that keep secret values write-only must come
 * back as names with a null value, never as a masked or digest "value".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { getDestination } from "@/integrations/registry";
import type { DestinationContext } from "@/integrations/types";

type Call = { method: string; url: URL; headers: Record<string, string>; body: string };
type Route = (c: Call) => { status?: number; json?: unknown } | undefined;

let calls: Call[] = [];
let routes: Route[] = [];

beforeEach(() => {
  calls = [];
  routes = [];
  vi.stubGlobal("fetch", async (input: URL | string, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries((init.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
    const call: Call = { method: init.method ?? "GET", url, headers, body: typeof init.body === "string" ? init.body : "" };
    calls.push(call);
    for (const r of routes) {
      const out = r(call);
      if (out) return new Response(out.json === undefined ? "" : JSON.stringify(out.json), { status: out.status ?? 200, headers: { "content-type": "application/json" } });
    }
    return new Response(JSON.stringify({ error: "no fake route", path: url.pathname }), { status: 599 });
  });
});
afterEach(() => vi.unstubAllGlobals());

const on = (method: string, match: string | RegExp, reply: (c: Call) => { status?: number; json?: unknown }): void => {
  routes.push((c) => (c.method === method && (typeof match === "string" ? c.url.href.startsWith(match) : match.test(c.url.href)) ? reply(c) : undefined));
};
const dctx = (credential: Record<string, string>, config: Record<string, string> = {}): DestinationContext => ({ credential, config, log: () => {} });
const read = (id: string, c: DestinationContext, target: Record<string, string>) => getDestination(id)!.readVariables!(c, target);

describe("readVariables", () => {
  it("Railway: rendered values of one service; references stay names only; RAILWAY_* skipped", async () => {
    on("POST", "https://backboard.railway.com/graphql/v2", (c) => {
      const b = JSON.parse(c.body);
      expect(b.query).toContain("variables(projectId: $p, environmentId: $e, serviceId: $s");
      expect(b.variables).toEqual({ p: "prj", e: "env", s: "svc" });
      const unrendered = b.query.includes("unrendered: true");
      return {
        json: {
          data: {
            variables: unrendered
              ? { OPENAI_API_KEY: "sk-proj-abc", PORT: "3000", DATABASE_URL: "${{Postgres.DATABASE_URL}}", RAILWAY_PUBLIC_DOMAIN: "x" }
              : { OPENAI_API_KEY: "sk-proj-abc", PORT: "3000", DATABASE_URL: "postgres://u:p@h/db", RAILWAY_PUBLIC_DOMAIN: "web.up.railway.app" },
          },
        },
      };
    });
    expect(await read("railway", dctx({ token: "t" }, { tokenType: "workspace" }), { projectId: "prj", environmentId: "env", serviceId: "svc" })).toEqual([
      { key: "OPENAI_API_KEY", value: "sk-proj-abc" },
      { key: "PORT", value: "3000" },
      { key: "DATABASE_URL", value: null, reference: true },
    ]);
    expect(calls[0]!.headers.authorization).toBe("Bearer t");
  });

  it("Railway: a project token goes in the Project-Access-Token header, never as a Bearer token", async () => {
    on("POST", "https://backboard.railway.com/graphql/v2", () => ({ json: { data: { variables: { PORT: "3000" } } } }));
    expect(await read("railway", dctx({ token: "pt" }, { tokenType: "project" }), { projectId: "prj", environmentId: "env", serviceId: "svc" })).toEqual([{ key: "PORT", value: "3000" }]);
    expect(calls[0]!.headers["project-access-token"]).toBe("pt");
    expect(calls[0]!.headers.authorization).toBeUndefined();
  });

  it("Railway: the default token type is a project token", () => {
    const def = getDestination("railway")!;
    expect(def.connectFields.find((f) => f.key === "tokenType")?.default).toBe("project");
  });

  it("Vercel: production only, plain or decrypted values only; sensitive and still-encrypted ones are names only", async () => {
    on("GET", "https://api.vercel.com/v9/projects/prj/env", (c) => {
      expect(c.url.searchParams.get("decrypt")).toBe("true");
      expect(c.url.searchParams.get("teamId")).toBe("team_1");
      return {
        json: {
          envs: [
            { key: "API_URL", value: "https://preview.example", type: "plain", target: ["preview"] },
            { key: "API_URL", value: "https://prod.example", type: "plain", target: ["production"] },
            { key: "STRIPE_SECRET_KEY", value: "", type: "sensitive", target: ["production"] },
            { key: "OPENAI_API_KEY", value: "sk-proj-dec", type: "encrypted", decrypted: true, target: ["production", "preview"] },
            { key: "STILL_ENCRYPTED", value: "eyJ2IjoiY2lwaGVydGV4dCJ9", type: "encrypted", target: ["production"] },
            { key: "PREVIEW_ONLY", value: "https://preview-db", type: "plain", target: ["preview", "development"] },
          ],
        },
      };
    });
    const out = await read("vercel", dctx({ token: "v" }, { teamId: "team_1" }), { projectId: "prj" });
    expect(out).toEqual([
      { key: "API_URL", value: "https://prod.example" },
      { key: "STRIPE_SECRET_KEY", value: null },
      { key: "OPENAI_API_KEY", value: "sk-proj-dec" },
      { key: "STILL_ENCRYPTED", value: null },
    ]);
  });

  it("Render: pages through env vars", async () => {
    const page1 = Array.from({ length: 100 }, (_, i) => ({ envVar: { key: `K${i}`, value: `v${i}` }, cursor: `c${i}` }));
    on("GET", "https://api.render.com/v1/services/srv-1/env-vars", (c) => (c.url.searchParams.get("cursor") === "c99" ? { json: [{ envVar: { key: "LAST", value: "x" }, cursor: "end" }] } : { json: page1 }));
    const out = await read("render", dctx({ apiKey: "r" }), { serviceId: "srv-1" });
    expect(out).toHaveLength(101);
    expect(out.at(-1)).toEqual({ key: "LAST", value: "x" });
  });

  it("Netlify: production (or all) context; secret values are masked, so null", async () => {
    on("GET", "https://api.netlify.com/api/v1/accounts/team/env", (c) => {
      expect(c.url.searchParams.get("site_id")).toBe("site1");
      return {
        json: [
          { key: "PUBLIC_URL", is_secret: false, values: [{ value: "https://dev", context: "dev" }, { value: "https://prod", context: "production" }] },
          { key: "API_KEY", is_secret: true, values: [{ value: "****", context: "all" }] },
          { key: "DEV_ONLY", is_secret: false, values: [{ value: "http://localhost", context: "dev" }, { value: "x", context: "branch-deploy" }] },
        ],
      };
    });
    expect(await read("netlify", dctx({ token: "n" }), { accountId: "team", siteId: "site1" })).toEqual([
      { key: "PUBLIC_URL", value: "https://prod" },
      { key: "API_KEY", value: null },
    ]);
  });

  it("Heroku: config vars, minus the ones add-ons manage", async () => {
    on("GET", "https://api.heroku.com/apps/my-app/config-vars", (c) => {
      expect(c.headers.accept).toContain("application/vnd.heroku+json");
      return { json: { DATABASE_URL: "postgres://u:p@h/db", OPENAI_API_KEY: "sk-proj-h", EMPTY: null } };
    });
    on("GET", "https://api.heroku.com/apps/my-app/addons", () => ({ json: [{ name: "postgresql-1", config_vars: ["DATABASE_URL"] }] }));
    expect(await read("heroku", dctx({ token: "h" }), { app: "my-app" })).toEqual([
      { key: "OPENAI_API_KEY", value: "sk-proj-h" },
      { key: "EMPTY", value: null },
    ]);
  });

  it("Fly, GitHub Actions and Supabase Functions: names only", async () => {
    on("GET", "https://api.machines.dev/v1/apps/app1/secrets", () => ({ json: [{ label: "OPENAI_API_KEY", digest: "abc" }, { name: "DATABASE_URL" }] }));
    expect(await read("fly", dctx({ token: "FlyV1 fm2_x" }), { app: "app1" })).toEqual([
      { key: "OPENAI_API_KEY", value: null },
      { key: "DATABASE_URL", value: null },
    ]);
    on("GET", "https://api.github.com/repos/acme/web/actions/secrets", () => ({ json: { total_count: 1, secrets: [{ name: "STRIPE_SECRET_KEY" }] } }));
    expect(await read("github-actions", dctx({ token: "g" }), { repo: "acme/web" })).toEqual([{ key: "STRIPE_SECRET_KEY", value: null }]);
    for (const repo of ["../evil", "../..", "acme/..", "acme/.", "./x"]) await expect(read("github-actions", dctx({ token: "g" }), { repo })).rejects.toThrow(/owner\/name/);
    on("GET", "https://api.supabase.com/v1/projects/ref1/secrets", () => ({ json: [{ name: "RESEND_API_KEY", value: "4f6a…sha256digest" }] }));
    expect(await read("supabase-functions", dctx({ token: "s" }), { projectRef: "ref1" })).toEqual([{ key: "RESEND_API_KEY", value: null }]);
  });

  it("GitHub Actions can list repositories to pick from", async () => {
    on("GET", "https://api.github.com/user/repos", () => ({ json: [{ full_name: "acme/web", owner: { login: "acme" } }] }));
    expect(await getDestination("github-actions")!.discover!(dctx({ token: "g" }))).toEqual([{ label: "acme/web", group: "acme", target: { repo: "acme/web" } }]);
  });
});
