import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { readFileSync } from "node:fs";

/**
 * Key gateway: your apps never hold the real key.
 *
 * Instead of writing OPENAI_API_KEY into Railway, point the app at the agent
 * (OPENAI_BASE_URL=http://keysquid-agent:8787/openai/v1) and give it a gateway
 * token as its "API key". The agent checks the token, checks the method and
 * path against what you allowed, swaps in the live key and forwards the
 * request over TLS. A leaked gateway token is useless outside your network,
 * only reaches the endpoints you listed, and is rate-limited; rotation needs
 * no redeploys because the key never leaves the agent.
 *
 * Routes are configured in the agent's own environment (KEYSQUID_GATEWAY or
 * KEYSQUID_GATEWAY_FILE), never by Keysquid's servers:
 *
 *   { "routes": [ { "name": "openai", "provider": "openai", "secret": "<key id from Keysquid>",
 *                   "clients": ["api", "worker"],
 *                   "allow": ["POST /v1/chat/completions", "POST /v1/responses", "GET /v1/models"],
 *                   "rpm": 600 } ] }
 *
 * Tokens are derived from the agent's private key (no token store to leak):
 *   docker exec keysquid-agent /nodejs/bin/node /app/keysquid-agent.mjs gateway-token openai api
 */

export type Profile = {
  upstream: string;
  inject: (values: Record<string, string>) => Record<string, string>;
};

const bearer = (k: string) => (v: Record<string, string>) => ({ authorization: `Bearer ${v[k] ?? ""}` });
const header = (h: string, k: string) => (v: Record<string, string>) => ({ [h]: v[k] ?? "" });
const basic = (u: (v: Record<string, string>) => string, p: string) => (v: Record<string, string>) => ({ authorization: `Basic ${Buffer.from(`${u(v)}:${v[p] ?? ""}`).toString("base64")}` });

/** How each provider's key is presented upstream. Providers whose key goes in the URL aren't supported. */
export const PROFILES: Record<string, Profile> = {
  openai: { upstream: "https://api.openai.com", inject: bearer("apiKey") },
  openrouter: { upstream: "https://openrouter.ai/api", inject: bearer("apiKey") },
  anthropic: { upstream: "https://api.anthropic.com", inject: header("x-api-key", "apiKey") },
  gemini: { upstream: "https://generativelanguage.googleapis.com", inject: header("x-goog-api-key", "apiKey") },
  pinecone: { upstream: "https://api.pinecone.io", inject: header("api-key", "apiKey") },
  stripe: { upstream: "https://api.stripe.com", inject: bearer("secretKey") },
  cloudflare: { upstream: "https://api.cloudflare.com", inject: bearer("token") },
  "github-app": { upstream: "https://api.github.com", inject: bearer("token") },
  sendgrid: { upstream: "https://api.sendgrid.com", inject: bearer("apiKey") },
  resend: { upstream: "https://api.resend.com", inject: bearer("apiKey") },
  mailgun: { upstream: "https://api.mailgun.net", inject: basic(() => "api", "apiKey") },
  datadog: { upstream: "https://api.datadoghq.com", inject: header("dd-api-key", "apiKey") },
  twilio: { upstream: "https://api.twilio.com", inject: basic((v) => v.sid ?? "", "secret") },
};

export type Route = {
  name: string;
  /** Pinned here, never taken from Keysquid: decides where the real key is sent and how. */
  provider: string;
  secret: string;
  clients: string[];
  /** "METHOD /path" entries; a trailing * matches a prefix. Empty = nothing allowed. */
  allow: string[];
  /** Requests per minute per client (default 600). */
  rpm?: number;
  /** Override the provider's API base, e.g. https://api.eu.mailgun.net. Must be https. */
  upstream?: string;
};

export type GatewayConfig = { routes: Route[]; epoch?: number };

export function parseGatewayConfig(raw: string): GatewayConfig {
  const c = JSON.parse(raw) as GatewayConfig;
  if (!c || !Array.isArray(c.routes)) throw new Error("gateway config needs a routes array");
  const names = new Set<string>();
  for (const r of c.routes) {
    if (!/^[a-z0-9-]{1,40}$/.test(r.name ?? "")) throw new Error(`gateway route name "${r.name}" must be lowercase letters, digits or dashes`);
    if (r.name === "v1" || r.name === "healthz") throw new Error(`gateway route name "${r.name}" is reserved`);
    if (names.has(r.name)) throw new Error(`gateway route "${r.name}" is listed twice`);
    names.add(r.name);
    if (!PROFILES[r.provider as string]) throw new Error(`gateway route "${r.name}": "provider" must be one of ${Object.keys(PROFILES).join(", ")}`);
    if (!/^[0-9a-f-]{36}$/i.test(r.secret ?? "")) throw new Error(`gateway route "${r.name}": "secret" must be the key's id from Keysquid`);
    if (!Array.isArray(r.clients) || !r.clients.length || r.clients.some((x) => !/^[a-z0-9-]{1,40}$/.test(x))) throw new Error(`gateway route "${r.name}": list clients by name (lowercase letters, digits, dashes)`);
    if (!Array.isArray(r.allow) || r.allow.some((a) => !/^(GET|POST|PUT|PATCH|DELETE|HEAD|\*) \/\S*$/.test(a))) throw new Error(`gateway route "${r.name}": allow entries look like "POST /v1/chat/completions"`);
    if (r.upstream && !/^https:\/\/[^/?#]+(\/[^?#]*)?$/.test(r.upstream)) throw new Error(`gateway route "${r.name}": upstream must be an https URL`);
  }
  return c;
}

/** Deterministic per-client token: kwg_<route>.<client>.<mac>. */
export function gatewayKey(agentPrivateKeyB64u: string): Buffer {
  return Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-gateway"), Buffer.from("keywheel/gateway/v1"), 32));
}

export function tokenFor(key: Buffer, route: string, client: string, epoch = 0): string {
  const mac = createHmac("sha256", key).update(`${epoch}|${route}|${client}`).digest("base64url").slice(0, 43);
  return `kwg_${route}.${client}.${mac}`;
}

export function checkToken(key: Buffer, token: string, epoch = 0): { route: string; client: string } | null {
  const m = /^kwg_([a-z0-9-]{1,40})\.([a-z0-9-]{1,40})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!m) return null;
  const want = Buffer.from(tokenFor(key, m[1]!, m[2]!, epoch));
  const got = Buffer.from(token);
  return want.length === got.length && timingSafeEqual(want, got) ? { route: m[1]!, client: m[2]! } : null;
}

/** Where a client may have put its token: wherever its SDK puts the API key. */
function presentedToken(h: IncomingMessage["headers"]): string {
  const auth = String(h.authorization ?? "");
  if (/^bearer /i.test(auth)) return auth.slice(7).trim();
  if (/^basic /i.test(auth)) {
    const dec = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
    return dec.slice(dec.indexOf(":") + 1);
  }
  for (const k of ["x-keysquid-token", "x-api-key", "x-goog-api-key", "api-key", "dd-api-key"]) if (h[k]) return String(h[k]);
  return "";
}

/** "POST /v1/x" matches exactly; "GET /v1/files/*" matches anything below /v1/files/ (whole segments only). */
export function allowed(rules: string[], method: string, path: string): boolean {
  return rules.some((r) => {
    const sp = r.indexOf(" ");
    const m = r.slice(0, sp);
    const p = r.slice(sp + 1);
    if (m !== "*" && m !== method) return false;
    if (!p.endsWith("*")) return path === p;
    const base = p.slice(0, -1);
    return base.endsWith("/") ? path.startsWith(base) && path.length > base.length : path === base || path.startsWith(base + "/");
  });
}

const HOP = new Set(["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length"]);
const CLIENT_AUTH = new Set(["authorization", "x-api-key", "x-goog-api-key", "api-key", "dd-api-key", "x-keysquid-token", "cookie"]);

export type GatewayDeps = {
  config: GatewayConfig;
  key: Buffer;
  /** Provider id Keysquid has for the secret behind a route (must match the pinned one). */
  providerOf(secretId: string): Promise<string | null>;
  /** Live key values for a secret, only if the agent can vouch for them (decrypted inside the agent). */
  valuesOf(secretId: string): Promise<Record<string, string> | null>;
  log(msg: string, extra?: Record<string, unknown>): void;
  now?: () => number;
  /** Tests point this at a local server. */
  upstreamOverride?: (route: Route, profile: Profile) => string;
};

export type Handler = (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;

/** HTTP(S) server for the agent's local API: key gateway routes, plus `extra` (the secrets API) under /v1/. */
export function startAgentServer(handlers: { gateway?: Handler; secrets?: Handler }, o: { port: number; host: string; tlsCert?: string; tlsKey?: string }): Server {
  const handler: Handler = (req, res) => {
    const path = (req.url ?? "/").split("?")[0]!;
    if (path === "/healthz") return void res.writeHead(200).end("ok");
    // /v1/… is the secrets API (incl. PKI, SSH and KMS); EST clients hard-code /.well-known/est/.
    if ((path.startsWith("/v1/") || path.startsWith("/.well-known/est/")) && handlers.secrets) return handlers.secrets(req, res);
    if (handlers.gateway) return handlers.gateway(req, res);
    res.writeHead(404, { "content-type": "application/json" }).end('{"error":{"message":"not found"}}');
  };
  const server = o.tlsCert && o.tlsKey ? createHttpsServer({ cert: readFileSync(o.tlsCert), key: readFileSync(o.tlsKey) }, handler) : createHttpServer(handler);
  server.listen(o.port, o.host);
  return server;
}

export function startGateway(deps: GatewayDeps, o: { port: number; host: string; tlsCert?: string; tlsKey?: string }): Server {
  return startAgentServer({ gateway: gatewayHandler(deps) }, o);
}

export function gatewayHandler(deps: GatewayDeps): Handler {
  const now = deps.now ?? Date.now;
  const routes = new Map(deps.config.routes.map((r) => [r.name, r]));
  const cache = new Map<string, { values: Record<string, string>; provider: string; at: number }>();
  const hits = new Map<string, number[]>();

  async function live(secretId: string, fresh = false) {
    const c = cache.get(secretId);
    if (c && !fresh && now() - c.at < 20_000) return c;
    const [provider, values] = await Promise.all([deps.providerOf(secretId), deps.valuesOf(secretId)]);
    if (!provider || !values) return null;
    const entry = { values, provider, at: now() };
    cache.set(secretId, entry);
    return entry;
  }

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const started = now();
    const fail = (status: number, msg: string, extra: Record<string, unknown> = {}) => {
      res.writeHead(status, { "content-type": "application/json", "x-keysquid-gateway": "refused" }).end(JSON.stringify({ error: { message: `Keysquid gateway: ${msg}`, type: "keysquid_gateway" } }));
      deps.log("gateway refused", { status, reason: msg, method: req.method, ...extra });
    };
    try {
      const rawPath = (req.url ?? "/").split("?")[0]!;
      // Check the raw path: URL parsing would quietly resolve ../ and %2e%2e first.
      if (/%2e|%2f|%5c|\\|\/\.\.?(\/|$)/i.test(rawPath)) return fail(400, "path not allowed");
      const url = new URL(req.url ?? "/", "http://gateway.local");
      if (url.pathname === "/healthz") return void res.writeHead(200).end("ok");
      const [, routeName, ...restParts] = url.pathname.split("/");
      const route = routes.get(routeName ?? "");
      if (!route) return fail(404, "unknown route");
      const rest = "/" + restParts.join("/");
      if (rest.split("/").some((seg) => seg === ".." || seg === ".") || /%2e|%2f|%5c|\\/i.test(rest)) return fail(400, "path not allowed", { route: route.name });

      const who = checkToken(deps.key, presentedToken(req.headers), deps.config.epoch ?? 0);
      if (!who || who.route !== route.name || !route.clients.includes(who.client)) return fail(401, "invalid gateway token for this route", { route: route.name });
      const method = (req.method ?? "GET").toUpperCase();
      if (!allowed(route.allow, method, rest)) return fail(403, `${method} ${rest} isn't allowed on this route`, { route: route.name, client: who.client });

      const rpm = route.rpm ?? 600;
      const k = `${route.name}|${who.client}`;
      const t = now();
      const w = (hits.get(k) ?? []).filter((x) => t - x < 60_000);
      if (w.length >= rpm) return fail(429, `more than ${rpm} requests a minute for client ${who.client}`, { route: route.name });
      w.push(t);
      hits.set(k, w);

      const entry = await live(route.secret);
      if (!entry) return fail(503, "no live key for this route yet", { route: route.name });
      if (entry.provider !== route.provider) return fail(503, "this route's key belongs to a different provider than configured", { route: route.name, reported: entry.provider });
      const profile = PROFILES[route.provider]!;

      const base = new URL(deps.upstreamOverride?.(route, profile) ?? route.upstream ?? profile.upstream);
      const target = new URL(base.toString().replace(/\/$/, "") + rest + url.search);
      if (target.origin !== base.origin) return fail(400, "path not allowed", { route: route.name });

      const headers: Record<string, string | string[]> = {};
      for (const [h, v] of Object.entries(req.headers)) if (v !== undefined && !HOP.has(h) && !CLIENT_AUTH.has(h) && !h.startsWith("x-forwarded")) headers[h] = v as string;
      Object.assign(headers, profile.inject(entry.values), { host: target.host });

      const send = target.protocol === "https:" ? httpsRequest : httpRequest;
      const up = send(target, { method, headers, timeout: 600_000 }, (ur) => {
        if (ur.statusCode === 401) cache.delete(route.secret); // rotated under us: refetch next time
        const out: Record<string, string | string[]> = {};
        for (const [h, v] of Object.entries(ur.headers)) if (v !== undefined && !HOP.has(h) && h !== "set-cookie") out[h] = v as string;
        res.writeHead(ur.statusCode ?? 502, { ...out, "x-keysquid-gateway": route.name });
        ur.pipe(res);
        ur.on("end", () => deps.log("gateway", { route: route.name, client: who.client, method, path: rest, status: ur.statusCode, ms: now() - started }));
      });
      up.on("timeout", () => up.destroy(new Error("upstream timed out")));
      up.on("error", (e) => {
        if (!res.headersSent) fail(502, `upstream error: ${e.message}`, { route: route.name });
        else res.destroy();
      });
      req.pipe(up);
    } catch (e) {
      deps.log("gateway error", { error: (e as Error).message.slice(0, 300) });
      if (!res.headersSent) fail(500, "internal error (see the agent's logs)");
    }
  };

  return handler;
}
