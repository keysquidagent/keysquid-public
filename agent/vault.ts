import { createHmac, hkdfSync, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage, type IncomingHttpHeaders, type ServerResponse, type Server } from "node:http";
import { request as httpsRequest } from "node:https";
import { connect as netConnect, type Socket } from "node:net";
import { TLSSocket, createSecureContext, createServer as createTlsServer, type SecureContext } from "node:tls";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Duplex } from "node:stream";
import { openJson, publicKeyFromRaw, sealJson } from "../src/lib/crypto/vault";
import { createCa, issueCertificate } from "../src/lib/pki";
import { resolvePublic } from "../src/integrations/ssrf";
import type { EngineDeps } from "../src/engine/deps";
import type { JobRow } from "../src/engine/store";
import type { IdentityRow } from "../src/engine/store";
import {
  authHeaders,
  hostMatches,
  parseServiceConfig,
  ruleAllows,
  SESSION_TOKEN_RE,
  underPrefix,
  vaultCtx,
  type VaultBundleRow,
  type VaultRequestLog,
  type VaultServiceConfig,
  type VaultServiceRow,
  type VaultSessionRow,
  type VaultState,
} from "../src/engine/vault-types";
import { HttpError } from "./http-error";

/**
 * Agent Vault proxy: AI agents use APIs and MCP servers without holding the
 * credential.
 *
 *   keysquid agent-vault run --bundle code-review -- claude
 *
 * starts the AI agent with HTTPS_PROXY pointing here and a session token as
 * the proxy password. For hosts in the session's bundle, this proxy
 * terminates TLS with a certificate from its own local CA (trusted only by
 * that process, through NODE_EXTRA_CA_CERTS and friends), strips whatever
 * credential the client sent, adds the real one and forwards the request
 * over verified TLS. Everything else is tunnelled untouched, or refused when
 * the bundle is strict.
 *
 * Security properties:
 * - Credentials are opened here and only here. They are sealed in the
 *   browser together with their host, so Keysquid can't point one at another
 *   host. With KEYSQUID_APPROVERS set, services and bundles must also carry
 *   the owner's passkey signature.
 * - Session tokens are HMACs under a key derived from this agent's private
 *   key. Keysquid's servers never see them and can't mint one; they can
 *   only revoke a session (picked up within seconds).
 * - The proxy only connects to public addresses (no reaching into your
 *   network through it), pinned after DNS lookup.
 * - Keysquid receives metadata only (time, host, method, status). The full
 *   request line goes to this agent's own logs.
 *
 * Environment:
 *   KEYSQUID_VAULT_PORT        listen port (proxy is off unless set; 8788 is typical)
 *   KEYSQUID_VAULT_HOST        listen address (default 127.0.0.1)
 *   KEYSQUID_VAULT_PUBLIC_URL  how AI agents reach it (default http://<host>:<port>)
 *   KEYSQUID_VAULT_TLS_CERT / KEYSQUID_VAULT_TLS_KEY   serve the proxy itself over TLS
 */

type Log = (msg: string, extra?: Record<string, unknown>) => void;
type Call = (op: string, args: unknown[]) => Promise<unknown>;

type OpenService = { row: VaultServiceRow; cfg: VaultServiceConfig };
/** `host` is the CONNECT target, already matched against the service: never taken from a header the client controls. */
type Ctx = { session: VaultSessionRow; bundle: VaultBundleRow; service: OpenService; host: string };

const REFRESH_MS = 10_000;
const MAX_TUNNELS_PER_SESSION = 256;
const HOP = ["connection", "keep-alive", "proxy-authorization", "proxy-connection", "proxy-authenticate", "te", "trailer", "upgrade", "host"];

export type VaultSessionGrant = {
  sessionId: string;
  token: string;
  expiresAt: string;
  proxyUrl: string;
  caPem: string;
  bundle: string;
  /** Placeholder values for the AI agent's environment, so its tools send an auth header for the proxy to replace. */
  env: Record<string, string>;
};

export function createVault(o: {
  deps: EngineDeps;
  call: Call;
  workspaceId: string;
  agentPrivateKey: string;
  dataDir: string;
  publicUrl: string;
  log: Log;
  now?: () => number;
}) {
  const d = o.deps;
  const now = o.now ?? Date.now;
  const macKey = Buffer.from(hkdfSync("sha256", Buffer.from(o.agentPrivateKey, "base64url"), Buffer.from("keywheel-vault"), Buffer.from("keywheel/vault-session/v1"), 32));
  const mac = (body: string) => createHmac("sha256", macKey).update(body).digest("base64url");

  let state: VaultState = { services: [], bundles: [], sessions: [] };
  let opened = new Map<string, OpenService>();
  let bundles = new Map<string, VaultBundleRow>();
  let sessions = new Map<string, VaultSessionRow>();
  /** Sessions minted here and not yet seen in the control plane's state. */
  const minted = new Map<string, VaultSessionRow>();
  const tunnels = new Map<string, number>();
  const pending: VaultRequestLog[] = [];
  const counted = new Map<string, number>();

  // ── State from the control plane, checked here ─────────────────────────────
  async function refresh() {
    const s = (await o.call("vaultState", [])) as VaultState;
    const nextOpen = new Map<string, OpenService>();
    for (const row of s.services ?? []) {
      if (row.workspaceId !== o.workspaceId) continue;
      if (d.approvals) {
        const refused = d.approvals.check({ kind: "vaultservice", row });
        if (refused) {
          o.log("vault: service not usable", { service: row.name, reason: refused });
          continue;
        }
      }
      try {
        const cfg = parseServiceConfig(openJson(d.keys, row.configSealed, vaultCtx(row.id)));
        nextOpen.set(row.id, { row, cfg });
      } catch (e) {
        o.log("vault: service unreadable", { service: row.name, reason: (e as Error).message.slice(0, 200) });
      }
    }
    const nextBundles = new Map<string, VaultBundleRow>();
    for (const b of s.bundles ?? []) {
      if (b.workspaceId !== o.workspaceId) continue;
      if (d.approvals) {
        const refused = d.approvals.check({ kind: "vaultbundle", row: b });
        if (refused) {
          o.log("vault: bundle not usable", { bundle: b.name, reason: refused });
          continue;
        }
      }
      nextBundles.set(b.id, b);
    }
    const nextSessions = new Map<string, VaultSessionRow>();
    for (const x of s.sessions ?? []) {
      if (x.workspaceId !== o.workspaceId) continue;
      nextSessions.set(x.id, { ...x, expiresAt: new Date(x.expiresAt), revokedAt: x.revokedAt ? new Date(x.revokedAt) : null });
      minted.delete(x.id);
    }
    state = s;
    opened = nextOpen;
    bundles = nextBundles;
    sessions = nextSessions;
  }

  function sessionFor(token: string): { session: VaultSessionRow; bundle: VaultBundleRow } | null {
    const m = SESSION_TOKEN_RE.exec(token);
    if (!m) return null;
    const [, id, expStr, got] = m;
    const session = sessions.get(id!) ?? minted.get(id!);
    if (!session || session.revokedAt) return null;
    const exp = Number(expStr) * 1000;
    if (exp < now() || session.expiresAt.getTime() < now()) return null;
    const want = Buffer.from(mac(`${id}.${session.bundleId}.${expStr}`));
    const g = Buffer.from(got!);
    if (want.length !== g.length || !timingSafeEqual(want, g)) return null;
    const bundle = bundles.get(session.bundleId);
    if (!bundle) return null;
    return { session, bundle };
  }

  function servicesOf(bundle: VaultBundleRow): OpenService[] {
    return bundle.serviceIds.map((id) => opened.get(id)).filter((x): x is OpenService => !!x);
  }

  function mintToken(id: string, bundleId: string, expiresAt: Date) {
    const exp = String(Math.floor(expiresAt.getTime() / 1000)).padStart(10, "0");
    return `kwv_${id}.${exp}.${mac(`${id}.${bundleId}.${exp}`)}`;
  }

  function placeholderEnv(bundle: VaultBundleRow): Record<string, string> {
    const env: Record<string, string> = {};
    for (const s of servicesOf(bundle)) if (s.row.envVar && /^[A-Z_][A-Z0-9_]{0,63}$/.test(s.row.envVar)) env[s.row.envVar] = `kw-vault-placeholder-${s.row.name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
    return env;
  }

  function grant(session: VaultSessionRow, bundle: VaultBundleRow, token: string): VaultSessionGrant {
    return { sessionId: session.id, token, expiresAt: session.expiresAt.toISOString(), proxyUrl: o.publicUrl, caPem: ca!.certPem, bundle: bundle.name, env: placeholderEnv(bundle) };
  }

  // ── Local CA (trusted only by the AI agent's process) ──────────────────────
  let ca: { certPem: string; keyPem: string } | null = null;
  const leafCache = new Map<string, { ctx: SecureContext; until: number }>();

  async function ensureCa() {
    const file = join(o.dataDir, "vault-ca.json");
    if (existsSync(file)) {
      const j = JSON.parse(readFileSync(file, "utf8")) as { certPem: string; keySealed: string };
      // The CA key is sealed to this agent's own key, so it's ciphertext on disk.
      const { keyPem } = openJson<{ keyPem: string }>(d.keys, j.keySealed, "vault-ca");
      ca = { certPem: j.certPem, keyPem };
      return;
    }
    const r = await createCa({ type: "root", subject: { commonName: "Keysquid Agent Vault (local)", organization: "Keysquid agent" }, keyAlgorithm: "EC-P256", ttlDays: 3650, pathLength: 0 });
    ca = { certPem: r.certPem!, keyPem: r.keyPem };
    writeFileSync(file, JSON.stringify({ certPem: r.certPem, keySealed: sealJson(d.pub, { keyPem: r.keyPem }, "vault-ca") }), { mode: 0o600 });
    chmodSync(file, 0o600);
    o.log("vault: created the local CA that AI agents trust for intercepted hosts");
  }

  async function contextFor(host: string): Promise<SecureContext> {
    const c = leafCache.get(host);
    if (c && c.until > now()) return c.ctx;
    const leaf = await issueCertificate({ ca: ca!, generateKey: "EC-P256", commonName: host, sans: { dns: [host] }, ttlDays: 2, keyUsages: ["digitalSignature"], extendedKeyUsages: ["serverAuth"] });
    const ctx = createSecureContext({ cert: leaf.certPem + leaf.chainPem, key: leaf.keyPem! });
    if (leafCache.size > 500) leafCache.clear();
    leafCache.set(host, { ctx, until: now() + 24 * 3600_000 });
    return ctx;
  }

  // ── Logs ───────────────────────────────────────────────────────────────────
  function record(ctx: { session: VaultSessionRow }, e: Omit<VaultRequestLog, "sessionId" | "at">, detail: Record<string, unknown> = {}) {
    const row: VaultRequestLog = { sessionId: ctx.session.id, at: new Date(now()).toISOString(), ...e };
    o.log("vault request", { session: ctx.session.id, label: ctx.session.label, ...e, ...detail });
    if (pending.length < 5000) pending.push(row);
    counted.set(ctx.session.id, (counted.get(ctx.session.id) ?? 0) + 1);
  }
  async function flush() {
    if (!pending.length) return;
    const batch = pending.splice(0, 500);
    try {
      await o.call("vaultLog", [batch]);
    } catch (e) {
      o.log(`vault: couldn't send request log: ${(e as Error).message}`);
    }
  }

  // ── The proxy ─────────────────────────────────────────────────────────────
  function readProxyAuth(h: IncomingHttpHeaders): string {
    const v = String(h["proxy-authorization"] ?? "");
    if (v.startsWith("Bearer ")) return v.slice(7).trim();
    if (v.startsWith("Basic ")) {
      const [u, p] = Buffer.from(v.slice(6), "base64").toString("utf8").split(":");
      return (p && p.startsWith("kwv_") ? p : u) ?? "";
    }
    return "";
  }

  const ctxOf = new WeakMap<Socket, Ctx>();

  /** Handles requests inside an intercepted TLS tunnel: check, swap the credential, forward. */
  const inner = createServer((req, res) => void forward(req, res));
  inner.keepAliveTimeout = 30_000;

  async function forward(req: IncomingMessage, res: ServerResponse) {
    const c = ctxOf.get(req.socket as Socket);
    if (!c) return void res.writeHead(502).end();
    const started = now();
    const method = (req.method ?? "GET").toUpperCase();
    const path = req.url ?? "/";
    const host = c.host;
    // Recheck the session on every request: revocation takes effect mid-tunnel.
    const live = sessions.get(c.session.id) ?? minted.get(c.session.id);
    if (!live || live.revokedAt || live.expiresAt.getTime() < now() || !bundles.has(c.bundle.id) || !opened.has(c.service.row.id)) {
      record(c, { serviceId: c.service.row.id, host, method, status: 403, outcome: "blocked", ms: 0 }, { reason: "session ended" });
      return void res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "Keysquid Agent Vault: this session has ended or was revoked." }));
    }
    if (!path.startsWith("/") || path.includes("/../") || !underPrefix(c.service.cfg.pathPrefix, path) || !ruleAllows(c.service.cfg.allow, method, path)) {
      record(c, { serviceId: c.service.row.id, host, method, status: 403, outcome: "blocked", ms: 0 }, { path: path.split("?")[0]!.slice(0, 200), reason: "not allowed for this service" });
      return void res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: `Keysquid Agent Vault: ${method} ${path.split("?")[0]} isn't allowed for “${c.service.row.name}”.` }));
    }
    const headers: Record<string, string | string[]> = {};
    const inject = authHeaders(c.service.cfg);
    for (const [k, v] of Object.entries(req.headers)) {
      const key = k.toLowerCase();
      if (v === undefined || HOP.includes(key) || key in inject) continue;
      headers[key] = v;
    }
    Object.assign(headers, inject, { host });
    let ip: string;
    try {
      ip = await resolvePublic(host);
    } catch (e) {
      record(c, { serviceId: c.service.row.id, host, method, status: 502, outcome: "blocked", ms: now() - started }, { reason: (e as Error).message });
      return void res.writeHead(502).end();
    }
    const up = httpsRequest({ host: ip, servername: host, port: 443, method, path, headers, timeout: 120_000 }, (r) => {
      const out: Record<string, string | string[]> = {};
      for (const [k, v] of Object.entries(r.headers)) if (v !== undefined && !["connection", "keep-alive", "transfer-encoding"].includes(k)) out[k] = v;
      res.writeHead(r.statusCode ?? 502, out);
      r.pipe(res);
      r.on("end", () => record(c, { serviceId: c.service.row.id, host, method, status: r.statusCode ?? 0, outcome: "injected", ms: now() - started }, { path: path.split("?")[0]!.slice(0, 200) }));
    });
    up.on("timeout", () => up.destroy(new Error("upstream timeout")));
    up.on("error", (e) => {
      record(c, { serviceId: c.service.row.id, host, method, status: 502, outcome: "blocked", ms: now() - started }, { reason: e.message.slice(0, 200) });
      if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" }).end(JSON.stringify({ error: "Keysquid Agent Vault: upstream failed" }));
      else res.destroy();
    });
    req.pipe(up);
  }

  function deny(sock: Duplex, status: number, text: string, extra = "") {
    sock.end(`HTTP/1.1 ${status} ${text}\r\n${extra}content-type: text/plain\r\nconnection: close\r\n\r\nKeysquid Agent Vault: ${text}\n`);
  }

  async function onConnect(req: IncomingMessage, sock: Duplex, head: Buffer) {
    sock.on("error", () => {});
    const target = req.url ?? "";
    const m = /^([a-zA-Z0-9.-]{1,253}):(\d{1,5})$/.exec(target);
    if (!m) return deny(sock, 400, "Bad Request");
    const host = m[1]!.toLowerCase();
    const port = Number(m[2]);
    const auth = sessionFor(readProxyAuth(req.headers));
    if (!auth) return deny(sock, 407, "Proxy Authentication Required", 'proxy-authenticate: Basic realm="keysquid-agent-vault"\r\n');
    const { session, bundle } = auth;
    const service = port === 443 ? servicesOf(bundle).find((s) => hostMatches(s.cfg.host, host)) : undefined;
    const open = tunnels.get(session.id) ?? 0;
    if (open >= MAX_TUNNELS_PER_SESSION) return deny(sock, 429, "Too Many Connections");
    tunnels.set(session.id, open + 1);
    sock.on("close", () => tunnels.set(session.id, Math.max(0, (tunnels.get(session.id) ?? 1) - 1)));

    if (service) {
      const secureContext = await contextFor(host).catch((e: Error) => (o.log("vault: certificate failed", { host, reason: e.message }), null));
      if (!secureContext) return deny(sock, 502, "Bad Gateway");
      sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) sock.unshift(head);
      const tls = new TLSSocket(sock as Socket, { isServer: true, secureContext, ALPNProtocols: ["http/1.1"] });
      tls.on("error", () => {});
      ctxOf.set(tls, { session, bundle, service, host });
      inner.emit("connection", tls);
      return;
    }
    if (bundle.strict) {
      record({ session }, { serviceId: null, host, method: "CONNECT", status: 403, outcome: "blocked", ms: 0 }, { reason: "strict bundle" });
      return deny(sock, 403, "Forbidden: this bundle only allows its own services");
    }
    // Pass through untouched (no interception, no credential), to public addresses only.
    let ip: string;
    try {
      ip = await resolvePublic(host);
    } catch {
      record({ session }, { serviceId: null, host, method: "CONNECT", status: 403, outcome: "blocked", ms: 0 }, { reason: "non-public address" });
      return deny(sock, 403, "Forbidden: private address");
    }
    const started = now();
    const up = netConnect(port, ip, () => {
      sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) up.write(head);
      up.pipe(sock as Socket);
      (sock as Socket).pipe(up);
    });
    up.on("error", () => deny(sock, 502, "Bad Gateway"));
    up.on("close", () => record({ session }, { serviceId: null, host, method: "CONNECT", status: 200, outcome: "passthrough", ms: now() - started }));
  }

  /** Plain-HTTP proxying (absolute-form requests): never gets a credential; passthrough only. */
  async function onPlain(req: IncomingMessage, res: ServerResponse) {
    if (req.url === "/ca.pem" && ca) return void res.writeHead(200, { "content-type": "application/x-pem-file" }).end(ca.certPem);
    if (req.url === "/healthz") return void res.writeHead(200).end("ok");
    const auth = sessionFor(readProxyAuth(req.headers));
    if (!auth) return void res.writeHead(407, { "proxy-authenticate": 'Basic realm="keysquid-agent-vault"' }).end();
    let u: URL;
    try {
      u = new URL(req.url ?? "");
    } catch {
      return void res.writeHead(400).end();
    }
    if (u.protocol !== "http:" || auth.bundle.strict) {
      record(auth, { serviceId: null, host: u.hostname, method: req.method ?? "GET", status: 403, outcome: "blocked", ms: 0 });
      return void res.writeHead(403).end("Keysquid Agent Vault: use HTTPS");
    }
    let ip: string;
    try {
      ip = await resolvePublic(u.hostname);
    } catch {
      return void res.writeHead(403).end("Keysquid Agent Vault: private address");
    }
    const headers: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined && !HOP.includes(k)) headers[k] = v;
    headers.host = u.host;
    const started = now();
    const up = httpRequest({ host: ip, port: Number(u.port || 80), method: req.method, path: u.pathname + u.search, headers }, (r) => {
      res.writeHead(r.statusCode ?? 502, r.headers);
      r.pipe(res);
      r.on("end", () => record(auth, { serviceId: null, host: u.hostname, method: req.method ?? "GET", status: r.statusCode ?? 0, outcome: "passthrough", ms: now() - started }));
    });
    up.on("error", () => (res.headersSent ? res.destroy() : res.writeHead(502).end()));
    req.pipe(up);
  }

  // ── Sessions ──────────────────────────────────────────────────────────────
  const clampTtl = (bundle: VaultBundleRow, minutes: unknown) => {
    const want = Number(minutes ?? 60);
    return Math.max(5, Math.min(Number.isFinite(want) ? want : 60, bundle.maxTtlMinutes, 24 * 60));
  };

  /** A machine identity asks this agent's local API for a session (the CLI does this). */
  async function createForIdentity(identity: IdentityRow, b: Record<string, unknown>): Promise<VaultSessionGrant> {
    await refresh().catch(() => {});
    const ref = String(b.bundle ?? "");
    const bundle = [...bundles.values()].find((x) => x.id === ref || x.name === ref);
    if (!bundle) throw new HttpError(404, "bundle not found (or not approved for this agent)");
    if (!bundle.identityIds.includes(identity.id)) throw new HttpError(403, `identity “${identity.name}” isn't granted bundle “${bundle.name}”`);
    const label = String(b.label ?? "agent").replace(/[^\w .:@-]/g, "").slice(0, 60) || "agent";
    const expiresAt = new Date(now() + clampTtl(bundle, b.ttlMinutes) * 60_000);
    const session: VaultSessionRow = { id: randomUUID(), workspaceId: o.workspaceId, bundleId: bundle.id, identityId: identity.id, label, expiresAt, revokedAt: null };
    await o.call("vaultSessionOpened", [{ id: session.id, bundleId: bundle.id, identityId: identity.id, label, expiresAt: expiresAt.toISOString(), createdBy: `identity:${identity.name}` }]);
    minted.set(session.id, session);
    o.log("vault session opened", { session: session.id, bundle: bundle.name, identity: identity.name, label, expiresAt: expiresAt.toISOString() });
    return grant(session, bundle, mintToken(session.id, bundle.id, expiresAt));
  }

  /** End a session early (the CLI does this when the AI agent exits). Only the identity that opened it may. */
  async function revoke(identity: IdentityRow, sessionId: string): Promise<void> {
    const s = minted.get(sessionId) ?? sessions.get(sessionId);
    if (!s || s.identityId !== identity.id) throw new HttpError(404, "session not found");
    s.revokedAt = new Date(now());
    await o.call("vaultSessionRevoke", [sessionId]);
    o.log("vault session ended", { session: sessionId, identity: identity.name });
  }

  /** A person started a session in the dashboard: mint the token and seal it to their browser tab. */
  async function mintForJob(job: JobRow): Promise<unknown> {
    const p = job.payload as Record<string, string>;
    if (job.workspaceId !== o.workspaceId) throw new Error("wrong workspace");
    await refresh();
    const session = sessions.get(String(p.sessionId));
    if (!session || session.revokedAt || session.expiresAt.getTime() < now()) throw new Error("Session not found or already ended.");
    if (session.identityId) throw new Error("This session belongs to a machine identity.");
    const bundle = bundles.get(session.bundleId);
    if (!bundle) throw new Error("This bundle isn't usable by your agent (not approved, or deleted).");
    const maxEnd = now() + bundle.maxTtlMinutes * 60_000 + 60_000;
    if (session.expiresAt.getTime() > maxEnd) throw new Error("Session is longer than the bundle allows.");
    await o.call("vaultSessionOpened", [{ id: session.id, minted: true }]);
    o.log("vault session opened", { session: session.id, bundle: bundle.name, by: p.by, label: session.label, expiresAt: session.expiresAt.toISOString() });
    const g = grant(session, bundle, mintToken(session.id, bundle.id, session.expiresAt));
    return { sealed: sealJson(publicKeyFromRaw(String(p.ephemeralPub)), g, `reveal:${p.ephemeralPub}`) };
  }

  // ── Lifecycle ─────────────────────────────────────────────────────────────
  async function start(opts: { port: number; host: string; tlsCert?: string; tlsKey?: string }): Promise<Server> {
    await ensureCa();
    await refresh().catch((e) => o.log(`vault: first sync failed: ${(e as Error).message}`));
    const handler = (req: IncomingMessage, res: ServerResponse) => void onPlain(req, res);
    const server: Server = opts.tlsCert && opts.tlsKey
      ? (createTlsServer({ cert: readFileSync(opts.tlsCert), key: readFileSync(opts.tlsKey) }) as unknown as Server)
      : createServer(handler);
    if (opts.tlsCert && opts.tlsKey) {
      // TLS to the proxy itself: wrap a plain HTTP server around each TLS connection.
      const h = createServer(handler);
      h.on("connect", (req, sock, head) => void onConnect(req, sock, head));
      (server as unknown as ReturnType<typeof createTlsServer>).on("secureConnection", (s) => h.emit("connection", s));
    } else {
      server.on("connect", (req, sock, head) => void onConnect(req, sock, head));
    }
    server.listen(opts.port, opts.host);
    const t1 = setInterval(() => void refresh().catch((e) => o.log(`vault sync: ${(e as Error).message}`)), REFRESH_MS);
    const t2 = setInterval(() => void flush(), 5_000);
    t1.unref();
    t2.unref();
    o.log(`Agent Vault proxy listening on ${opts.tlsCert ? "https" : "http"}://${opts.host}:${opts.port}`, { services: opened.size, bundles: bundles.size });
    return server;
  }

  return {
    start,
    refresh,
    createForIdentity,
    revoke,
    mintForJob,
    flush,
    caPem: () => ca?.certPem ?? null,
    // For tests.
    _internal: { sessionFor, mintToken, servicesOf, state: () => state, minted, onConnect, forward, inner, setCa: (x: { certPem: string; keyPem: string }) => (ca = x) },
  };
}

export type Vault = ReturnType<typeof createVault>;
