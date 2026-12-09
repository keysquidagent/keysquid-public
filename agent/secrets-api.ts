import { createHash, createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { checkKey, checkValue, rulesFor } from "../src/lib/secrets/validate";
import { createLease, renewLease, revokeLease } from "../src/engine/dynamic";
import { isIP } from "node:net";
import type { IncomingMessage, ServerResponse } from "node:http";
import { ctx as vctx, sealJson } from "../src/lib/crypto/vault";
import { envMatches, KEY_RE, normalizePath, pathMatches } from "../src/lib/secrets/paths";
import { resolveFolder } from "../src/lib/secrets/resolve";
import { folderLoader, kvTrusted } from "../src/engine/secrets";
import type { EngineDeps } from "../src/engine/deps";
import type { GrantRow, IdentityRow } from "../src/engine/store";
import { ipInAny } from "./net";
import { HttpError } from "./http-error";
import { pkiApi, PKI_PATH, type PkiApiOptions } from "./pki-api";

/**
 * The agent's secrets API: how apps, CI jobs and the `keysquid` CLI read secrets.
 * It runs inside your network, decrypts with the agent's key and never sends
 * a plaintext value to Keysquid.
 *
 *   POST /v1/auth/universal/login   { clientId, clientSecret }   → { accessToken, expiresIn }
 *   POST /v1/auth/token/login       { token }                     → { accessToken, expiresIn }
 *   POST /v1/auth/<method>/login    { clientId, ...payload }      → federated methods (kubernetes, aws, oidc…)
 *   GET  /v1/secrets?project=&env=&path=/&recursive=&expand=&imports=&format=json|dotenv
 *   GET  /v1/secrets/<KEY>?project=&env=&path=
 *   PUT  /v1/secrets/<KEY>          { project, env, path, value, comment }
 *   POST /v1/vault/sessions         { bundle, ttlMinutes, label }  → Agent Vault session (token, proxy URL, CA)
 *
 * Access tokens are HMACs keyed from the agent's own private key (Keysquid can't
 * mint them), short-lived, bound to the identity, and re-checked against the
 * identity on every request (revocation, approval, grants, trusted IPs).
 */

export type FederatedVerifier = (method: string, config: Record<string, string>, payload: Record<string, unknown>) => Promise<{ subject: string }>;

type Token = { i: string; c: string; exp: number; iat: number };

export function secretsApi(o: {
  deps: EngineDeps;
  workspaceId: string;
  agentPrivateKey: string;
  log: (msg: string, extra?: Record<string, unknown>) => void;
  trustProxy?: boolean;
  verifyFederated?: FederatedVerifier;
  now?: () => number;
  /** PKI / SSH CA / KMS endpoints (always on; see pki-api.ts). */
  pki?: PkiApiOptions;
  /** Agent Vault sessions for machine identities (see vault.ts). */
  vault?: { create(identity: IdentityRow, body: Record<string, unknown>): Promise<unknown>; revoke(identity: IdentityRow, sessionId: string): Promise<void> };
}) {
  const d = o.deps;
  const now = o.now ?? Date.now;
  const tokenKey = Buffer.from(hkdfSync("sha256", Buffer.from(o.agentPrivateKey, "base64url"), Buffer.from("keywheel-access"), Buffer.from("keywheel/access-token/v1"), 32));
  const sign = (body: string) => createHmac("sha256", tokenKey).update(body).digest("base64url");
  const identityCache = new Map<string, { at: number; v: { identity: IdentityRow; grants: GrantRow[] } | null }>();
  const hits = new Map<string, number[]>();

  function limited(key: string, max: number, windowMs: number) {
    const t = now();
    const w = (hits.get(key) ?? []).filter((x) => t - x < windowMs);
    if (w.length >= max) return true;
    w.push(t);
    hits.set(key, w);
    if (hits.size > 50_000) hits.clear();
    return false;
  }

  function clientIp(req: IncomingMessage) {
    const fwd = o.trustProxy ? String(req.headers["x-forwarded-for"] ?? "").split(",")[0]!.trim() : "";
    const ip = fwd && isIP(fwd) ? fwd : (req.socket.remoteAddress ?? "");
    return ip.replace(/^::ffff:/, "");
  }

  async function loadIdentity(clientId: string, fresh = false) {
    const c = identityCache.get(clientId);
    if (c && !fresh && now() - c.at < 30_000) return c.v;
    const v = await d.store.getIdentityByClientId(clientId);
    identityCache.set(clientId, { at: now(), v });
    if (identityCache.size > 10_000) identityCache.clear();
    return v;
  }

  /** Everything that must hold for an identity to act, checked at login AND on every request. */
  function identityProblem(v: { identity: IdentityRow; grants: GrantRow[] } | null, ip: string): string | null {
    if (!v) return "unknown identity";
    const { identity, grants } = v;
    if (identity.workspaceId !== o.workspaceId) return "identity belongs to another workspace";
    if (identity.revokedAt) return "identity is revoked";
    if (grants.some((g) => g.identityId !== identity.id)) return "inconsistent grants";
    if (d.approvals) {
      const r = d.approvals.check({ kind: "identity", row: identity, grants });
      if (r) return `identity isn't approved with the owner's passkey (${r})`;
    }
    const ips = String(identity.config.trustedIps ?? "").trim();
    if (ips && !ipInAny(ip, ips.split(/[\s,]+/).filter(Boolean))) return "request IP isn't in this identity's trusted IPs";
    return null;
  }

  function issue(identity: IdentityRow) {
    const ttl = Math.min(Math.max(Number(identity.config.tokenTtlSeconds ?? 3600) || 3600, 60), 86_400);
    const t: Token = { i: identity.id, c: identity.clientId, iat: Math.floor(now() / 1000), exp: Math.floor(now() / 1000) + ttl };
    const body = Buffer.from(JSON.stringify(t)).toString("base64url");
    return { accessToken: `kwt_${body}.${sign(body)}`, expiresIn: ttl, tokenType: "Bearer" };
  }

  function readToken(req: IncomingMessage): Token | null {
    const h = String(req.headers.authorization ?? "");
    const m = /^Bearer kwt_([A-Za-z0-9_-]{10,600})\.([A-Za-z0-9_-]{43})$/.exec(h);
    if (!m) return null;
    const want = Buffer.from(sign(m[1]!));
    const got = Buffer.from(m[2]!);
    if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
    try {
      const t = JSON.parse(Buffer.from(m[1]!, "base64url").toString("utf8")) as Token;
      return t.exp > now() / 1000 ? t : null;
    } catch {
      return null;
    }
  }

  const can = (grants: GrantRow[], projectId: string, env: string, path: string, perm: "read" | "write") =>
    grants.some((g) => g.projectId === projectId && envMatches(g.env, env) && pathMatches(g.path, path) && (perm === "read" || g.permission === "write"));

  async function body(req: IncomingMessage): Promise<Record<string, unknown>> {
    let size = 0;
    const chunks: Buffer[] = [];
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > 256 * 1024) throw new HttpError(413, "request too large");
      chunks.push(c as Buffer);
    }
    try {
      const v = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
      return v as Record<string, unknown>;
    } catch {
      throw new HttpError(400, "body must be a JSON object");
    }
  }

  const send = (res: ServerResponse, status: number, data: unknown, headers: Record<string, string> = {}) => {
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store", ...headers }).end(JSON.stringify(data));
  };

  /** Bearer access token → identity (re-checked: revocation, approval, trusted IPs, rate limit). */
  async function authenticate(req: IncomingMessage, ip: string) {
    const t = readToken(req);
    if (!t) throw new HttpError(401, "missing or expired access token");
    const v = await loadIdentity(t.c);
    if (!v || v.identity.id !== t.i) throw new HttpError(401, "invalid access token");
    const problem = identityProblem(v, ip);
    if (problem) throw new HttpError(403, problem);
    if (limited(`id:${v.identity.id}`, Number(v.identity.config.rateLimitPerMinute ?? 600) || 600, 60_000)) throw new HttpError(429, "rate limit exceeded");
    return v;
  }

  /** HTTP basic with a universal-auth identity's client id + secret (for EST clients). */
  async function basicAuth(req: IncomingMessage, ip: string) {
    const m = /^Basic ([A-Za-z0-9+/=]{4,1000})$/.exec(String(req.headers.authorization ?? ""));
    if (!m) throw new HttpError(401, "authentication required");
    if (limited(`login:${ip}`, 30, 60_000)) throw new HttpError(429, "too many login attempts");
    const raw = Buffer.from(m[1]!, "base64").toString("utf8");
    const i = raw.indexOf(":");
    const clientId = raw.slice(0, Math.max(0, i));
    const v = clientId ? await loadIdentity(clientId, true) : null;
    const presented = createHash("sha256").update(raw.slice(i + 1)).digest("hex");
    const ok = i > 0 && !!v && v.identity.method === "universal" && !!v.identity.secretHash && safeEq(presented, v.identity.secretHash);
    const problem = ok ? identityProblem(v, ip) : "invalid credentials";
    if (problem) {
      o.log("identity login refused", { method: "basic", clientId: clientId.slice(0, 40), ip, reason: problem });
      throw new HttpError(401, "invalid credentials, or this identity may not log in from here");
    }
    if (limited(`id:${v!.identity.id}`, Number(v!.identity.config.rateLimitPerMinute ?? 600) || 600, 60_000)) throw new HttpError(429, "rate limit exceeded");
    return v!;
  }

  const pki = pkiApi({ deps: d, workspaceId: o.workspaceId, log: o.log, now, authenticate, basicAuth, limited, ...o.pki });

  return async function handle(req: IncomingMessage, res: ServerResponse) {
    const started = now();
    const ip = clientIp(req);
    const url = new URL(req.url ?? "/", "http://agent.local");
    const method = (req.method ?? "GET").toUpperCase();
    try {
      // ── Certificates, SSH and KMS (their own auth per endpoint) ──
      if (PKI_PATH.test(url.pathname)) {
        await pki(req, res, url, method, ip);
        return;
      }

      // ── Login ──
      const login = /^\/v1\/auth\/([a-z-]{2,20})\/login$/.exec(url.pathname);
      if (login && method === "POST") {
        if (limited(`login:${ip}`, 30, 60_000)) throw new HttpError(429, "too many login attempts");
        const b = await body(req);
        const kind = login[1]!;
        let clientId = "";
        let ok = false;
        if (kind === "universal") {
          clientId = String(b.clientId ?? "");
          const v = await loadIdentity(clientId, true);
          const presented = createHash("sha256").update(String(b.clientSecret ?? "")).digest("hex");
          ok = !!v && v.identity.method === "universal" && !!v.identity.secretHash && safeEq(presented, v.identity.secretHash);
        } else if (kind === "token") {
          const m = /^kwi_([0-9a-f-]{36})\.([A-Za-z0-9_-]{20,200})$/.exec(String(b.token ?? ""));
          clientId = m?.[1] ?? "";
          const v = clientId ? await loadIdentity(clientId, true) : null;
          ok = !!m && !!v && v.identity.method === "token" && !!v.identity.secretHash && safeEq(createHash("sha256").update(m[2]!).digest("hex"), v.identity.secretHash);
        } else {
          clientId = String(b.clientId ?? b.identityId ?? "");
          const v = await loadIdentity(clientId, true);
          if (v && v.identity.method === kind && o.verifyFederated) {
            try {
              await o.verifyFederated(kind, v.identity.config, b);
              ok = true;
            } catch (e) {
              o.log("identity login refused", { method: kind, clientId, reason: (e as Error).message.slice(0, 200) });
            }
          }
        }
        const v = ok ? await loadIdentity(clientId) : null;
        const problem = ok ? identityProblem(v, ip) : "invalid credentials";
        if (problem) {
          o.log("identity login refused", { method: kind, clientId: clientId.slice(0, 40), ip, reason: problem });
          // One message for every failure: no oracle for which part was wrong.
          throw new HttpError(401, "invalid credentials, or this identity may not log in from here");
        }
        void d.store.touchIdentity(v!.identity.id).catch(() => {});
        o.log("identity login", { identity: v!.identity.name, method: kind, ip });
        return send(res, 200, issue(v!.identity));
      }

      // ── Everything else needs a token ──
      const v = await authenticate(req, ip);

      // ── Agent Vault: a session for an AI agent run by this identity ──
      const vs = /^\/v1\/vault\/sessions\/([0-9a-f-]{36})$/.exec(url.pathname);
      if (vs) {
        if (method !== "DELETE") throw new HttpError(405, "method not allowed");
        if (!o.vault) throw new HttpError(404, "Agent Vault isn't enabled on this agent");
        await o.vault.revoke(v.identity, vs[1]!);
        return send(res, 200, { ok: true });
      }
      if (url.pathname === "/v1/vault/sessions") {
        if (method !== "POST") throw new HttpError(405, "method not allowed");
        if (!o.vault) throw new HttpError(404, "Agent Vault isn't enabled on this agent (set KEYSQUID_VAULT_PORT)");
        if (limited(`vault:${v.identity.id}`, 60, 3600_000)) throw new HttpError(429, "too many sessions");
        return send(res, 201, await o.vault.create(v.identity, await body(req)));
      }

      // ── Dynamic secrets: short-lived credentials minted per request ──
      const dyn = /^\/v1\/dynamic-secrets\/leases(?:\/([0-9a-f-]{36})(\/renew)?)?$/.exec(url.pathname);
      if (dyn) {
        const b = method === "POST" ? await body(req) : {};
        if (!dyn[1] && method === "POST") {
          if (namesOnly(v.identity)) throw new HttpError(403, NAMES_ONLY);
          const project = await d.store.getProject(String(b.project ?? url.searchParams.get("project") ?? ""));
          if (!project || project.workspaceId !== o.workspaceId) throw new HttpError(404, "project not found");
          const env = String(b.env ?? url.searchParams.get("env") ?? "");
          let p: string;
          try {
            p = normalizePath(String(b.path ?? url.searchParams.get("path") ?? "/"));
          } catch (e) {
            throw new HttpError(400, (e as Error).message);
          }
          if (!can(v.grants, project.id, env, p, "read")) throw new HttpError(403, `no access to ${env}:${p}`);
          const row = await d.store.findDynamicSecret(project.id, env, p, String(b.name ?? ""));
          // Check the row the store returned, not just what was asked for: a lying store can't swap in another folder's connection.
          if (!row || row.projectId !== project.id || row.env !== env || row.path !== p || row.name !== String(b.name ?? "") || !can(v.grants, row.projectId, row.env, row.path, "read")) throw new HttpError(404, "dynamic secret not found");
          if (limited(`lease:${v.identity.id}`, 120, 60_000)) throw new HttpError(429, "too many leases");
          const ttl = b.ttl === undefined ? undefined : Number(b.ttl);
          const r = await createLease(d, o.workspaceId, row, { ttlSeconds: ttl, requestedBy: `identity:${v.identity.name}` });
          o.log("dynamic lease issued", { identity: v.identity.name, dynamic: row.name, engine: row.engine, lease: r.leaseId });
          return send(res, 201, { lease: { id: r.leaseId, expiresAt: r.expiresAt.toISOString() }, data: r.values });
        }
        if (dyn[1]) {
          const lease = await d.store.getLease(dyn[1]);
          const row = lease ? await d.store.getDynamicSecret(lease.dynamicSecretId) : null;
          if (!lease || !row || !can(v.grants, row.projectId, row.env, row.path, "read")) throw new HttpError(404, "lease not found");
          if (method === "DELETE" && !dyn[2]) {
            await revokeLease(d, o.workspaceId, lease.id, `identity:${v.identity.name}`);
            return send(res, 200, { ok: true });
          }
          if (method === "POST" && dyn[2]) {
            const r = await renewLease(d, o.workspaceId, lease.id, b.ttl === undefined ? undefined : Number(b.ttl));
            return send(res, 200, { lease: { id: lease.id, expiresAt: r.expiresAt.toISOString() } });
          }
        }
        throw new HttpError(405, "method not allowed");
      }

      const projectRef = url.searchParams.get("project") ?? "";
      const env = url.searchParams.get("env") ?? "";
      let path: string;
      try {
        path = normalizePath(url.searchParams.get("path") ?? "/");
      } catch (e) {
        throw new HttpError(400, (e as Error).message);
      }
      const keyMatch = /^\/v1\/secrets(?:\/([^/]+))?$/.exec(url.pathname);
      if (!keyMatch) throw new HttpError(404, "not found");

      let b: Record<string, unknown> = {};
      if (method === "PUT") b = await body(req);
      const project = await d.store.getProject(String(projectRef || b.project || ""));
      if (!project || project.workspaceId !== o.workspaceId) throw new HttpError(404, "project not found");
      const envs = await d.store.listEnvironments(project.id);
      const theEnv = String(env || b.env || "");
      if (!envs.some((e) => e.slug === theEnv && e.projectId === project.id)) throw new HttpError(404, "environment not found");
      const grants = v.grants;
      const canRead = (e: string, p: string) => can(grants, project.id, e, p, "read");

      if (method === "GET") {
        if (namesOnly(v.identity)) throw new HttpError(403, NAMES_ONLY);
        if (!canRead(theEnv, path)) throw new HttpError(403, `no read access to ${theEnv}:${path}`);
        const recursive = url.searchParams.get("recursive") === "true";
        const expand = url.searchParams.get("expand") !== "false";
        const includeImports = url.searchParams.get("imports") !== "false";
        const skipped: string[] = [];
        const canaries: string[] = [];
        const loader = folderLoader(d, { workspaceId: o.workspaceId, projectId: project.id, canRead, skipped, canaries });
        const folders = recursive ? [...new Set((await d.store.listKvSecrets(project.id, theEnv, path, true)).map((r) => r.path))].filter((p) => canRead(theEnv, p)) : [path];
        if (!folders.includes(path)) folders.unshift(path);
        const out: { key: string; value: string; path: string }[] = [];
        const warnings: string[] = [];
        for (const f of folders) {
          const r = await resolveFolder(loader, theEnv, f, { expand, includeImports });
          warnings.push(...r.warnings);
          for (const [k, val] of r.values) out.push({ key: k, value: val, path: f });
        }
        if (skipped.length) warnings.push(`${skipped.length} value(s) skipped: not approved with the owner's passkey`);
        if (canaries.length) {
          o.log("HONEY TOKEN READ", { identity: v.identity.name, ip, canaries });
          await d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: "honeytoken.triggered", targetType: "project", targetId: project.id, meta: { identity: v.identity.name, ip, canaries } }).catch(() => {});
          await d.alert(o.workspaceId, "Honey token read", `Identity "${v.identity.name}" from ${ip} read canary secret(s): ${canaries.join(", ")}. Nothing legitimate should read these. Revoke the identity and investigate.`).catch(() => {});
        }
        const wanted = keyMatch[1] ? decodeURIComponent(keyMatch[1]) : null;
        const result = wanted ? out.filter((s) => s.key === wanted && s.path === path) : out;
        if (wanted && !result.length) throw new HttpError(404, "secret not found");
        await d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: "secrets.read", targetType: "project", targetId: project.id, meta: { identity: v.identity.name, env: theEnv, path, recursive, count: result.length, ip } }).catch(() => {});
        o.log("secrets read", { identity: v.identity.name, project: project.slug, env: theEnv, path, count: result.length, ms: now() - started });
        if (url.searchParams.get("format") === "dotenv") {
          res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" }).end(result.map((s) => `${s.key}=${dotenvQuote(s.value)}`).join("\n") + "\n");
          return;
        }
        return send(res, 200, wanted ? { secret: result[0] } : { secrets: result, warnings });
      }

      if (method === "PUT" && keyMatch[1]) {
        const key = decodeURIComponent(keyMatch[1]);
        if (!KEY_RE.test(key)) throw new HttpError(400, "invalid key name");
        const p = normalizePath(String(url.searchParams.get("path") ?? b.path ?? "/"));
        if (!can(grants, project.id, theEnv, p, "write")) throw new HttpError(403, `no write access to ${theEnv}:${p}`);
        if (typeof b.value !== "string" || b.value.length > 100_000) throw new HttpError(400, "value must be a string up to 100 KB");
        {
          const rules = rulesFor(await d.store.listValidationRules(project.id), theEnv, p);
          const bad = checkKey(rules, key) ?? checkValue(rules, key, b.value);
          if (bad) throw new HttpError(422, bad);
        }
        const existing = (await d.store.listKvSecrets(project.id, theEnv, p, false)).find((r) => r.key === key && r.projectId === project.id);
        const id = existing?.id ?? randomUUID();
        const valueSealed = sealJson(d.pub, { v: b.value }, vctx.kv(id));
        const row = { id, projectId: project.id, env: theEnv, path: p, key, valueSealed };
        await d.store.writeKvSecret({ ...row, valueTag: d.versionAuth!.kvTag(row), comment: typeof b.comment === "string" ? b.comment.slice(0, 1000) : null, actor: v.identity.name });
        await d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: "secrets.written", targetType: "project", targetId: project.id, meta: { identity: v.identity.name, env: theEnv, path: p, key, ip } }).catch(() => {});
        o.log("secret written", { identity: v.identity.name, project: project.slug, env: theEnv, path: p, key });
        return send(res, 200, { ok: true, key, path: p, version: (existing?.version ?? 0) + 1 });
      }
      throw new HttpError(405, "method not allowed");
    } catch (e) {
      const status = e instanceof HttpError ? e.status : (e as Error).name === "ApprovalError" ? 403 : (e as Error).name === "DynamicError" ? 502 : 500;
      if (status === 500) o.log("secrets api error", { error: (e as Error).message.slice(0, 300) });
      return send(res, status, { error: { message: status === 500 ? "internal error (see the agent's logs)" : (e as Error).message } });
    }
  };
}

/**
 * An identity created for an AI assistant (Keysquid → Settings → Connect your
 * AI) is "names only": it may write values (import, rotation) but never read
 * one back, even if the AI finds the identity's credentials in its own config.
 * The flag is part of the identity's approval subject, so with passkey
 * approvals on, nobody can flip it without the owner's passkey.
 */
export const namesOnly = (identity: { config: Record<string, string> }) => identity.config?.valueAccess === "none";
const NAMES_ONLY = "this identity is names-only (made for an AI assistant): it can't read secret values. Use a separate identity for apps.";

function safeEq(a: string, b: string) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function dotenvQuote(v: string) {
  return /^[A-Za-z0-9_./:@-]*$/.test(v) ? v : JSON.stringify(v);
}

/** For the dashboard: create a client secret / token and its hash. */
export function newIdentitySecret(): { secret: string; hash: string } {
  const secret = randomBytes(32).toString("base64url");
  return { secret, hash: createHash("sha256").update(secret).digest("hex") };
}

export { kvTrusted };
