import { readFile } from "node:fs/promises";
import { KeysquidAuthError, KeysquidError } from "./errors.js";
import { resolveAwsCredentials } from "./aws-credentials.js";
import { signedGetCallerIdentity, type AwsCredentials } from "./sigv4.js";

export type Secret = { key: string; value: string; path: string };

type Awaitable<T> = T | Promise<T>;
type JwtSource = { jwt: string; jwtProvider?: never } | { jwt?: never; jwtProvider: () => Awaitable<string> };

export const DEFAULT_K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token";

export type KeysquidAuth =
  /** Universal auth: a machine identity's client ID + client secret. */
  | { universal: { clientId: string; clientSecret: string } }
  /** Token auth: an identity token `kwi_<uuid>.<secret>`. */
  | { token: string }
  /** Kubernetes auth: a service-account JWT, read from `tokenPath` (re-read at every login) or supplied directly. */
  | { kubernetes: { clientId: string; tokenPath?: string; jwt?: string; jwtProvider?: () => Awaitable<string> } }
  /** AWS IAM auth: signs sts:GetCallerIdentity with SigV4 using env / IRSA / container / instance credentials. */
  | { aws: { clientId: string; region?: string; credentials?: AwsCredentials | (() => Awaitable<AwsCredentials>) } }
  /** OIDC / JWT-style auth. `method` selects the agent auth method (default "oidc"). */
  | { oidc: { clientId: string; method?: "oidc" | "jwt" | "gcp" | "azure" | "spiffe" } & JwtSource }
  /** Any other auth method (tls-cert, oci, alicloud, ldap, …): the payload is sent as-is with `clientId`. */
  | { custom: { method: string; clientId: string; payload: Record<string, unknown> | (() => Awaitable<Record<string, unknown>>) } };

export type KeysquidLogger = { debug?: (msg: string, meta?: Record<string, unknown>) => void; warn?: (msg: string, meta?: Record<string, unknown>) => void };

export type KeysquidClientOptions = {
  /** e.g. https://keysquid-agent.keysquid.svc:8787 (defaults to KEYSQUID_AGENT_URL) */
  agentUrl?: string;
  auth: KeysquidAuth;
  /** Default project / env / path for calls that omit them (defaults to KEYSQUID_PROJECT / KEYSQUID_ENV / KEYSQUID_PATH). */
  project?: string;
  env?: string;
  path?: string;
  /** In-memory cache TTL for reads, in seconds. 0 disables caching. Default 60. */
  cacheTtlSeconds?: number;
  /** Per-request timeout. Default 30000. */
  timeoutMs?: number;
  /** Retries for network errors, timeouts, 429 and 5xx. Default 3. */
  maxRetries?: number;
  /** Base for exponential backoff with full jitter. Default 250ms. */
  retryBaseDelayMs?: number;
  /** Inject fetch (tests, proxies). Defaults to the global fetch. */
  fetch?: typeof fetch;
  logger?: KeysquidLogger;
  userAgent?: string;
};

export type Scope = { project?: string; env?: string; path?: string };
export type ListOptions = Scope & { recursive?: boolean; expand?: boolean; includeImports?: boolean };
export type ListResult = { secrets: Secret[]; warnings: string[] };
export type SetResult = { key: string; path: string; version: number };

export const SDK_VERSION = "0.1.0";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class KeysquidClient {
  readonly agentUrl: string;
  private readonly auth: KeysquidAuth;
  private readonly defaults: Required<Scope>;
  private readonly ttlMs: number;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly baseDelay: number;
  private readonly fetchFn: typeof fetch;
  private readonly log: KeysquidLogger;
  private readonly ua: string;
  private token: { value: string; refreshAt: number } | null = null;
  private loggingIn: Promise<string> | null = null;
  private readonly cache = new Map<string, { at: number; value: unknown }>();

  constructor(o: KeysquidClientOptions) {
    const url = (o.agentUrl ?? process.env.KEYSQUID_AGENT_URL ?? "").replace(/\/+$/, "");
    if (!url) throw new KeysquidError("agentUrl is required (or set KEYSQUID_AGENT_URL)");
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      throw new KeysquidError(`invalid agentUrl: ${url}`);
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new KeysquidError("agentUrl must be http(s)");
    if (u.username || u.password) throw new KeysquidError("agentUrl must not contain credentials");
    this.log = o.logger ?? { warn: (m) => process.stderr.write(`keysquid: warning: ${m}\n`) };
    if (u.protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(u.hostname) && !process.env.KEYSQUID_ALLOW_HTTP) {
      this.log.warn?.(`${u.origin} isn't https. Only use plain HTTP on a private network.`);
    }
    if (!o.auth || typeof o.auth !== "object") throw new KeysquidError("auth is required");
    this.agentUrl = url;
    this.auth = o.auth;
    this.defaults = { project: o.project ?? process.env.KEYSQUID_PROJECT ?? "", env: o.env ?? process.env.KEYSQUID_ENV ?? "", path: o.path ?? process.env.KEYSQUID_PATH ?? "/" };
    this.ttlMs = Math.max(0, o.cacheTtlSeconds ?? 60) * 1000;
    this.timeoutMs = o.timeoutMs ?? 30_000;
    this.maxRetries = Math.max(0, o.maxRetries ?? 3);
    this.baseDelay = o.retryBaseDelayMs ?? 250;
    this.fetchFn = o.fetch ?? globalThis.fetch.bind(globalThis);
    this.ua = o.userAgent ?? `keysquid-node/${SDK_VERSION}`;
  }

  /** Build a client from KEYSQUID_AGENT_URL + KEYSQUID_TOKEN or KEYSQUID_CLIENT_ID/KEYSQUID_CLIENT_SECRET (same as the CLI). */
  static fromEnv(o: Partial<KeysquidClientOptions> = {}): KeysquidClient {
    const e = process.env;
    const auth: KeysquidAuth | undefined =
      o.auth ?? (e.KEYSQUID_TOKEN ? { token: e.KEYSQUID_TOKEN } : e.KEYSQUID_CLIENT_ID && e.KEYSQUID_CLIENT_SECRET ? { universal: { clientId: e.KEYSQUID_CLIENT_ID, clientSecret: e.KEYSQUID_CLIENT_SECRET } } : undefined);
    if (!auth) throw new KeysquidError("no credentials: set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN)");
    return new KeysquidClient({ ...o, auth });
  }

  // ── Public API ──────────────────────────────────────────────────────────────

  /** List secrets in a folder (and, with `recursive`, every readable subfolder). */
  async listSecrets(o: ListOptions = {}): Promise<ListResult> {
    const s = this.scope(o);
    const q = new URLSearchParams({ ...s, recursive: String(!!o.recursive), expand: String(o.expand !== false), imports: String(o.includeImports !== false) });
    return this.cached(`list?${q}`, async () => {
      const r = await this.authed<{ secrets?: Secret[]; warnings?: string[] }>("GET", `/v1/secrets?${q}`);
      return { secrets: (r.secrets ?? []).map((x) => ({ key: x.key, value: x.value, path: x.path })), warnings: r.warnings ?? [] };
    });
  }

  /** Fetch one secret by key from exactly `path`. Throws KeysquidError(status 404) if it doesn't exist. */
  async getSecret(o: Scope & { key: string }): Promise<Secret> {
    if (!o.key) throw new KeysquidError("key is required");
    const q = new URLSearchParams(this.scope(o));
    const p = `/v1/secrets/${encodeURIComponent(o.key)}?${q}`;
    return this.cached(`get:${p}`, async () => {
      const r = await this.authed<{ secret: Secret }>("GET", p);
      return { key: r.secret.key, value: r.secret.value, path: r.secret.path };
    });
  }

  /** Create or update a secret (needs write permission). Invalidates the read cache. */
  async setSecret(o: Scope & { key: string; value: string; comment?: string }): Promise<SetResult> {
    if (!o.key) throw new KeysquidError("key is required");
    if (typeof o.value !== "string") throw new KeysquidError("value must be a string");
    const q = new URLSearchParams(this.scope(o));
    const r = await this.authed<{ key: string; path: string; version: number }>("PUT", `/v1/secrets/${encodeURIComponent(o.key)}?${q}`, { value: o.value, comment: o.comment });
    this.cache.clear();
    return { key: r.key, path: r.path, version: r.version };
  }

  /**
   * Put secrets into `process.env` (or `target`). Existing variables are kept unless `overwrite` is true.
   * Returns the keys that were set.
   */
  async loadIntoEnv(o: ListOptions & { overwrite?: boolean; target?: Record<string, string | undefined> } = {}): Promise<string[]> {
    const { secrets, warnings } = await this.listSecrets(o);
    for (const w of warnings) this.log.warn?.(w);
    const target = o.target ?? process.env;
    const set: string[] = [];
    for (const s of secrets) {
      if (!o.overwrite && target[s.key] !== undefined) continue;
      target[s.key] = s.value;
      set.push(s.key);
    }
    return set;
  }

  /** Drop cached reads. */
  clearCache(): void {
    this.cache.clear();
  }

  /** Force a fresh login on the next call. */
  logout(): void {
    this.token = null;
  }

  // ── Internals ───────────────────────────────────────────────────────────────

  private scope(o: Scope): { project: string; env: string; path: string } {
    const project = o.project ?? this.defaults.project;
    const env = o.env ?? this.defaults.env;
    const path = o.path ?? this.defaults.path ?? "/";
    if (!project || !env) throw new KeysquidError("project and env are required (pass them, set them on the client, or set KEYSQUID_PROJECT / KEYSQUID_ENV)");
    return { project, env, path };
  }

  private async cached<T>(key: string, fn: () => Promise<T>): Promise<T> {
    if (this.ttlMs > 0) {
      const hit = this.cache.get(key);
      if (hit && Date.now() - hit.at < this.ttlMs) return structuredClone(hit.value) as T;
    }
    const v = await fn();
    if (this.ttlMs > 0) {
      this.cache.set(key, { at: Date.now(), value: v });
      if (this.cache.size > 1000) this.cache.delete(this.cache.keys().next().value as string);
    }
    return structuredClone(v);
  }

  private async accessToken(): Promise<string> {
    if (this.token && Date.now() < this.token.refreshAt) return this.token.value;
    // One login at a time; concurrent callers share it.
    this.loggingIn ??= this.login().finally(() => {
      this.loggingIn = null;
    });
    return this.loggingIn;
  }

  private async login(): Promise<string> {
    const { method, body } = await this.loginPayload();
    this.log.debug?.("keysquid login", { method });
    const r = await this.request<{ accessToken?: string; expiresIn?: number }>("POST", `/v1/auth/${method}/login`, body, undefined, true);
    if (!r.accessToken) throw new KeysquidAuthError("login response had no accessToken", 200);
    const ttl = Math.max(1, Number(r.expiresIn) || 3600) * 1000;
    // Refresh before expiry: 10% of the lifetime, at most 60s early.
    this.token = { value: r.accessToken, refreshAt: Date.now() + ttl - Math.min(60_000, ttl * 0.1) };
    return r.accessToken;
  }

  private async loginPayload(): Promise<{ method: string; body: Record<string, unknown> }> {
    const a = this.auth;
    if ("universal" in a) return { method: "universal", body: { clientId: a.universal.clientId, clientSecret: a.universal.clientSecret } };
    if ("token" in a) return { method: "token", body: { token: a.token } };
    if ("kubernetes" in a) {
      const k = a.kubernetes;
      const jwt = k.jwt ?? (k.jwtProvider ? await k.jwtProvider() : (await readFile(k.tokenPath ?? DEFAULT_K8S_TOKEN_PATH, "utf8")).trim());
      return { method: "kubernetes", body: { clientId: k.clientId, jwt } };
    }
    if ("aws" in a) {
      const region = a.aws.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? "us-east-1";
      const c = a.aws.credentials;
      const creds = typeof c === "function" ? await c() : (c ?? (await resolveAwsCredentials(region, this.fetchFn)));
      return { method: "aws", body: { clientId: a.aws.clientId, ...signedGetCallerIdentity(creds, region) } };
    }
    if ("oidc" in a) {
      const jwt = a.oidc.jwt ?? (await a.oidc.jwtProvider!());
      return { method: a.oidc.method ?? "oidc", body: { clientId: a.oidc.clientId, jwt } };
    }
    if ("custom" in a) {
      if (!/^[a-z-]{2,20}$/.test(a.custom.method)) throw new KeysquidError("invalid auth method");
      const p = typeof a.custom.payload === "function" ? await a.custom.payload() : a.custom.payload;
      return { method: a.custom.method, body: { ...p, clientId: a.custom.clientId } };
    }
    throw new KeysquidError("unsupported auth configuration");
  }

  /** A request with a bearer token. On 401, logs in again once and retries. */
  private async authed<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = await this.accessToken();
    try {
      return await this.request<T>(method, path, body, token);
    } catch (e) {
      if (e instanceof KeysquidError && e.status === 401) {
        this.token = null;
        return this.request<T>(method, path, body, await this.accessToken());
      }
      throw e;
    }
  }

  private async request<T>(method: string, path: string, body: unknown, token?: string, isLogin = false): Promise<T> {
    let attempt = 0;
    for (;;) {
      try {
        return await this.once<T>(method, path, body, token, isLogin);
      } catch (e) {
        const retryable = e instanceof KeysquidError ? e.retryable : true;
        if (!retryable || attempt >= this.maxRetries) throw e;
        const delay = Math.min(10_000, this.baseDelay * 2 ** attempt) * (0.5 + Math.random() / 2);
        this.log.debug?.("keysquid retry", { method, path: path.split("?")[0], attempt: attempt + 1, status: (e as KeysquidError).status ?? 0 });
        attempt++;
        await sleep(delay);
      }
    }
  }

  private async once<T>(method: string, path: string, body: unknown, token: string | undefined, isLogin: boolean): Promise<T> {
    const headers: Record<string, string> = { accept: "application/json", "user-agent": this.ua };
    if (body !== undefined) headers["content-type"] = "application/json";
    if (token) headers.authorization = `Bearer ${token}`;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), this.timeoutMs);
    let res: Response;
    let text: string;
    try {
      res = await this.fetchFn(this.agentUrl + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ac.signal, redirect: "error" });
      text = await res.text();
    } catch (e) {
      const timedOut = ac.signal.aborted;
      throw new KeysquidError(timedOut ? `request to the agent timed out after ${this.timeoutMs}ms` : `could not reach the agent: ${(e as Error).message}`, 0, true);
    } finally {
      clearTimeout(timer);
    }
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      const msg = (parsed as { error?: { message?: string } } | undefined)?.error?.message ?? `request failed (${res.status})`;
      const retryable = res.status === 429 || res.status >= 500;
      if (isLogin && (res.status === 401 || res.status === 403)) throw new KeysquidAuthError(msg, res.status);
      throw new KeysquidError(`${msg} [${res.status}]`, res.status, retryable);
    }
    if (parsed === undefined) throw new KeysquidError("agent returned a non-JSON response", res.status);
    return parsed as T;
  }
}
