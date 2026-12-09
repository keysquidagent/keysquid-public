import { fetch as undiciFetch } from "undici";
import { IntegrationError } from "./types";
import { assertHttpsPublicUrl, publicOnlyAgent } from "./ssrf";

type RequestOptions = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  json?: unknown;
  form?: Record<string, string>;
  multipart?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  /** Retry on 429/5xx/network errors. Defaults to true except for POST. */
  retry?: boolean;
  /** Values that must never appear in error messages or logs. */
  redact?: string[];
  /** Treat these statuses as success (e.g. 404 on delete = already gone). */
  okStatuses?: number[];
  /** Host came from user input: enforce public-IP-only connections (SSRF guard). */
  untrustedHost?: boolean;
};

const TOKENISH = /\b[A-Za-z0-9_\-]{24,}\b/g;

export function redact(text: string, secrets: string[] = []): string {
  let out = text;
  for (const s of secrets) if (s && s.length >= 4) out = out.split(s).join("[redacted]");
  return out.replace(TOKENISH, (m) => (m.length >= 24 ? `${m.slice(0, 4)}…[redacted]` : m));
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Hardened fetch: timeouts, bounded retries with jitter, HTTPS-only,
 * no redirects to other hosts, and error bodies scrubbed of secrets.
 */
export async function http<T = unknown>(url: string, opts: RequestOptions = {}): Promise<{ status: number; data: T; headers: Headers }> {
  const u = new URL(url);
  if (u.protocol !== "https:" && !(process.env.NODE_ENV === "test" && u.hostname === "localhost")) {
    throw new IntegrationError(`Refusing non-HTTPS request to ${u.host}`);
  }
  if (opts.untrustedHost) assertHttpsPublicUrl(url);
  const method = opts.method ?? "GET";
  const retry = opts.retry ?? method !== "POST";
  const maxAttempts = retry ? 4 : 1;
  const headers: Record<string, string> = { "user-agent": "Keysquid/1.0 (+https://keysquid.com)", accept: "application/json", ...opts.headers };
  let body: string | FormData | undefined = opts.body;
  if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    headers["content-type"] = "application/json";
  } else if (opts.multipart) {
    const fd = new FormData();
    for (const [k, v] of Object.entries(opts.multipart)) fd.append(k, v);
    body = fd;
  } else if (opts.form) {
    body = new URLSearchParams(opts.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  }
  const secrets = [...(opts.redact ?? []), ...Object.values(opts.headers ?? {}).map((h) => h.replace(/^(Bearer|Basic|Token)\s+/i, ""))];

  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), opts.timeoutMs ?? 20_000);
    try {
      const res = opts.untrustedHost
        ? ((await undiciFetch(u, { method, headers, body, signal: ac.signal, redirect: "manual", dispatcher: publicOnlyAgent() } as never)) as unknown as Response)
        : await fetch(u, { method, headers, body, signal: ac.signal, redirect: "manual" });
      clearTimeout(timer);
      if (res.status >= 300 && res.status < 400) {
        throw new IntegrationError(`Unexpected redirect from ${u.host} (${res.status})`, res.status);
      }
      const text = await res.text();
      let data: unknown = text;
      if (text && (res.headers.get("content-type") ?? "").includes("json")) {
        try {
          data = JSON.parse(text);
        } catch {
          /* keep text */
        }
      } else if (text) {
        try {
          data = JSON.parse(text);
        } catch {
          /* not json */
        }
      }
      if (res.ok || opts.okStatuses?.includes(res.status)) return { status: res.status, data: data as T, headers: res.headers };

      const retryable = res.status === 429 || res.status >= 500;
      const msg = `${method} ${u.host}${redact(u.pathname, secrets)} → ${res.status}: ${redact(text.slice(0, 400), secrets)}`;
      lastErr = new IntegrationError(msg, res.status, retryable);
      if (!retryable || attempt === maxAttempts) throw lastErr;
      const ra = Number(res.headers.get("retry-after"));
      await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 30_000) : backoff(attempt));
    } catch (e) {
      clearTimeout(timer);
      if (e instanceof IntegrationError && (!e.retryable || attempt === maxAttempts)) throw e;
      if (!(e instanceof IntegrationError)) {
        lastErr = new IntegrationError(`${method} ${u.host}${redact(u.pathname, secrets)} failed: ${redact(String((e as Error).message ?? e), secrets)}`, undefined, true);
        if (attempt === maxAttempts) throw lastErr;
      }
      await sleep(backoff(attempt));
    }
  }
  throw lastErr instanceof Error ? lastErr : new IntegrationError("request failed");
}

function backoff(attempt: number) {
  return Math.min(500 * 2 ** (attempt - 1), 8000) + Math.floor(Math.random() * 250);
}

export function bearer(token: string) {
  return { authorization: `Bearer ${token}` };
}

export function basic(user: string, pass: string) {
  return { authorization: `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}` };
}

/** Metadata a revoke needs. Missing meta must fail loudly, never "succeed" against a wrong path. */
export function need(meta: Record<string, string>, key: string): string {
  const v = meta[key];
  if (!v) throw new IntegrationError(`Missing ${key} for this key — revoke it manually at the provider.`);
  return v;
}

export function requireField(obj: Record<string, string>, key: string, label = key): string {
  const v = obj[key]?.trim();
  if (!v) throw new IntegrationError(`Missing required field: ${label}`);
  return v;
}

export async function graphql<T>(url: string, query: string, variables: Record<string, unknown>, headers: Record<string, string>): Promise<T> {
  const { data } = await http<{ data?: T; errors?: { message: string }[] }>(url, {
    method: "POST",
    headers,
    json: { query, variables },
    // GraphQL queries are safe to retry; mutations here are idempotent upserts.
    retry: true,
  });
  if (data.errors?.length) throw new IntegrationError(`GraphQL error: ${data.errors.map((e) => e.message).join("; ").slice(0, 400)}`);
  if (!data.data) throw new IntegrationError("GraphQL: empty response");
  return data.data;
}
