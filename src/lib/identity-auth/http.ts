// Outbound HTTPS for verifiers: HTTPS only, timeout, response-size cap, never follows redirects.

import { request as httpsRequest } from "node:https";
import type { FetchLike, VerifyDeps } from "./types";
import { fail } from "./util";

export const DEFAULT_TIMEOUT_MS = 10_000;
export const DEFAULT_MAX_BYTES = 1024 * 1024;

/** Default transport: node:https (supports a custom CA bundle via `ca`). */
export const nodeHttpsFetch: FetchLike = (url, init) =>
  new Promise<Response>((resolve, reject) => {
    const u = new URL(url);
    if (u.protocol !== "https:") return reject(new Error("https only"));
    const headers: Record<string, string> = {};
    new Headers(init.headers ?? {}).forEach((v, k) => {
      headers[k] = v;
    });
    const body = typeof init.body === "string" ? init.body : undefined;
    if (body !== undefined) headers["content-length"] = String(Buffer.byteLength(body));
    const req = httpsRequest(
      {
        protocol: "https:",
        hostname: u.hostname.replace(/^\[|\]$/g, ""),
        port: u.port || 443,
        path: u.pathname + u.search,
        method: init.method ?? "GET",
        headers,
        ...(init.ca ? { ca: init.ca } : {}),
        // Plain https.request has no agent-level proxying or redirect following.
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const h = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (typeof v === "string") h.set(k, v);
            else if (Array.isArray(v)) v.forEach((x) => h.append(k, x));
          }
          const status = res.statusCode ?? 502;
          const nullBody = status === 204 || status === 304 || (status >= 100 && status < 200);
          resolve(new Response(nullBody ? null : Buffer.concat(chunks), { status: status < 200 ? 502 : status, headers: h }));
        });
        res.on("error", reject);
      }
    );
    req.on("error", reject);
    init.signal?.addEventListener("abort", () => req.destroy(new Error("aborted")), { once: true });
    if (body !== undefined) req.write(body);
    req.end();
  });

export type HttpOptions = {
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  ca?: string | null;
  maxBytes?: number;
};

export type HttpResult = { status: number; headers: Headers; text: string };

async function readCapped(res: Response, maxBytes: number): Promise<string> {
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) fail("upstream_too_large", "upstream response too large");
  if (!res.body) return "";
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      fail("upstream_too_large", "upstream response too large");
    }
    parts.push(value);
  }
  return Buffer.concat(parts).toString("utf8");
}

/**
 * Perform one HTTPS request. Rejects non-https URLs and any 3xx (redirects are never followed).
 * Errors never include request headers/bodies (which may carry credentials).
 */
export async function httpRequest(url: string, opts: HttpOptions, deps: VerifyDeps): Promise<HttpResult> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return fail("bad_url", "invalid upstream URL");
  }
  if (parsed.protocol !== "https:") fail("bad_url", "upstream URL must use https");
  if (parsed.username || parsed.password) fail("bad_url", "upstream URL must not contain credentials");
  const f = deps.fetch ?? nodeHttpsFetch;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    let res: Response;
    try {
      res = await f(parsed.toString(), {
        method: opts.method ?? "GET",
        headers: opts.headers,
        body: opts.body,
        redirect: "manual",
        signal: ctrl.signal,
        ...(opts.ca ? { ca: opts.ca } : {}),
      });
    } catch {
      return fail("upstream_unreachable", `request to ${parsed.host} failed or timed out`);
    }
    if (res.status >= 300 && res.status < 400) fail("upstream_redirect", `upstream ${parsed.host} redirected; refusing`);
    const text = await Promise.race([
      readCapped(res, opts.maxBytes ?? DEFAULT_MAX_BYTES),
      new Promise<never>((_, rej) =>
        ctrl.signal.addEventListener("abort", () => rej(new Error("timeout")), { once: true })
      ),
    ]).catch((e: unknown) => {
      if (e instanceof Error && e.name === "IdentityAuthError") throw e;
      return fail("upstream_unreachable", `reading response from ${parsed.host} failed or timed out`);
    });
    return { status: res.status, headers: res.headers, text };
  } finally {
    clearTimeout(timer);
  }
}

export async function httpJson<T = unknown>(url: string, opts: HttpOptions, deps: VerifyDeps): Promise<{ status: number; json: T }> {
  const r = await httpRequest(url, opts, deps);
  let json: T;
  try {
    json = JSON.parse(r.text) as T;
  } catch {
    return fail("upstream_bad_response", `upstream returned non-JSON (status ${r.status})`);
  }
  return { status: r.status, json };
}
