import { createHash, createHmac, timingSafeEqual } from "node:crypto";

/**
 * How the Keysquid MCP server proves to Keysquid's control plane which machine
 * identity it is, WITHOUT ever sending the identity's client secret to
 * Keysquid.
 *
 * Keysquid stores only sha256(client secret) for universal and token
 * identities. The MCP server computes the same hash locally and uses it as an
 * HMAC key over each request (method, path, time, a one-time nonce and the
 * body hash). The raw secret, the only thing your agent accepts at login,
 * never leaves your machine, so a leak of this signature (or of Keysquid's
 * database) can't be replayed against your agent to read values.
 *
 * Shared by the MCP client (mcp/cloud.ts) and the route
 * (src/app/api/v1/mcp/[op]/route.ts). Pure apart from node:crypto.
 */

export const MCP_SIG_VERSION = "kq-mcp-v1";
/** Requests older or newer than this are refused (clock skew allowance). */
export const MCP_SIG_WINDOW_MS = 5 * 60_000;

export const sha256hex = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** The HMAC key: sha256 hex of the client secret, exactly what Keysquid stores as `secretHash`. */
export function clientKeyFrom(cred: { clientSecret?: string; token?: string }): { clientId: string | null; key: string } {
  if (cred.token) {
    const m = /^kwi_([0-9a-f-]{36})\.([A-Za-z0-9_-]{20,200})$/.exec(cred.token.trim());
    if (!m) throw new Error("KEYSQUID_TOKEN doesn't look like a Keysquid identity token (kwi_…)");
    return { clientId: m[1]!, key: sha256hex(m[2]!) };
  }
  if (cred.clientSecret) return { clientId: null, key: sha256hex(cred.clientSecret) };
  throw new Error("no credential");
}

export function canonicalRequest(o: { method: string; path: string; ts: string; nonce: string; body: string }) {
  return [MCP_SIG_VERSION, o.method.toUpperCase(), o.path, o.ts, o.nonce, sha256hex(o.body)].join("\n");
}

export function signRequest(key: string, o: { method: string; path: string; ts: string; nonce: string; body: string }) {
  return createHmac("sha256", key).update(canonicalRequest(o)).digest("base64url");
}

export type SigHeaders = { client: string; ts: string; nonce: string; sig: string };

export function readSigHeaders(h: { get(name: string): string | null }): SigHeaders | null {
  const client = h.get("x-keysquid-client") ?? "";
  const ts = h.get("x-keysquid-ts") ?? "";
  const nonce = h.get("x-keysquid-nonce") ?? "";
  const sig = h.get("x-keysquid-sig") ?? "";
  if (!/^[0-9a-f-]{36}$/.test(client) || !/^\d{12,14}$/.test(ts) || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce) || !/^[A-Za-z0-9_-]{43}$/.test(sig)) return null;
  return { client, ts, nonce, sig };
}

/** Constant-time check of a request signature against the stored secret hash. Returns why not, or null. */
export function verifySignature(secretHash: string, h: SigHeaders, req: { method: string; path: string; body: string }, now = Date.now()): string | null {
  const t = Number(h.ts);
  if (!Number.isFinite(t) || Math.abs(now - t) > MCP_SIG_WINDOW_MS) return "request time is outside the allowed window (check this machine's clock)";
  const want = Buffer.from(signRequest(secretHash.toLowerCase(), { ...req, ts: h.ts, nonce: h.nonce }));
  const got = Buffer.from(h.sig);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return "bad signature";
  return null;
}
