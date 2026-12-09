import { createHash, createPublicKey, verify as edVerify } from "node:crypto";

/**
 * Proof of possession for agent API calls (agent 0.4+).
 *
 * The agent token alone is a bearer secret that lives in env vars and on the
 * agent's volume. From 0.4 the agent also signs every request with an Ed25519
 * key derived from its private key (agent/signing.ts), and the server checks
 * the signature against the public key registered for that agent. A stolen
 * token without the agent's key is then useless.
 *
 *   x-keysquid-pop: v1.<unix ms>.<nonce>.<signature b64url>
 *
 * The signature covers, newline-separated:
 *   "keysquid-agent-request/v1", method, path, ts, nonce,
 *   sha256hex(body), sha256hex(bearer token)
 *
 * Shared by the server and the agent; uses node:crypto only. Not a stored
 * format (nothing here is persisted), so the workspace-key code can change how the
 * signing key is derived without touching this file.
 */

export const POP_HEADER = "x-keysquid-pop";
/** How far a request's timestamp may be from the server's clock. */
export const POP_SKEW_MS = 5 * 60_000;
/** Message an agent signs to bind its signing key to its X25519 key at registration. */
export const BIND_LABEL = "keysquid-agent-signing-key/v1";

const hex = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

export function popMessage(o: { method: string; path: string; ts: number; nonce: string; body: string; token: string }): string {
  return ["keysquid-agent-request/v1", o.method.toUpperCase(), o.path, String(o.ts), o.nonce, hex(o.body), hex(o.token)].join("\n");
}

export function bindMessage(o: { agentId: string; publicKey: string; signingKey: string; challenge: string }): string {
  return [BIND_LABEL, o.agentId, o.publicKey, o.signingKey, o.challenge].join("\n");
}

/** Raw 32-byte Ed25519 public key (base64url) → KeyObject. */
export function ed25519PublicKey(raw: string) {
  const b = Buffer.from(raw, "base64url");
  if (b.length !== 32 || !/^[A-Za-z0-9_-]{43}$/.test(raw)) throw new Error("signing key must be a 32-byte Ed25519 public key, base64url");
  // SPKI prefix for Ed25519 (RFC 8410).
  return createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), b]), format: "der", type: "spki" });
}

export function verifyEd25519(raw: string, message: string, signatureB64u: string): boolean {
  try {
    const sig = Buffer.from(signatureB64u, "base64url");
    if (sig.length !== 64) return false;
    return edVerify(null, Buffer.from(message, "utf8"), ed25519PublicKey(raw), sig);
  } catch {
    return false;
  }
}

export function formatPopHeader(ts: number, nonce: string, signature: string): string {
  return `v1.${ts}.${nonce}.${signature}`;
}

/** null = valid; otherwise why not. */
export function checkPop(o: { header: string | null; method: string; path: string; body: string; token: string; signingKey: string; now: number }): string | null {
  if (!o.header) return "this agent signs its requests; the signature is missing (is something replaying its token?)";
  const parts = o.header.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return "malformed request signature";
  const ts = Number(parts[1]);
  const nonce = parts[2]!;
  if (!Number.isSafeInteger(ts) || !/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) return "malformed request signature";
  if (Math.abs(o.now - ts) > POP_SKEW_MS) return "request signature expired (check the agent host's clock)";
  return verifyEd25519(o.signingKey, popMessage({ method: o.method, path: o.path, ts, nonce, body: o.body, token: o.token }), parts[3]!) ? null : "request signature is invalid";
}

/** Seal context of the registration challenge (bound to one agent row, used for nothing else). */
export const bindContext = (agentId: string) => `agent-signing-bind:${agentId}`;
