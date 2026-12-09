import { randomBytes } from "node:crypto";
import { clientKeyFrom, signRequest } from "../src/lib/mcp/sign";

/**
 * Client for Keysquid's control-plane MCP API (names, metadata, requests).
 * Each request is signed with an HMAC keyed by sha256(client secret): the
 * secret itself never leaves this machine (see src/lib/mcp/sign.ts).
 */
export type CloudOptions = {
  url: string;
  clientId?: string;
  clientSecret?: string;
  token?: string;
  version: string;
  fetch?: typeof fetch;
};

export class CloudError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export function cloudClient(o: CloudOptions) {
  const f = o.fetch ?? fetch;
  const base = o.url.replace(/\/+$/, "");
  return async function cloud<T = unknown>(op: string, args: Record<string, unknown> = {}): Promise<T> {
    let key: string;
    let clientId: string | null;
    try {
      ({ key, clientId } = clientKeyFrom({ clientSecret: o.clientSecret, token: o.token }));
    } catch {
      throw new CloudError(0, "No credentials. Set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN) for the machine identity made under Settings → Connect your AI.");
    }
    clientId = clientId ?? o.clientId ?? null;
    if (!clientId) throw new CloudError(0, "KEYSQUID_CLIENT_ID isn't set.");
    const path = `/api/v1/mcp/${op}`;
    const body = JSON.stringify(args);
    const ts = String(Date.now());
    const nonce = randomBytes(18).toString("base64url");
    const sig = signRequest(key, { method: "POST", path, ts, nonce, body });
    const res = await f(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": `keysquid-mcp/${o.version}`, "x-keysquid-client": clientId, "x-keysquid-ts": ts, "x-keysquid-nonce": nonce, "x-keysquid-sig": sig },
      body,
      signal: AbortSignal.timeout(30_000),
    });
    const text = await res.text();
    let parsed: { result?: T; error?: { message?: string } } = {};
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    if (!res.ok) throw new CloudError(res.status, `${parsed.error?.message ?? `Keysquid request failed (${res.status})`} [${res.status}]`);
    return parsed.result as T;
  };
}
