import type { RequestSigner } from "./store-rpc";
import { reviveDates } from "./wire";
import type { PamRotationPatch, PamSessionInsert, PamSessionPatch, PamStore } from "./pam-types";

export type PamTransport = (op: string, args: unknown[]) => Promise<unknown>;

/** HTTPS transport to the agent API's PAM endpoint (same token as the main RPC). */
export function pamHttpTransport(baseUrl: string, token: string | (() => string), fetchImpl: typeof fetch = fetch, sign?: RequestSigner): PamTransport {
  const url = new URL("/api/agent/v1/pam", baseUrl).toString();
  const tok = typeof token === "function" ? token : () => token;
  return async (op, args) => {
    let lastErr: unknown;
    const body = JSON.stringify({ op, args });
    for (let attempt = 0; attempt < 4; attempt++) {
      try {
        const t = tok();
        const res = await fetchImpl(url, {
          method: "POST",
          headers: { authorization: `Bearer ${t}`, "content-type": "application/json", "user-agent": "keysquid-agent", ...(sign ? sign({ method: "POST", url, body, token: t }) : {}) },
          body,
          signal: AbortSignal.timeout(30_000),
        });
        const data = (await res.json().catch(() => ({}))) as { result?: unknown; error?: string };
        if (!res.ok) {
          const err = new Error(data.error ?? `Keysquid API ${res.status}`) as Error & { status?: number };
          err.status = res.status;
          if (res.status < 500) throw err;
          lastErr = err;
        } else return reviveDates(data.result);
      } catch (e) {
        if ((e as { status?: number }).status && (e as { status: number }).status < 500) throw e;
        lastErr = e;
      }
      await new Promise((r) => setTimeout(r, 500 * 2 ** attempt));
    }
    throw lastErr instanceof Error ? lastErr : new Error("Keysquid API unreachable");
  };
}

/** PamStore inside the agent: every call goes to /api/agent/v1/pam. */
export function pamRpcStore(call: PamTransport): PamStore {
  const m =
    <K extends keyof PamStore>(op: K) =>
    (...args: unknown[]) =>
      call(op, args) as ReturnType<PamStore[K]>;
  return {
    getResource: m("getResource"),
    setResourceRotation: m("setResourceRotation"),
    insertSession: m("insertSession"),
    getSession: m("getSession"),
    updateSession: m("updateSession"),
    appendRecording: m("appendRecording"),
    getRecording: m("getRecording"),
    purgeRecordings: m("purgeRecordings"),
  };
}
