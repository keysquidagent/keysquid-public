import type { EngineStore } from "./store";
import { reviveDates } from "./wire";

export type RpcTransport = (op: string, args: unknown[]) => Promise<unknown>;

/** HTTPS transport to the Keysquid agent API. */
/** Extra headers per request: the agent's proof-of-possession signature (agent/signing.ts). */
export type RequestSigner = (o: { method: string; url: string; body: string; token: string }) => Record<string, string>;

/**
 * HTTPS transport to the Keysquid agent API. `token` may be a getter, so a
 * renewed token is picked up without rebuilding the store; `sign` adds the
 * agent's request signature (0.4+).
 */
export function httpTransport(baseUrl: string, token: string | (() => string), fetchImpl: typeof fetch = fetch, sign?: RequestSigner): RpcTransport {
  const url = new URL("/api/agent/v1/rpc", baseUrl).toString();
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
          // 4xx are answers, not outages: don't retry them.
          if (res.status < 500) throw err;
          lastErr = err;
        } else {
          return reviveDates(data.result);
        }
      } catch (e) {
        if ((e as { status?: number }).status && (e as { status: number }).status < 500) throw e;
        lastErr = e;
      }
      await new Promise((r) => setTimeout(r, 500 * 2 ** attempt));
    }
    throw lastErr instanceof Error ? lastErr : new Error("Keysquid API unreachable");
  };
}

/**
 * EngineStore for a customer-hosted agent: every call is a request to the
 * agent API, which runs it against Postgres scoped to this agent's workspace.
 */
export function rpcStore(call: RpcTransport): EngineStore {
  const m =
    <K extends keyof EngineStore>(op: K) =>
    (...args: unknown[]) =>
      call(op, args) as ReturnType<EngineStore[K]>;
  return {
    lockSecret: m("lockSecret"),
    renewLock: m("renewLock"),
    releaseSecret: m("releaseSecret"),
    getSecret: m("getSecret"),
    countOlderSecrets: m("countOlderSecrets"),
    listEnabledSecrets: m("listEnabledSecrets"),
    dueSecrets: m("dueSecrets"),
    setSecretLimitsStatus: m("setSecretLimitsStatus"),
    promote: m("promote"),
    softDeletedSecrets: m("softDeletedSecrets"),
    deleteSecret: m("deleteSecret"),
    getWorkspace: m("getWorkspace"),
    getIntegration: m("getIntegration"),
    setIntegrationStatus: m("setIntegrationStatus"),
    deadIntegrations: m("deadIntegrations"),
    integrationHasSecrets: m("integrationHasSecrets"),
    deleteIntegration: m("deleteIntegration"),
    versionsForIntegration: m("versionsForIntegration"),
    getDestination: m("getDestination"),
    setDestinationStatus: m("setDestinationStatus"),
    getActiveVersion: m("getActiveVersion"),
    getVersion: m("getVersion"),
    insertVersion: m("insertVersion"),
    updateVersion: m("updateVersion"),
    outstandingVersions: m("outstandingVersions"),
    dueRetiring: m("dueRetiring"),
    orphanPending: m("orphanPending"),
    getSecretWithIntegration: m("getSecretWithIntegration"),
    getBindings: m("getBindings"),
    setBindingsError: m("setBindingsError"),
    insertRun: m("insertRun"),
    finishRun: m("finishRun"),
    claimJob: m("claimJob"),
    finishJob: m("finishJob"),
    audit: m("audit"),
    getProject: m("getProject"),
    listEnvironments: m("listEnvironments"),
    listKvSecrets: m("listKvSecrets"),
    listImports: m("listImports"),
    writeKvSecret: m("writeKvSecret"),
    getIdentityByClientId: m("getIdentityByClientId"),
    touchIdentity: m("touchIdentity"),
    getSync: m("getSync"),
    setSyncStatus: m("setSyncStatus"),
    listValidationRules: m("listValidationRules"),
    getDynamicSecret: m("getDynamicSecret"),
    findDynamicSecret: m("findDynamicSecret"),
    insertLease: m("insertLease"),
    getLease: m("getLease"),
    updateLease: m("updateLease"),
    dueLeases: m("dueLeases"),
    getHoneyToken: m("getHoneyToken"),
    armedHoneyTokens: m("armedHoneyTokens"),
    updateHoneyToken: m("updateHoneyToken"),
    getCa: m("getCa"),
    findCa: m("findCa"),
    listActiveCas: m("listActiveCas"),
    updateCa: m("updateCa"),
    setCaCrl: m("setCaCrl"),
    getCertTemplate: m("getCertTemplate"),
    insertCertificate: m("insertCertificate"),
    getCertificate: m("getCertificate"),
    revokedCertificates: m("revokedCertificates"),
    revokeCertificate: m("revokeCertificate"),
    acmeGet: m("acmeGet"),
    acmePut: m("acmePut"),
    acmeFind: m("acmeFind"),
    getKmsKey: m("getKmsKey"),
    findKmsKey: m("findKmsKey"),
    setKmsVersions: m("setKmsVersions"),
  };
}
