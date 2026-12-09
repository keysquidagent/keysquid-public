import { createHash } from "node:crypto";
import { KeysquidAuthError, KeysquidClient, KeysquidError, type ListOptions, type ListResult } from "../../sdk/node/src/index.js";
import { KubeError, type KubeApi } from "./kube.js";
import { render, TemplateError } from "./template.js";
import {
  ANN_OWNER,
  ANN_RESTARTED_AT,
  API_VERSION,
  GROUP,
  KIND,
  LABEL_MANAGED_BY,
  MANAGED_BY,
  PLURAL,
  VERSION,
  type Condition,
  type KubeSecret,
  type OperatorConfig,
  type KeysquidSecret,
  type KeysquidSecretStatus,
  type WorkloadKind,
} from "./types.js";

export type Logger = { info(msg: string, meta?: Record<string, unknown>): void; warn(msg: string, meta?: Record<string, unknown>): void; error(msg: string, meta?: Record<string, unknown>): void };

/** Where secret values come from (a KeysquidClient in production). */
export type SecretsSource = { listSecrets(o: ListOptions): Promise<ListResult> };

export type ReconcileDeps = {
  kube: KubeApi;
  config: OperatorConfig;
  log: Logger;
  sourceFor: (cr: KeysquidSecret) => Promise<SecretsSource>;
  now?: () => Date;
};

export type ReconcileOutcome = {
  ok: boolean;
  /** The managed Secret's data was created or changed. */
  changed: boolean;
  restarted: string[];
  requeueAfterSeconds: number;
  reason: string;
  message: string;
};

/** A problem the user must fix in the CR (not retried quickly). */
export class SpecError extends Error {
  constructor(
    message: string,
    readonly reason = "InvalidSpec",
  ) {
    super(message);
    this.name = "SpecError";
  }
}

const DNS1123 = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const DATA_KEY = /^[-._a-zA-Z0-9]{1,253}$/;
const SECRET_TYPE = /^[A-Za-z0-9./_-]{1,253}$/;
const WORKLOADS: Record<WorkloadKind, string> = { Deployment: "deployments", StatefulSet: "statefulsets", DaemonSet: "daemonsets" };

export function resyncSeconds(cr: KeysquidSecret, cfg: OperatorConfig): number {
  const n = Number(cr.spec?.resyncSeconds ?? cfg.defaultResyncSeconds);
  return Math.min(86_400, Math.max(10, Number.isFinite(n) ? Math.floor(n) : cfg.defaultResyncSeconds));
}

export type Resolved = {
  ns: string;
  targetNs: string;
  credsNs: string | null;
  path: string;
  type: string;
  policy: "Owner" | "Orphan";
};

/** Validate a CR and resolve defaults. Throws SpecError. */
export function validate(cr: KeysquidSecret, cfg: OperatorConfig): Resolved {
  const s = cr.spec;
  const ns = cr.metadata.namespace ?? "default";
  if (!s || typeof s !== "object") throw new SpecError("spec is required");
  let u: URL;
  try {
    u = new URL(String(s.agentUrl ?? ""));
  } catch {
    throw new SpecError("spec.agentUrl must be a URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new SpecError("spec.agentUrl must be http(s)");
  if (u.username || u.password) throw new SpecError("spec.agentUrl must not contain credentials");
  if (cfg.allowedAgentUrls.length && !cfg.allowedAgentUrls.some((p) => String(s.agentUrl).startsWith(p))) {
    throw new SpecError(`spec.agentUrl is not in the operator's allowed agent URLs`);
  }
  if (!s.project || typeof s.project !== "string") throw new SpecError("spec.project is required");
  if (!s.env || typeof s.env !== "string") throw new SpecError("spec.env is required");
  const path = s.path ?? "/";
  if (typeof path !== "string" || !path.startsWith("/")) throw new SpecError("spec.path must start with /");

  const a = s.auth ?? {};
  const methods = [a.kubernetes ? "kubernetes" : null, a.universal ? "universal" : null].filter(Boolean);
  if (methods.length !== 1) throw new SpecError("spec.auth must set exactly one of kubernetes or universal");
  let credsNs: string | null = null;
  if (a.kubernetes) {
    if (!a.kubernetes.clientId) throw new SpecError("spec.auth.kubernetes.clientId is required");
    const sa = a.kubernetes.serviceAccountName ?? "default";
    if (!DNS1123.test(sa)) throw new SpecError("spec.auth.kubernetes.serviceAccountName is invalid");
  } else {
    const ref = a.universal!.credentialsRef;
    if (!ref?.secretName || !DNS1123.test(ref.secretName)) throw new SpecError("spec.auth.universal.credentialsRef.secretName is required");
    credsNs = ref.namespace ?? ns;
    if (!DNS1123.test(credsNs)) throw new SpecError("spec.auth.universal.credentialsRef.namespace is invalid");
    if (credsNs !== ns && !cfg.allowCrossNamespace) throw new SpecError("credentialsRef must be in the KeysquidSecret's namespace (cross-namespace references are disabled)", "CrossNamespaceDenied");
  }

  const m = s.managedSecret;
  if (!m?.name || !DNS1123.test(m.name)) throw new SpecError("spec.managedSecret.name is required and must be a valid name");
  const targetNs = m.namespace ?? ns;
  if (!DNS1123.test(targetNs)) throw new SpecError("spec.managedSecret.namespace is invalid");
  if (targetNs !== ns && !cfg.allowCrossNamespace) throw new SpecError("managedSecret must be in the KeysquidSecret's namespace (cross-namespace writes are disabled)", "CrossNamespaceDenied");
  const policy = m.creationPolicy ?? "Owner";
  if (policy !== "Owner" && policy !== "Orphan") throw new SpecError("spec.managedSecret.creationPolicy must be Owner or Orphan");
  if (policy === "Owner" && targetNs !== ns) throw new SpecError("creationPolicy Owner needs the managed Secret in the KeysquidSecret's namespace (owner references can't cross namespaces); use Orphan");
  const type = m.type ?? "Opaque";
  if (!SECRET_TYPE.test(type)) throw new SpecError("spec.managedSecret.type is invalid");

  for (const w of s.rolloutRestart ?? []) {
    if (!w || !(w.kind in WORKLOADS)) throw new SpecError("spec.rolloutRestart[].kind must be Deployment, StatefulSet or DaemonSet");
    if (!w.name || !DNS1123.test(w.name)) throw new SpecError("spec.rolloutRestart[].name is invalid");
  }
  if (s.template?.data) {
    for (const k of Object.keys(s.template.data)) if (!DATA_KEY.test(k)) throw new SpecError(`template key "${k}" isn't a valid Secret data key`);
  }
  return { ns, targetNs, credsNs, path, type, policy };
}

/** Build the managed Secret's data (plain strings) from the agent's response and the template. */
export function desiredData(cr: KeysquidSecret, secrets: ListResult["secrets"]): { data: Record<string, string>; warnings: string[] } {
  const warnings: string[] = [];
  const values = new Map<string, string>();
  for (const s of secrets) {
    if (values.has(s.key)) {
      warnings.push(`duplicate key ${s.key} (kept the one from ${secretsPathOf(secrets, s.key)})`);
      continue;
    }
    values.set(s.key, s.value);
  }
  const t = cr.spec.template;
  const includeAll = t?.includeAllSecrets ?? !t?.data;
  const data: Record<string, string> = {};
  if (includeAll) {
    for (const [k, v] of values) {
      if (DATA_KEY.test(k)) data[k] = v;
      else warnings.push(`skipped ${k}: not a valid Secret data key`);
    }
  }
  for (const [k, tpl] of Object.entries(t?.data ?? {})) data[k] = render(String(tpl), values);
  return { data, warnings };
}

function secretsPathOf(secrets: ListResult["secrets"], key: string) {
  return secrets.find((s) => s.key === key)?.path ?? "/";
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const unb64 = (s: string) => Buffer.from(s, "base64").toString("utf8");

function sameData(a: Record<string, string> | undefined, desired: Record<string, string>): boolean {
  const ak = Object.keys(a ?? {});
  if (ak.length !== Object.keys(desired).length) return false;
  return ak.every((k) => k in desired && unb64(a![k]!) === desired[k]);
}

function isSubset(have: Record<string, string> | undefined, want: Record<string, string>) {
  return Object.entries(want).every(([k, v]) => have?.[k] === v);
}

const ownerKey = (cr: KeysquidSecret) => `${cr.metadata.namespace ?? "default"}/${cr.metadata.name}`;

function setCondition(prev: Condition[] | undefined, c: Omit<Condition, "lastTransitionTime">, now: string): Condition[] {
  const old = (prev ?? []).find((x) => x.type === c.type);
  const next: Condition = { ...c, lastTransitionTime: old && old.status === c.status ? old.lastTransitionTime : now };
  return [...(prev ?? []).filter((x) => x.type !== c.type), next];
}

/** Reconcile one KeysquidSecret: fetch from the agent, write the Secret, roll workloads, update status. */
export async function reconcile(cr: KeysquidSecret, d: ReconcileDeps): Promise<ReconcileOutcome> {
  const now = (d.now ?? (() => new Date()))();
  const nowIso = now.toISOString();
  const resync = resyncSeconds(cr, d.config);
  const id = { keysquidsecret: ownerKey(cr) };
  const status: KeysquidSecretStatus = { ...(cr.status ?? {}), observedGeneration: cr.metadata.generation };
  let outcome: ReconcileOutcome;

  try {
    const r = validate(cr, d.config);
    const source = await d.sourceFor(cr);
    const res = await source.listSecrets({ project: cr.spec.project, env: cr.spec.env, path: r.path, recursive: !!cr.spec.recursive });
    const { data, warnings } = desiredData(cr, res.secrets);
    for (const w of [...res.warnings, ...warnings]) d.log.warn("agent warning", { ...id, warning: w });

    const { changed, created } = await applySecret(cr, r, data, d.kube);
    const restarted: string[] = [];
    const missing: string[] = [];
    if (changed && !created) {
      for (const w of cr.spec.rolloutRestart ?? []) {
        try {
          await d.kube.request(
            "PATCH",
            `/apis/apps/v1/namespaces/${encodeURIComponent(r.targetNs)}/${WORKLOADS[w.kind]}/${encodeURIComponent(w.name)}`,
            { spec: { template: { metadata: { annotations: { [ANN_RESTARTED_AT]: nowIso } } } } },
            "application/merge-patch+json",
          );
          restarted.push(`${w.kind}/${w.name}`);
        } catch (e) {
          if (e instanceof KubeError && e.status === 404) missing.push(`${w.kind}/${w.name}`);
          else throw e;
        }
      }
    }
    if (changed) status.lastChangeTime = nowIso;
    if (restarted.length) status.lastRolloutRestartTime = nowIso;
    status.lastSyncTime = nowIso;
    status.syncedKeys = Object.keys(data).length;
    const message = `${Object.keys(data).length} key(s) synced to Secret ${r.targetNs}/${cr.spec.managedSecret.name}` + (restarted.length ? `; restarted ${restarted.join(", ")}` : "") + (missing.length ? `; not found: ${missing.join(", ")}` : "");
    const reason = created ? "Created" : changed ? "Updated" : "Unchanged";
    status.conditions = setCondition(status.conditions, { type: "Ready", status: "True", reason, message, observedGeneration: cr.metadata.generation }, nowIso);
    if (cr.spec.rolloutRestart?.length && (restarted.length || missing.length)) {
      status.conditions = setCondition(
        status.conditions,
        { type: "RolloutRestarted", status: missing.length ? "False" : "True", reason: missing.length ? "WorkloadNotFound" : "Restarted", message: missing.length ? `not found: ${missing.join(", ")}` : `restarted ${restarted.join(", ")}`, observedGeneration: cr.metadata.generation },
        nowIso,
      );
    }
    if (changed) d.log.info("secret synced", { ...id, reason, keys: Object.keys(data).length, restarted });
    outcome = { ok: true, changed, restarted, requeueAfterSeconds: resync, reason, message };
  } catch (e) {
    const { reason, message } = classify(e);
    d.log.warn("reconcile failed", { ...id, reason, error: message });
    status.conditions = setCondition(status.conditions, { type: "Ready", status: "False", reason, message, observedGeneration: cr.metadata.generation }, nowIso);
    outcome = { ok: false, changed: false, restarted: [], requeueAfterSeconds: e instanceof SpecError ? Math.max(resync, 60) : Math.min(resync, 30), reason, message };
  }

  try {
    await d.kube.request(
      "PATCH",
      `/apis/${GROUP}/${VERSION}/namespaces/${encodeURIComponent(cr.metadata.namespace ?? "default")}/${PLURAL}/${encodeURIComponent(cr.metadata.name)}/status`,
      { status },
      "application/merge-patch+json",
    );
  } catch (e) {
    if (!(e instanceof KubeError && e.status === 404)) d.log.warn("status update failed", { ...id, error: (e as Error).message });
  }
  return outcome;
}

function classify(e: unknown): { reason: string; message: string } {
  if (e instanceof SpecError) return { reason: e.reason, message: e.message };
  if (e instanceof TemplateError) return { reason: "TemplateError", message: e.message };
  if (e instanceof ConflictError) return { reason: "SecretConflict", message: e.message };
  if (e instanceof KeysquidAuthError) return { reason: "AuthFailed", message: e.message };
  if (e instanceof KeysquidError) return { reason: "AgentError", message: e.message };
  if (e instanceof KubeError) return { reason: "KubernetesError", message: `${e.message} [${e.status}]` };
  return { reason: "Error", message: (e as Error)?.message ?? String(e) };
}

export class ConflictError extends Error {}

async function applySecret(cr: KeysquidSecret, r: Resolved, data: Record<string, string>, kube: KubeApi): Promise<{ changed: boolean; created: boolean }> {
  const name = cr.spec.managedSecret.name;
  const base = `/api/v1/namespaces/${encodeURIComponent(r.targetNs)}/secrets`;
  const labels = { ...(cr.spec.template?.metadata?.labels ?? {}), [LABEL_MANAGED_BY]: MANAGED_BY };
  const annotations = { ...(cr.spec.template?.metadata?.annotations ?? {}), [ANN_OWNER]: ownerKey(cr) };
  const ownerReferences =
    r.policy === "Owner" && cr.metadata.uid ? [{ apiVersion: API_VERSION, kind: KIND, name: cr.metadata.name, uid: cr.metadata.uid, controller: true, blockOwnerDeletion: false }] : undefined;
  const encoded = Object.fromEntries(Object.entries(data).map(([k, v]) => [k, b64(v)]));

  let existing: KubeSecret | null = null;
  try {
    existing = await kube.request<KubeSecret>("GET", `${base}/${encodeURIComponent(name)}`);
  } catch (e) {
    if (!(e instanceof KubeError && e.status === 404)) throw e;
  }

  if (!existing) {
    const body: KubeSecret = { apiVersion: "v1", kind: "Secret", metadata: { name, namespace: r.targetNs, labels, annotations, ...(ownerReferences ? { ownerReferences } : {}) }, type: r.type, data: encoded };
    await kube.request("POST", base, body);
    return { changed: true, created: true };
  }

  // Never take over a Secret someone else created: it may hold credentials we'd destroy.
  if (existing.metadata.annotations?.[ANN_OWNER] !== ownerKey(cr)) {
    throw new ConflictError(`Secret ${r.targetNs}/${name} already exists and isn't managed by this KeysquidSecret; delete it or choose another name`);
  }
  if ((existing.type ?? "Opaque") !== r.type) throw new ConflictError(`Secret ${r.targetNs}/${name} has type ${existing.type}; a Secret's type can't change (delete it to recreate)`);

  const dataChanged = !sameData(existing.data, data);
  const ownerOk = !ownerReferences || (existing.metadata.ownerReferences ?? []).some((o) => o.uid === ownerReferences[0]!.uid);
  const metaOk = isSubset(existing.metadata.labels, labels) && isSubset(existing.metadata.annotations, annotations) && ownerOk;
  if (!dataChanged && metaOk) return { changed: false, created: false };

  const otherOwners = (existing.metadata.ownerReferences ?? []).filter((o) => o.uid !== cr.metadata.uid);
  const body: KubeSecret = {
    apiVersion: "v1",
    kind: "Secret",
    metadata: {
      ...existing.metadata,
      labels: { ...(existing.metadata.labels ?? {}), ...labels },
      annotations: { ...(existing.metadata.annotations ?? {}), ...annotations },
      ownerReferences: ownerReferences ? [...otherOwners, ...ownerReferences] : existing.metadata.ownerReferences,
    },
    type: r.type,
    data: encoded,
  };
  // resourceVersion from the GET makes this an optimistic-concurrency update (409 on a race; retried next loop).
  await kube.request("PUT", `${base}/${encodeURIComponent(name)}`, body);
  return { changed: dataChanged, created: false };
}

// ── Agent clients ─────────────────────────────────────────────────────────────

/**
 * Build (and cache) one KeysquidClient per CR + credentials, so access tokens are reused between resyncs.
 * Kubernetes auth mints a short-lived token for a ServiceAccount in the CR's own namespace via TokenRequest,
 * with a dedicated audience: CRs can't borrow the operator's identity, and the minted token is useless against the
 * Kubernetes API.
 */
export function agentClientFactory(kube: KubeApi, cfg: OperatorConfig, log: Logger, fetchFn?: typeof fetch) {
  const cache = new Map<string, { key: string; client: KeysquidClient }>();
  const logger = { warn: (m: string) => log.warn(m), debug: () => {} };

  async function sourceFor(cr: KeysquidSecret): Promise<SecretsSource> {
    const ns = cr.metadata.namespace ?? "default";
    const s = cr.spec;
    let key: string;
    let make: () => KeysquidClient;
    if (s.auth.kubernetes) {
      const k = s.auth.kubernetes;
      const sa = k.serviceAccountName ?? "default";
      key = JSON.stringify(["k8s", s.agentUrl, k.clientId, ns, sa]);
      make = () =>
        new KeysquidClient({
          agentUrl: s.agentUrl,
          auth: {
            kubernetes: {
              clientId: k.clientId,
              jwtProvider: async () => {
                const tr = await kube.request<{ status?: { token?: string } }>("POST", `/api/v1/namespaces/${encodeURIComponent(ns)}/serviceaccounts/${encodeURIComponent(sa)}/token`, {
                  apiVersion: "authentication.k8s.io/v1",
                  kind: "TokenRequest",
                  spec: { audiences: [cfg.tokenAudience], expirationSeconds: cfg.tokenExpirationSeconds },
                });
                if (!tr.status?.token) throw new Error(`TokenRequest for ${ns}/${sa} returned no token`);
                return tr.status.token;
              },
            },
          },
          cacheTtlSeconds: 0,
          maxRetries: 2,
          timeoutMs: 20_000,
          fetch: fetchFn,
          logger,
        });
    } else {
      const ref = s.auth.universal!.credentialsRef;
      const credsNs = ref.namespace ?? ns;
      const sec = await kube.request<KubeSecret>("GET", `/api/v1/namespaces/${encodeURIComponent(credsNs)}/secrets/${encodeURIComponent(ref.secretName)}`).catch((e: unknown) => {
        if (e instanceof KubeError && e.status === 404) throw new SpecError(`credentials Secret ${credsNs}/${ref.secretName} not found`, "CredentialsNotFound");
        throw e;
      });
      const clientId = sec.data?.clientId ? unb64(sec.data.clientId).trim() : "";
      const clientSecret = sec.data?.clientSecret ? unb64(sec.data.clientSecret).trim() : "";
      if (!clientId || !clientSecret) throw new SpecError(`credentials Secret ${credsNs}/${ref.secretName} needs clientId and clientSecret keys`, "CredentialsInvalid");
      // Key on a hash so rotated credentials get a fresh client (and the secret isn't kept as a map key).
      key = JSON.stringify(["universal", s.agentUrl, createHash("sha256").update(`${clientId}\0${clientSecret}`).digest("hex")]);
      make = () => new KeysquidClient({ agentUrl: s.agentUrl, auth: { universal: { clientId, clientSecret } }, cacheTtlSeconds: 0, maxRetries: 2, timeoutMs: 20_000, fetch: fetchFn, logger });
    }
    const uid = cr.metadata.uid ?? ownerKey(cr);
    const hit = cache.get(uid);
    if (hit && hit.key === key) return hit.client;
    const client = make();
    cache.set(uid, { key, client });
    if (cache.size > 5000) cache.delete(cache.keys().next().value as string);
    return client;
  }

  return { sourceFor, forget: (uid: string) => cache.delete(uid), size: () => cache.size };
}
