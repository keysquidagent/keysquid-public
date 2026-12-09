import { beforeEach, describe, expect, it } from "vitest";
import { agentClientFactory, desiredData, reconcile, validate, type Logger, type ReconcileDeps } from "../src/reconcile.js";
import { defaultConfig, type KubeSecret, type KeysquidSecret, type KeysquidSecretSpec } from "../src/types.js";
import { FakeKube } from "./fake-kube.js";

const NS = "team-a";
const SECRET_PATH = `/api/v1/namespaces/${NS}/secrets/app-secrets`;
const CR_PATH = `/apis/secrets.keysquid.com/v1alpha1/namespaces/${NS}/keysquidsecrets/app`;
const b64 = (s: string) => Buffer.from(s).toString("base64");
const unb64 = (s: string) => Buffer.from(s, "base64").toString();

/** Fake agent: records logins, serves `values`. */
function fakeAgent() {
  const st = { values: { DB_URL: "postgres://one", API_KEY: "k1" } as Record<string, string>, logins: [] as { method: string; body: Record<string, unknown> }[], loginStatus: 200 };
  const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
    const u = new URL(String(input));
    const m = /^\/v1\/auth\/([a-z-]+)\/login$/.exec(u.pathname);
    const json = (s: number, d: unknown) => new Response(JSON.stringify(d), { status: s });
    if (m) {
      st.logins.push({ method: m[1]!, body: JSON.parse(String(init?.body)) as Record<string, unknown> });
      return st.loginStatus === 200 ? json(200, { accessToken: "kwt_x", expiresIn: 3600 }) : json(st.loginStatus, { error: { message: "invalid credentials" } });
    }
    return json(200, { secrets: Object.entries(st.values).map(([key, value]) => ({ key, value, path: "/" })), warnings: [] });
  }) as typeof fetch;
  return { st, fetchFn };
}

function makeCr(spec: Partial<KeysquidSecretSpec> = {}, meta: Partial<KeysquidSecret["metadata"]> = {}): KeysquidSecret {
  return {
    apiVersion: "secrets.keysquid.com/v1alpha1",
    kind: "KeysquidSecret",
    metadata: { name: "app", namespace: NS, uid: "uid-1", generation: 1, ...meta },
    spec: {
      agentUrl: "https://keysquid-agent.keysquid.svc:8787",
      project: "backend",
      env: "prod",
      auth: { kubernetes: { clientId: "kid" } },
      managedSecret: { name: "app-secrets" },
      rolloutRestart: [
        { kind: "Deployment", name: "api" },
        { kind: "StatefulSet", name: "worker" },
      ],
      ...spec,
    },
  };
}

describe("reconcile", () => {
  let kube: FakeKube;
  let agent: ReturnType<typeof fakeAgent>;
  let logs: { level: string; msg: string; meta?: Record<string, unknown> }[];
  let deps: ReconcileDeps;
  let cfg = { ...defaultConfig };

  const mkDeps = () => {
    const log: Logger = {
      info: (msg, meta) => logs.push({ level: "info", msg, meta }),
      warn: (msg, meta) => logs.push({ level: "warn", msg, meta }),
      error: (msg, meta) => logs.push({ level: "error", msg, meta }),
    };
    const f = agentClientFactory(kube, cfg, log, agent.fetchFn);
    deps = { kube, config: cfg, log, sourceFor: f.sourceFor, now: () => new Date("2026-10-30T12:00:00Z") };
  };

  beforeEach(() => {
    kube = new FakeKube();
    agent = fakeAgent();
    logs = [];
    cfg = { ...defaultConfig };
    kube.put(`/apis/apps/v1/namespaces/${NS}/deployments/api`, { kind: "Deployment", metadata: { name: "api" }, spec: { template: { metadata: { labels: { app: "api" } } } } });
    kube.put(`/apis/apps/v1/namespaces/${NS}/statefulsets/worker`, { kind: "StatefulSet", metadata: { name: "worker" }, spec: { template: {} } });
    mkDeps();
  });

  const storeCr = (cr: KeysquidSecret) => kube.put(CR_PATH, cr as never);

  it("creates the managed Secret with owner reference, labels and data (kubernetes auth via TokenRequest)", async () => {
    const cr = makeCr();
    storeCr(cr);
    const out = await reconcile(cr, deps);
    expect(out).toMatchObject({ ok: true, changed: true, reason: "Created", restarted: [] });

    const s = kube.get<KubeSecret>(SECRET_PATH)!;
    expect(s.type).toBe("Opaque");
    expect(Object.fromEntries(Object.entries(s.data!).map(([k, v]) => [k, unb64(v)]))).toEqual({ DB_URL: "postgres://one", API_KEY: "k1" });
    expect(s.metadata.labels!["app.kubernetes.io/managed-by"]).toBe("keysquid-operator");
    expect(s.metadata.annotations!["secrets.keysquid.com/owner"]).toBe(`${NS}/app`);
    expect(s.metadata.ownerReferences).toEqual([{ apiVersion: "secrets.keysquid.com/v1alpha1", kind: "KeysquidSecret", name: "app", uid: "uid-1", controller: true, blockOwnerDeletion: false }]);

    // Token minted for the CR namespace's default SA, with the keysquid audience (not the API server's)
    expect(kube.tokenRequests).toEqual([{ ns: NS, sa: "default", audiences: ["keysquid"], expirationSeconds: 600 }]);
    expect(agent.st.logins).toEqual([{ method: "kubernetes", body: { clientId: "kid", jwt: `sa-token:${NS}:default:keysquid` } }]);

    const status = kube.get<KeysquidSecret>(CR_PATH)!.status!;
    expect(status.observedGeneration).toBe(1);
    expect(status.syncedKeys).toBe(2);
    expect(status.conditions!.find((c) => c.type === "Ready")).toMatchObject({ status: "True", reason: "Created", lastTransitionTime: "2026-10-30T12:00:00.000Z" });
    // No restart on first creation
    expect(kube.calls.filter((c) => c.path.includes("/apis/apps/"))).toHaveLength(0);
  });

  it("is a no-op when nothing changed, and reuses the agent token", async () => {
    const cr = makeCr();
    storeCr(cr);
    await reconcile(cr, deps);
    const before = kube.calls.length;
    const out = await reconcile(cr, deps);
    expect(out).toMatchObject({ ok: true, changed: false, reason: "Unchanged" });
    const newCalls = kube.calls.slice(before).map((c) => c.method);
    expect(newCalls).toEqual(["GET", "PATCH"]); // read Secret, status
    expect(agent.st.logins).toHaveLength(1);
  });

  it("updates changed values and rolls referenced workloads", async () => {
    const cr = makeCr({ rolloutRestart: [{ kind: "Deployment", name: "api" }, { kind: "StatefulSet", name: "worker" }, { kind: "DaemonSet", name: "gone" }] });
    storeCr(cr);
    await reconcile(cr, deps);
    agent.st.values.DB_URL = "postgres://two";
    const out = await reconcile(cr, deps);
    expect(out).toMatchObject({ ok: true, changed: true, reason: "Updated", restarted: ["Deployment/api", "StatefulSet/worker"] });
    expect(unb64(kube.get<KubeSecret>(SECRET_PATH)!.data!.DB_URL!)).toBe("postgres://two");
    const dep = kube.get<{ spec: { template: { metadata: { annotations: Record<string, string>; labels: Record<string, string> } } } }>(`/apis/apps/v1/namespaces/${NS}/deployments/api`)!;
    expect(dep.spec.template.metadata.annotations["secrets.keysquid.com/restartedAt"]).toBe("2026-10-30T12:00:00.000Z");
    expect(dep.spec.template.metadata.labels.app).toBe("api"); // merge patch kept the rest
    const sts = kube.get<{ spec: { template: { metadata: { annotations: Record<string, string> } } } }>(`/apis/apps/v1/namespaces/${NS}/statefulsets/worker`)!;
    expect(sts.spec.template.metadata.annotations["secrets.keysquid.com/restartedAt"]).toBeDefined();
    const st = kube.get<KeysquidSecret>(CR_PATH)!.status!;
    expect(st.lastRolloutRestartTime).toBe("2026-10-30T12:00:00.000Z");
    expect(st.conditions!.find((c) => c.type === "RolloutRestarted")).toMatchObject({ status: "False", reason: "WorkloadNotFound" });
  });

  it("removed keys count as a change", async () => {
    const cr = makeCr();
    storeCr(cr);
    await reconcile(cr, deps);
    delete agent.st.values.API_KEY;
    const out = await reconcile(cr, deps);
    expect(out.changed).toBe(true);
    expect(Object.keys(kube.get<KubeSecret>(SECRET_PATH)!.data!)).toEqual(["DB_URL"]);
  });

  it("uses a named service account when given", async () => {
    const cr = makeCr({ auth: { kubernetes: { clientId: "kid", serviceAccountName: "api-reader" } } });
    await reconcile(cr, deps);
    expect(kube.tokenRequests[0]).toMatchObject({ ns: NS, sa: "api-reader" });
  });

  it("universal auth reads clientId/clientSecret from a Secret in the CR's namespace", async () => {
    kube.put(`/api/v1/namespaces/${NS}/secrets/keysquid-creds`, { kind: "Secret", metadata: { name: "keysquid-creds" }, data: { clientId: b64("cid"), clientSecret: b64("csecret\n") } });
    const cr = makeCr({ auth: { universal: { credentialsRef: { secretName: "keysquid-creds" } } } });
    const out = await reconcile(cr, deps);
    expect(out.ok).toBe(true);
    expect(agent.st.logins[0]).toEqual({ method: "universal", body: { clientId: "cid", clientSecret: "csecret" } });
    expect(kube.tokenRequests).toHaveLength(0);
  });

  it("reports missing credentials", async () => {
    const cr = makeCr({ auth: { universal: { credentialsRef: { secretName: "nope" } } } });
    storeCr(cr);
    const out = await reconcile(cr, deps);
    expect(out).toMatchObject({ ok: false, reason: "CredentialsNotFound" });
    expect(kube.get<KeysquidSecret>(CR_PATH)!.status!.conditions![0]).toMatchObject({ type: "Ready", status: "False", reason: "CredentialsNotFound" });
  });

  it("denies cross-namespace credentials and target Secrets unless enabled", async () => {
    const cr1 = makeCr({ auth: { universal: { credentialsRef: { secretName: "c", namespace: "kube-system" } } } });
    expect(await reconcile(cr1, deps)).toMatchObject({ ok: false, reason: "CrossNamespaceDenied" });
    const cr2 = makeCr({ managedSecret: { name: "x", namespace: "other" } });
    expect(await reconcile(cr2, deps)).toMatchObject({ ok: false, reason: "CrossNamespaceDenied" });

    cfg.allowCrossNamespace = true;
    mkDeps();
    // Owner references can't cross namespaces: Owner policy is rejected, Orphan works.
    expect(await reconcile(cr2, deps)).toMatchObject({ ok: false, reason: "InvalidSpec" });
    const cr3 = makeCr({ managedSecret: { name: "x", namespace: "other", creationPolicy: "Orphan" } });
    expect(await reconcile(cr3, deps)).toMatchObject({ ok: true, reason: "Created" });
    expect(kube.get<KubeSecret>("/api/v1/namespaces/other/secrets/x")!.metadata.ownerReferences).toBeUndefined();
  });

  it("refuses to take over a Secret it doesn't own", async () => {
    kube.put(SECRET_PATH, { kind: "Secret", metadata: { name: "app-secrets" }, data: { PRECIOUS: b64("keep") } });
    const out = await reconcile(makeCr(), deps);
    expect(out).toMatchObject({ ok: false, reason: "SecretConflict" });
    expect(kube.get<KubeSecret>(SECRET_PATH)!.data).toEqual({ PRECIOUS: b64("keep") });
  });

  it("Orphan policy writes no owner reference", async () => {
    await reconcile(makeCr({ managedSecret: { name: "app-secrets", creationPolicy: "Orphan", type: "kubernetes.io/basic-auth" } }), deps);
    const s = kube.get<KubeSecret>(SECRET_PATH)!;
    expect(s.metadata.ownerReferences).toBeUndefined();
    expect(s.type).toBe("kubernetes.io/basic-auth");
  });

  it("renders templates", async () => {
    const cr = makeCr({ template: { data: { DSN: "{{ DB_URL }}?key={{ .API_KEY.Value }}" }, metadata: { labels: { team: "a" } } } });
    await reconcile(cr, deps);
    const s = kube.get<KubeSecret>(SECRET_PATH)!;
    expect(Object.keys(s.data!)).toEqual(["DSN"]); // includeAllSecrets defaults to false with a template
    expect(unb64(s.data!.DSN!)).toBe("postgres://one?key=k1");
    expect(s.metadata.labels!.team).toBe("a");
  });

  it("fails on unknown template keys instead of rendering empty credentials", async () => {
    const out = await reconcile(makeCr({ template: { includeAllSecrets: true, data: { X: "{{ MISSING }}" } } }), deps);
    expect(out).toMatchObject({ ok: false, reason: "TemplateError" });
    expect(kube.get(SECRET_PATH)).toBeUndefined();
  });

  it("reports agent auth failures and retries sooner", async () => {
    agent.st.loginStatus = 401;
    const out = await reconcile(makeCr({ resyncSeconds: 300 }), deps);
    expect(out).toMatchObject({ ok: false, reason: "AuthFailed", requeueAfterSeconds: 30 });
  });

  it("validates the spec", () => {
    expect(() => validate(makeCr({ auth: { kubernetes: { clientId: "a" }, universal: { credentialsRef: { secretName: "b" } } } }), cfg)).toThrow(/exactly one/);
    expect(() => validate(makeCr({ agentUrl: "file:///etc/passwd" }), cfg)).toThrow(/http/);
    expect(() => validate(makeCr({ managedSecret: { name: "Bad_Name" } }), cfg)).toThrow(/managedSecret.name/);
    expect(() => validate(makeCr({ rolloutRestart: [{ kind: "Pod" as never, name: "x" }] }), cfg)).toThrow(/kind/);
    expect(() => validate(makeCr({ path: "relative" }), cfg)).toThrow(/path/);
    expect(() => validate(makeCr({ agentUrl: "https://evil.example" }), { ...cfg, allowedAgentUrls: ["https://keysquid-agent.keysquid.svc"] })).toThrow(/allowed/);
    expect(validate(makeCr(), cfg)).toMatchObject({ ns: NS, targetNs: NS, path: "/", type: "Opaque", policy: "Owner" });
  });

  it("skips keys that aren't valid Secret data keys and dedupes recursive results", () => {
    const { data, warnings } = desiredData(makeCr(), [
      { key: "A", value: "1", path: "/" },
      { key: "A", value: "2", path: "/sub" },
      { key: "bad key", value: "3", path: "/" },
    ]);
    expect(data).toEqual({ A: "1" });
    expect(warnings).toHaveLength(2);
  });

  it("never logs secret values or credentials", async () => {
    kube.put(`/api/v1/namespaces/${NS}/secrets/keysquid-creds`, { kind: "Secret", metadata: { name: "keysquid-creds" }, data: { clientId: b64("cid"), clientSecret: b64("csecret") } });
    const cr = makeCr({ auth: { universal: { credentialsRef: { secretName: "keysquid-creds" } } } });
    await reconcile(cr, deps);
    agent.st.values.DB_URL = "postgres://changed";
    await reconcile(cr, deps);
    const text = JSON.stringify(logs) + JSON.stringify(kube.get(CR_PATH));
    for (const v of ["postgres://one", "postgres://changed", "k1", "csecret"]) expect(text).not.toContain(v);
  });
});
