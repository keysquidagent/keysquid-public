import { KubeError, type KubeApi, type WatchEvent } from "../src/kube.js";

type Obj = Record<string, unknown> & { metadata?: Record<string, unknown> };

/** In-memory Kubernetes API covering the routes the operator uses. */
export class FakeKube implements KubeApi {
  readonly objects = new Map<string, Obj>();
  readonly calls: { method: string; path: string; body?: unknown; contentType?: string }[] = [];
  readonly tokenRequests: { ns: string; sa: string; audiences: string[]; expirationSeconds: number }[] = [];
  /** Scripted watch sessions: each watch() call consumes one; "hang" waits for abort. */
  watchSessions: (WatchEvent[] | "hang")[] = [];
  readonly watchPaths: string[] = [];
  listResourceVersion = "100";
  private rv = 1;

  put(path: string, obj: Obj) {
    this.objects.set(path, { ...obj, metadata: { resourceVersion: String(this.rv++), ...(obj.metadata ?? {}) } });
  }

  get<T = Obj>(path: string): T | undefined {
    return this.objects.get(path) as T | undefined;
  }

  async request<T>(method: string, path: string, body?: unknown, contentType?: string): Promise<T> {
    this.calls.push({ method, path, body, contentType });
    const clone = <X>(x: X) => structuredClone(x);

    let m = /^\/api\/v1\/namespaces\/([^/]+)\/serviceaccounts\/([^/]+)\/token$/.exec(path);
    if (m && method === "POST") {
      const spec = (body as { spec: { audiences: string[]; expirationSeconds: number } }).spec;
      this.tokenRequests.push({ ns: m[1]!, sa: m[2]!, audiences: spec.audiences, expirationSeconds: spec.expirationSeconds });
      return { status: { token: `sa-token:${m[1]}:${m[2]}:${spec.audiences.join(",")}` } } as T;
    }

    m = /^\/apis\/secrets\.keysquid\.com\/v1alpha1(?:\/namespaces\/([^/]+))?\/keysquidsecrets$/.exec(path);
    if (m && method === "GET") {
      const items = [...this.objects.entries()].filter(([p]) => p.includes("/keysquidsecrets/") && !p.endsWith("/status") && (!m![1] || p.includes(`/namespaces/${m![1]}/`))).map(([, v]) => clone(v));
      return { metadata: { resourceVersion: this.listResourceVersion }, items } as T;
    }

    if (method === "GET") {
      const o = this.objects.get(path);
      if (!o) throw new KubeError(404, "not found", "NotFound");
      return clone(o) as T;
    }
    if (method === "POST") {
      const b = body as Obj;
      const p = `${path}/${(b.metadata as { name: string }).name}`;
      if (this.objects.has(p)) throw new KubeError(409, "already exists", "AlreadyExists");
      this.put(p, clone(b));
      return clone(this.objects.get(p)!) as T;
    }
    if (method === "PUT") {
      const cur = this.objects.get(path);
      if (!cur) throw new KubeError(404, "not found", "NotFound");
      const b = body as Obj;
      if ((b.metadata as { resourceVersion?: string }).resourceVersion !== (cur.metadata as { resourceVersion: string }).resourceVersion) throw new KubeError(409, "conflict", "Conflict");
      this.objects.set(path, { ...clone(b), metadata: { ...(b.metadata ?? {}), resourceVersion: String(this.rv++) } });
      return clone(this.objects.get(path)!) as T;
    }
    if (method === "PATCH") {
      if (contentType !== "application/merge-patch+json") throw new KubeError(415, "unsupported patch type");
      const target = path.endsWith("/status") ? path.slice(0, -"/status".length) : path;
      const cur = this.objects.get(target);
      if (!cur) throw new KubeError(404, "not found", "NotFound");
      this.objects.set(target, mergePatch(cur, body) as Obj);
      return clone(this.objects.get(target)!) as T;
    }
    throw new KubeError(405, `unsupported ${method} ${path}`);
  }

  async watch(path: string, onEvent: (e: WatchEvent) => void, signal: AbortSignal): Promise<void> {
    this.watchPaths.push(path);
    const s = this.watchSessions.shift() ?? "hang";
    if (s === "hang") {
      await new Promise<void>((r) => (signal.aborted ? r() : signal.addEventListener("abort", () => r(), { once: true })));
      return;
    }
    await new Promise((r) => setTimeout(r, 1));
    for (const e of s) onEvent(structuredClone(e));
  }
}

function mergePatch(target: unknown, patch: unknown): unknown {
  if (patch === null || typeof patch !== "object" || Array.isArray(patch)) return patch;
  const out: Record<string, unknown> = target && typeof target === "object" && !Array.isArray(target) ? { ...(target as Record<string, unknown>) } : {};
  for (const [k, v] of Object.entries(patch as Record<string, unknown>)) {
    if (v === null) delete out[k];
    else out[k] = mergePatch(out[k], v);
  }
  return out;
}
