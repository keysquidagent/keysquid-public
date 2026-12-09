import { KubeError, type KubeApi, type WatchEvent } from "./kube.js";
import type { Logger, ReconcileOutcome } from "./reconcile.js";
import { GROUP, PLURAL, VERSION, type KeysquidSecret } from "./types.js";

class WatchGone extends Error {}

export type ControllerOptions = {
  kube: KubeApi;
  log: Logger;
  /** Namespaces to watch; empty = cluster-wide. */
  namespaces: string[];
  reconcile: (cr: KeysquidSecret) => Promise<ReconcileOutcome>;
  /** Called when a CR is deleted (drop cached clients). */
  onDelete?: (cr: KeysquidSecret) => void;
  concurrency?: number;
  watchTimeoutSeconds?: number;
  /** Delay before re-listing after a watch error. */
  retryDelayMs?: number;
};

const keyOf = (o: KeysquidSecret) => `${o.metadata.namespace ?? "default"}/${o.metadata.name}`;
const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((r) => {
    if (signal.aborted) return r();
    const t = setTimeout(r, ms);
    signal.addEventListener("abort", () => (clearTimeout(t), r()), { once: true });
  });

/**
 * Keeps an in-memory copy of every KeysquidSecret (list, then watch from the list's resourceVersion; re-list on 410 Gone)
 * and reconciles each one when its spec changes (metadata.generation) and every resyncSeconds after that.
 * Reconciles of the same object never overlap; at most `concurrency` run at once.
 */
export class Controller {
  readonly objects = new Map<string, KeysquidSecret>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private readonly queue: string[] = [];
  private readonly queued = new Set<string>();
  private readonly running = new Set<string>();
  private readonly dirty = new Set<string>();
  private readonly listedScopes = new Set<string>();
  private readonly idleWaiters: (() => void)[] = [];
  private stopped = false;

  constructor(private readonly o: ControllerOptions) {}

  get ready(): boolean {
    const scopes = this.o.namespaces.length ? this.o.namespaces : ["*"];
    return scopes.every((s) => this.listedScopes.has(s));
  }

  /** Run until `signal` aborts. */
  async run(signal: AbortSignal): Promise<void> {
    signal.addEventListener("abort", () => this.stop(), { once: true });
    const scopes = this.o.namespaces.length ? this.o.namespaces : [null];
    await Promise.all(scopes.map((ns) => this.runScope(ns, signal)));
  }

  stop() {
    this.stopped = true;
    for (const t of this.timers.values()) clearTimeout(t);
    this.timers.clear();
  }

  private listPath(ns: string | null) {
    return ns ? `/apis/${GROUP}/${VERSION}/namespaces/${encodeURIComponent(ns)}/${PLURAL}` : `/apis/${GROUP}/${VERSION}/${PLURAL}`;
  }

  private async runScope(ns: string | null, signal: AbortSignal) {
    const scope = ns ?? "*";
    while (!signal.aborted) {
      try {
        const list = await this.o.kube.request<{ metadata?: { resourceVersion?: string }; items?: KeysquidSecret[] }>("GET", this.listPath(ns));
        let rv = list.metadata?.resourceVersion ?? "";
        const seen = new Set<string>();
        for (const item of list.items ?? []) {
          seen.add(keyOf(item));
          this.upsert(item);
        }
        for (const [k, obj] of this.objects) if ((ns === null || obj.metadata.namespace === ns) && !seen.has(k)) this.remove(obj);
        this.listedScopes.add(scope);
        this.o.log.info("listed KeysquidSecrets", { scope, count: list.items?.length ?? 0 });

        while (!signal.aborted) {
          const q = new URLSearchParams({ watch: "true", allowWatchBookmarks: "true", timeoutSeconds: String(this.o.watchTimeoutSeconds ?? 300) });
          if (rv) q.set("resourceVersion", rv);
          await this.o.kube.watch(
            `${this.listPath(ns)}?${q}`,
            (e: WatchEvent) => {
              const obj = e.object as KeysquidSecret & { code?: number; message?: string };
              if (e.type === "ERROR") {
                if (obj.code === 410) throw new WatchGone(obj.message ?? "resource version too old");
                throw new KubeError(obj.code ?? 0, obj.message ?? "watch error");
              }
              if (obj.metadata?.resourceVersion) rv = obj.metadata.resourceVersion;
              if (e.type === "ADDED" || e.type === "MODIFIED") this.upsert(obj);
              else if (e.type === "DELETED") this.remove(obj);
            },
            signal,
          );
        }
      } catch (e) {
        if (signal.aborted) return;
        if (e instanceof WatchGone || (e instanceof KubeError && e.status === 410)) {
          this.o.log.info("watch expired; re-listing", { scope });
          continue;
        }
        this.o.log.warn("list/watch failed; retrying", { scope, error: (e as Error).message });
        await sleep(this.o.retryDelayMs ?? 5_000, signal);
      }
    }
  }

  /** Track an object; reconcile now if it's new or its spec changed (status-only updates are ignored). */
  upsert(obj: KeysquidSecret) {
    const k = keyOf(obj);
    const prev = this.objects.get(k);
    this.objects.set(k, obj);
    if (obj.metadata.deletionTimestamp) return;
    if (!prev || prev.metadata.generation !== obj.metadata.generation || prev.metadata.uid !== obj.metadata.uid) this.enqueue(k, 0);
  }

  remove(obj: KeysquidSecret) {
    const k = keyOf(obj);
    const t = this.timers.get(k);
    if (t) clearTimeout(t);
    this.timers.delete(k);
    this.objects.delete(k);
    this.o.onDelete?.(obj);
  }

  enqueue(key: string, delayMs: number) {
    if (this.stopped) return;
    const t = this.timers.get(key);
    if (t) clearTimeout(t);
    this.timers.delete(key);
    if (delayMs > 0) {
      const timer = setTimeout(() => {
        this.timers.delete(key);
        this.push(key);
      }, delayMs);
      timer.unref?.();
      this.timers.set(key, timer);
      return;
    }
    this.push(key);
  }

  private push(key: string) {
    if (this.running.has(key)) {
      this.dirty.add(key);
      return;
    }
    if (this.queued.has(key)) return;
    this.queued.add(key);
    this.queue.push(key);
    this.pump();
  }

  private pump() {
    const max = this.o.concurrency ?? 4;
    while (this.running.size < max && this.queue.length) {
      const key = this.queue.shift()!;
      this.queued.delete(key);
      const obj = this.objects.get(key);
      if (!obj) continue;
      this.running.add(key);
      void this.work(key, obj);
    }
    if (!this.running.size && !this.queue.length) for (const w of this.idleWaiters.splice(0)) w();
  }

  private async work(key: string, obj: KeysquidSecret) {
    let next = 60;
    try {
      next = (await this.o.reconcile(obj)).requeueAfterSeconds;
    } catch (e) {
      this.o.log.error("reconcile threw", { keysquidsecret: key, error: (e as Error).message });
      next = 30;
    } finally {
      this.running.delete(key);
    }
    if (this.objects.has(key)) {
      if (this.dirty.delete(key)) this.enqueue(key, 0);
      else this.enqueue(key, next * 1000 * (0.9 + Math.random() * 0.2));
    }
    this.pump();
  }

  /** Resolves when nothing is queued or running (tests). */
  idle(): Promise<void> {
    if (!this.running.size && !this.queue.length) return Promise.resolve();
    return new Promise((r) => this.idleWaiters.push(r));
  }

  /** Pending resync timers (tests / debugging). */
  scheduled(): string[] {
    return [...this.timers.keys()];
  }
}
