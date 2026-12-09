import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import { Controller } from "../src/controller.js";
import { readLines } from "../src/kube.js";
import type { Logger, ReconcileOutcome } from "../src/reconcile.js";
import type { KeysquidSecret } from "../src/types.js";
import { FakeKube } from "./fake-kube.js";

const log: Logger = { info: () => {}, warn: () => {}, error: () => {} };
const cr = (name: string, generation = 1, ns = "a"): KeysquidSecret => ({
  apiVersion: "secrets.keysquid.com/v1alpha1",
  kind: "KeysquidSecret",
  metadata: { name, namespace: ns, uid: `uid-${name}`, generation, resourceVersion: String(200 + generation) },
  spec: {} as never,
});
const ok = (s = 60): ReconcileOutcome => ({ ok: true, changed: false, restarted: [], requeueAfterSeconds: s, reason: "Unchanged", message: "" });
const until = async (f: () => boolean, ms = 2000) => {
  const t = Date.now();
  while (!f()) {
    if (Date.now() - t > ms) throw new Error("timeout");
    await new Promise((r) => setTimeout(r, 5));
  }
};

describe("Controller", () => {
  it("lists, watches from the list's resourceVersion, and reconciles on spec changes only", async () => {
    const kube = new FakeKube();
    kube.put("/apis/secrets.keysquid.com/v1alpha1/namespaces/a/keysquidsecrets/one", cr("one") as never);
    kube.watchSessions = [
      [
        { type: "MODIFIED", object: { ...cr("one", 1), status: { syncedKeys: 2 } } }, // status-only: ignored
        { type: "MODIFIED", object: cr("one", 2) }, // spec change
        { type: "ADDED", object: cr("two") },
        { type: "BOOKMARK", object: { metadata: { resourceVersion: "555" } } },
      ],
      "hang",
    ];
    const seen: string[] = [];
    const deleted: string[] = [];
    const c = new Controller({ kube, log, namespaces: [], reconcile: async (o) => (seen.push(`${o.metadata.name}@${o.metadata.generation}`), ok()), onDelete: (o) => deleted.push(o.metadata.name) });
    const ac = new AbortController();
    const run = c.run(ac.signal);
    await until(() => kube.watchPaths.length === 2);
    await c.idle();
    expect(seen.sort()).toEqual(["one@1", "one@2", "two@1"]);
    expect(kube.watchPaths[0]).toContain("resourceVersion=100");
    expect(kube.watchPaths[0]).toContain("/apis/secrets.keysquid.com/v1alpha1/keysquidsecrets?");
    expect(kube.watchPaths[1]).toContain("resourceVersion=555"); // resumed from the bookmark
    expect(c.ready).toBe(true);
    expect(c.scheduled().sort()).toEqual(["a/one", "a/two"]); // resync timers
    ac.abort();
    await run;
    expect(deleted).toEqual([]);
  });

  it("drops deleted objects and their timers", async () => {
    const kube = new FakeKube();
    kube.watchSessions = [[{ type: "ADDED", object: cr("x") }], [{ type: "DELETED", object: cr("x") }], "hang"];
    const deleted: string[] = [];
    let n = 0;
    const c = new Controller({ kube, log, namespaces: ["a"], reconcile: async () => (n++, ok()), onDelete: (o) => deleted.push(o.metadata.name) });
    const ac = new AbortController();
    const run = c.run(ac.signal);
    await until(() => deleted.length === 1);
    expect(n).toBe(1);
    expect(c.scheduled()).toEqual([]);
    expect(c.objects.size).toBe(0);
    expect(kube.watchPaths[0]).toContain("/namespaces/a/keysquidsecrets?");
    ac.abort();
    await run;
  });

  it("re-lists when the watch says 410 Gone, and removes objects that disappeared", async () => {
    const kube = new FakeKube();
    kube.put("/apis/secrets.keysquid.com/v1alpha1/namespaces/a/keysquidsecrets/one", cr("one") as never);
    kube.watchSessions = [[{ type: "ERROR", object: { code: 410, message: "too old" } }], "hang"];
    const deleted: string[] = [];
    const c = new Controller({ kube, log, namespaces: [], reconcile: async () => ok(), onDelete: (o) => deleted.push(o.metadata.name) });
    const ac = new AbortController();
    // The object is deleted (and the collection's resourceVersion moves on) while the watch is broken.
    const orig = kube.request.bind(kube);
    let lists = 0;
    kube.request = (async (m: string, p: string, b?: unknown, ct?: string) => {
      if (m === "GET" && p.endsWith("/keysquidsecrets") && ++lists === 2) {
        kube.objects.clear();
        kube.listResourceVersion = "900";
      }
      return orig(m, p, b, ct);
    }) as typeof kube.request;
    const run = c.run(ac.signal);
    await until(() => kube.watchPaths.length >= 2);
    expect(kube.calls.filter((x) => x.method === "GET" && x.path.endsWith("/keysquidsecrets")).length).toBe(2);
    expect(kube.watchPaths[1]).toContain("resourceVersion=900");
    expect(deleted).toEqual(["one"]);
    ac.abort();
    await run;
  });

  it("retries after list errors", async () => {
    const kube = new FakeKube();
    let fails = 1;
    const orig = kube.request.bind(kube);
    kube.request = (async (m: string, p: string, b?: unknown, ct?: string) => {
      if (fails-- > 0) throw new Error("connection refused");
      return orig(m, p, b, ct);
    }) as typeof kube.request;
    const c = new Controller({ kube, log, namespaces: [], reconcile: async () => ok(), retryDelayMs: 5 });
    const ac = new AbortController();
    const run = c.run(ac.signal);
    await until(() => c.ready);
    ac.abort();
    await run;
  });

  it("never runs two reconciles of the same object at once, and re-runs if it changed meanwhile", async () => {
    const kube = new FakeKube();
    kube.watchSessions = ["hang"];
    let active = 0;
    let maxActive = 0;
    const gens: number[] = [];
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const c = new Controller({
      kube,
      log,
      namespaces: ["a"],
      reconcile: async (o) => {
        active++;
        maxActive = Math.max(maxActive, active);
        gens.push(o.metadata.generation!);
        if (gens.length === 1) await gate;
        active--;
        return ok();
      },
    });
    c.upsert(cr("x", 1));
    c.upsert(cr("x", 2));
    c.upsert(cr("x", 3));
    release();
    await until(() => gens.length >= 2);
    await c.idle();
    expect(maxActive).toBe(1);
    expect(gens).toEqual([1, 3]);
    c.stop();
  });

  it("schedules the next run using the outcome's requeue interval", async () => {
    const kube = new FakeKube();
    let calls = 0;
    const c = new Controller({ kube, log, namespaces: [], reconcile: async () => (calls++, ok(0.02)) });
    c.upsert(cr("x"));
    await until(() => calls >= 3);
    c.stop();
  });
});

describe("readLines", () => {
  it("reassembles JSON lines split across chunks", async () => {
    const lines: string[] = [];
    await readLines(Readable.from([Buffer.from('{"a":1}\n{"b"'), Buffer.from(':2}\n\n{"c":3}')]), (l) => lines.push(l));
    expect(lines).toEqual(['{"a":1}', '{"b":2}', '{"c":3}']);
  });
});
