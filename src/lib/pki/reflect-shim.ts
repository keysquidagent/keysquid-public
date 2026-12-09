/**
 * Minimal Reflect metadata shim (subset of the reflect-metadata API) so that
 * tsyringe — a dependency of @peculiar/x509 — can load. Installed only if no
 * real polyfill is present. Storage is per-target WeakMap; getMetadata walks
 * the prototype chain like the reference implementation.
 */
type Key = unknown;
type Prop = string | symbol | undefined;

const R = Reflect as unknown as Record<string, unknown>;

if (typeof R.getMetadata !== "function") {
  const store = new WeakMap<object, Map<Prop, Map<Key, unknown>>>();
  const bucket = (target: object, prop: Prop, create: boolean) => {
    let byProp = store.get(target);
    if (!byProp) {
      if (!create) return undefined;
      byProp = new Map();
      store.set(target, byProp);
    }
    let m = byProp.get(prop);
    if (!m && create) {
      m = new Map();
      byProp.set(prop, m);
    }
    return m;
  };
  const getOwn = (k: Key, t: object, p?: Prop) => bucket(t, p, false)?.get(k);
  const hasOwn = (k: Key, t: object, p?: Prop) => !!bucket(t, p, false)?.has(k);
  const get = (k: Key, t: object, p?: Prop): unknown => {
    for (let o: object | null = t; o; o = Object.getPrototypeOf(o)) if (hasOwn(k, o, p)) return getOwn(k, o, p);
    return undefined;
  };
  const define = (k: Key, v: unknown, t: object, p?: Prop) => {
    bucket(t, p, true)!.set(k, v);
  };
  Object.assign(R, {
    defineMetadata: define,
    getOwnMetadata: getOwn,
    getMetadata: get,
    hasOwnMetadata: hasOwn,
    hasMetadata: (k: Key, t: object, p?: Prop) => get(k, t, p) !== undefined,
    deleteMetadata: (k: Key, t: object, p?: Prop) => !!bucket(t, p, false)?.delete(k),
    getOwnMetadataKeys: (t: object, p?: Prop) => [...(bucket(t, p, false)?.keys() ?? [])],
    metadata: (k: Key, v: unknown) => (t: object, p?: Prop) => define(k, v, t, p),
  });
}

export {};
