import { normalizePath } from "./paths";

/**
 * Resolve a folder the way apps see it: imported folders first (in order),
 * then the folder's own secrets on top, then ${references} expanded.
 *
 *   ${DB_HOST}                     same folder (after imports)
 *   ${prod.DB_HOST}                another environment, root folder
 *   ${prod.backend.api.DB_HOST}    another environment, folder /backend/api
 *
 * Everything is fetched through `load`, which applies the caller's access
 * checks: a reference or import the caller can't read resolves to nothing
 * and is reported, never silently leaked.
 */

export type Loaded = { secrets: Map<string, string>; imports: { env: string; path: string }[] };
export type Loader = (env: string, path: string) => Promise<Loaded | null>;

export type Resolved = {
  values: Map<string, string>;
  /** Keys that came from an import, with the folder they came from. */
  importedFrom: Map<string, string>;
  /** Problems worth surfacing (unreadable imports or references, cycles, depth). */
  warnings: string[];
};

const MAX_IMPORT_DEPTH = 5;
const MAX_REF_DEPTH = 5;
const MAX_REFS_PER_VALUE = 50;
const REF = /\$\{([^}\s]{1,300})\}/g;

export async function resolveFolder(load: Loader, env: string, path: string, opts: { expand?: boolean; includeImports?: boolean } = {}): Promise<Resolved> {
  const expand = opts.expand ?? true;
  const includeImports = opts.includeImports ?? true;
  const warnings: string[] = [];
  const cache = new Map<string, Promise<Loaded | null>>();
  const get = (e: string, p: string) => {
    const k = `${e}:${normalizePath(p)}`;
    if (!cache.has(k)) cache.set(k, load(e, normalizePath(p)));
    return cache.get(k)!;
  };

  // Folder with its imports flattened (own keys win), no expansion yet.
  async function flat(e: string, p: string, depth: number, seen: Set<string>): Promise<{ values: Map<string, string>; from: Map<string, string> } | null> {
    const here = `${e}:${normalizePath(p)}`;
    if (seen.has(here)) {
      warnings.push(`import cycle at ${here}`);
      return { values: new Map(), from: new Map() };
    }
    const f = await get(e, p);
    if (!f) return null;
    const values = new Map<string, string>();
    const from = new Map<string, string>();
    if (includeImports && depth < MAX_IMPORT_DEPTH) {
      for (const imp of f.imports) {
        const sub = await flat(imp.env, imp.path, depth + 1, new Set([...seen, here]));
        if (!sub) {
          warnings.push(`import ${imp.env}:${imp.path} is not readable`);
          continue;
        }
        for (const [k, v] of sub.values) {
          values.set(k, v);
          from.set(k, sub.from.get(k) ?? `${imp.env}:${imp.path}`);
        }
      }
    } else if (includeImports && f.imports.length) warnings.push(`imports deeper than ${MAX_IMPORT_DEPTH} levels were skipped`);
    for (const [k, v] of f.secrets) {
      values.set(k, v);
      from.delete(k);
    }
    return { values, from };
  }

  const root = await flat(env, path, 0, new Set());
  if (!root) throw new Error(`Folder ${env}:${normalizePath(path)} not found or not readable`);
  if (!expand) return { values: root.values, importedFrom: root.from, warnings };

  const flatCache = new Map<string, Promise<Map<string, string> | null>>();
  const folderValues = (e: string, p: string) => {
    const k = `${e}:${p}`;
    if (!flatCache.has(k)) flatCache.set(k, flat(e, p, 0, new Set()).then((r) => r?.values ?? null));
    return flatCache.get(k)!;
  };
  flatCache.set(`${env}:${normalizePath(path)}`, Promise.resolve(root.values));

  async function lookup(ref: string): Promise<{ env: string; path: string; key: string }> {
    const parts = ref.split(".");
    if (parts.length === 1) return { env, path: normalizePath(path), key: parts[0]! };
    const key = parts.pop()!;
    const [e, ...segs] = parts;
    return { env: e!, path: normalizePath("/" + segs.join("/")), key };
  }

  async function expandValue(value: string, chain: string[]): Promise<string> {
    let count = 0;
    const matches = [...value.matchAll(REF)];
    if (!matches.length) return value;
    let out = "";
    let last = 0;
    for (const m of matches) {
      out += value.slice(last, m.index);
      last = m.index! + m[0].length;
      if (++count > MAX_REFS_PER_VALUE) {
        warnings.push("too many references in one value");
        out += m[0];
        continue;
      }
      const target = await lookup(m[1]!);
      const id = `${target.env}:${target.path}:${target.key}`;
      if (chain.includes(id)) {
        warnings.push(`reference cycle: ${[...chain, id].join(" → ")}`);
        out += m[0];
        continue;
      }
      if (chain.length >= MAX_REF_DEPTH) {
        warnings.push(`references nested deeper than ${MAX_REF_DEPTH} were left as-is`);
        out += m[0];
        continue;
      }
      const vals = await folderValues(target.env, target.path);
      const raw = vals?.get(target.key);
      if (raw === undefined) {
        warnings.push(`\${${m[1]}} is missing or not readable`);
        out += m[0];
        continue;
      }
      out += await expandValue(raw, [...chain, id]);
    }
    return out + value.slice(last);
  }

  const values = new Map<string, string>();
  for (const [k, v] of root.values) values.set(k, await expandValue(v, [`${env}:${normalizePath(path)}:${k}`]));
  return { values, importedFrom: root.from, warnings };
}
