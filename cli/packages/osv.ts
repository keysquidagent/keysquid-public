/**
 * Asks OSV.dev (the open list of known holes, kept by Google and the package registries) which of these versions are
 * unsafe, and which version is the nearest safe one. Only names and versions of public packages are sent.
 */
import type { Eco, Pkg } from "./lock";

export type Level = "malware" | "critical" | "high" | "medium" | "low";
export type Hole = { id: string; ids: string[]; level: Level; title: string; fixed: string | null };
export type Unsafe = Pkg & { level: Level; holes: Hole[]; /** The nearest version without known holes. Null: there is none yet. */ safe: string | null; /** The best version that is only a small step away: it closes the holes that have a fix there. */ near: string | null };
type Range = { type?: string; events?: { introduced?: string; fixed?: string; last_affected?: string }[] };
type Vuln = { id: string; summary?: string; details?: string; aliases?: string[]; withdrawn?: string; severity?: { type: string; score: string }[]; database_specific?: { severity?: string }; affected?: { package?: { ecosystem?: string; name?: string }; ranges?: Range[]; versions?: string[]; ecosystem_specific?: { severity?: string }; database_specific?: { informational?: string } }[] };
export type Ask = (path: string, body?: unknown) => Promise<unknown>;

const ORDER: Level[] = ["malware", "critical", "high", "medium", "low"];
export const worse = (a: Level, b: Level) => ORDER.indexOf(a) - ORDER.indexOf(b);

/** Asks OSV.dev, twice more when it's busy. */
export const askOsv: Ask = async (path, body) => {
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(`https://api.osv.dev${path}`, { method: body ? "POST" : "GET", headers: { "content-type": "application/json", "user-agent": "keysquid-packages" }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(30_000) });
      if (r.ok) return await r.json(); if (r.status === 404) return {}; if (r.status < 500 && r.status !== 429) throw new Error(`OSV.dev said no (${r.status})`); throw Object.assign(new Error(`OSV.dev is busy (${r.status})`), { again: true });
    } catch (e) { if (i >= 2 || !((e as { again?: boolean }).again || (e as Error).name === "TimeoutError" || (e as Error).name === "TypeError")) throw e; await new Promise((ok) => setTimeout(ok, 1500 * (i + 1))); }
  }
};

/** Compares two versions, good for every registry here: numbers as numbers, and 1.0.0-beta before 1.0.0. */
export function cmp(a: string, b: string): number {
  const split = (v: string) => v.replace(/^v/i, "").replace(/\+.*$/, "").toLowerCase().match(/\d+|[a-z]+/g) ?? [], x = split(a), y = split(b);
  const rank = (s: string) => (/^(post|p|patch|pl|sp|r)$/.test(s) ? 1 : /^(final|ga|release|stable)$/.test(s) ? 0 : -1);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i], q = y[i];
    if (p === undefined || q === undefined) { const rest = (p === undefined ? y : x).slice(i), one = p === undefined ? -1 : 1, first = rest.find((s) => !/^0+$/.test(s)); if (!first) return 0; return /^\d/.test(first) ? one : one * rank(first); }
    const n = /^\d/.test(p), m = /^\d/.test(q);
    if (n && m) { const d = BigInt(p) - BigInt(q); if (d) return d < 0n ? -1 : 1; } else if (n !== m) return n ? 1 : -1; else if (p !== q) { const r = rank(p) - rank(q); return r ? Math.sign(r) : p < q ? -1 : 1; }
  }
  return 0;
}
/** Whether going from a to b stays within what the makers promise not to break. Go keeps that promise for all of version 0. */
export function small(a: string, b: string, eco?: Eco): boolean { const x = a.replace(/^v/, "").split("."), y = b.replace(/^v/, "").split("."); return x[0] === y[0] && (x[0] !== "0" || eco === "Go" || x[1] === y[1]); }

/** The base score of a CVSS 3 vector (0 to 10), for the few advisories without a word for how bad it is. */
export function cvss3(vector: string): number | null {
  if (!vector.startsWith("CVSS:3")) return null;
  const m = Object.fromEntries(vector.split("/").slice(1).map((x) => x.split(":"))) as Record<string, string>, S = m.S === "C";
  const v = (k: string, t: Record<string, number>) => t[m[k] ?? ""] ?? NaN, imp = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - v("C", imp)) * (1 - v("I", imp)) * (1 - v("A", imp)), impact = S ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const ex = 8.22 * v("AV", { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }) * v("AC", { L: 0.77, H: 0.44 }) * v("PR", S ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }) * v("UI", { N: 0.85, R: 0.62 });
  if (Number.isNaN(impact) || Number.isNaN(ex)) return null; if (impact <= 0) return 0;
  return Math.ceil(Math.min(S ? 1.08 * (impact + ex) : impact + ex, 10) * 10 - 1e-9) / 10;
}
function levelOf(v: Vuln): Level | null {
  if (v.id.startsWith("MAL-") || v.aliases?.some((a) => a.startsWith("MAL-"))) return "malware";
  const word = (v.database_specific?.severity ?? v.affected?.find((a) => a.ecosystem_specific?.severity)?.ecosystem_specific?.severity ?? "").toLowerCase();
  const named = ({ critical: "critical", high: "high", moderate: "medium", medium: "medium", low: "low" } as const)[word as "critical"]; if (named) return named;
  for (const s of v.severity ?? []) { const n = cvss3(s.score); if (n !== null) return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : "low"; }
  return null;
}
const same = (eco: Eco, a?: string, b?: string) => !!a && !!b && (eco === "PyPI" ? a.toLowerCase().replace(/[-_.]+/g, "-") === b.toLowerCase().replace(/[-_.]+/g, "-") : eco === "Packagist" ? a.toLowerCase() === b.toLowerCase() : a === b);
/** The version that closes this hole for someone on `p.version`: the end of the range they are in. */
export function fixOf(v: Vuln, p: Pkg): string | null {
  const ends: string[] = [];
  for (const a of v.affected ?? []) {
    if (!same(p.eco, a.package?.name, p.name) || (a.package?.ecosystem ?? "").split(":")[0] !== p.eco) continue;
    for (const r of a.ranges ?? []) {
      if (r.type === "GIT") continue; let from: string | null = null;
      for (const e of [...(r.events ?? [])].sort((x, y) => cmp(x.introduced ?? x.fixed ?? x.last_affected ?? "0", y.introduced ?? y.fixed ?? y.last_affected ?? "0"))) {
        if (e.introduced !== undefined) from = e.introduced;
        else if (e.fixed !== undefined) { if (from !== null && cmp(p.version, from) >= 0 && cmp(p.version, e.fixed) < 0) ends.push(e.fixed); from = null; }
      }
    }
  }
  return ends.sort(cmp)[0] ?? null;
}

async function pool<T, R>(list: T[], n: number, f: (x: T) => Promise<R>): Promise<R[]> { const out: R[] = new Array(list.length); let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await f(list[k]!); } })); return out; }
const key = (p: Pkg) => `${p.eco} ${p.name} ${p.version}`;

/** Which of these are unsafe, worst first. `ask` is swapped in tests. */
export async function check(pkgs: Pkg[], ask: Ask = askOsv, opts: { safe?: boolean } = {}): Promise<Unsafe[]> {
  const known = new Map<string, Promise<Vuln>>(), seen = new Map<string, string[]>();
  const vuln = (id: string) => { let v = known.get(id); if (!v) known.set(id, (v = ask(`/v1/vulns/${encodeURIComponent(id)}`) as Promise<Vuln>)); return v; };
  const look = async (list: Pkg[]) => {
    const todo = [...new Map(list.filter((p) => !seen.has(key(p))).map((p) => [key(p), p])).values()];
    for (let i = 0; i < todo.length; i += 500) {
      let part = todo.slice(i, i + 500).map((p) => ({ p, page: "" }));
      for (const { p } of part) seen.set(key(p), []);
      for (let turn = 0; part.length && turn < 10; turn++) {
        const r = (await ask("/v1/querybatch", { queries: part.map(({ p, page }) => ({ package: { name: p.name, ecosystem: p.eco }, version: p.version, ...(page ? { page_token: page } : {}) })) })) as { results?: ({ vulns?: { id: string }[]; next_page_token?: string } | null)[] };
        const next: typeof part = []; part.forEach((x, k) => { const got = r.results?.[k]; seen.get(key(x.p))!.push(...(got?.vulns ?? []).map((v) => v.id)); if (got?.next_page_token) next.push({ p: x.p, page: got.next_page_token }); }); part = next;
      }
    }
  };
  const holes = async (p: Pkg): Promise<Hole[]> => {
    const list = (await pool(seen.get(key(p)) ?? [], 8, vuln)).filter((v) => v.id && !v.withdrawn && !v.affected?.some((a) => a.database_specific?.informational)), out: Hole[] = [];
    // The same hole has a number at GitHub, at PyPI and as CVE: one line.
    for (const v of [...list].sort((a, b) => Number(b.id.startsWith("GHSA")) - Number(a.id.startsWith("GHSA")))) {
      const ids = [v.id, ...(v.aliases ?? [])], twin = out.find((h) => h.ids.some((x) => ids.includes(x))), level = levelOf(v), fixed = fixOf(v, p);
      if (twin) { twin.ids = [...new Set([...twin.ids, ...ids])]; if (level === "malware") twin.level = level; twin.fixed ??= fixed; continue; }
      out.push({ id: v.id, ids, level: level ?? "medium", title: (v.summary ?? v.details ?? "").replace(/\s+/g, " ").trim().slice(0, 160), fixed });
    }
    return out.sort((a, b) => worse(a.level, b.level));
  };
  await look(pkgs);
  const bad = await pool([...new Map(pkgs.filter((p) => seen.get(key(p))?.length).map((p) => [key(p), p])).values()], 6, async (p) => ({ p, holes: await holes(p) }));
  const out: Unsafe[] = bad.filter((b) => b.holes.length).map(({ p, holes: h }) => ({ ...p, level: h[0]!.level, holes: h, safe: null, near: h[0]!.level === "malware" ? null : (h.map((x) => x.fixed).filter((f): f is string => !!f && small(p.version, f, p.eco)).sort(cmp).at(-1) ?? null) }));
  if (opts.safe !== false) await pool(out, 4, async (u) => {
    // The highest of the versions that close these holes, and then once more: that version can have holes of its own.
    let at: string | null = u.level === "malware" || u.holes.some((h) => !h.fixed) ? null : u.holes.map((h) => h.fixed!).sort(cmp).at(-1)!;
    for (let i = 0; at && i < 6; i++) { const next: Pkg = { eco: u.eco, name: u.name, version: at }; await look([next]); const more = await holes(next); if (!more.length) { u.safe = at; return; } at = more.some((h) => !h.fixed) ? null : more.map((h) => h.fixed!).sort(cmp).at(-1)!; }
  });
  return out.sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name) || cmp(a.version, b.version));
}
