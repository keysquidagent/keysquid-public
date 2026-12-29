/**
 * Reads the files in which package managers write down exactly what they installed. Only names and versions are taken
 * from them. A line that can't be read is skipped: these files are made by machines and one odd entry must not stop
 * the check.
 */
import { basename } from "node:path";

export type Eco = "npm" | "PyPI" | "Go" | "crates.io" | "RubyGems" | "Packagist";
export type Pkg = { eco: Eco; name: string; version: string };

const pep = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");
const VERSION = /^v?\d[\w.+!-]*$/;

/** package-lock.json, all three versions of it. */
function npm(text: string): Pkg[] {
  const j = JSON.parse(text) as { packages?: Record<string, { name?: string; version?: string; link?: boolean; resolved?: string }>; dependencies?: Record<string, unknown> }, out: Pkg[] = [];
  if (j.packages) {
    for (const [path, p] of Object.entries(j.packages)) {
      const at = path.lastIndexOf("node_modules/"); if (at < 0 || p.link || !p.version || /^(file|git)/.test(p.resolved ?? "")) continue;
      out.push({ eco: "npm", name: p.name ?? path.slice(at + 13), version: p.version });
    }
    return out;
  }
  type D = { version?: string; dependencies?: Record<string, D> };
  const walk = (d?: Record<string, D>) => { for (const [k, p] of Object.entries(d ?? {})) { const alias = /^npm:(@?[^@]+)@(.+)$/.exec(p.version ?? ""); if (alias) out.push({ eco: "npm", name: alias[1]!, version: alias[2]! }); else if (p.version) out.push({ eco: "npm", name: k, version: p.version }); walk(p.dependencies); } };
  walk(j.dependencies as Record<string, D>); return out;
}
/** yarn.lock: the old format, and the one of yarn 2 and up. */
function yarn(text: string): Pkg[] {
  const out: Pkg[] = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const res = /^\s+resolution: "?(@?[^@"]+)@npm:([^"\s]+)"?/m.exec(block);
    if (res) { out.push({ eco: "npm", name: res[1]!, version: res[2]! }); continue; }
    if (/^\s+resolution:/m.test(block)) continue;
    const head = /^"?(@?[^@"\s]+)@([^",:]*(?::[^",]*)?)/.exec(block), v = /^\s+version:? "?([^"\s]+)"?/m.exec(block); if (!head || !v) continue;
    const alias = /^npm:(@?[^@]+)@/.exec(head[2]!); if (/^(file|link|git|https?|portal|workspace):/.test(head[2]!)) continue;
    out.push({ eco: "npm", name: alias?.[1] ?? head[1]!, version: v[1]! });
  }
  return out;
}
/** pnpm-lock.yaml, versions 5 to 9: the keys under `packages`. */
function pnpm(text: string): Pkg[] {
  const out: Pkg[] = []; let on = false;
  for (const l of text.split("\n")) {
    if (/^\S/.test(l)) { on = l.startsWith("packages:"); continue; } if (!on) continue;
    const m = /^ {2}['"]?\/?(@[^/'"]+\/[^/@'"]+|[^/@'"\s]+)[@/](\d[^('":_\s]*)/.exec(l); if (m) out.push({ eco: "npm", name: m[1]!, version: m[2]! });
  }
  return out;
}
/** bun.lock: "lodash": ["lodash@4.17.21", …]. */
const bun = (text: string): Pkg[] => [...text.matchAll(/^\s+"[^"]+": \["(@?[^@"]+)@(\d[^"]*)"/gm)].map((m) => ({ eco: "npm" as const, name: m[1]!, version: m[2]! }));

/** requirements.txt: only lines that name one version. */
function requirements(text: string): Pkg[] {
  const out: Pkg[] = [];
  for (const l of text.replace(/\\\r?\n/g, " ").split(/\r?\n/)) { const m = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.!+-]+)\s*(?:$|[;#\s])/.exec(l); if (m && !m[2]!.includes("*")) out.push({ eco: "PyPI", name: pep(m[1]!), version: m[2]! }); }
  return out;
}
/** poetry.lock, uv.lock and Cargo.lock: one [[package]] block per package. */
function toml(text: string, eco: "PyPI" | "crates.io"): Pkg[] {
  const out: Pkg[] = [];
  for (const b of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const own = b.split(/^\[/m)[0]!, name = /^name = "([^"]+)"/m.exec(own)?.[1], version = /^version = "([^"]+)"/m.exec(own)?.[1], src = /^source = (.+)$/m.exec(own)?.[1]; if (!name || !version) continue;
    if (eco === "crates.io" ? !src?.startsWith('"registry+') : /\b(editable|virtual|directory|path|git)\b/.test(src ?? "")) continue;
    out.push({ eco, name: eco === "PyPI" ? pep(name) : name, version });
  }
  return out;
}
function pipfile(text: string): Pkg[] {
  const j = JSON.parse(text) as Record<string, Record<string, { version?: string }>>;
  return ["default", "develop"].flatMap((k) => Object.entries(j[k] ?? {}).flatMap(([n, p]) => (p.version?.startsWith("==") ? [{ eco: "PyPI" as const, name: pep(n), version: p.version.slice(2) }] : [])));
}
function goMod(text: string): Pkg[] {
  const out: Pkg[] = [], skip = new Set([...text.matchAll(/^\s*(?:replace\s+)?(\S+)(?:\s+v\S+)?\s+=>/gm)].map((m) => m[1]!));
  for (const m of text.matchAll(/^\s*(?:require\s+)?([a-z0-9][\w.~/-]*\.[\w.~/-]+)\s+v(\d\S*)/gim)) if (!skip.has(m[1]!)) out.push({ eco: "Go", name: m[1]!, version: m[2]!.replace(/\+incompatible$/, "") });
  return out;
}
function gem(text: string): Pkg[] {
  const out: Pkg[] = [];
  for (const b of text.split(/\n(?=[A-Z])/)) if (/^GEM\b/.test(b)) for (const m of b.matchAll(/^ {4}([\w.-]+) \((\d[\w.]*)(?:-[\w.-]+)?\)$/gm)) out.push({ eco: "RubyGems", name: m[1]!, version: m[2]! });
  return out;
}
function composer(text: string): Pkg[] {
  const j = JSON.parse(text) as Record<string, { name?: string; version?: string }[]>;
  return [...(j.packages ?? []), ...(j["packages-dev"] ?? [])].flatMap((p) => (p.name && p.version && VERSION.test(p.version) ? [{ eco: "Packagist" as const, name: p.name.toLowerCase(), version: p.version.replace(/^v/, "") }] : []));
}

const READ: [RegExp, (t: string) => Pkg[]][] = [
  [/^(package-lock|npm-shrinkwrap)\.json$/, npm], [/^yarn\.lock$/, yarn], [/^pnpm-lock\.yaml$/, pnpm], [/^bun\.lock$/, bun], [/^requirements[\w.-]*\.txt$/, requirements], [/^(poetry|uv)\.lock$/, (t) => toml(t, "PyPI")],
  [/^Cargo\.lock$/, (t) => toml(t, "crates.io")], [/^Pipfile\.lock$/, pipfile], [/^go\.mod$/, goMod], [/^Gemfile\.lock$/, gem], [/^composer\.lock$/, composer],
];
/** Other people's code and examples made for tests: not what this company runs. */
const NOT_OURS = /(^|\/)(node_modules|vendor|third_party|testdata|fixtures|__fixtures__|\.git)\//;
export const isLock = (path: string) => !NOT_OURS.test(path) && READ.some(([re]) => re.test(basename(path)));

/** Everything a lock file names, each version once. */
export function readLock(path: string, text: string): Pkg[] {
  const f = READ.find(([re]) => re.test(basename(path)))?.[1]; if (!f) return [];
  let all: Pkg[]; try { all = f(text); } catch { return []; }
  const seen = new Map<string, Pkg>(); for (const p of all) if (p.name.length < 215 && p.version.length < 120) seen.set(`${p.name}@${p.version}`, p); return [...seen.values()];
}
