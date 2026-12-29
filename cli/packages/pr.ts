/** Squidbot: what a pull request adds to the lock files, checked before it is merged. */
import { execFileSync } from "node:child_process";
import { basename, dirname, join } from "node:path";
import { commentableLines, type FileDiff } from "../review/diff";
import type { Finding } from "../review/pipeline";
import { isLock, readLock, type Pkg } from "./lock";
import { check, type Ask, type Unsafe } from "./osv";

const show = (root: string, ref: string, file: string) => { try { return execFileSync("git", ["show", `${ref}:${file}`], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] }); } catch { return ""; } };
const MANIFEST: Record<string, string> = { "package-lock.json": "package.json", "npm-shrinkwrap.json": "package.json", "yarn.lock": "package.json", "pnpm-lock.yaml": "package.json", "bun.lock": "package.json", "poetry.lock": "pyproject.toml", "uv.lock": "pyproject.toml", "Pipfile.lock": "Pipfile", "Cargo.lock": "Cargo.toml", "Gemfile.lock": "Gemfile", "composer.lock": "composer.json" };

/** The changed line that brings the package in: in the file people write if it's there, else in the lock file. */
function place(root: string, head: string, files: FileDiff[], lock: string, p: Pkg): { file: string; line: number } {
  const name = new RegExp(`(^|[\\s"'/])${p.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=[\\s"'@=:,)]|$)`, "i");
  for (const file of [join(dirname(lock), MANIFEST[basename(lock)] ?? ""), lock]) { const f = files.find((x) => x.path === file); if (!f) continue; const can = commentableLines(f), at = show(root, head, file).split("\n").findIndex((l, i) => can.has(i + 1) && name.test(l)); if (at >= 0) return { file, line: at + 1 }; }
  return { file: lock, line: 1 };
}
export function asFinding(u: Unsafe, at: { file: string; line: number }): Finding {
  const h = u.holes[0]!, more = u.holes.length - 1, safe = u.safe;
  return u.level === "malware"
    ? { ...at, severity: "critical", category: "security", title: `${u.name} ${u.version} is malware`, body: `This package was made or changed to steal from the computers it's installed on. Don't merge this. If someone already installed it, replace every key that was on that computer.\n\nMore: https://osv.dev/vulnerability/${h.id}`, confidence: 1, origin: "packages" }
    : { ...at, severity: u.level, category: "security", title: `${u.name} ${u.version} has ${more ? `${more + 1} known holes` : "a known hole"}`, body: `${h.title || "Attackers know how to use it"}.${more ? ` And ${more} more.` : ""} ${safe ? `Safe from ${safe}.` : "There is no safe version yet."}\n\nMore: https://osv.dev/vulnerability/${h.id}`.replace(/\.\./g, "."), confidence: 1, origin: "packages" };
}
/** Only what this pull request adds or changes; what was already there is for the daily check. */
export async function newPackages(root: string, base: string, head: string, files: FileDiff[], ask?: Ask): Promise<Finding[]> {
  const out: Finding[] = [], seen = new Set<string>();
  for (const f of files.filter((x) => isLock(x.path)).slice(0, 20)) {
    const had = new Set(readLock(f.path, show(root, base, f.path)).map((p) => `${p.name}@${p.version}`)), added = readLock(f.path, show(root, head, f.path)).filter((p) => !had.has(`${p.name}@${p.version}`)); if (!added.length) continue;
    for (const u of await check(added, ask)) { const k = `${u.name}@${u.version}`; if (u.level === "low" || seen.has(k)) continue; seen.add(k); out.push(asFinding(u, place(root, head, files, f.path, u))); }
  }
  return out;
}
