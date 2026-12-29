/**
 * Makes the change that closes the holes: it lets the project's own package manager choose safe versions and write its
 * lock file. Nothing is installed or run: scripts of packages stay off everywhere. Afterwards the lock file is read and
 * checked again, and a change that doesn't make the project safer is thrown away.
 */
import { execFile } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { readLock } from "./lock";
import { check, cmp, small, worse, type Ask, type Unsafe } from "./osv";

/** `title`: the worst hole that this step closes. */
export type Change = { name: string; from: string; to: string; level: Unsafe["level"]; title: string; id: string };
export type Outcome = { file: string; changes: Change[]; left: Unsafe[]; files: string[]; error?: string };
export type Run = (cmd: string, args: string[], cwd: string) => Promise<string>;

/** Where a package manager comes from when the computer doesn't have it (GitHub's own have no pnpm, bun, uv or poetry). */
const ELSE: Record<string, [string, ...string[]][]> = { pnpm: [["corepack", "pnpm"], ["npx", "--yes", "pnpm@10"]], yarn: [["corepack", "yarn"], ["npx", "--yes", "yarn@1.22.22"]], bun: [["npx", "--yes", "--ignore-scripts=false", "bun@1"]], uv: [["pipx", "run", "uv"]], poetry: [["pipx", "run", "poetry"]] };
export const run: Run = async (cmd, args, cwd) => {
  try { return await one(cmd, args, cwd); } catch (e) { if (!(e as { missing?: boolean }).missing) throw e; for (const [c, ...a] of ELSE[cmd] ?? []) try { return await one(c, [...a, ...args], cwd); } catch (x) { if (!(x as { missing?: boolean }).missing) throw x; } throw new Error(`${cmd} isn't installed here`); }
};
/** Runs a package manager without our keys in its environment and without letting packages run anything. */
const one: Run = (cmd, args, cwd) => new Promise((ok, no) => {
  const env: NodeJS.ProcessEnv = { ...process.env, CI: "1", npm_config_ignore_scripts: "true", YARN_ENABLE_SCRIPTS: "false", YARN_ENABLE_IMMUTABLE_INSTALLS: "false", COMPOSER_NO_INTERACTION: "1", COMPOSER_ALLOW_SUPERUSER: "1", GOFLAGS: "-mod=mod", COREPACK_ENABLE_DOWNLOAD_PROMPT: "0", COREPACK_ENABLE_STRICT: "0" };
  for (const k of Object.keys(env)) if (/^(GITHUB_TOKEN|GH_TOKEN|KEYSQUID_|ANTHROPIC_|OPENAI_|ACTIONS_|INPUT_)/.test(k)) delete env[k];
  execFile(cmd, args, { cwd, env, timeout: 600_000, maxBuffer: 64 * 1024 * 1024 }, (e, out, err) => (e ? no(Object.assign(new Error(`${cmd} ${args[0] ?? ""}: ${String(err || out || e.message).trim().split("\n").slice(-3).join(" ").slice(0, 300)}`), { missing: (e as NodeJS.ErrnoException).code === "ENOENT" })) : ok(out)));
});

const read = (p: string) => (existsSync(p) ? readFileSync(p, "utf8") : null);
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const uniq = (a: string[]) => [...new Set(a)];

/** The newest version within a small step that is at least three days old: a release of today can be a stolen one. */
export async function newest(name: string, from: string, now = Date.now(), get = async (n: string) => (await fetch(`https://registry.npmjs.org/${n.replace("/", "%2f")}`, { signal: AbortSignal.timeout(20_000) })).json() as Promise<{ time?: Record<string, string>; versions?: Record<string, { deprecated?: string }> }>): Promise<string | null> {
  try { const j = await get(name); return Object.keys(j.versions ?? {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v) && small(from, v) && cmp(v, from) >= 0 && !j.versions![v]!.deprecated && now - Date.parse(j.time?.[v] ?? "") > 3 * 86_400_000).sort(cmp).at(-1) ?? null; } catch { return null; }
}

const DEPS = ["dependencies", "devDependencies", "optionalDependencies"] as const;
/** Puts a new version in a package.json without touching anything else in the file. */
export function setSpec(text: string, name: string, version: string): string {
  const j = JSON.parse(text) as Record<string, Record<string, string> | undefined>; let out = text;
  for (const d of DEPS) {
    const old = j[d]?.[name], m = old ? /^([~^]?)v?(\d+\.\d+\.\d+)$/.exec(old.trim()) : null; if (!m || cmp(m[2]!, version) >= 0) continue;
    out = out.replace(new RegExp(`("${d}"\\s*:\\s*\\{[^}]*?"${esc(name)}"\\s*:\\s*")${esc(old!)}(")`), `$1${m[1]}${version}$2`);
  }
  return out;
}
/** Which packages a project asks for itself lead to an unsafe one: those are the ones to move. */
function roots(dir: string, lock: string, bad: Set<string>): Map<string, string[]> {
  const out = new Map<string, string[]>(), needs = new Map<string, Set<string>>(), manifests = new Map<string, Record<string, unknown>>();
  const pj = read(join(dir, "package.json")); if (pj) manifests.set("package.json", JSON.parse(pj) as Record<string, unknown>);
  if (basename(lock) === "package-lock.json") {
    const j = JSON.parse(read(lock) ?? "{}") as { packages?: Record<string, { name?: string; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }> };
    for (const [path, p] of Object.entries(j.packages ?? {})) { const at = path.lastIndexOf("node_modules/"); if (at >= 0) { const n = p.name ?? path.slice(at + 13), s = needs.get(n) ?? needs.set(n, new Set()).get(n)!; for (const k of Object.keys({ ...p.dependencies, ...p.optionalDependencies })) s.add(k); } else if (path) { const t = read(join(dir, path, "package.json")); if (t) manifests.set(join(path, "package.json"), JSON.parse(t) as Record<string, unknown>); } }
  }
  const leads = (n: string, seen = new Set<string>()): boolean => bad.has(n) || [...(needs.get(n) ?? [])].some((k) => !seen.has(k) && (seen.add(k), leads(k, seen)));
  for (const [file, j] of manifests) { const names = uniq(DEPS.flatMap((d) => Object.keys((j[d] as Record<string, string>) ?? {}))).filter((n) => (needs.size ? leads(n) : true)); if (names.length) out.set(file, names); }
  return out;
}

/** npm, pnpm, yarn and bun: first the versions the project asks for, then the ones that come along with them. */
async function js(dir: string, lock: string, bad: Unsafe[], go: Run) {
  const kind = basename(lock), text = read(lock) ?? "", have = new Map<string, string>(); for (const p of readLock(lock, text)) if (!have.has(p.name) || cmp(p.version, have.get(p.name)!) > 0) have.set(p.name, p.version);
  const names = new Set(bad.map((b) => b.name));
  for (const [file, list] of roots(dir, lock, names)) {
    let t = read(join(dir, file))!; const j = JSON.parse(t) as Record<string, Record<string, string> | undefined>;
    for (const n of list) { const spec = DEPS.map((d) => j[d]?.[n]).find(Boolean)?.replace(/^[~^]?v?/, ""); if (!spec || !/^\d+\.\d+\.\d+$/.test(spec)) continue; const from = have.get(n) && small(spec, have.get(n)!) ? have.get(n)! : spec, to = (await newest(n, from)) ?? bad.find((b) => b.name === n && b.near)?.near; if (to) t = setSpec(t, n, to); }
    writeFileSync(join(dir, file), t);
  }
  const all = [...names];
  if (kind === "package-lock.json" || kind === "npm-shrinkwrap.json") { const f = ["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]; await go("npm", ["install", ...f], dir); await go("npm", ["update", ...all, ...f], dir); }
  else if (kind === "pnpm-lock.yaml") { await go("pnpm", ["install", "--lockfile-only", "--ignore-scripts", "--no-frozen-lockfile"], dir); await go("pnpm", ["update", "--recursive", "--lockfile-only", "--ignore-scripts", "--depth", "100", ...all], dir); }
  else if (kind === "bun.lock") { cut(lock, all, /^\s+"[^"]+": \["(@?[^@"]+)@/); await go("bun", ["install", "--lockfile-only", "--ignore-scripts"], dir); }
  else if (/^__metadata:/m.test(text)) {
    // The yarn of GitHub's computers is version 1: a newer one comes through corepack.
    const yarn = (a: string[]) => go("corepack", ["yarn", ...a], dir).catch(() => go("yarn", a, dir)); await yarn(["install", "--mode=update-lockfile"]); await yarn(["up", "-R", ...all, "--mode=update-lockfile"]);
  }
  else {
    // yarn 1 has no update for packages that come along: taking their lines out makes it choose again.
    writeFileSync(lock, text.split(/\n(?=\S)/).filter((b) => !names.has(/^"?(@?[^@"\s]+)@/.exec(b)?.[1] ?? "")).join("\n"));
    await go("yarn", ["install", "--ignore-scripts", "--non-interactive", "--ignore-engines", "--no-progress"], dir);
  }
}
function cut(lock: string, names: string[], line: RegExp) { const t = read(lock)!; writeFileSync(lock, t.split("\n").filter((l) => !names.includes(line.exec(l)?.[1] ?? "")).join("\n")); }

/** An exact version in a hand-written file: "2.2.3" becomes the near safe one. */
const swap = (file: string, name: string, from: string, to: string, make: (n: string, v: string) => RegExp) => { const t = read(file); if (t) writeFileSync(file, t.replace(make(esc(name).replace(/-/g, "[-_.]"), esc(from)), (_, a: string, b: unknown) => `${a}${to}${typeof b === "string" ? b : ""}`)); };

/** Changes the project in `dir`. Throws when its package manager can't. */
async function change(dir: string, lock: string, bad: Unsafe[], go: Run) {
  const kind = basename(lock), near = bad.filter((b) => b.near);
  if (/^(package-lock|npm-shrinkwrap)\.json$|^(yarn|bun)\.lock$|^pnpm-lock\.yaml$/.test(kind)) return js(dir, lock, bad, go);
  if (!near.length && !/^(uv|poetry|composer|Gemfile)\.lock$/.test(kind)) return;
  if (/^requirements/.test(kind)) { for (const b of near) swap(lock, b.name, b.version, b.near!, (n, v) => new RegExp(`(^\\s*${n}\\s*(?:\\[[^\\]]*\\])?\\s*={2,3}\\s*)${v}(?=\\s|;|#|$)`, "gim")); await go("python3", ["-m", "pip", "install", "--dry-run", "--quiet", "--ignore-installed", "--only-binary", ":all:", "--no-input", "-r", basename(lock)], dir).catch((e: Error) => { if (/ResolutionImpossible|conflicting dependencies|incompatible/i.test(e.message)) throw e; }); return; }
  if (kind === "uv.lock" || kind === "poetry.lock") {
    for (const b of near) swap(join(dir, "pyproject.toml"), b.name, b.version, b.near!, (n, v) => new RegExp(`(["']${n}(?:\\[[^\\]]*\\])?\\s*==\\s*|^${n}\\s*=\\s*["'](?:==)?)${v}(?=["'\\s;,])`, "gim"));
    return void (kind === "uv.lock" ? await go("uv", ["lock", "--no-build", ...bad.flatMap((b) => ["--upgrade-package", b.name])], dir) : await go("poetry", ["update", "--lock", "--no-interaction", ...bad.map((b) => b.name)], dir));
  }
  if (kind === "Cargo.lock") {
    for (const b of near) await go("cargo", ["update", "--package", `${b.name}@${b.version}`, "--precise", b.near!], dir).catch(() => undefined);
    // What is still unsafe came along with something else: move that, within what Cargo.toml allows.
    const now = read(lock)!, still = (n: string, v: string) => now.includes(`name = "${n}"\nversion = "${v}"`), up = now.split(/^\[\[package\]\]\s*$/m).slice(1).filter((p) => /^source = "registry/m.test(p) && bad.some((b) => still(b.name, b.version) && new RegExp(`^ "${esc(b.name)}( ${esc(b.version)})?[" ]`, "m").test(p))).map((p) => `${/^name = "([^"]+)"/m.exec(p)![1]}@${/^version = "([^"]+)"/m.exec(p)![1]}`);
    for (const x of [...up, ...bad.filter((b) => still(b.name, b.version)).map((b) => `${b.name}@${b.version}`)]) await go("cargo", ["update", "--package", x], dir).catch(() => undefined); return;
  }
  if (kind === "go.mod") { await go("go", ["mod", "edit", ...near.map((b) => `-require=${b.name}@v${b.near}`)], dir); await go("go", ["mod", "tidy"], dir); return; }
  if (kind === "Gemfile.lock") { for (const b of near) swap(join(dir, "Gemfile"), b.name, b.version, b.near!, (n, v) => new RegExp(`(^\\s*gem\\s+["']${n}["']\\s*,\\s*["'](?:=\\s*)?)${v}(["'])`, "gim")); await go("bundle", ["lock", "--minor", "--strict", "--update", ...bad.map((b) => b.name)], dir); return; }
  if (kind === "composer.lock") { for (const b of near) swap(join(dir, "composer.json"), b.name, b.version, b.near!, (n, v) => new RegExp(`("${n}"\\s*:\\s*")v?${v}(")`, "gi")); await go("composer", ["update", ...bad.map((b) => b.name), "--with-dependencies", "--no-install", "--no-scripts", "--no-plugins", "--ignore-platform-reqs"], dir); return; }
}

/** The files a change may touch: the lock file and the one people write. */
const around = (lock: string) => { const d = dirname(lock), by: Record<string, string[]> = { "Cargo.lock": ["Cargo.toml"], "go.mod": ["go.sum"], "Gemfile.lock": ["Gemfile"], "composer.lock": ["composer.json"], "uv.lock": ["pyproject.toml"], "poetry.lock": ["pyproject.toml"] }; return [lock, ...(by[basename(lock)] ?? (/^requirements|^Pipfile/.test(basename(lock)) ? [] : ["package.json", "pnpm-workspace.yaml"])).map((f) => join(d, f))]; };
const weight = (list: Unsafe[]) => list.reduce((n, u) => n + u.holes.length, 0);

/**
 * Fixes one project and says what changed. `extra` are more files that can change with it (the package.json of the
 * other parts of a project that has several). One round can bring in something that needs a step of its own, so up to
 * three; a round that doesn't make it safer is undone.
 */
export async function fix(root: string, file: string, bad: Unsafe[], o: { run?: Run; ask?: Ask; extra?: string[] } = {}): Promise<Outcome> {
  const lock = join(root, file), dir = dirname(lock), touched = uniq([...around(lock), ...(o.extra ?? []).map((f) => join(root, f))]), start = new Map(touched.map((f) => [f, read(f)]));
  const size = readLock(lock, start.get(lock) ?? "").length, was = new Map(bad.map((b) => [`${b.name}@${b.version}`, b]));
  let left = bad, error: string | undefined;
  for (let i = 0; i < 3 && left.length; i++) {
    const before = new Map(touched.map((f) => [f, read(f)])), back = () => { for (const [f, t] of before) if (t !== null) writeFileSync(f, t); else if (existsSync(f)) rmSync(f); };
    try {
      await change(dir, lock, left, o.run ?? run);
      const now = readLock(lock, read(lock) ?? ""), next = await check(now, o.ask);
      // Safer means: fewer holes, no malware that wasn't there, and still about the same project.
      if (now.length < size * 0.5 || weight(next) >= weight(left) || next.some((l) => l.level === "malware" && !was.has(`${l.name}@${l.version}`))) { back(); break; }
      left = next;
    } catch (e) { back(); if (!i) error = (e as Error).message; break; }
  }
  const at = new Map<string, string[]>(); for (const p of readLock(lock, read(lock) ?? "")) (at.get(p.name) ?? at.set(p.name, []).get(p.name)!).push(p.version);
  const changes = [...was.values()].filter((b) => !at.get(b.name)?.includes(b.version)).map((b) => { const to = (at.get(b.name) ?? []).filter((v) => cmp(v, b.version) > 0).sort(cmp), next = to.find((v) => small(b.version, v, b.eco)) ?? to[0] ?? "", h = b.holes.find((x) => !next || (x.fixed && cmp(x.fixed, next) <= 0)) ?? b.holes[0]!; return { name: b.name, from: b.version, to: next, level: h.level, title: h.title, id: h.id }; });
  return { file, changes: changes.sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name)), left, files: touched.filter((f) => read(f) !== start.get(f)).map((f) => f.slice(root.length + 1)), ...(error ? { error } : {}) };
}
