/**
 * `keysquid packages`: finds unsafe packages in a project and prepares the fix. Runs where it's started (your laptop or
 * your own GitHub Actions). It reads only lock files; the names and versions in them are looked up at OSV.dev, the open
 * list of known holes. No code leaves your computer.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { GitHub } from "../review/github";
import { fix, type Outcome, type Run } from "./fix";
import { isLock, readLock, type Pkg } from "./lock";
import { check, worse, type Ask, type Level, type Unsafe } from "./osv";

type Flags = Record<string, string | boolean>;
export const BRANCH = "keysquid/safe-packages", MARK = "<!-- keysquid-packages -->";
const LEVELS: Level[] = ["critical", "high", "medium", "low"], WORD: Record<Level, string> = { malware: "Malware", critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const git = (root: string, args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).trim();
const tryGit = (root: string, args: string[]) => { try { return git(root, args); } catch { return null; } };

export const PACKAGES_HELP = `keysquid packages: find unsafe packages and move to safe versions.

  keysquid packages              List the packages in this project with known holes (exit code 1 when there are any)
  keysquid packages --fix        Also move to safe versions: changes your lock files, installs and runs nothing
  keysquid packages --fix --post In GitHub Actions: put the fix in a pull request

Options:
  --min-severity critical|high|medium|low   What counts (default: high; malware always does)
  --json                                    Machine-readable output

Reads npm, pnpm, yarn, bun, pip, poetry, uv, Pipenv, Go, Cargo, Bundler and Composer lock files. Only the names and
versions of packages are looked up, at OSV.dev. With KEYSQUID_LEAK_KEY set, the list also shows on Company check in
your Keysquid workspace. Your code never leaves your computer.
`;

export type Found = { file: string; pkgs: Pkg[]; bad: Unsafe[] };
/** Every lock file of the project with what is unsafe in it. */
export async function findUnsafe(root: string, files: string[], text: (f: string) => string | null, ask?: Ask, opts?: { safe?: boolean }): Promise<Found[]> {
  const list = files.filter(isLock).slice(0, 60).map((file) => ({ file, pkgs: readLock(file, text(file) ?? "") })).filter((x) => x.pkgs.length);
  const bad = await check(list.flatMap((x) => x.pkgs), ask, opts), by = new Map(bad.map((b) => [`${b.eco} ${b.name} ${b.version}`, b]));
  return list.map((x) => ({ ...x, bad: x.pkgs.map((p) => by.get(`${p.eco} ${p.name} ${p.version}`)).filter((b): b is Unsafe => !!b).sort((a, b) => worse(a.level, b.level) || a.name.localeCompare(b.name)) }));
}

const cell = (s: string) => s.replace(/[|`<>]/g, " ").replace(/\s+/g, " ").trim(), link = (id: string) => `[${id}](https://osv.dev/vulnerability/${id})`;
const n = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;
/** The pull request, for someone who has never fixed a package. */
export function pullRequest(done: Outcome[]): { title: string; body: string } {
  const all = done.flatMap((d) => d.changes.map((c) => ({ ...c, file: d.file }))), left = done.flatMap((d) => d.left.map((u) => ({ ...u, file: d.file }))), several = done.length > 1, bad = all.filter((c) => c.level !== "medium" && c.level !== "low").length;
  const b = [MARK, `This moves ${n(all.length, "package")} to safer versions${bad ? `. ${all.length === 1 ? "It has" : bad === all.length ? "All of them have" : `${bad} of them ${bad === 1 ? "has" : "have"}`} a serious hole that attackers know about` : ""}.`, "", "**What to do:** let your tests run, then merge. If your tests don't start by themselves, close this pull request and open it again.", "", `| Package | From | To | How bad | What was wrong |${several ? " Where |" : ""}`, `|---|---|---|---|---|${several ? "---|" : ""}`];
  for (const c of all.slice(0, 80)) b.push(`| ${cell(c.name)} | ${cell(c.from)} | ${c.to ? cell(c.to) : "not needed any more"} | ${WORD[c.level]} | ${cell(c.title) || "Known hole"} ${link(c.id)} |${several ? ` ${cell(c.file)} |` : ""}`);
  if (left.length) { b.push("", `<details><summary>${n(left.length, "package")} ${left.length === 1 ? "needs" : "need"} a bigger step, so ${left.length === 1 ? "it isn't" : "they aren't"} in here</summary>`, ""); for (const u of left.slice(0, 60)) b.push(`- **${cell(u.name)} ${cell(u.version)}** (${WORD[u.level].toLowerCase()}): ${u.level === "malware" ? "this is malware. Remove it today" : u.safe ? `safe from ${cell(u.safe)}` : "no safe version yet"}${several ? `, in ${cell(u.file)}` : ""} ${link(u.holes[0]!.id)}`); b.push("", "</details>"); }
  b.push("", "<sub>Squidbot by Keysquid. It runs in your own GitHub Actions and only looks up names and versions of packages. Nothing was installed or run to make this change.</sub>");
  return { title: `Move ${n(all.length, "package")} to safer versions`, body: b.join("\n") };
}

async function report(env: NodeJS.ProcessEnv, body: unknown): Promise<string | null> {
  const key = env.KEYSQUID_LEAK_KEY?.trim(); if (!key) return null;
  try { const r = await fetch(`${(env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, "")}/api/check/packages`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) }); return r.ok ? "Sent to Company check in your Keysquid workspace." : `Couldn't report to Keysquid: ${((await r.json().catch(() => ({}))) as { error?: string }).error ?? r.status}`; } catch { return "Couldn't reach Keysquid; the check itself is unaffected."; }
}

/** Puts the change on its own branch and opens the pull request, or brings the open one up to date. */
export async function openPull(root: string, done: Outcome[], gh: GitHub, repo: string, base: string): Promise<string> {
  const files = [...new Set(done.flatMap((d) => d.files))], pr = pullRequest(done), [owner] = repo.split("/"), who = ["-c", "user.name=Squidbot", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"];
  git(root, ["add", "--", ...files]); const tree = git(root, ["write-tree"]), there = tryGit(root, ["fetch", "--quiet", "--depth=1", "origin", `refs/heads/${BRANCH}`]) === null ? null : tryGit(root, ["rev-parse", "FETCH_HEAD^{tree}"]);
  // Yesterday's fix, still open and still the same: nothing to push.
  if (tree !== there) { const c = git(root, [...who, "commit-tree", tree, "-p", git(root, ["rev-parse", "HEAD"]), "-m", pr.title]); git(root, ["push", "--quiet", "--force", "origin", `${c}:refs/heads/${BRANCH}`]); }
  git(root, ["reset", "--quiet"]);
  const open = await gh.req<{ number: number; html_url: string }[]>("GET", `/repos/${repo}/pulls?state=open&head=${owner}:${BRANCH}&base=${encodeURIComponent(base)}`), mine = Array.isArray(open.data) ? open.data[0] : undefined;
  if (mine) { await gh.req("PATCH", `/repos/${repo}/pulls/${mine.number}`, pr); return mine.html_url; }
  const made = await gh.req<{ html_url?: string }>("POST", `/repos/${repo}/pulls`, { ...pr, head: BRANCH, base, maintainer_can_modify: true });
  // Many repositories don't let their workflows open pull requests. The branch is there, so one press on GitHub does it.
  return made.ok && made.data.html_url ? made.data.html_url : `https://github.com/${repo}/compare/${base}...${BRANCH}?expand=1`;
}

export async function runPackages(flags: Flags, env: NodeJS.ProcessEnv = process.env, o: { ask?: Ask; run?: Run; cwd?: string; gh?: GitHub } = {}): Promise<number> {
  const log = (m: string) => { if (!flags.json) process.stderr.write(`keysquid packages: ${m}\n`); }, cwd = o.cwd ?? process.cwd(), root = tryGit(cwd, ["rev-parse", "--show-toplevel"]) ?? cwd;
  const tracked = tryGit(root, ["ls-files", "-z"])?.split("\0").filter(Boolean) ?? [], files = (tracked.length ? tracked : LOCKS.filter((f) => existsSync(join(root, f)))), read = (f: string) => { try { return readFileSync(join(root, f), "utf8"); } catch { return null; } };
  const found = await findUnsafe(root, files, read, o.ask); if (!found.length) { log("no lock files here, so there is nothing to look up"); if (flags.json) process.stdout.write("[]\n"); return 0; }
  const min = LEVELS.includes(flags["min-severity"] as Level) ? (flags["min-severity"] as Level) : "high", counts = (u: Unsafe) => worse(u.level, min) <= 0, total = new Set(found.flatMap((f) => f.pkgs.map((p) => `${p.eco} ${p.name} ${p.version}`))).size;
  let todo = found.map((f) => ({ ...f, bad: f.bad })), url: string | undefined, done: Outcome[] = [];
  log(`${n(total, "package")} in ${n(found.length, "lock file")}, ${new Set(found.flatMap((f) => f.bad.filter(counts).map((b) => `${b.name}@${b.version}`))).size} unsafe`);
  if (flags.fix) {
    const manifests = files.filter((f) => /(^|\/)package\.json$/.test(f) && !/(^|\/)(node_modules|vendor|fixtures|__fixtures__|testdata)\//.test(f));
    for (const f of found.filter((x) => x.bad.some(counts))) { const at = dirname(f.file), r = await fix(root, f.file, f.bad, { run: o.run, ask: o.ask, extra: manifests.filter((m) => at === "." || m.startsWith(`${at}/`)) }); done.push(r); log(r.error ? `${f.file}: ${r.error}` : `${f.file}: ${n(r.changes.length, "package")} moved to a safer version${r.left.length ? `, ${r.left.length} ${r.left.length === 1 ? "needs" : "need"} a bigger step` : ""}`); }
    todo = found.map((f) => { const r = done.find((d) => d.file === f.file); return r ? { ...f, bad: r.left } : f; }); done = done.filter((d) => d.changes.length);
    const repo = env.GITHUB_REPOSITORY, token = env.GITHUB_TOKEN ?? env.GH_TOKEN;
    if (flags.post && done.length) { if (!repo || !token) log("--post works in GitHub Actions; the change is in your files"); else { const base = env.KEYSQUID_BASE || env.GITHUB_REF_NAME || "main"; try { url = await openPull(root, done, o.gh ?? new GitHub(token, env.GITHUB_API_URL ?? "https://api.github.com"), repo, base); log(`the fix: ${url}`); } catch (e) { log(`couldn't put the fix on GitHub (does the workflow have "contents: write" and "pull-requests: write"?): ${(e as Error).message.split("\n")[0]}`); } } }
  }
  // While the fix waits to be merged, what is on the main branch is still unsafe: that is what the workspace hears.
  const list = (flags.fix && !flags.post ? todo : found).flatMap((f) => f.bad.filter(counts).map((b) => ({ eco: b.eco, name: b.name, version: b.version, level: b.level, safe: b.safe, id: b.holes[0]!.id, title: b.holes[0]!.title, file: f.file, ...(url && done.some((d) => d.file === f.file && d.changes.some((c) => c.name === b.name && c.from === b.version)) ? { fix: url } : {}) })));
  const repoName = env.GITHUB_REPOSITORY ?? /[:/]([\w.-]+\/[\w.-]+?)(?:\.git)?$/.exec(tryGit(root, ["remote", "get-url", "origin"]) ?? "")?.[1] ?? root.split(/[\\/]/).pop() ?? "project";
  const said = await report(env, { repo: repoName, packages: total, findings: list.slice(0, 300) }); if (said) log(said);
  if (flags.json) process.stdout.write(`${JSON.stringify(list, null, 2)}\n`);
  else for (const x of list) process.stdout.write(`${WORD[x.level].toUpperCase().padEnd(9)} ${x.name} ${x.version}  ${x.level === "malware" ? "remove it" : x.safe ? `safe from ${x.safe}` : "no safe version yet"}  (${x.file})\n          ${x.title}\n`);
  if (!flags.json && !list.length) process.stdout.write("No unsafe packages.\n");
  return flags.post || !list.length ? 0 : 1;
}
const LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock", "composer.lock"];
