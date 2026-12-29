/**
 * `keysquid review`: AI code review of a pull request (or the current branch), focused on security and real bugs.
 * Runs where it's started (your laptop or your CI) with your own Anthropic and/or OpenAI key. Your code goes only
 * to the model provider you chose, never to Keysquid, and secrets are redacted before anything is sent.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parseDiff, type FileDiff } from "./diff";
import { GitHub, postReview, prFromEvent, type PrRef } from "./github";
import { confidence, terminalReport } from "./format";
import { modelsFromEnv, type Models } from "./model";
import { review, type Finding, type ReviewResult } from "./pipeline";
import { SEVERITIES, type Severity } from "./prompts";
import { redactSecrets } from "./redact";
import { newPackages } from "../packages/pr";

type Flags = Record<string, string | boolean>;
const git = (root: string, args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }).trim();
const tryGit = (root: string, args: string[]) => { try { return git(root, args); } catch { return null; } };

export const REVIEW_HELP = `keysquid review: Squidbot, AI code review focused on security holes, leaked secrets and real bugs.

  keysquid review                    Review this branch against origin's default branch, print the findings
  keysquid review --base main        Compare against another branch or commit
  keysquid review --post             In GitHub Actions: post inline comments and a summary on the pull request

Needs ANTHROPIC_API_KEY and/or OPENAI_API_KEY (your own key). With both, a model from the other provider
double-checks every finding. Without either, only the secret scan runs.

Options:
  --min-severity critical|high|medium|low   Lowest severity to comment on inline (default: medium)
  --max-comments N                          Most inline comments per run (default: 8; critical ones always post)
  --fail-on critical|high|medium|low|none   Exit 1 when a finding this bad or worse remains (default: critical)
  --max-tokens N                            Token budget for one review (default: 1500000)
  --model NAME                              Main model (default: claude-sonnet-5-5, or gpt-6.2-sol with only an OpenAI key)
  --provider anthropic|openai               Which provider leads when both keys are set (default: anthropic)
  --no-packages                             Don't look up new packages at OSV.dev (names and versions only)
  --json                                    Machine-readable output

Your code goes only to the model provider whose key you set, never to Keysquid. Values that look like secrets
are replaced with [REDACTED] first, and .env files, private keys and credential files are never read.
With KEYSQUID_LEAK_KEY set, leaked keys are reported to your Keysquid workspace (rule, place and last 4
characters only) so they can be matched and rotated, along with the review's counts and finding titles.`;

function rulesText(root: string): string {
  const out: string[] = [];
  for (const f of [".keysquid/review.md", "REVIEW.md", "CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md"]) {
    const p = join(root, f);
    if (!existsSync(p)) continue;
    try { out.push(`From ${f}:\n${readFileSync(p, "utf8").slice(0, 4000)}`); } catch { /* unreadable */ }
  }
  return redactSecrets(out.join("\n\n").slice(0, 9000)).text;
}

function defaultBase(root: string): string {
  const head = tryGit(root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]);
  if (head) return head;
  for (const b of ["origin/main", "origin/master", "main", "master"]) if (tryGit(root, ["rev-parse", "--verify", "--quiet", `${b}^{commit}`])) return b;
  throw new Error("Couldn't find the branch to compare with; pass --base <branch or commit>.");
}

/** The diff between where the branch forked from `base` and `head`, fetching history when the checkout is shallow. */
export function diffFor(root: string, base: string, head: string): { diff: string; mergeBase: string; warning?: string } {
  if (!tryGit(root, ["cat-file", "-e", `${base}^{commit}`])) tryGit(root, ["fetch", "--no-tags", "--quiet", "origin", base]);
  let mb = tryGit(root, ["merge-base", base, head]);
  for (let i = 0; !mb && i < 3; i++) {
    tryGit(root, ["fetch", "--no-tags", "--quiet", `--deepen=${200 * (i + 1)}`, "origin"]);
    mb = tryGit(root, ["merge-base", base, head]);
  }
  const from = mb ?? base;
  const diff = git(root, ["diff", "--no-color", "--no-ext-diff", "--find-renames", "-U5", from, head]);
  return { diff, mergeBase: from, ...(mb ? {} : { warning: "Couldn't find where this branch started (shallow checkout?); compared with the base branch directly. Use fetch-depth: 0 in actions/checkout." }) };
}

async function report(base: string, key: string, path: string, body: unknown): Promise<{ ok: boolean; data: Record<string, unknown> }> {
  try {
    const r = await fetch(`${base}${path}`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    return { ok: r.ok, data: (await r.json().catch(() => ({}))) as Record<string, unknown> };
  } catch {
    return { ok: false, data: {} };
  }
}

export async function runReview(flags: Flags, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const log = (m: string) => { if (!flags.json) process.stderr.write(`keysquid review: ${m}\n`); };
  const root = tryGit(process.cwd(), ["rev-parse", "--show-toplevel"]);
  if (!root) throw new Error("Run this inside a git repository.");

  let pr: PrRef | null = null;
  if (env.GITHUB_EVENT_PATH && existsSync(env.GITHUB_EVENT_PATH)) {
    try { pr = prFromEvent(JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")), env.GITHUB_REPOSITORY); } catch { pr = null; }
  }
  const base = typeof flags.base === "string" ? flags.base : pr?.baseSha ?? defaultBase(root);
  const head = typeof flags.head === "string" ? flags.head : pr?.headSha && tryGit(root, ["cat-file", "-e", `${pr.headSha}^{commit}`]) !== null ? pr.headSha : "HEAD";
  const d = diffFor(root, base, head);
  if (d.warning) log(d.warning);
  const files: FileDiff[] = parseDiff(d.diff);
  if (!files.length) { log("no changes to review"); return 0; }

  let models: Models | null = null;
  try { models = modelsFromEnv(env, { model: typeof flags.model === "string" ? flags.model : undefined, provider: typeof flags.provider === "string" ? flags.provider : undefined }); }
  catch (e) { log(`${(e as Error).message} Running the secret scan only.`); }

  const sev = (v: unknown, dflt: Severity): Severity => ((SEVERITIES as readonly string[]).includes(String(v)) ? (v as Severity) : dflt);
  const maxComments = Math.max(1, Math.min(30, Number(flags["max-comments"]) || 8));
  const maxTokens = Math.max(100_000, Number(flags["max-tokens"]) || 1_500_000);
  log(`${files.length} changed file(s); ${models ? `${models.main.provider} ${models.main.model}${models.mixed ? ` + ${models.verify.provider} ${models.verify.model} to double-check` : ""}` : "secret scan only"}`);
  const result: ReviewResult = await review({
    ctx: { root, base: d.mergeBase, head },
    files, models,
    opts: { maxComments, minSeverity: sev(flags["min-severity"], "medium"), maxTokens, concurrency: Math.max(1, Math.min(8, Number(flags.concurrency) || 4)), rules: rulesText(root), title: pr?.title, description: pr?.body, log },
  });
  // Packages this pull request adds: malware and known holes, before they are merged.
  if (!flags["no-packages"]) try {
    const found = await newPackages(root, d.mergeBase, head, files), serious = found.filter((f) => f.severity !== "medium");
    result.findings.unshift(...serious); for (const f of found) if (f.severity === "medium") (result.findings.length < maxComments ? result.findings : result.overflow).push(f);
    if (found.length) log(`${found.length} unsafe package(s) added`);
  } catch (e) { log(`couldn't look up the packages: ${(e as Error).message}`); }
  const all: Finding[] = [...result.findings, ...result.overflow];

  // Report to Keysquid: leaked keys (metadata only) to match and rotate, and the review's counts.
  let reported: string | undefined;
  const leakKey = env.KEYSQUID_LEAK_KEY?.trim();
  if (leakKey) {
    const kbase = (env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, "");
    const repoName = pr ? `${pr.owner}/${pr.repo}` : (root.split(/[\\/]/).pop() ?? "repo");
    const where = (f: Finding) => `${repoName}${pr ? `#${pr.number}` : ""}:${f.file}:${f.line}`;
    const secrets = all.filter((f) => f.secret?.fp);
    let matched = 0;
    if (secrets.length) {
      const r = await report(kbase, leakKey, "/api/leaks", { source: "pr", findings: secrets.map((f) => ({ rule: f.secret!.rule, name: f.secret!.name, location: where(f), commit: pr?.headSha, hint: f.secret!.hint, fp: f.secret!.fp })) });
      matched = Number(r.data.matched ?? 0);
    }
    const counts = Object.fromEntries(SEVERITIES.map((s) => [s, all.filter((f) => f.severity === s).length]));
    const rr = await report(kbase, leakKey, "/api/reviews", {
      repo: repoName, pr: pr?.number ?? null, url: pr ? `https://github.com/${pr.owner}/${pr.repo}/pull/${pr.number}` : null, headSha: pr?.headSha ?? tryGit(root, ["rev-parse", head]), title: pr?.title?.slice(0, 200) ?? null,
      counts, confidence: confidence(all), files: result.stats.reviewedFiles, changedLines: result.stats.changedLines, models: models ? `${models.main.model}${models.mixed ? ` + ${models.verify.model}` : ""}` : "secret scan",
      findings: all.slice(0, 50).map((f) => ({ severity: f.severity, category: f.category, file: f.file, line: f.line, title: f.title })),
    });
    reported = rr.ok ? `Sent to your Keysquid workspace${secrets.length ? `; ${matched} leaked key(s) matched to keys Keysquid manages` : ""}.` : undefined;
    if (!rr.ok) log("couldn't report to Keysquid (check KEYSQUID_LEAK_KEY); the review itself is unaffected");
  }

  if (flags.post) {
    const token = env.GITHUB_TOKEN ?? env.GH_TOKEN;
    if (!pr) log("--post only works on a pull_request event in GitHub Actions; printing instead");
    else if (!token) log("--post needs GITHUB_TOKEN; printing instead");
    else {
      const gh = new GitHub(token, env.GITHUB_API_URL ?? "https://api.github.com");
      const modelsLabel = models ? `${models.main.model}${models.mixed ? `, checked by ${models.verify.model}` : ""}` : "secret scan only (no model key set)";
      try {
        const p = await postReview(gh, pr, files, result, modelsLabel, reported);
        log(`posted ${p.inline} inline comment(s)${p.skippedDuplicates ? ` (${p.skippedDuplicates} already posted earlier)` : ""}${p.summaryUrl ? `; summary: ${p.summaryUrl}` : ""}`);
      } catch (e) {
        // Pull requests from forks get a read-only token: report in the log and let the exit code speak.
        log(`couldn't post to the pull request: ${(e as Error).message}`);
      }
    }
  }

  if (flags.json) process.stdout.write(JSON.stringify({ confidence: confidence(all), findings: all.map(({ secret, ...f }) => ({ ...f, ...(secret ? { secret: { rule: secret.rule, redacted: secret.redacted } } : {}) })), stats: result.stats }, null, 2) + "\n");
  else process.stdout.write(terminalReport(result));
  const failOn = String(flags["fail-on"] ?? "critical");
  if (failOn === "none") return 0;
  const bar = sev(failOn, "critical");
  const order: Severity[] = ["critical", "high", "medium", "low"];
  return all.some((f) => order.indexOf(f.severity) <= order.indexOf(bar)) ? 1 : 0;
}
