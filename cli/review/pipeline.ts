/**
 * The review, start to finish:
 *  1. Secret scan of every added line (no model; runs on all files, .env included). Each hit is a critical finding.
 *  2. Triage: a fast model lists concrete hypotheses ("this route drops the tenant filter").
 *  3. A swarm of agents, each checking one hypothesis, plus broad passes over groups of files, all with repo tools.
 *  4. Every candidate is checked by a second reviewer (the other model family when both keys are set) who tries to
 *     disprove it. Only what survives is posted.
 * Nothing secret reaches a model: text is redacted and secret-holding files are never read.
 */
import { scanText } from "../../src/lib/scan/rules";
import { addedLines, changedLineCount, commentableLines, renderFileDiff, type FileDiff } from "./diff";
import { newUsage, pool, runAgent, type Budget, type Usage } from "./agent";
import type { Models } from "./model";
import { CATEGORIES, REVIEW_SYSTEM, SEVERITIES, SUBMIT_FINDINGS, SUBMIT_HYPOTHESES, SUBMIT_VERDICT, TRIAGE_SYSTEM, VERIFY_SYSTEM, type Category, type Severity } from "./prompts";
import { isSensitivePath, redactSecrets } from "./redact";
import { REPO_TOOLS, type RepoCtx } from "./tools";

export type Finding = {
  file: string;
  line: number;
  endLine?: number;
  severity: Severity;
  category: Category;
  title: string;
  body: string;
  suggestion?: string;
  confidence: number;
  origin: "scan" | "agent" | "packages";
  /** Only for secrets: what `keysquid scan --report` sends (rule, last-4 hint, one-way fingerprint), never the value. */
  secret?: { rule: string; name: string; hint?: string; fp?: string; redacted: string };
  verified?: "real" | "unsure";
};

export type ReviewOptions = {
  maxComments: number;
  minSeverity: Severity;
  maxTokens: number;
  concurrency: number;
  rules?: string;
  title?: string;
  description?: string;
  log?: (msg: string) => void;
};

export type ReviewResult = {
  findings: Finding[];
  /** Real findings below the comment limit or severity bar: counted in the summary, not posted inline. */
  overflow: Finding[];
  dropped: number;
  stats: { files: number; reviewedFiles: number; changedLines: number; hypotheses: number; agents: number; verified: number; mixedModels: boolean; usage: Usage; redactions: number; skipped: string[]; budgetHit: boolean };
};

const SKIP = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum|composer\.lock|Gemfile\.lock|mix\.lock|flake\.lock)$|\.min\.(js|css)$|\.(map|snap|svg|png|jpe?g|gif|webp|ico|pdf|woff2?|ttf|eot|mp4|mov|zip|gz|tgz|jar|wasm|lock)$|(^|\/)(node_modules|vendor|dist|build|out|\.next|coverage|__generated__|generated)\//i;
const RISKY = /auth|login|session|token|secret|password|crypt|permission|role|acl|admin|policy|middleware|guard|route|api|controller|handler|webhook|payment|billing|stripe|sql|query|db|database|migration|upload|file|exec|shell|command|deserial|serializ|redirect|cors|csrf|jwt|oauth|saml|sso/i;
const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const isReviewable = (f: FileDiff) => !f.binary && f.status !== "deleted" && !SKIP.test(f.path) && !isSensitivePath(f.path);

/** Secret scan over the added lines of every file (sensitive ones included: a committed .env is exactly the point). */
export function secretFindings(files: FileDiff[]): Finding[] {
  const out: Finding[] = [];
  for (const f of files) {
    if (f.binary || f.status === "deleted") continue;
    const added = addedLines(f);
    if (!added.length) continue;
    const hits = scanText(added.map((a) => a.text).join("\n"), { identify: true });
    for (const h of hits) {
      const line = added[h.line - 1]?.line;
      if (!line) continue;
      out.push({
        file: f.path, line, severity: "critical", category: "secret", origin: "scan", confidence: h.rule === "generic" ? 0.7 : 0.95,
        title: `${h.name} committed in this pull request`,
        body: `\`${h.redacted}\` is in the diff. Anyone who can read this repository, its forks or its history can use it, and deleting the line later does not remove it from git history. Move the value into your secrets manager, read it from the environment instead, and rotate the key at the provider.`,
        secret: { rule: h.rule, name: h.name, hint: h.hint, fp: h.fp, redacted: h.redacted },
      });
    }
  }
  return out;
}

function sharedContext(files: FileDiff[], opts: ReviewOptions, budgetChars = 90_000): { text: string; redactions: number; included: Set<string> } {
  const parts: string[] = [];
  if (opts.title) parts.push(`# Pull request: ${opts.title}`);
  if (opts.description?.trim()) parts.push(`## Description (from the author; may be wrong)\n${opts.description.trim().slice(0, 4000)}`);
  if (opts.rules?.trim()) parts.push(`## The team's review rules and conventions\n${opts.rules.trim().slice(0, 8000)}`);
  parts.push(`## Changed files\n${files.map((f) => `- ${f.path} [${f.status}, ${changedLineCount(f)} lines]${isReviewable(f) ? "" : " (not shown: generated, binary or secret-holding file)"}`).join("\n")}`);
  const included = new Set<string>();
  const diffs: string[] = [];
  let used = parts.join("\n\n").length;
  for (const f of files.filter(isReviewable).sort((a, b) => riskScore(b) - riskScore(a))) {
    const d = renderFileDiff(f);
    if (used + d.length > budgetChars) continue;
    diffs.push(d);
    used += d.length;
    included.add(f.path);
  }
  const left = files.filter((f) => isReviewable(f) && !included.has(f.path));
  parts.push(`## Diff (new line numbers on the left)\n${diffs.join("\n\n")}${left.length ? `\n\n(${left.length} more changed file(s) not shown here to save space: ${left.map((f) => f.path).join(", ")}. Read them with read_file when relevant.)` : ""}`);
  const r = redactSecrets(parts.join("\n\n"));
  return { text: r.text, redactions: r.count, included };
}

const riskScore = (f: FileDiff) => (RISKY.test(f.path) ? 1000 : 0) + Math.min(changedLineCount(f), 900);

/** Groups of files for the broad passes: riskiest first, about 450 changed lines per group, at most 6 groups. */
function chunks(files: FileDiff[]): FileDiff[][] {
  const out: FileDiff[][] = [];
  let cur: FileDiff[] = [], size = 0;
  for (const f of [...files].sort((a, b) => riskScore(b) - riskScore(a))) {
    const n = changedLineCount(f);
    if (cur.length && size + n > 450) { out.push(cur); cur = []; size = 0; }
    cur.push(f); size += n;
  }
  if (cur.length) out.push(cur);
  return out.slice(0, 6);
}

const str = (v: unknown, max = 4000) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const sev = (v: unknown): Severity | null => (SEVERITIES as readonly string[]).includes(String(v)) ? (v as Severity) : null;
const cat = (v: unknown): Category => ((CATEGORIES as readonly string[]).includes(String(v)) && v !== "secret" ? (v as Category) : "bug");

/** Validate a submitted finding against the diff; null when it points at nothing real. */
function toFinding(raw: unknown, byPath: Map<string, FileDiff>): Finding | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  const file = str(r.file, 500).replace(/^[ab]\//, "").replace(/^\.\//, "");
  const f = byPath.get(file);
  const line = Math.floor(Number(r.line));
  const s = sev(r.severity);
  const title = str(r.title, 200), body = str(r.explanation ?? r.body, 3000);
  if (!f || !Number.isFinite(line) || line < 1 || !s || !title || !body) return null;
  const end = Math.floor(Number(r.end_line));
  const conf = Number(r.confidence);
  return {
    file, line, ...(Number.isFinite(end) && end >= line && end - line < 60 ? { endLine: end } : {}),
    severity: s, category: cat(r.category), title, body,
    ...(str(r.suggestion, 4000) ? { suggestion: str(r.suggestion, 4000) } : {}),
    confidence: Number.isFinite(conf) ? Math.max(0, Math.min(1, conf)) : 0.5, origin: "agent",
  };
}

const words = (s: string) => new Set(s.toLowerCase().replace(/[^a-z0-9_ ]/g, " ").split(/\s+/).filter((w) => w.length > 3));
function similar(a: Finding, b: Finding) {
  if (a.file !== b.file || Math.abs(a.line - b.line) > 4) return false;
  if (a.category === b.category) return true;
  const wa = words(a.title), wb = words(b.title);
  let both = 0;
  for (const w of wa) if (wb.has(w)) both++;
  return both / Math.max(1, Math.min(wa.size, wb.size)) >= 0.5;
}

/** Keep the strongest of near-duplicates (same file, nearby line, same kind of problem). */
export function dedupe(list: Finding[]): Finding[] {
  const sorted = [...list].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.confidence - a.confidence);
  const kept: Finding[] = [];
  for (const f of sorted) if (!kept.some((k) => similar(k, f))) kept.push(f);
  return kept;
}

export async function review(input: { ctx: RepoCtx; files: FileDiff[]; models: Models | null; opts: ReviewOptions }): Promise<ReviewResult> {
  const { ctx, files, models, opts } = input;
  const log = opts.log ?? (() => {});
  const budget: Budget = { maxTokens: opts.maxTokens, used: newUsage() };
  const reviewable = files.filter(isReviewable);
  const byPath = new Map(files.map((f) => [f.path, f]));
  const changed = reviewable.reduce((n, f) => n + changedLineCount(f), 0);
  const stats: ReviewResult["stats"] = { files: files.length, reviewedFiles: reviewable.length, changedLines: changed, hypotheses: 0, agents: 0, verified: 0, mixedModels: !!models?.mixed, usage: budget.used, redactions: 0, skipped: files.filter((f) => !isReviewable(f)).map((f) => f.path), budgetHit: false };

  // 1. Secrets, deterministically.
  const secrets = secretFindings(files);
  log(`secret scan: ${secrets.length} finding(s)`);
  // No model key (or nothing reviewable): the secret scan alone.
  if (!models || !reviewable.length) return finish(secrets, [], 0);

  const shared = sharedContext(files, opts);
  stats.redactions = shared.redactions;
  const prefix = `${shared.text}\n\n---`;

  // 2. Triage.
  const wantHyp = Math.max(3, Math.min(12, 3 + Math.floor(changed / 80)));
  const tri = await runAgent<{ file: string; line?: number; category?: string; hypothesis: string }[]>({
    client: models.fast, system: TRIAGE_SYSTEM, prefix, ctx, submit: SUBMIT_HYPOTHESES, budget, maxTurns: 4, useRepoTools: false,
    user: `List up to ${wantHyp} hypotheses for this pull request, riskiest first.`,
    accept: (inp) => {
      if (!Array.isArray(inp.hypotheses)) return null;
      return (inp.hypotheses as Record<string, unknown>[])
        .map((h) => ({ file: str(h.file, 500).replace(/^[ab]\//, ""), line: Number.isFinite(Number(h.line)) ? Math.floor(Number(h.line)) : undefined, category: str(h.category, 20), hypothesis: str(h.hypothesis, 600) }))
        .filter((h) => h.hypothesis && byPath.has(h.file))
        .slice(0, wantHyp);
    },
  });
  const hyps = tri.value ?? [];
  stats.hypotheses = hyps.length;
  log(`triage: ${hyps.length} hypothesis(es)${tri.error ? ` (${tri.error})` : ""}`);

  // 3. The swarm: one agent per hypothesis, plus broad passes over groups of files.
  type Job = { kind: "hypothesis" | "broad"; task: string; maxTurns: number };
  const jobs: Job[] = [
    ...hyps.map((h) => ({ kind: "hypothesis" as const, maxTurns: 12, task: `Check this one hypothesis and nothing else. Hypothesis about ${h.file}${h.line ? ` around line ${h.line}` : ""}: ${h.hypothesis}\n\nIf the code shows it is real, report it (one finding, or more if you find closely related real problems on the way). If it is not real, submit an empty list.` })),
    ...chunks(reviewable).map((group) => ({ kind: "broad" as const, maxTurns: 16, task: `Review these files from the pull request end to end and report every real problem you can verify: ${group.map((f) => f.path).join(", ")}. Look beyond the changed lines: check how callers use what changed.` })),
  ];
  const candidates: Finding[] = [];
  await pool(jobs, opts.concurrency, async (job, i) => {
    if (budget.used.input + budget.used.output * 4 > budget.maxTokens) { stats.budgetHit = true; return; }
    stats.agents++;
    const r = await runAgent<Finding[]>({
      client: models.main, system: REVIEW_SYSTEM, prefix, ctx, tools: REPO_TOOLS, submit: SUBMIT_FINDINGS, budget, maxTurns: job.maxTurns,
      user: job.task,
      accept: (inp) => (Array.isArray(inp.findings) ? (inp.findings as unknown[]).map((x) => toFinding(x, byPath)).filter((x): x is Finding => !!x) : null),
    });
    if (r.error === "token budget reached") stats.budgetHit = true;
    log(`agent ${i + 1}/${jobs.length} (${job.kind}): ${r.value?.length ?? 0} finding(s) in ${r.turns} turn(s)${r.error ? ` (${r.error})` : ""}`);
    if (r.value) candidates.push(...r.value);
  });

  // 4. Verification: the strongest 16 candidates, each checked by a reviewer trying to disprove it.
  const merged = dedupe(candidates);
  const toCheck = merged.slice(0, 16);
  let dropped = candidates.length - merged.length + (merged.length - toCheck.length);
  const verified: Finding[] = [];
  await pool(toCheck, opts.concurrency, async (f) => {
    if (budget.used.input + budget.used.output * 4 > budget.maxTokens) {
      stats.budgetHit = true;
      // Out of budget: keep only what the first reviewer was very sure of.
      if (f.confidence >= 0.85 && SEV_RANK[f.severity] <= 1) verified.push({ ...f, verified: "unsure" }); else dropped++;
      return;
    }
    const v = await runAgent<{ verdict: string; severity: Severity | null; reason: string }>({
      client: models.verify, system: VERIFY_SYSTEM, prefix, ctx, tools: REPO_TOOLS, submit: SUBMIT_VERDICT, budget, maxTurns: 8,
      user: `Reported problem in ${f.file} line ${f.line}${f.endLine ? `-${f.endLine}` : ""} (${f.severity}, ${f.category}): ${f.title}\n\n${f.body}`,
      accept: (inp) => {
        const verdict = str(inp.verdict, 20);
        if (!["real", "not_a_bug", "unsure"].includes(verdict)) return null;
        return { verdict, severity: sev(inp.severity), reason: str(inp.reason, 1000) };
      },
    });
    stats.verified++;
    const verdict = v.value?.verdict ?? "unsure";
    if (verdict === "real") {
      // The verifier may lower the severity, never raise it.
      const s = v.value?.severity && SEV_RANK[v.value.severity] > SEV_RANK[f.severity] ? v.value.severity : f.severity;
      verified.push({ ...f, severity: s, verified: "real" });
    } else if (verdict === "unsure" && f.confidence >= 0.8 && SEV_RANK[f.severity] <= 1) verified.push({ ...f, verified: "unsure" });
    else dropped++;
  });
  return finish(secrets, verified, dropped);

  function finish(sec: Finding[], found: Finding[], droppedCount: number): ReviewResult {
    const all = dedupe([...sec, ...found]).sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || b.confidence - a.confidence);
    const posted: Finding[] = [], overflow: Finding[] = [];
    for (const f of all) {
      const inline = f.severity === "critical" || (SEV_RANK[f.severity] <= SEV_RANK[opts.minSeverity] && posted.length < opts.maxComments);
      (inline ? posted : overflow).push(f);
    }
    return { findings: posted, overflow, dropped: droppedCount, stats };
  }
}

/** For GitHub: can this finding be an inline comment (its line is in the diff)? */
export function isInline(f: Finding, files: FileDiff[]) {
  const fd = files.find((x) => x.path === f.file);
  return !!fd && commentableLines(fd).has(f.line) && (!f.endLine || commentableLines(fd).has(f.endLine));
}
