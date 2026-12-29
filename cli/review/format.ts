/** How findings read on GitHub and in the terminal. */
import { createHash } from "node:crypto";
import type { Finding, ReviewResult } from "./pipeline";
import type { Severity } from "./prompts";

export const SUMMARY_MARK = "<!-- keysquid-review:summary -->";
export const findingKey = (f: Finding) => createHash("sha256").update(`${f.file}\n${f.category}\n${f.title.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim()}`).digest("hex").slice(0, 16);
export const commentMark = (f: Finding) => `<!-- keysquid-review:${findingKey(f)} -->`;

const LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const CAT: Record<string, string> = { security: "security", bug: "bug", secret: "leaked secret", reliability: "reliability", performance: "performance" };

/** 5 = nothing found, 1 = do not merge as is. */
export function confidence(found: Finding[]): number {
  if (found.some((f) => f.severity === "critical")) return 1;
  if (found.some((f) => f.severity === "high")) return 2;
  if (found.some((f) => f.severity === "medium")) return 3;
  if (found.length) return 4;
  return 5;
}

export function inlineBody(f: Finding, mixed: boolean): string {
  const parts = [`**${LABEL[f.severity]} · ${CAT[f.category] ?? f.category}**: ${f.title}`, "", f.body];
  if (f.suggestion && f.origin === "agent") parts.push("", "```suggestion", f.suggestion.replace(/\n$/, ""), "```");
  const how = f.origin === "packages" ? "looked up at OSV.dev, the open list of known holes" : f.origin === "scan" ? "found by the secret scanner" : f.verified === "real" ? (mixed ? "confirmed by a second model from another provider" : "confirmed by a second review pass") : "flagged with high confidence";
  parts.push("", `<sub>Squidbot · ${how}</sub>`, commentMark(f));
  return parts.join("\n");
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function summaryBody(r: ReviewResult, opts: { notInline: Finding[]; models: string; reported?: string }): string {
  const all = [...r.findings, ...r.overflow];
  const score = confidence(all);
  const head = all.length === 0
    ? "No problems found."
    : `${all.length} problem${all.length === 1 ? "" : "s"} worth fixing${all.some((f) => f.severity === "critical") ? ", including critical ones" : ""}.`;
  const lines = [SUMMARY_MARK, `### Squidbot`, "", `${head} **Confidence to merge: ${score}/5**`];
  if (all.length) {
    lines.push("", "| Severity | Problem | Where |", "|---|---|---|");
    for (const f of all) lines.push(`| ${LABEL[f.severity]} | ${cell(f.title)} | \`${cell(f.file)}:${f.line}\` |`);
  }
  if (opts.notInline.length) {
    lines.push("", "<details><summary>Details for problems outside the changed lines</summary>", "");
    for (const f of opts.notInline) lines.push(`**${LABEL[f.severity]}: ${f.title}** (\`${f.file}:${f.line}\`)`, "", f.body, "");
    lines.push("</details>");
  }
  const s = r.stats;
  lines.push(
    "",
    "<details><summary>How this was reviewed</summary>",
    "",
    `- ${s.reviewedFiles} of ${s.files} changed files, ${s.changedLines} changed lines${s.skipped.length ? ` (skipped: ${s.skipped.slice(0, 8).map((p) => `\`${p}\``).join(", ")}${s.skipped.length > 8 ? "…" : ""})` : ""}`,
    `- ${s.hypotheses} hypotheses checked by ${s.agents} review agents, ${s.verified} findings re-checked by ${s.mixedModels ? "a model from another provider" : "a second pass"}, ${r.dropped} dropped as not real`,
    `- Models: ${opts.models}`,
    `- Secrets hidden from the model: ${s.redactions}. Files like .env and private keys are never read.`,
    ...(s.budgetHit ? ["- The token budget ran out before every check finished; raise `max-tokens` for a deeper review."] : []),
    ...(opts.reported ? [`- ${opts.reported}`] : []),
    "",
    "</details>",
    "",
    "<sub>Squidbot by Keysquid. Reviewed in your own CI with your own model key; your code is never sent to Keysquid.</sub>",
  );
  return lines.join("\n");
}

export function terminalReport(r: ReviewResult): string {
  const all = [...r.findings, ...r.overflow];
  if (!all.length) return "No problems found.\n";
  return all.map((f) => `${LABEL[f.severity].toUpperCase().padEnd(8)} ${f.file}:${f.line}  ${f.title}\n         ${f.body.replace(/\n/g, "\n         ")}\n`).join("\n") + `\n${all.length} problem(s). Confidence to merge: ${confidence(all)}/5\n`;
}
