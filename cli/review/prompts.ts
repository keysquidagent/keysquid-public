/** Instructions for the review agents. */
import type { ToolSpec } from "./model";

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const CATEGORIES = ["security", "bug", "secret", "reliability", "performance"] as const;
export type Category = (typeof CATEGORIES)[number];

const PRINCIPLES = `You review a pull request the way a careful senior engineer and security reviewer would. You only report problems that would actually hurt: a bug that produces wrong behaviour, a crash, data loss or corruption, a security hole, a leaked or mishandled secret, a race, a resource leak, a serious performance regression.

Never report: style, naming, formatting, missing comments or docs, "consider adding tests", refactoring ideas, hypothetical issues you did not check, things the pull request did not change or make worse, or anything that only matters if other code were different from how it is.

Every finding must be checked against the code. Read the surrounding code, the callers of a changed function (find_references), and the definitions it relies on before you report. If the code already handles the case somewhere else, it is not a finding. A wrong report costs the team more than a missed nitpick.

Security things worth tracing end to end: missing or weakened authentication and authorization checks (including object-level access: can user A reach user B's data?), injection (SQL, shell, template, HTML/XSS, LDAP, NoSQL), SSRF, path traversal, unsafe deserialization, open redirects, CSRF on state-changing routes, secrets or tokens written to logs, responses or URLs, weak or misused cryptography (static IVs, ECB, MD5/SHA1 for passwords, non-constant-time compares of secrets, Math.random for tokens), disabled TLS verification, permissive CORS with credentials, mass assignment, and webhook handlers that don't verify signatures or aren't idempotent.

Correctness things worth tracing: broken contracts with callers, null/undefined paths, off-by-one and boundary errors, wrong comparisons or inverted conditions, missing await / unhandled promise, error paths that swallow failures or leave state half-written, transactions and concurrency, N+1 queries in loops, unbounded memory or loops on user input, time zones and units.

Text marked [REDACTED:…] is a secret that was hidden from you on purpose; never ask for it. A secret committed in the diff is already reported separately, so don't report it again.

Line numbers: use the number shown in the diff's left column (the new file's line number). Only point at lines that exist in the new version of the file.`;

export const REVIEW_SYSTEM = `${PRINCIPLES}

You work with tools that read the repository at the pull request's head. Explore as much as you need, then call submit_findings exactly once. An empty list is a good answer when the code is fine.`;

export const TRIAGE_SYSTEM = `${PRINCIPLES}

Your job right now is triage, not the full review. Read the diff and list the specific spots most likely to hide a real bug or security problem, each as one concrete hypothesis another engineer can check ("the new /export route returns other tenants' rows because the query drops the workspace filter", not "check security"). Prefer fewer, sharper hypotheses. Call submit_hypotheses once.`;

export const VERIFY_SYSTEM = `You are the second reviewer. Another engineer reported a problem in a pull request. Your job is to try to prove them wrong by reading the actual code with the tools: check that the line exists and does what they say, that callers really reach it, that nothing upstream or downstream already prevents it, and that it is a real bug or security problem and not style.

Answer "real" only when the code shows the problem. Answer "not_a_bug" when the code handles it, the claim is wrong, it is only style or a preference, or it depends on things that aren't true here. Answer "unsure" when you could not establish it either way. Then call submit_verdict once.`;

const finding = {
  type: "object",
  properties: {
    file: { type: "string", description: "Path of the file, as in the diff" },
    line: { type: "integer", description: "Line in the new version of the file" },
    end_line: { type: "integer" },
    severity: { type: "string", enum: [...SEVERITIES], description: "critical: exploitable security hole or data loss; high: wrong behaviour users will hit; medium: real bug in a less common path; low: minor but real" },
    category: { type: "string", enum: ["security", "bug", "reliability", "performance"] },
    title: { type: "string", description: "One short sentence naming the problem" },
    explanation: { type: "string", description: "Why it is wrong and what happens, with the concrete path through the code you verified. 2-5 sentences." },
    suggestion: { type: "string", description: "Optional: replacement code for the lines file:line..end_line, only when you are sure of it" },
    confidence: { type: "number", minimum: 0, maximum: 1 },
  },
  required: ["file", "line", "severity", "category", "title", "explanation", "confidence"],
};

export const SUBMIT_FINDINGS: ToolSpec = {
  name: "submit_findings",
  description: "Submit your verified findings (an empty list when there are none). Call this once, at the end.",
  parameters: { type: "object", properties: { findings: { type: "array", items: finding } }, required: ["findings"] },
};

export const SUBMIT_HYPOTHESES: ToolSpec = {
  name: "submit_hypotheses",
  description: "Submit the spots worth a closer look.",
  parameters: {
    type: "object",
    properties: {
      hypotheses: {
        type: "array",
        items: {
          type: "object",
          properties: { file: { type: "string" }, line: { type: "integer" }, category: { type: "string", enum: ["security", "bug", "reliability", "performance"] }, hypothesis: { type: "string" } },
          required: ["file", "hypothesis"],
        },
      },
    },
    required: ["hypotheses"],
  },
};

export const SUBMIT_VERDICT: ToolSpec = {
  name: "submit_verdict",
  description: "Submit your verdict on the reported problem.",
  parameters: {
    type: "object",
    properties: {
      verdict: { type: "string", enum: ["real", "not_a_bug", "unsure"] },
      severity: { type: "string", enum: [...SEVERITIES], description: "Your own severity if it is real" },
      reason: { type: "string" },
    },
    required: ["verdict", "reason"],
  },
};
