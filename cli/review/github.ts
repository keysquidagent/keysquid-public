/** Posting a review to a GitHub pull request with the workflow's GITHUB_TOKEN (needs pull-requests: write). */
import type { FileDiff } from "./diff";
import { commentableLines } from "./diff";
import { findingKey, inlineBody, SUMMARY_MARK, summaryBody } from "./format";
import type { Finding, ReviewResult } from "./pipeline";

export type PrRef = { owner: string; repo: string; number: number; headSha: string; baseSha: string; title?: string; body?: string };

type FetchLike = typeof fetch;

export class GitHub {
  constructor(private token: string, private api = "https://api.github.com", private f: FetchLike = fetch) {}

  async req<T>(method: string, path: string, body?: unknown): Promise<{ ok: boolean; status: number; data: T }> {
    const res = await this.f(`${this.api.replace(/\/$/, "")}${path}`, {
      method,
      headers: { authorization: `Bearer ${this.token}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", ...(body ? { "content-type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(30_000),
    });
    const text = await res.text();
    let data: unknown = text;
    try { data = text ? JSON.parse(text) : null; } catch { /* text */ }
    return { ok: res.ok, status: res.status, data: data as T };
  }

  async list<T>(path: string, pages = 5): Promise<T[]> {
    const out: T[] = [];
    for (let p = 1; p <= pages; p++) {
      const r = await this.req<T[]>("GET", `${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${p}`);
      if (!r.ok || !Array.isArray(r.data)) break;
      out.push(...r.data);
      if (r.data.length < 100) break;
    }
    return out;
  }
}

/** The pull request this workflow run is for, from the Actions event file. */
export function prFromEvent(event: unknown, repository: string | undefined): PrRef | null {
  const e = (event ?? {}) as { pull_request?: { number?: number; title?: string; body?: string; head?: { sha?: string }; base?: { sha?: string } }; number?: number };
  const pr = e.pull_request;
  const [owner, repo] = (repository ?? "").split("/");
  if (!pr?.number || !pr.head?.sha || !pr.base?.sha || !owner || !repo) return null;
  return { owner, repo, number: pr.number, headSha: pr.head.sha, baseSha: pr.base.sha, title: pr.title ?? undefined, body: pr.body ?? undefined };
}

export async function postReview(gh: GitHub, pr: PrRef, files: FileDiff[], r: ReviewResult, models: string, reported?: string): Promise<{ inline: number; skippedDuplicates: number; summaryUrl?: string }> {
  const base = `/repos/${pr.owner}/${pr.repo}`;
  // Comments we already left on earlier pushes: don't repeat the same finding.
  const existing = await gh.list<{ body?: string }>(`${base}/pulls/${pr.number}/comments`);
  const seen = new Set(existing.map((c) => /<!-- keysquid-review:([a-f0-9]{16}) -->/.exec(c.body ?? "")?.[1]).filter(Boolean));
  const byPath = new Map(files.map((f) => [f.path, commentableLines(f)]));
  const inline: Finding[] = [], notInline: Finding[] = [];
  let dup = 0;
  for (const f of r.findings) {
    const lines = byPath.get(f.file);
    const ok = !!lines && lines.has(f.line) && (!f.endLine || lines.has(f.endLine));
    if (!ok) { notInline.push(f); continue; }
    if (seen.has(findingKey(f))) { dup++; continue; }
    inline.push(f);
  }
  const toComment = (f: Finding) => ({
    path: f.file, side: "RIGHT", line: f.endLine ?? f.line,
    ...(f.endLine && f.endLine > f.line ? { start_line: f.line, start_side: "RIGHT" } : {}),
    body: inlineBody(f, r.stats.mixedModels),
  });
  let posted = 0;
  if (inline.length) {
    let res = await gh.req("POST", `${base}/pulls/${pr.number}/reviews`, { commit_id: pr.headSha, event: "COMMENT", body: "", comments: inline.map(toComment) });
    if (!res.ok && res.status === 422) {
      // GitHub refused a line (diff changed under us). Post them one by one so the good ones still land.
      for (const f of inline) {
        const one = await gh.req("POST", `${base}/pulls/${pr.number}/comments`, { commit_id: pr.headSha, ...toComment(f) });
        if (one.ok) posted++; else notInline.push(f);
      }
    } else if (!res.ok) throw new Error(`GitHub refused the review (${res.status}). Does the workflow have "pull-requests: write"?`);
    else posted = inline.length;
  }
  const summary = summaryBody(r, { notInline, models, reported });
  const comments = await gh.list<{ id: number; body?: string; html_url?: string }>(`${base}/issues/${pr.number}/comments`);
  const mine = comments.find((c) => (c.body ?? "").includes(SUMMARY_MARK));
  const s = mine
    ? await gh.req<{ html_url?: string }>("PATCH", `${base}/issues/comments/${mine.id}`, { body: summary })
    : await gh.req<{ html_url?: string }>("POST", `${base}/issues/${pr.number}/comments`, { body: summary });
  if (!s.ok) throw new Error(`GitHub refused the summary comment (${s.status}).`);
  return { inline: posted, skippedDuplicates: dup, summaryUrl: s.data?.html_url };
}
