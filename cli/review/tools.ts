/**
 * What the review agents can do in the repository: read files, search code, follow a symbol to its callers, list
 * folders and look at a file's history. Everything is read-only, stays inside the repo, never opens files that
 * usually hold secrets, and is redacted before the model sees it.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, normalize, relative, resolve } from "node:path";
import { isSensitivePath, redactSecrets } from "./redact";
import type { ToolSpec } from "./model";

export type RepoCtx = { root: string; base: string; head: string };

const MAX_READ_LINES = 400;
const MAX_OUTPUT = 24_000;

export const REPO_TOOLS: ToolSpec[] = [
  {
    name: "read_file",
    description: "Read part of a file in the repository, with line numbers. Use version 'base' to read it as it was before this pull request.",
    parameters: { type: "object", properties: { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 }, version: { type: "string", enum: ["head", "base"] } }, required: ["path"] },
  },
  {
    name: "search_code",
    description: "Search the repository for a regular expression (git grep). Returns file:line:text matches. Narrow it with a path glob like 'src/**/*.ts'.",
    parameters: { type: "object", properties: { pattern: { type: "string" }, path_glob: { type: "string" }, fixed_string: { type: "boolean" } }, required: ["pattern"] },
  },
  {
    name: "find_references",
    description: "Find every place a function, class, variable or route name is used (whole-word match).",
    parameters: { type: "object", properties: { symbol: { type: "string" }, path_glob: { type: "string" } }, required: ["symbol"] },
  },
  {
    name: "list_files",
    description: "List the files under a folder of the repository.",
    parameters: { type: "object", properties: { dir: { type: "string" } }, required: [] },
  },
  {
    name: "file_history",
    description: "The last commits that touched a file (hash, date, subject). Helps tell intentional behaviour from a regression.",
    parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
  },
];

function git(ctx: RepoCtx, args: string[], allowFail = false): string {
  try {
    return execFileSync("git", args, { cwd: ctx.root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"], timeout: 30_000 });
  } catch (e) {
    const out = (e as { stdout?: string }).stdout;
    if (allowFail) return typeof out === "string" ? out : "";
    throw e;
  }
}

/** A repo-relative path, or null when it points outside the repo or at something we never read. */
export function safePath(ctx: RepoCtx, p: unknown): string | null {
  if (typeof p !== "string" || !p.trim() || p.includes("\0")) return null;
  const clean = p.trim().replace(/^\.\//, "").replace(/\\/g, "/");
  const abs = isAbsolute(clean) ? normalize(clean) : resolve(ctx.root, clean);
  const rel = relative(ctx.root, abs).replace(/\\/g, "/");
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) return null;
  if (isSensitivePath(rel)) return null;
  return rel;
}

const clip = (s: string) => (s.length > MAX_OUTPUT ? `${s.slice(0, MAX_OUTPUT)}\n… (cut: output too long, narrow the request)` : s);
const glob = (g: unknown) => (typeof g === "string" && g.trim() && !g.includes("..") ? [`:(glob)${g.trim()}`] : []);
const filterSensitive = (out: string) => out.split("\n").filter((l) => { const f = l.split(":")[0] ?? ""; return f && !isSensitivePath(f); }).map((l) => (l.length > 300 ? `${l.slice(0, 300)}…` : l));

export function runTool(ctx: RepoCtx, name: string, input: Record<string, unknown>): string {
  try {
    switch (name) {
      case "read_file": {
        const path = safePath(ctx, input.path);
        if (!path) return "Not allowed: that path is outside the repository or is a file that usually holds secrets (.env, keys, credentials).";
        let text: string;
        if (input.version === "base") {
          try { text = git(ctx, ["show", `${ctx.base}:${path}`]); } catch { return `${path} did not exist before this pull request.`; }
        } else {
          const abs = resolve(ctx.root, path);
          if (!existsSync(abs)) return `${path} does not exist (in this version). Use list_files or search_code to find the right path.`;
          const st = statSync(abs);
          if (st.isDirectory()) return `${path} is a folder; use list_files.`;
          if (st.size > 2_000_000) return `${path} is too large to read (${st.size} bytes).`;
          text = readFileSync(abs, "utf8");
        }
        if (/\u0000/.test(text.slice(0, 8000))) return `${path} is a binary file.`;
        const lines = text.split("\n");
        const start = Math.max(1, Math.floor(Number(input.start_line) || 1));
        const end = Math.min(lines.length, Math.max(start, Math.floor(Number(input.end_line) || start + MAX_READ_LINES - 1)), start + MAX_READ_LINES - 1);
        const body = lines.slice(start - 1, end).map((l, i) => `${String(start + i).padStart(5)}  ${l.length > 500 ? `${l.slice(0, 500)}…` : l}`).join("\n");
        const more = end < lines.length ? `\n… (${lines.length} lines in total; ask for start_line ${end + 1} to read on)` : "";
        return clip(redactSecrets(`${path} lines ${start}-${end}:\n${body}${more}`).text);
      }
      case "search_code":
      case "find_references": {
        const raw = String(name === "find_references" ? input.symbol ?? "" : input.pattern ?? "").slice(0, 200);
        if (!raw.trim()) return "Give a pattern.";
        const args = ["grep", "-n", "-I", "--no-color", "--max-count=20"];
        if (name === "find_references") args.push("-w", "-F");
        else if (input.fixed_string) args.push("-F");
        else args.push("-E");
        // The checkout is the pull request's head, so the working tree is what we search.
        args.push("-e", raw, "--", ...glob(input.path_glob));
        const out = git(ctx, args, true);
        const lines = filterSensitive(out).slice(0, 120);
        if (!lines.length) return "No matches.";
        return clip(redactSecrets(lines.join("\n") + (lines.length >= 120 ? "\n… (more matches; narrow the search)" : "")).text);
      }
      case "list_files": {
        const dir = input.dir ? safePath(ctx, input.dir) : "";
        if (dir === null) return "Not allowed.";
        const out = git(ctx, ["ls-files", "--", dir || "."], true).split("\n").filter((f) => f && !isSensitivePath(f));
        if (!out.length) return "No files there.";
        return clip(out.slice(0, 400).join("\n") + (out.length > 400 ? `\n… (${out.length} files; list a narrower folder)` : ""));
      }
      case "file_history": {
        const path = safePath(ctx, input.path);
        if (!path) return "Not allowed.";
        const out = git(ctx, ["log", "-n", "12", "--date=short", "--format=%h %ad %s", "--", path], true).trim();
        return out ? clip(redactSecrets(out).text) : "No history for that file.";
      }
      default:
        return `Unknown tool ${name}.`;
    }
  } catch (e) {
    return `Tool failed: ${(e as Error).message.split("\n")[0]}`;
  }
}
