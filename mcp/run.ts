import { spawn as nodeSpawn } from "node:child_process";
import { basename } from "node:path";
import type { Redactor } from "./redact";

/**
 * run_with_secrets: run ONE allowlisted program (no shell) with a project's
 * secrets in its environment, and return its output with every value (and
 * its common encodings) redacted. Values are never put on the command line,
 * so nothing is interpolated into arguments.
 */

export const DEFAULT_RUN_ALLOW = ["npm", "pnpm", "yarn", "bun", "node", "npx", "python", "python3", "pytest", "go", "cargo", "make", "deno", "ruby", "bundle", "php", "composer", "dotnet", "mvn", "gradle", "./gradlew", "mix", "uv", "poetry"];
export const MAX_TIMEOUT_MS = 10 * 60_000;
export const DEFAULT_TIMEOUT_MS = 2 * 60_000;
export const MAX_OUTPUT_CHARS = 20_000;
const COLLECT_LIMIT = 2 * 1024 * 1024;

/** Interpreter flags that run inline code: refused, so "node -e 'send(process.env)'" isn't one call away. */
const INLINE = new Map<string, RegExp>([
  ["node", /^(-e|--eval|-p|--print|-r|--require|--import|--input-type.*)$/],
  ["bun", /^(-e|--eval|-p|--print)$/],
  ["deno", /^(eval|-e)$/],
  ["python", /^-c$/],
  ["python3", /^-c$/],
  ["ruby", /^-e$/],
  ["php", /^-r$/],
  ["npx", /^(-c|--call)$/],
  ["npm", /^(exec|x|-c|--call)$/],
  ["pnpm", /^(dlx|exec|-c)$/],
  ["yarn", /^(dlx|exec)$/],
  ["uv", /^(-c)$/],
]);

export function parseCommand(command: unknown, args: unknown): { cmd: string; args: string[] } {
  let list: string[];
  if (Array.isArray(args)) list = args.map((x) => String(x));
  else list = [];
  const c = String(command ?? "").trim();
  if (!c) throw new Error("Say which command to run, e.g. command: \"npm\", args: [\"test\"].");
  // "npm test" as one string: split on spaces only (no shell, no quotes, no expansion).
  const parts = c.split(/\s+/);
  return { cmd: parts[0]!, args: [...parts.slice(1), ...list] };
}

export function checkCommand(cmd: string, args: string[], allow: string[]): string | null {
  if (/[;&|`$<>(){}\n]/.test(cmd)) return "The command must be a program name, not shell syntax.";
  const name = basename(cmd);
  if (!allow.includes(cmd) && !allow.includes(name)) return `“${cmd}” isn't in KEYSQUID_MCP_RUN_ALLOW (allowed: ${allow.join(", ")}).`;
  const inline = INLINE.get(name);
  if (inline && args.some((a) => inline.test(a))) return `Running inline code (${name} ${args.find((a) => inline.test(a))}) isn't allowed with secrets. Run a script or test file instead.`;
  if (args.length > 100 || args.some((a) => a.length > 2000)) return "Too many or too long arguments.";
  return null;
}

export type RunResult = { code: number | null; signal: string | null; timedOut: boolean; stdout: string; stderr: string; truncated: boolean; ms: number };

export async function runProcess(o: { cmd: string; args: string[]; cwd: string; env: Record<string, string>; timeoutMs: number; redactor: Redactor; spawn?: typeof nodeSpawn }): Promise<RunResult> {
  const sp = o.spawn ?? nodeSpawn;
  const started = Date.now();
  return new Promise((resolveP) => {
    let out = "";
    let err = "";
    let truncated = false;
    let timedOut = false;
    const child = sp(o.cmd, o.args, { cwd: o.cwd, env: o.env as NodeJS.ProcessEnv, shell: false, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, o.timeoutMs);
    const take = (which: "out" | "err") => (chunk: Buffer) => {
      const s = chunk.toString("utf8");
      if (which === "out") {
        if (out.length + s.length > COLLECT_LIMIT) truncated = true;
        else out += s;
      } else if (err.length + s.length > COLLECT_LIMIT) truncated = true;
      else err += s;
    };
    child.stdout?.on("data", take("out"));
    child.stderr?.on("data", take("err"));
    let done = false;
    const finish = (code: number | null, signal: string | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      const clean = (s: string) => {
        // Redact the WHOLE output first, then cut it, then clear any partial value left at the end.
        let r = o.redactor.redact(s);
        if (r.length > MAX_OUTPUT_CHARS) {
          truncated = true;
          r = "…" + o.redactor.redactHead(r.slice(-MAX_OUTPUT_CHARS));
        }
        return o.redactor.redactTail(r);
      };
      resolveP({ code, signal, timedOut, stdout: clean(out), stderr: clean(err), truncated, ms: Date.now() - started });
    };
    child.on("error", (e) => {
      err += `\n${(e as Error).message}`;
      finish(null, null);
    });
    child.on("close", (code, signal) => finish(code, signal));
  });
}
