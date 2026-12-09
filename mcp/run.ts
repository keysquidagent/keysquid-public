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

/**
 * Interpreter flags that run inline code: refused, so "node -e 'send(process.env)'" isn't one call away.
 * short: single-letter options that take inline code, caught anywhere in a cluster ("-pe", "-Bc") and
 * attached ("-cprint(1)"); long: options caught bare or as "--opt=value"; words: subcommands.
 */
type InlineRule = { short?: string; long?: string[]; words?: string[]; takesArg?: string };
const INLINE = new Map<string, InlineRule>([
  ["node", { short: "epr", long: ["eval", "print", "require", "import", "input-type", "loader", "experimental-loader"] }],
  ["bun", { short: "epr", long: ["eval", "print", "preload"], words: ["x"] }],
  ["deno", { short: "e", words: ["eval"] }],
  ["python", { short: "c", takesArg: "mWX" }],
  ["python3", { short: "c", takesArg: "mWX" }],
  ["ruby", { short: "e", takesArg: "IrCxF" }],
  ["php", { short: "rBRE", takesArg: "cdfz", long: ["run", "process-begin", "process-code", "process-end"] }],
  ["npx", { short: "c", long: ["call"] }],
  ["npm", { short: "c", long: ["call"], words: ["exec", "x"] }],
  ["pnpm", { short: "c", words: ["dlx", "exec"] }],
  ["yarn", { words: ["dlx", "exec"] }],
  ["uv", { short: "c" }],
]);

function inlineArg(rule: InlineRule, a: string): boolean {
  if (rule.words?.includes(a)) return true;
  if (a.startsWith("--")) {
    const name = a.slice(2).split("=")[0]!;
    return !!rule.long?.includes(name);
  }
  if (rule.short && /^-[A-Za-z]/.test(a)) {
    // Flags run until the first non-letter, or until an option that takes a value ("-mcoverage" is a module).
    for (const ch of /^-([A-Za-z]+)/.exec(a)![1]!) {
      if (rule.short.includes(ch)) return true;
      if (rule.takesArg?.includes(ch)) return false;
    }
    return false;
  }
  return false;
}

/** First inline-code flag in the command, checking every interpreter named along the way ("poetry run python -c"). */
function findInline(cmd: string, args: string[]): string | null {
  const active: InlineRule[] = [];
  const first = INLINE.get(basename(cmd).replace(/\.exe$/i, ""));
  if (first) active.push(first);
  for (const a of args) {
    if (active.some((r) => inlineArg(r, a))) return `${basename(cmd)} ${a}`;
    const next = INLINE.get(basename(a).replace(/\.exe$/i, ""));
    if (next) active.push(next);
  }
  return null;
}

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
  const inline = findInline(cmd, args);
  if (inline) return `Running inline code (${inline}) isn't allowed with secrets. Run a script or test file instead.`;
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
