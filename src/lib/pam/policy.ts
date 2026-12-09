/**
 * PAM session policy: a deny list (SSH command lines / SQL statements that
 * are refused and recorded) and masking rules applied to everything recorded
 * before it is sealed and uploaded. Pure: used by the dashboard (validation),
 * the engine and the agent's listeners.
 *
 * Command blocking is a guardrail for honest mistakes and policy, not a
 * sandbox: a user with a shell can always find another way to run something.
 */

export const MAX_RULES = 50;
export const MAX_RULE_LENGTH = 300;
/** Lines longer than this are refused when a deny list is set (keeps regex cost bounded). */
export const MAX_CHECKED_LINE = 8192;

export type CompiledPolicy = { deny: RegExp[]; mask: RegExp[] };

/** Masks applied to every recording, whatever the resource's own rules. */
export const DEFAULT_MASKS: RegExp[] = [
  /(?<=\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\b["']?\s*[=:]\s*["']?)[^\s"',;]+/gi,
  /(?<=\b(?:PASSWORD|IDENTIFIED\s+BY)\s+)'(?:[^']|'')*'/gi,
  /(?<=\b(?:PASSWORD|IDENTIFIED\s+BY)\s+)"[^"]*"/gi,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  /(?<=\s-p)[^\s-][^\s]*/g,
];
export const MASK = "********";

export function splitRules(raw: string | undefined): string[] {
  return (raw ?? "")
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Throws a readable error for a bad rule list (shown in the dashboard). */
export function validateRules(raw: string, what: "deny" | "mask"): string {
  const rules = splitRules(raw);
  if (rules.length > MAX_RULES) throw new Error(`At most ${MAX_RULES} ${what} rules.`);
  for (const r of rules) {
    if (r.length > MAX_RULE_LENGTH) throw new Error(`A ${what} rule is longer than ${MAX_RULE_LENGTH} characters.`);
    try {
      new RegExp(r, "i");
    } catch (e) {
      throw new Error(`Invalid ${what} pattern “${r.slice(0, 40)}”: ${(e as Error).message}`);
    }
  }
  return rules.join("\n");
}

export function compilePolicy(policy: Record<string, string> | undefined): CompiledPolicy {
  const deny = splitRules(policy?.deny).slice(0, MAX_RULES).map((r) => new RegExp(r.slice(0, MAX_RULE_LENGTH), "i"));
  const mask = splitRules(policy?.mask).slice(0, MAX_RULES).map((r) => new RegExp(r.slice(0, MAX_RULE_LENGTH), "gi"));
  return { deny, mask };
}

/** The rule that refuses `line`, or null. Over-long lines are refused when any rule exists. */
export function deniedBy(p: CompiledPolicy, line: string): string | null {
  if (!p.deny.length) return null;
  if (line.length > MAX_CHECKED_LINE) return "(line too long to check)";
  const variants = [line, line.replace(/\s+/g, " ").trim()];
  for (const re of p.deny) if (variants.some((v) => re.test(v))) return re.source;
  return null;
}

export function maskText(p: CompiledPolicy, s: string): string {
  let out = s;
  for (const re of [...DEFAULT_MASKS, ...p.mask]) {
    re.lastIndex = 0;
    out = out.replace(re, MASK);
  }
  return out;
}

/**
 * Tracks what a user types into an interactive shell, one line at a time, so
 * a line can be checked when Enter is pressed. Keystrokes are forwarded as
 * they come (so echo and editing keep working); a refused line is wiped with
 * Ctrl-U and Enter never reaches the server.
 *
 * Keys that change the line in ways we can't follow (history, completion,
 * cursor movement) make the line "unknown"; with a deny list set, Enter on
 * an unknown line is refused and the user is asked to type it out.
 */
export class LineGate {
  private buf = "";
  private unknown = false;
  private esc: "" | "esc" | "csi" | "ss3" = "";
  /** Set when the server shows a password prompt: the next line isn't recorded. */
  secretNext = false;
  /** Full-screen programs (editors, pagers) get raw input: no line checks. */
  altScreen = false;

  constructor(private readonly hasRules: () => boolean) {}

  /** Look at server output for prompts and alternate-screen switches. */
  observeOutput(data: string) {
    if (data.includes("\x1b[?1049h") || data.includes("\x1b[?47h")) this.altScreen = true;
    if (data.includes("\x1b[?1049l") || data.includes("\x1b[?47l")) this.altScreen = false;
    const tail = data.slice(-120);
    if (/(password|passphrase|pin)[^\n:]*:\s*$/i.test(tail)) this.secretNext = true;
  }

  /**
   * Feed client keystrokes. Returns what to forward upstream and every line
   * completed in this chunk (with whether it was refused).
   */
  feed(data: string, check: (line: string) => string | null): { forward: string; lines: { line: string; refused: string | null; secret: boolean }[] } {
    if (this.altScreen) return { forward: data, lines: [] };
    let forward = "";
    const lines: { line: string; refused: string | null; secret: boolean }[] = [];
    for (const ch of data) {
      const code = ch.codePointAt(0)!;
      if (this.esc) {
        forward += ch;
        if (this.esc === "esc") this.esc = ch === "[" ? "csi" : ch === "O" ? "ss3" : "";
        else if (this.esc === "ss3" || (code >= 0x40 && code <= 0x7e)) this.esc = "";
        continue;
      }
      if (ch === "\r" || ch === "\n") {
        const line = this.buf;
        const secret = this.secretNext;
        let refused: string | null = null;
        // Still checked after a password prompt: a printed fake "password:" mustn't open a hole in the deny list.
        if (this.hasRules()) refused = this.unknown && !secret ? "(line edited with history or completion; type the command out in full)" : check(line);
        lines.push({ line, refused, secret });
        this.buf = "";
        this.unknown = false;
        this.secretNext = false;
        // Wipe the line on the server and send an empty Enter (fresh prompt, nothing run).
        forward += refused ? "\x15\r" : ch;
        continue;
      }
      if (ch === "\x7f" || ch === "\b") this.buf = [...this.buf].slice(0, -1).join("");
      else if (ch === "\x15" || ch === "\x03") {
        this.buf = "";
        this.unknown = false;
        if (ch === "\x03") this.secretNext = false;
      } else if (ch === "\x17") this.buf = this.buf.replace(/\S+\s*$/, "");
      else if (ch === "\x1b") {
        this.esc = "esc";
        this.unknown = true;
      } else if (code < 0x20) {
        // Tab, Ctrl-R/P/N/Y/A/E/K…: the line on the server may now differ from ours.
        if (ch !== "\x04") this.unknown = true;
      } else this.buf += ch;
      forward += ch;
    }
    return { forward, lines };
  }
}

/** Split a SQL string into a statement summary for display (first 2000 chars). */
export function sqlSummary(q: string): string {
  return q.replace(/\s+/g, " ").trim().slice(0, 2000);
}
