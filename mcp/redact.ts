/**
 * Redaction for everything the Keysquid MCP server sends back to the AI.
 *
 * The MCP process sometimes holds secret values (run_with_secrets injects
 * them into a child process; import_env reads a .env file to send values to
 * the agent). Every value it ever held is registered here, and every tool
 * result passes through `redact` before it leaves the process: the plain
 * value and its common encodings (base64, base64url, URL/form encoding, JSON
 * escaping, hex) are replaced with [REDACTED:NAME].
 *
 * This is a safety net, not a sandbox: a program can always transform a value
 * in ways no filter recognises (reverse it, encrypt it, send it over the
 * network). See README "Residual risk".
 */

/** Values shorter than this aren't redacted (they'd match ordinary output such as "true" or "3000"). */
export const MIN_REDACT_LENGTH = 6;

const b64 = (s: string | Buffer) => Buffer.from(s).toString("base64");
const toUrlSafe = (s: string) => s.replace(/\+/g, "-").replace(/\//g, "_");
const unpad = (s: string) => s.replace(/=+$/, "");
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * Base64 of a value that sits anywhere inside a longer base64 stream (e.g.
 * "user:" + password in a Basic auth header) depends on its offset mod 3.
 * For each offset we keep the characters fully determined by the value.
 */
function base64Cores(v: string): string[] {
  const out = new Set<string>();
  const raw = Buffer.from(v, "utf8");
  for (let k = 0; k < 3; k++) {
    const enc = b64(Buffer.concat([Buffer.alloc(k), raw]));
    // Group i (4 chars) encodes bytes [3i, 3i+3): stable when all of them are the value's.
    const first = k === 0 ? 0 : 1;
    const last = Math.floor((k + raw.length) / 3) - 1;
    if (last >= first) {
      const core = enc.slice(first * 4, (last + 1) * 4);
      if (core.length >= 8) out.add(core);
    }
  }
  return [...out].flatMap((x) => (x === toUrlSafe(x) ? [x] : [x, toUrlSafe(x)]));
}

/** Every encoding of one value that we look for. */
export function encodingsOf(v: string): string[] {
  if (v.length < MIN_REDACT_LENGTH) return [];
  const forms = new Set<string>([v]);
  forms.add(encodeURIComponent(v));
  forms.add(encodeURIComponent(v).replace(/%20/g, "+"));
  forms.add(encodeURI(v));
  forms.add(JSON.stringify(v).slice(1, -1));
  forms.add(Buffer.from(v, "utf8").toString("hex"));
  forms.add(b64(v));
  forms.add(unpad(b64(v)));
  forms.add(toUrlSafe(b64(v)));
  forms.add(unpad(toUrlSafe(b64(v))));
  for (const c of base64Cores(v)) forms.add(c);
  return [...forms].filter((f) => f.length >= MIN_REDACT_LENGTH);
}

export class Redactor {
  private entries: { name: string; forms: string[] }[] = [];
  private re: RegExp | null = null;
  private names = new Map<string, string>();

  /** Remember a value (and its name, shown in place of it). */
  add(name: string, value: string) {
    if (typeof value !== "string" || value.length < MIN_REDACT_LENGTH) return;
    if (this.entries.some((e) => e.forms[0] === value)) return;
    const forms = encodingsOf(value);
    this.entries.push({ name, forms });
    for (const f of forms) if (!this.names.has(f)) this.names.set(f, name);
    this.re = null;
  }

  get size() {
    return this.entries.length;
  }

  private regex() {
    if (this.re) return this.re;
    const all = [...this.names.keys()].sort((a, b) => b.length - a.length);
    this.re = all.length ? new RegExp(all.map(esc).join("|"), "g") : null;
    return this.re;
  }

  /** Replace every known value and encoding. */
  redact(text: string): string {
    const re = this.regex();
    if (!re || !text) return text;
    return text.replace(re, (m) => `[REDACTED:${safeName(this.names.get(m) ?? "secret")}]`);
  }

  /**
   * After cutting output to a size cap, the tail may hold the START of a
   * value (too short to match as a whole). Remove any such tail.
   */
  redactTail(text: string): string {
    let cut = text.length;
    for (const f of this.names.keys()) {
      for (let n = Math.min(f.length - 1, text.length); n >= 4; n--) {
        if (text.endsWith(f.slice(0, n))) {
          cut = Math.min(cut, text.length - n);
          break;
        }
      }
    }
    return cut < text.length ? text.slice(0, cut) + "[REDACTED:partial]" : text;
  }

  /** The same for the START of text that was cut from the front (it may begin mid-value). */
  redactHead(text: string): string {
    let cut = 0;
    for (const f of this.names.keys()) {
      for (let n = Math.min(f.length - 1, text.length); n >= 4; n--) {
        if (text.startsWith(f.slice(f.length - n))) {
          cut = Math.max(cut, n);
          break;
        }
      }
    }
    return cut ? "[REDACTED:partial]" + text.slice(cut) : text;
  }
}

const safeName = (n: string) => n.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 64) || "secret";
