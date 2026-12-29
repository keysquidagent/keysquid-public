/**
 * Nothing secret reaches the model. Every piece of text the reviewer sends to Anthropic or OpenAI goes through
 * redactSecrets() first, and files that usually hold secrets (.env, private keys, credential files) are never read.
 * The secret patterns are the same ones `keysquid scan` uses.
 */
import { RULES } from "../../src/lib/scan/rules";

const PLACEHOLDER_OK = /^(?:\[REDACTED:[^\]]+\])$/;

/** Replace every secret-looking value in `text` with [REDACTED:<kind>]. Returns the new text and how many were hidden. */
export function redactSecrets(text: string): { text: string; count: number } {
  let count = 0;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i]!;
    if (line.length > 20_000) {
      // Minified bundles and data blobs: no value in sending them, and too long to scan line by line.
      lines[i] = "[line too long, left out]";
      continue;
    }
    for (const r of RULES) {
      // Each rule can match more than once on a line; replace until it stops matching (bounded).
      for (let guard = 0; guard < 20; guard++) {
        const m = r.re.exec(line);
        if (!m) break;
        const value = m[r.group ?? 1] ?? m[0];
        if (!value || PLACEHOLDER_OK.test(value)) break;
        if (r.entropy && entropyOf(value) < r.entropy) break;
        if (r.check && !r.check(value)) break;
        const at = line.indexOf(value, m.index ?? 0);
        if (at < 0) break;
        line = `${line.slice(0, at)}[REDACTED:${r.id}]${line.slice(at + value.length)}`;
        count++;
      }
    }
    lines[i] = line;
  }
  return { text: lines.join("\n"), count };
}

function entropyOf(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let e = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    e -= p * Math.log2(p);
  }
  return e;
}

const SENSITIVE_NAME = /(^|\/)(\.env(\..*)?|\.envrc|\.npmrc|\.pypirc|\.netrc|\.git-credentials|credentials(\.json)?|secrets?\.(json|ya?ml|toml)|id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|.*\.(pem|key|p12|pfx|jks|keystore|kdbx|ovpn))$/i;
const ALLOWED_ENV_TEMPLATES = /(^|\/)\.env\.(example|sample|template|dist|defaults)$/i;

/** Files the reviewer never opens or sends: they usually hold real secrets. Example env files are fine. */
export function isSensitivePath(path: string): boolean {
  const p = path.replace(/\\/g, "/");
  if (ALLOWED_ENV_TEMPLATES.test(p)) return false;
  return SENSITIVE_NAME.test(p) || /(^|\/)\.git(\/|$)/.test(p) || /(^|\/)\.ssh\//.test(p);
}
