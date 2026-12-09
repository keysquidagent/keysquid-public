/**
 * Secret scanning rules (for `keysquid scan` and pre-commit hooks). Each rule is
 * a provider-specific pattern; `entropy` rules additionally require the
 * captured value to look random so variable names and placeholders don't fire.
 */
import { createHash } from "node:crypto";
import { DETECT_RULES } from "../../integrations/detect";
import { WALLET_RULES } from "./wallet";

export type Rule = { id: string; name: string; re: RegExp; group?: number; entropy?: number; check?: (value: string) => boolean };

/**
 * Provider key formats come from the detection rules used by Smart setup
 * (src/integrations/detect), so there is one source for every value pattern.
 */
function fromDetect(id: string): Rule {
  const r = DETECT_RULES.find((x) => x.scan?.id === id);
  if (!r?.scan || !r.values?.[0]) throw new Error(`scan rule ${id} is missing from the detection rules`);
  return { id, name: r.scan.name, re: r.values[0] };
}

export const RULES: Rule[] = [
  fromDetect("openai"),
  fromDetect("anthropic"),
  fromDetect("openrouter"),
  fromDetect("gemini"),
  fromDetect("aws-access-key"),
  { id: "aws-secret-key", name: "AWS secret access key", re: /aws.{0,20}(?:secret|private).{0,20}['"=:\s]([A-Za-z0-9/+=]{40})\b/i, group: 1, entropy: 4.3 },
  fromDetect("github-pat"),
  fromDetect("gitlab-pat"),
  fromDetect("stripe"),
  fromDetect("slack-token"),
  fromDetect("slack-webhook"),
  fromDetect("twilio"),
  fromDetect("sendgrid"),
  fromDetect("resend"),
  fromDetect("mailgun"),
  { id: "datadog", name: "Datadog API key", re: /(?:dd|datadog).{0,20}(?:api|app).{0,10}['"=:\s]([a-f0-9]{32,40})\b/i, group: 1, entropy: 3.2 },
  { id: "cloudflare", name: "Cloudflare API token", re: /(?:cloudflare|cf).{0,20}(?:token|key).{0,10}['"=:\s]([A-Za-z0-9_-]{40})\b/i, group: 1, entropy: 4 },
  fromDetect("supabase"),
  fromDetect("npm"),
  fromDetect("pypi"),
  fromDetect("huggingface"),
  { id: "private-key", name: "Private key", re: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)/ },
  { id: "jwt", name: "JSON Web Token", re: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,})\b/ },
  { id: "db-url", name: "Database URL with password", re: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)s?:\/\/[^:\s/@]+:([^@\s]{6,})@[^\s'"]+)/, group: 1 },
  { id: "keysquid", name: "Keysquid credential", re: /\b((?:kw|r8)[aitg]_[A-Za-z0-9_.-]{30,})\b/ }, // kwa_/kwi_/kwt_ tokens; r8…_ from before the rename
  ...WALLET_RULES,
  {
    id: "generic",
    name: "Generic secret assignment",
    re: /\b(?:api[_-]?key|secret|token|passw(?:or)?d|client[_-]?secret|access[_-]?key)\b["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{20,})["']/i,
    group: 1,
    entropy: 4.2,
  },
];

export function entropy(s: string): number {
  const f = new Map<string, number>();
  for (const ch of s) f.set(ch, (f.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const PLACEHOLDER = /^(?:x+|\*+|0+|your[_-]|changeme|example|placeholder|dummy|test|<.*>|\$\{.*\}|xxx)/i;

export type Finding = { rule: string; name: string; line: number; column: number; redacted: string; hint?: string; fp?: string };

/**
 * For `keysquid scan --report` only: the last 4 characters as Keysquid stores them for every managed key
 * ("••••abcd"), so a leak can be matched to the key that needs rotating, and a one-way SHA-256 fingerprint
 * to count the same leak once. Never the value itself.
 */
function identify(value: string): { hint: string; fp: string } {
  return { hint: value.length <= 8 ? "••••" : `••••${value.slice(-4)}`, fp: createHash("sha256").update(value).digest("hex").slice(0, 32) };
}

/** Scan one text. `# keysquid:ignore` on a line suppresses it. */
export function scanText(text: string, opts: { identify?: boolean } = {}): Finding[] {
  const out: Finding[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.length > 4000 || /keysquid:ignore|gitleaks:allow/.test(line)) return;
    for (const r of RULES) {
      const m = r.re.exec(line);
      if (!m) continue;
      const value = m[r.group ?? 1] ?? m[0];
      if (!r.check && PLACEHOLDER.test(value)) continue;
      if (r.entropy && entropy(value) < r.entropy) continue;
      if (r.check && !r.check(value)) continue;
      out.push({ rule: r.id, name: r.name, line: i + 1, column: (m.index ?? 0) + 1, redacted: redactValue(value), ...(opts.identify ? identify(value) : {}) });
      if (r.id !== "generic") break;
    }
  });
  // A specific rule and the generic rule on the same line: keep the specific one.
  return out.filter((f, _, all) => f.rule !== "generic" || !all.some((g) => g.line === f.line && g.rule !== "generic"));
}

export function redactValue(v: string) {
  return v.length <= 8 ? "****" : `${v.slice(0, 4)}…${v.slice(-2)} (${v.length} chars)`;
}
