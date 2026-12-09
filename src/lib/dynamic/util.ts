import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { IntegrationError } from "@/integrations/types";
import type { DynamicField, LeaseCtx } from "./types";

/** Errors surfaced to the UI. `code` is the provider's error code when there is one. */
export class DynamicError extends IntegrationError {
  constructor(
    message: string,
    status?: number,
    public code?: string,
    retryable = false,
  ) {
    super(message, status, retryable);
    this.name = "DynamicError";
  }
}

export function req(obj: Record<string, string>, key: string, label = key): string {
  const v = obj[key]?.trim();
  if (!v) throw new DynamicError(`Missing required field: ${label}`);
  return v;
}

export function opt(obj: Record<string, string>, key: string, fallback = ""): string {
  const v = obj[key]?.trim();
  return v ? v : fallback;
}

/** Field value with its declared default applied. */
export function field(fields: DynamicField[], obj: Record<string, string>, key: string): string {
  const v = obj[key];
  if (v !== undefined && v.trim() !== "") return v;
  return fields.find((f) => f.key === key)?.default ?? "";
}

export function bool(v: string | undefined, fallback = false): boolean {
  if (v === undefined || v.trim() === "") return fallback;
  return /^(1|true|yes|on)$/i.test(v.trim());
}

export function intIn(v: string | undefined, fallback: number, min: number, max: number, label: string): number {
  if (v === undefined || v.trim() === "") return fallback;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new DynamicError(`${label} must be a whole number between ${min} and ${max}.`);
  return n;
}

export function parseJson<T>(raw: string, label: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw new DynamicError(`${label} isn't valid JSON.`);
  }
}

export function list(v: string | undefined): string[] {
  return (v ?? "")
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// ── Generated identities ─────────────────────────────────────────────────────

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const LOWER_ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789";

/** Uniform random string over `charset` (rejection sampling, no modulo bias). */
export function randomString(length: number, charset = ALNUM): string {
  const limit = 256 - (256 % charset.length);
  let out = "";
  while (out.length < length) {
    for (const b of randomBytes(length * 2)) {
      if (b < limit) out += charset[b % charset.length];
      if (out.length === length) break;
    }
  }
  return out;
}

/**
 * Random password from [A-Za-z0-9] only, so it can never break out of a
 * quoted SQL/LDIF/JSON template. Always starts with a letter and contains
 * upper, lower and digit (satisfies SQL Server/Snowflake/Oracle complexity).
 */
export function generatePassword(length = 40): string {
  if (length < 16) throw new DynamicError("Generated passwords must be at least 16 characters.");
  for (;;) {
    const p = randomString(length);
    if (/^[A-Za-z]/.test(p) && /[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p)) return p;
  }
}

/** First 8 [a-z0-9] chars of the lease id, so usernames can be traced back to the lease. */
export function shortLeaseId(leaseId: string): string {
  const s = leaseId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 8);
  return s || randomString(8, LOWER_ALNUM);
}

/**
 * `kw_<shortLeaseId>_<rand>` — at most 20 chars, [a-z0-9_] only (fits MySQL's
 * 32-char and Oracle's 30-char limits). `sep` lets engines that forbid
 * underscores (AWS ElastiCache/MemoryDB, Kubernetes) use hyphens.
 */
export function generateUsername(leaseId: string, opts: { sep?: "_" | "-"; upper?: boolean } = {}): string {
  const sep = opts.sep ?? "_";
  const u = `kw${sep}${shortLeaseId(leaseId)}${sep}${randomString(8, LOWER_ALNUM)}`;
  return opts.upper ? u.toUpperCase() : u;
}

/**
 * Usernames Keysquid generated. Revoke refuses to touch anything else.
 * New users are `kw…`; leases created before the prefix rename are `r8…`,
 * and they must stay revocable.
 */
export const GENERATED_USER = /^(?:kw|r8)[_-][a-z0-9]{1,8}[_-][a-z0-9]{8}$/i;

export function assertGenerated(name: string): string {
  if (!GENERATED_USER.test(name)) throw new DynamicError(`Refusing to revoke "${name.slice(0, 64)}": it isn't a user Keysquid generated.`);
  return name;
}

// ── Templates ───────────────────────────────────────────────────────────────

/** Allowed values per template variable. Anything not listed can't be used. */
export type VarRules = Record<string, RegExp>;

export const VAR_RULES = {
  username: /^[A-Za-z0-9_-]{1,64}$/,
  password: /^[A-Za-z0-9]{16,128}$/,
  expiration: /^[0-9TZ:.+\- ]{8,40}$/,
  /** Values copied from admin config (database, schema, role names…). No quotes, spaces or semicolons. */
  ident: /^[A-Za-z0-9_.$-]{1,128}$/,
  number: /^[0-9]{1,12}$/,
  base64: /^[A-Za-z0-9+/=]{1,8192}$/,
  /** Single LDAP DN line: no newlines, quotes, or LDIF syntax at the start. */
  dn: /^[A-Za-z0-9=,._ \-]{1,512}$/,
} as const;

const PLACEHOLDER = /\{\{\s*\.?([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g;
const ALIASES: Record<string, string> = { name: "username", Username: "username", Password: "password", Expiration: "expiration" };

/**
 * Substitute `{{var}}` placeholders. Every value is checked against its rule
 * before substitution, and unknown placeholders are an error, so neither a
 * generated value nor a typo can change the shape of the statement.
 */
export function renderTemplate(tpl: string, vars: Record<string, string>, rules: VarRules): string {
  return tpl.replace(PLACEHOLDER, (_m, raw: string) => {
    const key = ALIASES[raw] ?? raw;
    const value = vars[key];
    const rule = rules[key];
    if (value === undefined || !rule) throw new DynamicError(`Unknown placeholder {{${raw}}} in statement template. Allowed: ${Object.keys(rules).map((k) => `{{${k}}}`).join(", ")}`);
    if (!rule.test(value)) throw new DynamicError(`Value for {{${key}}} contains characters that aren't allowed in a template.`);
    return value;
  });
}

/**
 * Split SQL on top-level semicolons, ignoring those inside '…', "…", `…`,
 * [ … ], $tag$…$tag$, -- and /* comments. Empty statements are dropped.
 */
export function splitSql(sql: string, opts: { brackets?: boolean } = {}): string[] {
  const out: string[] = [];
  let cur = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    const c = sql[i]!;
    const next = sql[i + 1];
    if (c === "-" && next === "-") {
      const end = sql.indexOf("\n", i);
      const stop = end === -1 ? n : end;
      cur += sql.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      const stop = end === -1 ? n : end + 2;
      cur += sql.slice(i, stop);
      i = stop;
      continue;
    }
    if (c === "'" || c === '"' || c === "`" || (opts.brackets && c === "[")) {
      const close = c === "[" ? "]" : c;
      let j = i + 1;
      while (j < n) {
        if (sql[j] === close) {
          if (sql[j + 1] === close) {
            j += 2; // doubled quote = escaped
            continue;
          }
          break;
        }
        if (c === "'" && sql[j] === "\\" && j + 1 < n) j++; // MySQL backslash escapes
        j++;
      }
      cur += sql.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (c === "$") {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) {
        const tag = m[0];
        const end = sql.indexOf(tag, i + tag.length);
        const stop = end === -1 ? n : end + tag.length;
        cur += sql.slice(i, stop);
        i = stop;
        continue;
      }
    }
    if (c === ";") {
      if (cur.trim()) out.push(cur.trim());
      cur = "";
      i++;
      continue;
    }
    cur += c;
    i++;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// ── Time ────────────────────────────────────────────────────────────────────

export function assertTtl(ttlSeconds: number): number {
  if (!Number.isFinite(ttlSeconds) || ttlSeconds < 1 || Math.floor(ttlSeconds) !== ttlSeconds) throw new DynamicError("Lease TTL must be a positive whole number of seconds.");
  return ttlSeconds;
}

export function addSeconds(d: Date, s: number): Date {
  return new Date(d.getTime() + s * 1000);
}

/** 2026-10-30T12:00:00Z */
export function isoUtc(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** 2026-10-30 12:00:00 (UTC) */
export function sqlUtc(d: Date): string {
  return d.toISOString().slice(0, 19).replace("T", " ");
}

export const log = (ctx: Pick<LeaseCtx, "log">, msg: string) => ctx.log?.(msg);

// ── Values revoke needs that are themselves secret (e.g. a token) ───────────

/**
 * Some providers revoke by presenting the credential itself (GitHub
 * installation tokens, RFC 7009). Lease meta must never hold plaintext
 * secrets, so the token is sealed with a key derived from the admin
 * credential (which is itself sealed) and the lease id.
 */
function revokeKey(secret: string, leaseId: string): Buffer {
  return Buffer.from(hkdfSync("sha256", Buffer.from(secret), Buffer.from(leaseId), Buffer.from("keywheel-dynamic-revoke-v1"), 32));
}

export function sealForRevoke(secret: string, leaseId: string, value: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", revokeKey(secret, leaseId), iv);
  const ct = Buffer.concat([c.update(value, "utf8"), c.final()]);
  return `v1.${iv.toString("base64url")}.${ct.toString("base64url")}.${c.getAuthTag().toString("base64url")}`;
}

/** Returns null when the admin credential changed since the lease was created. */
export function openForRevoke(secret: string, leaseId: string, sealed: string): string | null {
  const [v, iv, ct, tag] = sealed.split(".");
  if (v !== "v1" || !iv || !ct || !tag) return null;
  try {
    const d = createDecipheriv("aes-256-gcm", revokeKey(secret, leaseId), Buffer.from(iv, "base64url"), { authTagLength: 16 });
    d.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([d.update(Buffer.from(ct, "base64url")), d.final()]).toString("utf8");
  } catch {
    return null;
  }
}

/** Wrap a promise in a hard timeout (for drivers without one of their own). */
export async function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  let t: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<never>((_, rej) => {
        t = setTimeout(() => rej(new DynamicError(`${what} timed out after ${Math.round(ms / 1000)}s`, undefined, "TIMEOUT", true)), ms);
      }),
    ]);
  } finally {
    if (t) clearTimeout(t);
  }
}
