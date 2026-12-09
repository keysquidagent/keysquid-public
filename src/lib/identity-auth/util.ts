import { createHash, timingSafeEqual } from "node:crypto";
import type { ListInput, StoredSecretHash } from "./types";

/** Thrown on any verification failure. Messages never contain tokens or secrets. */
export class IdentityAuthError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "IdentityAuthError";
    this.code = code;
  }
}

export const fail = (code: string, message: string): never => {
  throw new IdentityAuthError(code, message);
};

export function toList(input: ListInput): string[] {
  if (input == null) return [];
  const arr = Array.isArray(input) ? input : input.split(",");
  return arr.map((s) => (typeof s === "string" ? s.trim() : "")).filter(Boolean);
}

/**
 * Glob match with `*` (any run, including empty) and `?` (one char). Linear-backtracking two-pointer algorithm:
 * O(n*m) worst case, never exponential (no regex => no ReDoS).
 */
export function globMatch(pattern: string, value: string): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let mark = 0;
  while (v < value.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === value[v])) {
      p++;
      v++;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p++;
      mark = v;
    } else if (star !== -1) {
      p = star + 1;
      v = ++mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
}

export const matchesAny = (patterns: string[], value: string) => patterns.some((pat) => globMatch(pat, value));

export const sha256Hex = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** Constant-time comparison of two equal-length digests (lengths of hex digests are public). */
export function digestEqual(aHex: string, bHex: string): boolean {
  const a = Buffer.from(aHex.toLowerCase(), "utf8");
  const b = Buffer.from(bHex.toLowerCase(), "utf8");
  if (a.length !== b.length) {
    // Still burn a comparison so the timing does not depend on where lengths differ.
    timingSafeEqual(a, a);
    return false;
  }
  return timingSafeEqual(a, b);
}

/**
 * Compare a presented secret against every stored hash without early exit. Returns the matching entry (if active).
 */
export function findSecretMatch(
  presented: string,
  stored: StoredSecretHash[],
  nowMs: number
): StoredSecretHash | undefined {
  const digest = sha256Hex(presented);
  let match: StoredSecretHash | undefined;
  for (const entry of stored) {
    if (typeof entry.sha256 !== "string" || !/^[0-9a-fA-F]{64}$/.test(entry.sha256)) continue;
    const eq = digestEqual(digest, entry.sha256);
    if (eq && !match) match = entry;
  }
  if (!match) return undefined;
  if (match.revoked) return undefined;
  if (match.expiresAt != null) {
    const exp = typeof match.expiresAt === "number" ? match.expiresAt : Date.parse(match.expiresAt);
    if (!Number.isFinite(exp) || exp <= nowMs) return undefined;
  }
  return match;
}

export function requireString(v: unknown, field: string, max = 16384): string {
  if (typeof v !== "string" || v.length === 0) fail("bad_request", `${field} is required`);
  if ((v as string).length > max) fail("bad_request", `${field} is too long`);
  return v as string;
}

/** Read a value by dot path from a claims object. */
export function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (cur == null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

export const scalarToString = (v: unknown): string | undefined =>
  typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : undefined;
