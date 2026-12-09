// JWT verification on node:crypto. Asymmetric algorithms only (RS256, ES256, EdDSA): `none` and HS* are rejected
// before any key is touched, and each key's type must match the header alg, which prevents alg-confusion attacks.

import { createPublicKey, verify as cryptoVerify, type JsonWebKeyInput, type KeyObject } from "node:crypto";
import { httpJson } from "./http";
import type { BoundClaims, VerifyDeps } from "./types";
import { fail, getPath, globMatch, scalarToString, toList } from "./util";

export const ALLOWED_ALGS = ["RS256", "ES256", "EdDSA"] as const;
export type AllowedAlg = (typeof ALLOWED_ALGS)[number];

export const MAX_JWT_LENGTH = 16 * 1024;
const DEFAULT_LEEWAY_S = 30;
const MAX_LEEWAY_S = 300;

export type JwtHeader = { alg: string; kid?: string; typ?: string; crit?: unknown; [k: string]: unknown };
export type JwtPayload = Record<string, unknown>;
export type DecodedJwt = { header: JwtHeader; payload: JwtPayload; signingInput: Buffer; signature: Buffer };

const B64URL = /^[A-Za-z0-9_-]*$/;

function b64urlDecode(part: string, what: string): Buffer {
  if (!B64URL.test(part)) fail("invalid_token", `malformed JWT ${what}`);
  return Buffer.from(part, "base64url");
}

function parseJsonObject(buf: Buffer, what: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(buf.toString("utf8"));
  } catch {
    return fail("invalid_token", `malformed JWT ${what}`);
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) fail("invalid_token", `malformed JWT ${what}`);
  return v as Record<string, unknown>;
}

export function decodeJwt(token: unknown): DecodedJwt {
  if (typeof token !== "string" || token.length === 0) return fail("invalid_token", "JWT is required");
  if (token.length > MAX_JWT_LENGTH) fail("invalid_token", "JWT too large");
  const parts = token.trim().split(".");
  if (parts.length !== 3) fail("invalid_token", "JWT must have three parts (JWE not supported)");
  const [h, p, s] = parts as [string, string, string];
  const header = parseJsonObject(b64urlDecode(h, "header"), "header") as JwtHeader;
  const payload = parseJsonObject(b64urlDecode(p, "payload"), "payload");
  const signature = b64urlDecode(s, "signature");
  if (typeof header.alg !== "string") fail("invalid_token", "JWT header missing alg");
  if (!(ALLOWED_ALGS as readonly string[]).includes(header.alg)) {
    fail("unsupported_alg", `JWT alg ${JSON.stringify(header.alg).slice(0, 20)} not allowed`);
  }
  if (header.crit !== undefined) fail("invalid_token", "JWT crit header not supported");
  if (header.kid !== undefined && typeof header.kid !== "string") fail("invalid_token", "JWT kid must be a string");
  if (signature.length === 0) fail("invalid_token", "JWT signature missing");
  return { header, payload, signingInput: Buffer.from(`${h}.${p}`, "ascii"), signature };
}

// ---------------------------------------------------------------------------------------------------------------
// Keys

export type CandidateKey = { kid?: string; alg?: string; use?: string; key: KeyObject };

export function jwkToCandidate(jwk: Record<string, unknown>): CandidateKey | null {
  if (!jwk || typeof jwk !== "object") return null;
  if (jwk.kty !== "RSA" && jwk.kty !== "EC" && jwk.kty !== "OKP") return null;
  try {
    // Strip any private part so a misconfigured JWKS can never be used as a private key.
    const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, ...pub } = jwk;
    const key = createPublicKey({ key: pub as unknown as JsonWebKeyInput["key"], format: "jwk" });
    return {
      kid: typeof jwk.kid === "string" ? jwk.kid : undefined,
      alg: typeof jwk.alg === "string" ? jwk.alg : undefined,
      use: typeof jwk.use === "string" ? jwk.use : undefined,
      key,
    };
  } catch {
    return null;
  }
}

export function pemToCandidate(pem: string): CandidateKey | null {
  try {
    const key = createPublicKey(pem);
    return { key };
  } catch {
    return null;
  }
}

export function parseJwksDocument(doc: unknown): CandidateKey[] {
  const keysRaw = (doc && typeof doc === "object" ? (doc as { keys?: unknown }).keys : undefined) as unknown;
  if (!Array.isArray(keysRaw)) fail("bad_jwks", "JWKS document has no keys array");
  return (keysRaw as unknown[])
    .slice(0, 100)
    .map((k) => jwkToCandidate(k as Record<string, unknown>))
    .filter((k): k is CandidateKey => k !== null);
}

/** True if the key's type is the one the alg requires (the core alg-confusion defence). */
export function keyMatchesAlg(k: CandidateKey, alg: AllowedAlg): boolean {
  if (k.alg && k.alg !== alg) return false;
  const t = k.key.asymmetricKeyType;
  const d = k.key.asymmetricKeyDetails;
  switch (alg) {
    case "RS256":
      return t === "rsa" && (d?.modulusLength ?? 0) >= 2048;
    case "ES256":
      return t === "ec" && d?.namedCurve === "prime256v1";
    case "EdDSA":
      return t === "ed25519";
  }
}

export function verifySignature(decoded: DecodedJwt, k: CandidateKey): boolean {
  const alg = decoded.header.alg as AllowedAlg;
  if (!keyMatchesAlg(k, alg)) return false;
  try {
    switch (alg) {
      case "RS256":
        return cryptoVerify("sha256", decoded.signingInput, k.key, decoded.signature);
      case "ES256":
        if (decoded.signature.length !== 64) return false;
        return cryptoVerify("sha256", decoded.signingInput, { key: k.key, dsaEncoding: "ieee-p1363" }, decoded.signature);
      case "EdDSA":
        return cryptoVerify(null, decoded.signingInput, k.key, decoded.signature);
    }
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// JWKS cache

type CacheEntry = { keys: CandidateKey[]; fetchedAt: number };

export class JwksCache {
  private entries = new Map<string, CacheEntry>();
  private inflight = new Map<string, Promise<CandidateKey[]>>();
  constructor(
    readonly ttlMs = 10 * 60_000,
    /** Minimum interval between forced refetches (unknown kid). */
    readonly refetchCooldownMs = 30_000,
    readonly maxEntries = 256
  ) {}

  private async load(url: string, ca: string | null | undefined, deps: VerifyDeps): Promise<CandidateKey[]> {
    const key = `${url}\n${ca ?? ""}`;
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const p = (async () => {
      const { status, json } = await httpJson(url, { ca, maxBytes: 512 * 1024 }, deps);
      if (status !== 200) fail("bad_jwks", `JWKS fetch failed (status ${status})`);
      const keys = parseJwksDocument(json);
      if (this.entries.size >= this.maxEntries) this.entries.delete(this.entries.keys().next().value as string);
      this.entries.set(key, { keys, fetchedAt: (deps.now ?? Date.now)() });
      return keys;
    })().finally(() => this.inflight.delete(key));
    this.inflight.set(key, p);
    return p;
  }

  /** Keys for `kid` (or all keys when kid is undefined). Refetches once on unknown kid, rate-limited. */
  async getKeys(url: string, ca: string | null | undefined, kid: string | undefined, deps: VerifyDeps): Promise<CandidateKey[]> {
    const now = (deps.now ?? Date.now)();
    const key = `${url}\n${ca ?? ""}`;
    let entry = this.entries.get(key);
    if (!entry || now - entry.fetchedAt > this.ttlMs) {
      await this.load(url, ca, deps);
      entry = this.entries.get(key);
    }
    const select = (e: CacheEntry | undefined) => (e ? (kid === undefined ? e.keys : e.keys.filter((k) => k.kid === kid)) : []);
    let found = select(entry);
    if (found.length === 0 && entry && now - entry.fetchedAt >= this.refetchCooldownMs) {
      await this.load(url, ca, deps);
      found = select(this.entries.get(key));
    }
    return found;
  }

  private docs = new Map<string, { doc: unknown; fetchedAt: number }>();

  /** Cached JSON document (e.g. OIDC discovery), same TTL as keys. */
  async getDocument(url: string, ca: string | null | undefined, deps: VerifyDeps): Promise<unknown> {
    const now = (deps.now ?? Date.now)();
    const key = `${url}\n${ca ?? ""}`;
    const hit = this.docs.get(key);
    if (hit && now - hit.fetchedAt <= this.ttlMs) return hit.doc;
    const { status, json } = await httpJson(url, { ca, maxBytes: 256 * 1024 }, deps);
    if (status !== 200) fail("bad_discovery", `discovery fetch failed (status ${status})`);
    if (this.docs.size >= this.maxEntries) this.docs.delete(this.docs.keys().next().value as string);
    this.docs.set(key, { doc: json, fetchedAt: now });
    return json;
  }

  clear() {
    this.entries.clear();
    this.docs.clear();
  }
}

export const defaultJwksCache = new JwksCache();

export type KeySource =
  | { kind: "jwks-url"; url: string; ca?: string | null }
  | { kind: "static"; keys: CandidateKey[] };

export type VerifyKeyOptions = { allowedUses?: (string | undefined)[] };

/** Verify the signature against the key source. Throws on failure. */
export async function verifyWithKeySource(
  decoded: DecodedJwt,
  source: KeySource,
  deps: VerifyDeps,
  opts: VerifyKeyOptions = {}
): Promise<void> {
  const allowedUses = opts.allowedUses ?? [undefined, "sig"];
  const kid = decoded.header.kid;
  let keys: CandidateKey[];
  if (source.kind === "jwks-url") {
    keys = await (deps.jwksCache ?? defaultJwksCache).getKeys(source.url, source.ca, kid, deps);
  } else {
    keys = kid === undefined ? source.keys : source.keys.filter((k) => k.kid === kid || k.kid === undefined);
  }
  if (keys.length === 0) fail("unknown_kid", "no signing key matches the token kid");
  const usable = keys.filter((k) => allowedUses.includes(k.use)).slice(0, 20);
  for (const k of usable) {
    if (verifySignature(decoded, k)) return;
  }
  fail("bad_signature", "JWT signature verification failed");
}

// ---------------------------------------------------------------------------------------------------------------
// Claims

export type ClaimChecks = {
  /** Accepted issuers (exact). Omit to skip the iss check (only for sources where the key pins the issuer). */
  issuers?: string[];
  /** Accepted audiences; token aud must intersect. Empty/omitted = skip. */
  audiences?: string[];
  leewaySeconds?: number;
  /** Require exp (default true). */
  requireExp?: boolean;
};

export function leewayOf(v: number | undefined): number {
  if (v === undefined || !Number.isFinite(v) || v < 0) return DEFAULT_LEEWAY_S;
  return Math.min(v, MAX_LEEWAY_S);
}

export function audList(payload: JwtPayload): string[] {
  const aud = payload.aud;
  if (typeof aud === "string") return [aud];
  if (Array.isArray(aud)) return aud.filter((a): a is string => typeof a === "string");
  return [];
}

export function checkStandardClaims(payload: JwtPayload, checks: ClaimChecks, deps: VerifyDeps): void {
  const nowS = Math.floor((deps.now ?? Date.now)() / 1000);
  const leeway = leewayOf(checks.leewaySeconds);
  const num = (name: string) => {
    const v = payload[name];
    if (v === undefined) return undefined;
    if (typeof v !== "number" || !Number.isFinite(v)) return fail("invalid_token", `JWT ${name} must be a number`);
    return v;
  };
  const exp = num("exp");
  const nbf = num("nbf");
  const iat = num("iat");
  if (exp === undefined && checks.requireExp !== false) fail("invalid_token", "JWT has no exp");
  if (exp !== undefined && nowS > exp + leeway) fail("token_expired", "JWT expired");
  if (nbf !== undefined && nowS + leeway < nbf) fail("token_not_yet_valid", "JWT not yet valid");
  if (iat !== undefined && nowS + leeway < iat) fail("token_not_yet_valid", "JWT issued in the future");
  if (checks.issuers && checks.issuers.length) {
    if (typeof payload.iss !== "string" || !checks.issuers.includes(payload.iss)) fail("bad_issuer", "JWT issuer not allowed");
  }
  if (checks.audiences && checks.audiences.length) {
    const aud = audList(payload);
    if (!aud.some((a) => checks.audiences!.includes(a))) fail("bad_audience", "JWT audience not allowed");
  }
}

/** Each bound claim must be present and (any element of) its value must match one of the allowed globs. */
export function checkBoundClaims(payload: JwtPayload, bound: BoundClaims | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, allowedRaw] of Object.entries(bound ?? {})) {
    const allowed = toList(allowedRaw);
    if (allowed.length === 0) fail("bad_config", `bound claim ${name} has no allowed values`);
    const v = getPath(payload, name);
    const values = (Array.isArray(v) ? v : [v]).map(scalarToString).filter((x): x is string => x !== undefined);
    const hit = values.find((val) => allowed.some((pat) => globMatch(pat, val)));
    if (hit === undefined) fail("claim_mismatch", `JWT claim ${name} not allowed`);
    out[name] = hit as string;
  }
  return out;
}

export function scalarClaims(payload: JwtPayload, names?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  if (names) {
    for (const [outName, path] of Object.entries(names)) {
      const v = scalarToString(getPath(payload, path));
      if (v !== undefined) out[outName] = v;
    }
    return out;
  }
  for (const [k, v] of Object.entries(payload)) {
    const s = scalarToString(v);
    if (s !== undefined && s.length <= 1024) out[k] = s;
  }
  return out;
}
