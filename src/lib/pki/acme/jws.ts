/**
 * JOSE primitives for ACME (RFC 7515 / 7517 / 7638), restricted to what RFC
 * 8555 servers need: flattened JWS, ES256 + RS256 account keys, HS256/384/512
 * for External Account Binding.
 */
import crypto from "node:crypto";

export const b64url = {
  encode: (b: Uint8Array | string) => Buffer.from(typeof b === "string" ? Buffer.from(b, "utf8") : b).toString("base64url"),
  decode(s: string): Buffer {
    if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new JwsError("malformed", "invalid base64url");
    return Buffer.from(s, "base64url");
  },
};

export class JwsError extends Error {
  constructor(
    public readonly acmeType: "malformed" | "badSignatureAlgorithm" | "badPublicKey" | "unauthorized",
    message: string,
  ) {
    super(message);
  }
}

export const ACCOUNT_ALGS = ["ES256", "RS256"] as const;
export type AccountAlg = (typeof ACCOUNT_ALGS)[number];

export interface FlattenedJws {
  protected: string;
  payload: string;
  signature: string;
}

export interface ProtectedHeader {
  alg: string;
  nonce?: string;
  url?: string;
  jwk?: JsonWebKey;
  kid?: string;
  [k: string]: unknown;
}

export function parseFlattenedJws(body: unknown): { jws: FlattenedJws; header: ProtectedHeader } {
  let obj: unknown = body;
  if (typeof body === "string" || body instanceof Uint8Array) {
    try {
      obj = JSON.parse(typeof body === "string" ? body : Buffer.from(body).toString("utf8"));
    } catch {
      throw new JwsError("malformed", "request body is not JSON");
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) throw new JwsError("malformed", "JWS must be a JSON object");
  const o = obj as Record<string, unknown>;
  if ("signatures" in o) throw new JwsError("malformed", "JWS must use flattened JSON serialization with a single signature");
  if ("header" in o) throw new JwsError("malformed", "unprotected JWS headers are not allowed");
  if (typeof o.protected !== "string" || typeof o.payload !== "string" || typeof o.signature !== "string")
    throw new JwsError("malformed", "JWS requires protected, payload and signature");
  let header: ProtectedHeader;
  try {
    header = JSON.parse(b64url.decode(o.protected).toString("utf8"));
  } catch (e) {
    if (e instanceof JwsError) throw e;
    throw new JwsError("malformed", "protected header is not valid JSON");
  }
  if (!header || typeof header !== "object" || typeof header.alg !== "string") throw new JwsError("malformed", "protected header missing alg");
  if (Array.isArray(header.crit) || "b64" in header) throw new JwsError("malformed", "unsupported JWS header parameters");
  return { jws: { protected: o.protected, payload: o.payload, signature: o.signature }, header };
}

/** Import and sanity-check a public JWK for the given alg. */
export function importAccountJwk(jwk: unknown, alg: string): crypto.KeyObject {
  if (!(ACCOUNT_ALGS as readonly string[]).includes(alg)) throw new JwsError("badSignatureAlgorithm", `unsupported alg ${alg}; use ES256 or RS256`);
  if (!jwk || typeof jwk !== "object") throw new JwsError("malformed", "jwk must be an object");
  const k = jwk as JsonWebKey;
  if ("d" in k || "p" in k || "k" in k) throw new JwsError("badPublicKey", "jwk must be a public key");
  let key: crypto.KeyObject;
  if (alg === "ES256") {
    if (k.kty !== "EC" || k.crv !== "P-256" || typeof k.x !== "string" || typeof k.y !== "string") throw new JwsError("badPublicKey", "ES256 requires an EC P-256 jwk");
    try {
      key = crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: k.x, y: k.y }, format: "jwk" });
    } catch {
      throw new JwsError("badPublicKey", "invalid EC key");
    }
  } else {
    if (k.kty !== "RSA" || typeof k.n !== "string" || typeof k.e !== "string") throw new JwsError("badPublicKey", "RS256 requires an RSA jwk");
    try {
      key = crypto.createPublicKey({ key: { kty: "RSA", n: k.n, e: k.e }, format: "jwk" });
    } catch {
      throw new JwsError("badPublicKey", "invalid RSA key");
    }
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < 2048 || bits > 8192) throw new JwsError("badPublicKey", "RSA key must be 2048..8192 bits");
  }
  return key;
}

/** RFC 7638 JWK thumbprint (SHA-256, base64url). */
export function jwkThumbprint(jwk: JsonWebKey): string {
  let canonical: string;
  if (jwk.kty === "EC") canonical = JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  else if (jwk.kty === "RSA") canonical = JSON.stringify({ e: jwk.e, kty: "RSA", n: jwk.n });
  else if (jwk.kty === "OKP") canonical = JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  else throw new JwsError("badPublicKey", `unsupported kty ${jwk.kty}`);
  return b64url.encode(crypto.createHash("sha256").update(canonical).digest());
}

/** Public members only, normalised (what we persist for an account). */
export function publicJwk(jwk: JsonWebKey): JsonWebKey {
  if (jwk.kty === "EC") return { kty: "EC", crv: jwk.crv, x: jwk.x, y: jwk.y };
  if (jwk.kty === "RSA") return { kty: "RSA", n: jwk.n, e: jwk.e };
  throw new JwsError("badPublicKey", "unsupported kty");
}

export function verifyJwsSignature(jws: FlattenedJws, alg: string, key: crypto.KeyObject): boolean {
  const data = Buffer.from(`${jws.protected}.${jws.payload}`, "ascii");
  const sig = b64url.decode(jws.signature);
  if (alg === "ES256") {
    if (sig.length !== 64) return false;
    return crypto.verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
  }
  if (alg === "RS256") return crypto.verify("sha256", data, key, sig);
  throw new JwsError("badSignatureAlgorithm", `unsupported alg ${alg}`);
}

const HMAC_ALGS: Record<string, string> = { HS256: "sha256", HS384: "sha384", HS512: "sha512" };

/** Verify an HMAC JWS (External Account Binding). */
export function verifyHmacJws(jws: FlattenedJws, alg: string, key: Uint8Array): boolean {
  const h = HMAC_ALGS[alg];
  if (!h) throw new JwsError("badSignatureAlgorithm", "EAB must use HS256, HS384 or HS512");
  const mac = crypto.createHmac(h, key).update(`${jws.protected}.${jws.payload}`).digest();
  const sig = b64url.decode(jws.signature);
  return sig.length === mac.length && crypto.timingSafeEqual(sig, mac);
}

// --------------------------------------------------------------- client helpers (tests, agent self-checks)

export function signJws(params: { header: Record<string, unknown>; payload: unknown | ""; privateKey: crypto.KeyObject; alg: AccountAlg }): FlattenedJws {
  const protectedB64 = b64url.encode(JSON.stringify({ alg: params.alg, ...params.header }));
  const payloadB64 = params.payload === "" ? "" : b64url.encode(JSON.stringify(params.payload));
  const data = Buffer.from(`${protectedB64}.${payloadB64}`);
  const sig =
    params.alg === "ES256"
      ? crypto.sign("sha256", data, { key: params.privateKey, dsaEncoding: "ieee-p1363" })
      : crypto.sign("sha256", data, params.privateKey);
  return { protected: protectedB64, payload: payloadB64, signature: b64url.encode(sig) };
}

export function signHmacJws(params: { header: Record<string, unknown>; payload: unknown; key: Uint8Array; alg?: "HS256" | "HS384" | "HS512" }): FlattenedJws {
  const alg = params.alg ?? "HS256";
  const protectedB64 = b64url.encode(JSON.stringify({ alg, ...params.header }));
  const payloadB64 = b64url.encode(JSON.stringify(params.payload));
  const sig = crypto.createHmac(HMAC_ALGS[alg]!, params.key).update(`${protectedB64}.${payloadB64}`).digest();
  return { protected: protectedB64, payload: payloadB64, signature: b64url.encode(sig) };
}
