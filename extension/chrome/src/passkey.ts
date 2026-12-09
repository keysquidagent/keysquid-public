/**
 * Website passkeys (WebAuthn) made and used by Keysquid. Pure functions over WebCrypto, unit tested in
 * tests/extension-passkey.test.ts, including verifying what they produce the way a website's server would.
 *
 * - Only ES256 (ECDSA P-256 with SHA-256, COSE alg -7): every passkey website accepts it.
 * - The relying party id must be the page's host or a registrable parent of it (never a public suffix), and the
 *   page must be https (or localhost). The origin in clientDataJSON always comes from the browser's own record of
 *   the frame, never from the page.
 * - Attestation "none", AAGUID all zeros, sign count 0 (as synced passkeys do), flags UP+UV+BE+BS.
 */
import { siteOf, type Page } from "./match";

export type B64u = string;
export const b64u = (b: ArrayBuffer | Uint8Array): B64u => {
  const u = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
export const unb64u = (s: string): Uint8Array => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const bs = (u: Uint8Array) => u as unknown as BufferSource;
const enc = new TextEncoder();
const cat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", bs(b)));

// ── A small CBOR encoder (just what attestation objects and COSE keys need) ──────────────────────────────────────
type Cbor = number | string | Uint8Array | Map<Cbor, Cbor> | { [k: string]: Cbor };
function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  return Uint8Array.of((major << 5) | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
}
export function cbor(v: Cbor): Uint8Array {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") {
    const b = enc.encode(v);
    return cat(head(3, b.length), b);
  }
  if (v instanceof Uint8Array) return cat(head(2, v.length), v);
  const entries = v instanceof Map ? [...v.entries()] : Object.entries(v);
  return cat(head(5, entries.length), ...entries.flatMap(([k, x]) => [cbor(k), cbor(x)]));
}

// ── Relying party rules ──────────────────────────────────────────────────────────────────────────────────────────

/** Why this page may not use this relying party id, or null when it may. */
export function rpIdProblem(page: Page | null, rpId: string): string | null {
  if (!page) return "Not a web page.";
  const secure = page.scheme === "https:" || page.host === "localhost";
  if (!secure) return "Passkeys only work on secure (https) pages.";
  const id = rpId.toLowerCase();
  if (!/^[a-z0-9.-]+$/.test(id) || id.startsWith(".") || id.endsWith(".")) return "That website asked for an invalid passkey domain.";
  if (id !== page.host && !page.host.endsWith(`.${id}`)) return "That website asked for a passkey of another domain.";
  // A registrable domain at least: "co.uk" or "com" can't own passkeys for every site under it.
  if (id !== "localhost" && (siteOf(id) !== siteOf(page.host) || !id.includes(".") || id.length < siteOf(page.host).length)) return "That website asked for a passkey of a public domain.";
  return null;
}

// ── Making and using a passkey ───────────────────────────────────────────────────────────────────────────────────

export type CreateRequest = {
  rpId: string;
  rpName?: string;
  user: { id: B64u; name: string; displayName?: string };
  challenge: B64u;
};
export type GetRequest = { rpId: string; challenge: B64u };
export type StoredPasskey = { credentialId: B64u; rpId: string; userHandle: B64u; privateKey: B64u; signCount: number };

/** clientDataJSON as the browser would write it. `origin` must be the frame's real origin. */
export function clientData(type: "webauthn.create" | "webauthn.get", challenge: B64u, origin: string, topOrigin?: string): Uint8Array {
  const cross = !!topOrigin && topOrigin !== origin;
  return enc.encode(JSON.stringify({ type, challenge, origin, crossOrigin: cross, ...(cross ? { topOrigin } : {}) }));
}

const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40 };

/** Raw P-256 signature (r||s, 64 bytes, what WebCrypto returns) → ASN.1 DER (what WebAuthn uses). */
export function derSignature(raw: Uint8Array): Uint8Array {
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.slice(i);
    if (v[0]! & 0x80) v = cat(Uint8Array.of(0), v);
    return cat(Uint8Array.of(0x02, v.length), v);
  };
  const body = cat(int(raw.slice(0, 32)), int(raw.slice(32, 64)));
  return cat(Uint8Array.of(0x30, body.length), body);
}

export type Registration = {
  passkey: StoredPasskey;
  response: {
    id: B64u;
    rawId: B64u;
    type: "public-key";
    authenticatorAttachment: "platform";
    clientExtensionResults: { credProps: { rk: true } };
    response: { clientDataJSON: B64u; attestationObject: B64u; authenticatorData: B64u; publicKey: B64u; publicKeyAlgorithm: -7; transports: string[] };
  };
};

export async function createPasskey(req: CreateRequest, origin: string, topOrigin?: string): Promise<Registration> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)); // 0x04 || x || y
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const credId = crypto.getRandomValues(new Uint8Array(32));
  const cose = cbor(new Map<Cbor, Cbor>([[1, 2], [3, -7], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33, 65)]]));
  const authData = cat(
    await sha256(enc.encode(req.rpId)),
    Uint8Array.of(FLAGS.UP | FLAGS.UV | FLAGS.BE | FLAGS.BS | FLAGS.AT),
    new Uint8Array(4), // sign count 0
    new Uint8Array(16), // AAGUID
    Uint8Array.of(credId.length >> 8, credId.length & 0xff),
    credId,
    cose,
  );
  const cdj = clientData("webauthn.create", req.challenge, origin, topOrigin);
  const attestationObject = cbor(new Map<Cbor, Cbor>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
  const id = b64u(credId);
  return {
    passkey: { credentialId: id, rpId: req.rpId, userHandle: req.user.id, privateKey: b64u(pkcs8), signCount: 0 },
    response: {
      id,
      rawId: id,
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: { credProps: { rk: true } },
      response: { clientDataJSON: b64u(cdj), attestationObject: b64u(attestationObject), authenticatorData: b64u(authData), publicKey: b64u(spki), publicKeyAlgorithm: -7, transports: ["hybrid", "internal"] },
    },
  };
}

export type Assertion = {
  id: B64u;
  rawId: B64u;
  type: "public-key";
  authenticatorAttachment: "platform";
  clientExtensionResults: Record<string, never>;
  response: { clientDataJSON: B64u; authenticatorData: B64u; signature: B64u; userHandle: B64u };
};

export async function usePasskey(pk: StoredPasskey, req: GetRequest, origin: string, topOrigin?: string): Promise<Assertion> {
  if (pk.rpId !== req.rpId) throw new Error("That passkey belongs to another website.");
  const key = await crypto.subtle.importKey("pkcs8", bs(unb64u(pk.privateKey)), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const authData = cat(await sha256(enc.encode(req.rpId)), Uint8Array.of(FLAGS.UP | FLAGS.UV | FLAGS.BE | FLAGS.BS), new Uint8Array(4));
  const cdj = clientData("webauthn.get", req.challenge, origin, topOrigin);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, bs(cat(authData, await sha256(cdj)))));
  return {
    id: pk.credentialId,
    rawId: pk.credentialId,
    type: "public-key",
    authenticatorAttachment: "platform",
    clientExtensionResults: {},
    response: { clientDataJSON: b64u(cdj), authenticatorData: b64u(authData), signature: b64u(derSignature(sig)), userHandle: pk.userHandle },
  };
}
