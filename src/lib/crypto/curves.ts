import { b64uDecode, bs, concat, ctEqual, randomBytes, utf8 } from "./bytes";

/**
 * Isomorphic X25519 / Ed25519 / SHA-256 / HKDF / HMAC on WebCrypto
 * (Node >= 20 and current browsers). Browsers without WebCrypto curve support
 * fall back to @noble/curves, which is already a dependency of the web app.
 * Raw 32-byte keys go in and out; nothing here keeps state besides the
 * capability probe.
 */

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto is not available (needs a secure context)");
  return s;
};

const X25519_PKCS8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const ED25519_PKCS8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

type Noble = {
  x25519: { getPublicKey(p: Uint8Array): Uint8Array; getSharedSecret(p: Uint8Array, q: Uint8Array): Uint8Array };
  ed25519: { getPublicKey(s: Uint8Array): Uint8Array; sign(m: Uint8Array, s: Uint8Array): Uint8Array; verify(sig: Uint8Array, m: Uint8Array, p: Uint8Array): boolean };
};

let probe: Promise<{ x: boolean; ed: boolean }> | null = null;
function native() {
  probe ??= (async () => {
    const ok = async (f: () => Promise<unknown>) => f().then(() => true, () => false);
    return {
      x: await ok(() => subtle().generateKey({ name: "X25519" } as AlgorithmIdentifier, false, ["deriveBits"]) as Promise<unknown>),
      ed: await ok(() => subtle().generateKey({ name: "Ed25519" } as AlgorithmIdentifier, false, ["sign", "verify"]) as Promise<unknown>),
    };
  })();
  return probe;
}
let nobleP: Promise<Noble> | null = null;
const noble = () => (nobleP ??= import("@noble/curves/ed25519.js") as unknown as Promise<Noble>);

function len32(b: Uint8Array, what: string) {
  if (!(b instanceof Uint8Array) || b.length !== 32) throw new Error(`${what} must be 32 bytes`);
}

// ── X25519 ───────────────────────────────────────────────────────────────────

async function importX25519Private(priv: Uint8Array) {
  return subtle().importKey("pkcs8", bs(concat(X25519_PKCS8, priv)), { name: "X25519" } as AlgorithmIdentifier, true, ["deriveBits"]);
}

export async function x25519PublicKey(priv: Uint8Array): Promise<Uint8Array> {
  len32(priv, "X25519 private key");
  if (!(await native()).x) return (await noble()).x25519.getPublicKey(priv);
  const k = await importX25519Private(priv);
  const jwk = (await subtle().exportKey("jwk", k)) as JsonWebKey;
  return b64uDecode(jwk.x!);
}

export async function x25519Generate(): Promise<{ priv: Uint8Array; pub: Uint8Array }> {
  const priv = randomBytes(32);
  return { priv, pub: await x25519PublicKey(priv) };
}

/** X25519(priv, pub). Rejects the all-zero output (low-order peer key), as RFC 9180 §7.1.4 requires. */
export async function x25519(priv: Uint8Array, pub: Uint8Array): Promise<Uint8Array> {
  len32(priv, "X25519 private key");
  len32(pub, "X25519 public key");
  let out: Uint8Array;
  if ((await native()).x) {
    try {
      const k = await importX25519Private(priv);
      const p = await subtle().importKey("raw", bs(pub), { name: "X25519" } as AlgorithmIdentifier, true, []);
      out = new Uint8Array(await subtle().deriveBits({ name: "X25519", public: p } as unknown as AlgorithmIdentifier, k, 256));
    } catch {
      throw new Error("X25519 failed (invalid public key)");
    }
  } else out = (await noble()).x25519.getSharedSecret(priv, pub);
  if (ctEqual(out, new Uint8Array(32))) throw new Error("X25519 failed (invalid public key)");
  return out;
}

// ── Ed25519 ──────────────────────────────────────────────────────────────────

async function importEdPrivate(seed: Uint8Array) {
  return subtle().importKey("pkcs8", bs(concat(ED25519_PKCS8, seed)), { name: "Ed25519" } as AlgorithmIdentifier, true, ["sign"]);
}

export async function ed25519PublicKey(seed: Uint8Array): Promise<Uint8Array> {
  len32(seed, "Ed25519 seed");
  if (!(await native()).ed) return (await noble()).ed25519.getPublicKey(seed);
  const jwk = (await subtle().exportKey("jwk", await importEdPrivate(seed))) as JsonWebKey;
  return b64uDecode(jwk.x!);
}

export async function ed25519Sign(seed: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  len32(seed, "Ed25519 seed");
  if (!(await native()).ed) return (await noble()).ed25519.sign(msg, seed);
  return new Uint8Array(await subtle().sign({ name: "Ed25519" } as AlgorithmIdentifier, await importEdPrivate(seed), bs(msg)));
}

export async function ed25519Verify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
  if (!(pub instanceof Uint8Array) || pub.length !== 32 || !(sig instanceof Uint8Array) || sig.length !== 64) return false;
  try {
    if (!(await native()).ed) return (await noble()).ed25519.verify(sig, msg, pub);
    const k = await subtle().importKey("raw", bs(pub), { name: "Ed25519" } as AlgorithmIdentifier, false, ["verify"]);
    return await subtle().verify({ name: "Ed25519" } as AlgorithmIdentifier, k, bs(sig), bs(msg));
  } catch {
    return false;
  }
}

// ── Hashes and KDFs ──────────────────────────────────────────────────────────

export async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await subtle().digest("SHA-256", bs(b)));
}

/** kid(pub) = SHA-256(pub)[0:8], the vault key id. */
export async function kidOf(pub: Uint8Array): Promise<Uint8Array> {
  return (await sha256(pub)).slice(0, 8);
}

/** HMAC-SHA256. An empty key is replaced by 32 zero bytes, which is the same function (RFC 2104 zero-pads keys). */
export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const k = await subtle().importKey("raw", bs(key.length ? key : new Uint8Array(32)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign("HMAC", k, bs(data)));
}

/** HKDF-SHA256 (RFC 5869), extract + expand. */
export async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const k = await subtle().importKey("raw", bs(ikm), "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt: bs(salt), info: bs(info) }, k, length * 8));
}

/** The fixed-salt (frozen "keywheel/v1" namespace) sub-key derivation (design §2). */
export const deriveSubkey = (ikm: Uint8Array, info: string) => hkdf(ikm, utf8("keywheel/v1"), utf8(info), 32);

// ── AES-256-GCM ──────────────────────────────────────────────────────────────

export async function aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, pt: Uint8Array): Promise<Uint8Array> {
  const k = await subtle().importKey("raw", bs(key), "AES-GCM", false, ["encrypt"]);
  return new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv: bs(nonce), additionalData: bs(aad), tagLength: 128 }, k, bs(pt)));
}

export async function aesGcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array> {
  const k = await subtle().importKey("raw", bs(key), "AES-GCM", false, ["decrypt"]);
  try {
    return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv: bs(nonce), additionalData: bs(aad), tagLength: 128 }, k, bs(ct)));
  } catch {
    throw new Error("authentication failed");
  }
}
