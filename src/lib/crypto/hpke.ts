import { concat, randomBytes, u16be, utf8, wipe } from "./bytes";
import { aesGcmOpen, aesGcmSeal, hmacSha256, x25519, x25519PublicKey } from "./curves";

const randomBytes32 = () => randomBytes(32);

/**
 * HPKE (RFC 9180), base mode, single-shot, with
 *   KEM  0x0020 DHKEM(X25519, HKDF-SHA256)
 *   KDF  0x0001 HKDF-SHA256
 *   AEAD 0x0002 AES-256-GCM   (0x0001 AES-128-GCM is supported for the RFC test vectors)
 * built only from WebCrypto primitives. Used to wrap the workspace keyring to
 * each holder (design §4.2). The offline CLI (recover/keysquid-recover.mjs)
 * is an independent node:crypto implementation of the same thing.
 */

export const KEM_X25519_SHA256 = 0x0020;
export const KDF_HKDF_SHA256 = 0x0001;
export const AEAD_AES_128_GCM = 0x0001;
export const AEAD_AES_256_GCM = 0x0002;
type Aead = typeof AEAD_AES_128_GCM | typeof AEAD_AES_256_GCM;

const NK: Record<Aead, number> = { [AEAD_AES_128_GCM]: 16, [AEAD_AES_256_GCM]: 32 };
const NN = 12;
const NH = 32;
const HPKE_V1 = utf8("HPKE-v1");
const KEM_SUITE = concat(utf8("KEM"), u16be(KEM_X25519_SHA256));
const hpkeSuite = (aead: Aead) => concat(utf8("HPKE"), u16be(KEM_X25519_SHA256), u16be(KDF_HKDF_SHA256), u16be(aead));

// RFC 5869 Extract/Expand with HMAC-SHA256 (WebCrypto's HKDF can't run the two halves separately).
const extract = (salt: Uint8Array, ikm: Uint8Array) => hmacSha256(salt, ikm);
async function expand(prk: Uint8Array, info: Uint8Array, L: number): Promise<Uint8Array> {
  if (L > 255 * NH) throw new Error("expand: too long");
  const out = new Uint8Array(L);
  let t: Uint8Array = new Uint8Array(0);
  for (let i = 1, o = 0; o < L; i++) {
    t = await hmacSha256(prk, concat(t, info, new Uint8Array([i])));
    out.set(t.subarray(0, Math.min(t.length, L - o)), o);
    o += t.length;
  }
  return out;
}
const labeledExtract = (suite: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => extract(salt, concat(HPKE_V1, suite, utf8(label), ikm));
const labeledExpand = (suite: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, L: number) => expand(prk, concat(u16be(L), HPKE_V1, suite, utf8(label), info), L);
const EMPTY = new Uint8Array(0);

/** RFC 9180 §7.1.3 DeriveKeyPair for X25519. */
export async function deriveKeyPair(ikm: Uint8Array): Promise<{ sk: Uint8Array; pk: Uint8Array }> {
  const prk = await labeledExtract(KEM_SUITE, EMPTY, "dkp_prk", ikm);
  const sk = await labeledExpand(KEM_SUITE, prk, "sk", EMPTY, 32);
  return { sk, pk: await x25519PublicKey(sk) };
}

async function extractAndExpand(dh: Uint8Array, kemContext: Uint8Array) {
  const prk = await labeledExtract(KEM_SUITE, EMPTY, "eae_prk", dh);
  return labeledExpand(KEM_SUITE, prk, "shared_secret", kemContext, 32);
}

async function keySchedule(aead: Aead, sharedSecret: Uint8Array, info: Uint8Array) {
  const suite = hpkeSuite(aead);
  const pskIdHash = await labeledExtract(suite, EMPTY, "psk_id_hash", EMPTY);
  const infoHash = await labeledExtract(suite, EMPTY, "info_hash", info);
  const ctx = concat(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = await labeledExtract(suite, sharedSecret, "secret", EMPTY);
  const key = await labeledExpand(suite, secret, "key", ctx, NK[aead]);
  const baseNonce = await labeledExpand(suite, secret, "base_nonce", ctx, NN);
  const exporterSecret = await labeledExpand(suite, secret, "exp", ctx, NH);
  return { keyScheduleContext: ctx, secret, key, baseNonce, exporterSecret };
}

function checkAead(aead: number): asserts aead is Aead {
  if (aead !== AEAD_AES_128_GCM && aead !== AEAD_AES_256_GCM) throw new Error("HPKE: unsupported AEAD");
}

export type SealOut = { enc: Uint8Array; ct: Uint8Array };

/**
 * SealBase(pkR, info, aad, pt). `ikmE` is only for test vectors: production
 * callers leave it out and get a fresh ephemeral key from the CSPRNG.
 */
export async function hpkeSeal(o: { pkR: Uint8Array; info: Uint8Array; aad: Uint8Array; pt: Uint8Array; aead?: number; ikmE?: Uint8Array }): Promise<SealOut & { debug?: unknown }> {
  const aead = o.aead ?? AEAD_AES_256_GCM;
  checkAead(aead);
  const { sk: skE, pk: pkE } = await deriveKeyPair(o.ikmE ?? randomBytes32());
  const dh = await x25519(skE, o.pkR);
  const ss = await extractAndExpand(dh, concat(pkE, o.pkR));
  const ks = await keySchedule(aead, ss, o.info);
  try {
    const ct = await aesGcmSeal(ks.key, ks.baseNonce, o.aad, o.pt);
    return { enc: pkE, ct, ...(o.ikmE ? { debug: { skE, sharedSecret: ss, ...ks } } : {}) };
  } finally {
    if (!o.ikmE) wipe(skE, dh, ss, ks.key, ks.secret, ks.exporterSecret);
  }
}

/** OpenBase(enc, skR, info, aad, ct). Throws on any authentication failure. */
export async function hpkeOpen(o: { skR: Uint8Array; enc: Uint8Array; info: Uint8Array; aad: Uint8Array; ct: Uint8Array; aead?: number }): Promise<Uint8Array> {
  const aead = o.aead ?? AEAD_AES_256_GCM;
  checkAead(aead);
  if (o.enc.length !== 32) throw new Error("HPKE: bad encapsulated key");
  const pkR = await x25519PublicKey(o.skR);
  const dh = await x25519(o.skR, o.enc);
  const ss = await extractAndExpand(dh, concat(o.enc, pkR));
  const ks = await keySchedule(aead, ss, o.info);
  try {
    return await aesGcmOpen(ks.key, ks.baseNonce, o.aad, o.ct);
  } catch {
    throw new Error("HPKE: authentication failed (wrong key, info or aad)");
  } finally {
    wipe(dh, ss, ks.key, ks.secret, ks.exporterSecret);
  }
}
