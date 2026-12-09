import { b64uDecode, b64uEncode, bs, concat, ctEqual, fromUtf8, hex, randomBytes, u32be, utf8, wipe } from "../crypto/bytes";
import { aesGcmOpen, aesGcmSeal, ed25519PublicKey, ed25519Sign, ed25519Verify, hkdf, sha256, x25519PublicKey } from "../crypto/curves";
import { hpkeOpen, hpkeSeal } from "../crypto/hpke";
import { base32Decode, base32Encode, normalise } from "../crypto/recovery-kit";
import { normaliseItem, type ItemPayload } from "./types";
import { KEM_CT_BYTES, KEM_PUB_BYTES, KEM_SEED_BYTES, hybridOpen, hybridSeal, kemPublicKey, newKemSeed } from "./pq";

/**
 * Keysquid Passwords cryptography. Browser-first,
 * isomorphic (WebCrypto only). Nothing here talks to the network; callers
 * upload only the ciphertext these functions return.
 */

// ── Encoding ─────────────────────────────────────────────────────────────────

const SEP = new Uint8Array([0]);
/** Domain-separated, length-unambiguous AAD: label ‖ 0 ‖ part ‖ 0 ‖ part … */
export const aad = (label: string, ...parts: string[]) => concat(utf8(label), ...parts.flatMap((p) => [SEP, utf8(p)]));

const BOX = "p1.";
/** GCM with a random 96-bit nonce, encoded as "p1." + b64u(nonce ‖ ct). */
export async function box(key: Uint8Array, ad: Uint8Array, pt: Uint8Array): Promise<string> {
  const n = randomBytes(12);
  return BOX + b64uEncode(concat(n, await aesGcmSeal(key, n, ad, pt)));
}
export async function unbox(key: Uint8Array, ad: Uint8Array, s: string): Promise<Uint8Array> {
  if (typeof s !== "string" || !s.startsWith(BOX)) throw new Error("bad ciphertext");
  const b = b64uDecode(s.slice(BOX.length));
  if (b.length < 12 + 16) throw new Error("bad ciphertext");
  return aesGcmOpen(key, b.subarray(0, 12), ad, b.subarray(12));
}

// ── Secret Key (KSK1) ────────────────────────────────────────────────────────

const SK_PREFIX = "KSK1";
const SK_DOMAIN = concat(utf8("keysquid/pw/secret-key/v1"), SEP);

export const newSecretKey = () => randomBytes(16);

/** KSK1-XXXXX-… : Crockford base32 of 0x01 ‖ 16 random bytes ‖ 2-byte checksum (31 characters). */
export async function encodeSecretKey(sk: Uint8Array): Promise<string> {
  if (sk.length !== 16) throw new Error("secret key must be 16 bytes");
  const body = concat(new Uint8Array([1]), sk);
  const s = base32Encode(concat(body, (await sha256(concat(SK_DOMAIN, body))).slice(0, 2)));
  return `${SK_PREFIX}-${s.match(/.{1,5}/g)!.join("-")}`;
}

export async function parseSecretKey(text: string): Promise<Uint8Array> {
  let n = normalise(text);
  if (n.startsWith(SK_PREFIX)) n = n.slice(SK_PREFIX.length);
  if (n.length !== 31) throw new Error("A Secret Key has 31 characters after KSK1. Check that you copied all of it.");
  let payload: Uint8Array;
  try {
    payload = base32Decode(n, 19);
  } catch (e) {
    throw new Error(`That isn't a Secret Key: ${(e as Error).message}.`);
  }
  if (payload[0] !== 1) throw new Error("Unknown Secret Key version.");
  if (!ctEqual((await sha256(concat(SK_DOMAIN, payload.subarray(0, 17)))).slice(0, 2), payload.subarray(17))) throw new Error("The Secret Key has a typo (its checksum doesn't match).");
  return payload.slice(1, 17);
}

// ── 2SKD: vault password + Secret Key → Account Unlock Key ───────────────────

export type Kdf = { alg: "pbkdf2-sha256"; iter: number; salt: string };
/** 1Password's current count; above OWASP's 600,000 for PBKDF2-HMAC-SHA256. */
export const PBKDF2_ITERATIONS = 650_000;
export const MIN_ITERATIONS = 600_000;

export const newKdf = (iter = PBKDF2_ITERATIONS): Kdf => ({ alg: "pbkdf2-sha256", iter, salt: b64uEncode(randomBytes(16)) });

export const preparePassword = (pw: string) => pw.trim().normalize("NFKD");

export async function pbkdf2(password: Uint8Array, salt: Uint8Array, iter: number): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", bs(password), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: bs(salt), iterations: iter }, k, 256));
}

/** AUK = HKDF(PBKDF2(pw) XOR HKDF(secretKey)). `minIter` guards against a server that lowers the count. */
export async function deriveAuk(o: { password: string; secretKey: Uint8Array; kdf: Kdf; userId: string; minIter?: number }): Promise<Uint8Array> {
  if (o.kdf.alg !== "pbkdf2-sha256") throw new Error("Unsupported key derivation.");
  if (!Number.isSafeInteger(o.kdf.iter) || o.kdf.iter < (o.minIter ?? MIN_ITERATIONS) || o.kdf.iter > 10_000_000) throw new Error("The server asked for a weaker key derivation than Keysquid allows. Nothing was unlocked.");
  if (!preparePassword(o.password)) throw new Error("Enter your vault password.");
  const salt = await hkdf(b64uDecode(o.kdf.salt), utf8(o.userId), utf8("keysquid/pw/2skd/pbkdf2-salt/v1"), 32);
  const P = await pbkdf2(utf8(preparePassword(o.password)), salt, o.kdf.iter);
  const S = await hkdf(o.secretKey, utf8(o.userId), utf8("keysquid/pw/2skd/secret-key/v1"), 32);
  const x = new Uint8Array(32);
  for (let i = 0; i < 32; i++) x[i] = P[i]! ^ S[i]!;
  const auk = await hkdf(x, new Uint8Array(0), utf8("keysquid/pw/2skd/auk/v1"), 32);
  wipe(P, S, x, salt);
  return auk;
}

// ── User keyset ──────────────────────────────────────────────────────────────

/**
 * `kemPub` + `kemSig` (keyset v2): the person's ML-KEM-768 public key and their
 * Ed25519 signature that binds it to this keyset. Absent or null = a classical (v1) keyset. Never use
 * `kemPub` without kemBindingOk(): the server stores it and could swap it.
 */
export type PublicKeyset = { userId: string; encPub: string; signPub: string; kemPub?: string | null; kemSig?: string | null };
/** `kemSealed`: the 64-byte ML-KEM seed sealed by the user key (keyset v2). The v1 blob `keysetSealed` is never changed by an upgrade. */
export type StoredKeyset = PublicKeyset & { kdf: Kdf; ukWrap: string; keysetSealed: string; recoverPersonal: boolean; kemSealed?: string | null };
export type Unlocked = { userId: string; uk: Uint8Array; encPriv: Uint8Array; signSeed: Uint8Array; encPub: string; signPub: string; kemSeed?: Uint8Array; kemPub?: string; kemSig?: string };
/** The keyset v2 part as stored and published. */
export type KemPart = { kemPub: string; kemSig: string; kemSealed: string };

const ukAad = (userId: string) => aad("keysquid/pw/uk/password/v1", userId);
const keysetAad = (k: PublicKeyset) => aad("keysquid/pw/keyset/v1", k.userId, k.encPub, k.signPub);
const KEYS_MISMATCH = "Your keys don't match what the server sent. Nothing was unlocked.";

// Keyset v2: the ML-KEM-768 key. Its public half is bound to the keyset twice: in the authenticated data of the
// sealed seed (checked at my unlock) and by my Ed25519 signature (checked by anyone before they wrap to me).
const kemSealAad = (k: PublicKeyset, kemPub: string) => aad("keysquid/pw/keyset-kem/v1", k.userId, k.encPub, k.signPub, kemPub);
const kemBindMsg = (k: PublicKeyset, kemPub: string) => aad("keysquid/pw/kem-binding/v1", k.userId, k.encPub, k.signPub, kemPub);

/**
 * Is `k.kemPub` really this person's ML-KEM key? True only for a well-formed key signed with `k.signPub`,
 * the key their fingerprint (and this device's pin) covers. A server that swaps the ML-KEM key fails here,
 * and the caller falls back to a classical wrap to the pinned X25519 key: never weaker than before.
 */
export async function kemBindingOk(k: PublicKeyset): Promise<boolean> {
  try {
    if (!k.kemPub || !k.kemSig) return false;
    if (b64uDecode(k.kemPub).length !== KEM_PUB_BYTES) return false;
    return await ed25519Verify(b64uDecode(k.signPub), kemBindMsg(k, k.kemPub), b64uDecode(k.kemSig));
  } catch {
    return false;
  }
}

/**
 * Keyset upgrade (v1 → v2): a fresh ML-KEM-768 key pair for an unlocked keyset. The 64-byte seed has its own
 * randomness (never derived from the X25519 key) and leaves this function sealed by the user key. The result
 * is opened again here before it is returned, so a part that would not unlock is never uploaded.
 */
export async function createKemPart(u: Unlocked): Promise<{ part: KemPart; unlocked: Unlocked }> {
  if (u.kemSeed) throw new Error("This keyset already has a post-quantum key.");
  const pub: PublicKeyset = { userId: u.userId, encPub: u.encPub, signPub: u.signPub };
  const seed = newKemSeed();
  const kemPub = b64uEncode(kemPublicKey(seed));
  const part: KemPart = {
    kemPub,
    kemSig: b64uEncode(await ed25519Sign(u.signSeed, kemBindMsg(pub, kemPub))),
    kemSealed: await box(u.uk, kemSealAad(pub, kemPub), seed),
  };
  const back = await openKemPart(pub, part, u.uk);
  const same = ctEqual(back, seed);
  wipe(back);
  if (!same) throw new Error("post-quantum key didn't round-trip");
  return { part, unlocked: { ...u, kemSeed: seed, kemPub: part.kemPub, kemSig: part.kemSig } };
}

async function openKemPart(pub: PublicKeyset, part: KemPart, uk: Uint8Array): Promise<Uint8Array> {
  const seed = await unbox(uk, kemSealAad(pub, part.kemPub), part.kemSealed).catch(() => {
    throw new Error(KEYS_MISMATCH);
  });
  if (seed.length !== KEM_SEED_BYTES || b64uEncode(kemPublicKey(seed)) !== part.kemPub || !(await kemBindingOk({ ...pub, kemPub: part.kemPub, kemSig: part.kemSig }))) {
    wipe(seed);
    throw new Error(KEYS_MISMATCH);
  }
  return seed;
}

/** New account: random UK and keys; everything private leaves this function encrypted. */
export async function createKeyset(o: { userId: string; password: string; secretKey: Uint8Array; kdf?: Kdf; recoverPersonal?: boolean }): Promise<{ stored: StoredKeyset; unlocked: Unlocked }> {
  const kdf = o.kdf ?? newKdf();
  const uk = randomBytes(32);
  const encPriv = randomBytes(32);
  const signSeed = randomBytes(32);
  const pub: PublicKeyset = { userId: o.userId, encPub: b64uEncode(await x25519PublicKey(encPriv)), signPub: b64uEncode(await ed25519PublicKey(signSeed)) };
  const auk = await deriveAuk({ password: o.password, secretKey: o.secretKey, kdf, userId: o.userId });
  const stored: StoredKeyset = {
    ...pub,
    kdf,
    ukWrap: await box(auk, ukAad(o.userId), uk),
    keysetSealed: await box(uk, keysetAad(pub), concat(encPriv, signSeed)),
    recoverPersonal: o.recoverPersonal !== false,
  };
  wipe(auk);
  return { stored, unlocked: { userId: o.userId, uk, encPriv, signSeed, encPub: pub.encPub, signPub: pub.signPub } };
}

/** Open the keyset with UK (from any unlock method). Fails if the server swapped the public keys. */
export async function openKeyset(stored: PublicKeyset & { keysetSealed: string; kemSealed?: string | null }, uk: Uint8Array): Promise<Unlocked> {
  const raw = await unbox(uk, keysetAad(stored), stored.keysetSealed).catch(() => {
    throw new Error(KEYS_MISMATCH);
  });
  const encPriv = raw.slice(0, 32);
  const signSeed = raw.slice(32, 64);
  wipe(raw);
  if (b64uEncode(await x25519PublicKey(encPriv)) !== stored.encPub || b64uEncode(await ed25519PublicKey(signSeed)) !== stored.signPub) throw new Error(KEYS_MISMATCH);
  const u: Unlocked = { userId: stored.userId, uk: uk.slice(), encPriv, signSeed, encPub: stored.encPub, signPub: stored.signPub };
  // Keyset v2. All three parts or none: a half-present or altered post-quantum key is tampering, and nothing unlocks
  // (the same rule as for the classical keys above). No part at all is a classical keyset.
  if (stored.kemPub || stored.kemSig || stored.kemSealed) {
    try {
      if (!stored.kemPub || !stored.kemSig || !stored.kemSealed) throw new Error(KEYS_MISMATCH);
      u.kemSeed = await openKemPart({ userId: stored.userId, encPub: stored.encPub, signPub: stored.signPub }, { kemPub: stored.kemPub, kemSig: stored.kemSig, kemSealed: stored.kemSealed }, uk);
      u.kemPub = stored.kemPub;
      u.kemSig = stored.kemSig;
    } catch (e) {
      wipeUnlocked(u);
      throw e;
    }
  }
  return u;
}

/** The public half of an unlocked keyset (with its post-quantum key, when it has one). */
export const publicOf = (u: Unlocked): PublicKeyset => ({ userId: u.userId, encPub: u.encPub, signPub: u.signPub, ...(u.kemPub && u.kemSig ? { kemPub: u.kemPub, kemSig: u.kemSig } : {}) });

export async function unlockWithPassword(stored: StoredKeyset, password: string, secretKey: Uint8Array): Promise<Unlocked> {
  const auk = await deriveAuk({ password, secretKey, kdf: stored.kdf, userId: stored.userId });
  try {
    const uk = await unbox(auk, ukAad(stored.userId), stored.ukWrap).catch(() => {
      throw new Error("That vault password or Secret Key doesn't match.");
    });
    return await openKeyset(stored, uk);
  } finally {
    wipe(auk);
  }
}

/**
 * Unlock for the app's own screens. Same as unlockWithPassword, except that a post-quantum part which fails its
 * check does not keep the person out of everything: the classical keyset (verified exactly as before) opens, without
 * the post-quantum key. Vault-key copies that need that key stay closed and the app says so (pq-client.ts
 * ensurePqKeys reports it). Nothing is weakened: a keyset without its ML-KEM key opens strictly less.
 */
export async function unlockWithPasswordLenient(stored: StoredKeyset, password: string, secretKey: Uint8Array): Promise<Unlocked> {
  try {
    return await unlockWithPassword(stored, password, secretKey);
  } catch (e) {
    if ((e as Error).message !== KEYS_MISMATCH || !(stored.kemPub || stored.kemSig || stored.kemSealed)) throw e;
    return unlockWithPassword({ ...stored, kemPub: null, kemSig: null, kemSealed: null }, password, secretKey);
  }
}

/** Change the vault password (and optionally the Secret Key): rewrap UK only; nothing else changes. */
export async function rewrapPassword(u: Unlocked, password: string, secretKey: Uint8Array): Promise<{ kdf: Kdf; ukWrap: string }> {
  const kdf = newKdf();
  const auk = await deriveAuk({ password, secretKey, kdf, userId: u.userId });
  const ukWrap = await box(auk, ukAad(u.userId), u.uk);
  wipe(auk);
  return { kdf, ukWrap };
}

export const wipeUnlocked = (u: Unlocked | null | undefined) => u && wipe(u.uk, u.encPriv, u.signSeed, u.kemSeed);

// ── Passkey PRF unlock ───────────────────────────────────────────────────────

const prfAad = (userId: string, credentialId: string) => aad("keysquid/pw/uk/prf/v1", userId, credentialId);
async function prfKek(prfOut: Uint8Array, userId: string, credentialId: string) {
  if (prfOut.length < 32) throw new Error("passkey PRF output too short");
  return hkdf(prfOut, utf8(userId), utf8(`keysquid/pw/uk/prf/v1|${credentialId}`), 32);
}
export async function wrapUkForPrf(u: Unlocked, credentialId: string, prfOut: Uint8Array): Promise<string> {
  const kek = await prfKek(prfOut, u.userId, credentialId);
  const w = await box(kek, prfAad(u.userId, credentialId), u.uk);
  wipe(kek);
  return w;
}
export async function unwrapUkWithPrf(userId: string, credentialId: string, prfOut: Uint8Array, wrap: string): Promise<Uint8Array> {
  const kek = await prfKek(prfOut, userId, credentialId);
  try {
    return await unbox(kek, prfAad(userId, credentialId), wrap).catch(() => {
      throw new Error("That passkey doesn't unlock this vault.");
    });
  } finally {
    wipe(kek);
  }
}

// ── Fingerprints ─────────────────────────────────────────────────────────────

/** upper(hex(SHA-256("keysquid/pw/user-fp/v1" ‖ 0 ‖ userId ‖ 0 ‖ encPub ‖ signPub))[0:24]) in groups of 4. */
export async function userFingerprint(k: PublicKeyset): Promise<string> {
  const e = b64uDecode(k.encPub);
  const s = b64uDecode(k.signPub);
  if (e.length !== 32 || s.length !== 32) throw new Error("public keys must be 32 bytes");
  const h = hex(await sha256(concat(utf8("keysquid/pw/user-fp/v1"), SEP, utf8(k.userId), SEP, e, s)));
  return h.slice(0, 24).toUpperCase().match(/.{4}/g)!.join("-");
}

// ── Vault keys: wraps to members (HPKE + Ed25519) and to the recovery holder ──

/**
 * v1: HPKE (X25519) + Ed25519. v2: hybrid X25519 + ML-KEM-768 (lib/passwords/pq.ts),
 * signed the same way; `kem` is the ML-KEM ciphertext. v1 wraps open forever; v2 wraps open whatever the
 * PASSWORDS_PQ switch says.
 */
export type VaultWrapV1 = { v: 1; enc: string; ct: string; by: string; sig: string };
export type VaultWrapV2 = { v: 2; enc: string; kem: string; ct: string; by: string; sig: string };
export type VaultWrap = VaultWrapV1 | VaultWrapV2;
const VK_INFO = utf8("keysquid/pw/vault-key/v1");
const wrapAad = (vaultId: string, member: PublicKeyset, by: string) => aad("keysquid/pw/vault-wrap/v1", vaultId, member.userId, member.encPub, by);
const sigMsg = async (ad: Uint8Array, enc: Uint8Array, ct: Uint8Array) => concat(utf8("keysquid/pw/vault-wrap-sig/v1"), SEP, await sha256(concat(ad, enc, ct)));

// v2: its own labels everywhere (AAD, key schedule, signature), so a v1 wrap can never be read as v2 or the other way round.
const VK_LABEL_V2 = "keysquid/pw/vault-key/v2-x25519-mlkem768";
const wrapAadV2 = (vaultId: string, member: { userId: string; encPub: string; kemPub: string }, by: string) => aad("keysquid/pw/vault-wrap/v2", vaultId, member.userId, member.encPub, member.kemPub, by);
const sigMsgV2 = async (ad: Uint8Array, enc: Uint8Array, kem: Uint8Array, ct: Uint8Array) => concat(utf8("keysquid/pw/vault-wrap-sig/v2"), SEP, await sha256(concat(u32be(ad.length), ad, enc, kem, ct)));

export const newVaultKey = () => randomBytes(32);

/** True for a hybrid (post-quantum) wrap or recovery copy. */
export const isPqWrap = (w: object | null | undefined): boolean => !!w && (w as { v?: unknown }).v === 2;

/**
 * Wrap a vault key to a member, signed by `by`. Classical (v1) unless the caller asks for `pq` (the PASSWORDS_PQ
 * switch and plan allow it) AND the member has an ML-KEM key whose binding signature checks out here. A missing
 * or swapped ML-KEM key therefore gives a v1 wrap to the member's X25519 key, exactly as before: never weaker.
 */
export async function wrapVaultKey(vk: Uint8Array, vaultId: string, member: PublicKeyset, by: Unlocked, o?: { pq?: boolean }): Promise<VaultWrap> {
  if (o?.pq && member.kemPub && (await kemBindingOk(member))) {
    const ad = wrapAadV2(vaultId, { userId: member.userId, encPub: member.encPub, kemPub: member.kemPub }, by.userId);
    const { enc, kem, ct } = await hybridSeal({ pkX: b64uDecode(member.encPub), pkM: b64uDecode(member.kemPub), label: VK_LABEL_V2, aad: ad, pt: vk });
    const sig = await ed25519Sign(by.signSeed, await sigMsgV2(ad, enc, kem, ct));
    return { v: 2, enc: b64uEncode(enc), kem: b64uEncode(kem), ct: b64uEncode(ct), by: by.userId, sig: b64uEncode(sig) };
  }
  const ad = wrapAad(vaultId, member, by.userId);
  const { enc, ct } = await hpkeSeal({ pkR: b64uDecode(member.encPub), info: VK_INFO, aad: ad, pt: vk });
  const sig = await ed25519Sign(by.signSeed, await sigMsg(ad, enc, ct));
  return { v: 1, enc: b64uEncode(enc), ct: b64uEncode(ct), by: by.userId, sig: b64uEncode(sig) };
}

/**
 * Open my wrap of a vault key. `signer` is the public keyset of `wrap.by`
 * (my own when I wrapped it). Refuses wraps not signed by that key.
 */
export async function unwrapVaultKey(wrap: VaultWrap, vaultId: string, me: Unlocked, signer: PublicKeyset): Promise<Uint8Array> {
  if (!wrap || (wrap.v !== 1 && wrap.v !== 2) || signer.userId !== wrap.by) throw new Error("vault key wrap: wrong signer");
  const enc = b64uDecode(wrap.enc);
  const ct = b64uDecode(wrap.ct);
  const unsigned = "This vault's key isn't signed by the person who shared it. It wasn't opened.";
  let vk: Uint8Array;
  if (wrap.v === 2) {
    if (!me.kemSeed || !me.kemPub) throw new Error("This vault's key has post-quantum protection, but your post-quantum key isn't available on this device. Lock, reload and unlock again.");
    const ad = wrapAadV2(vaultId, { userId: me.userId, encPub: me.encPub, kemPub: me.kemPub }, wrap.by);
    const kem = b64uDecode(wrap.kem);
    if (enc.length !== 32 || kem.length !== KEM_CT_BYTES) throw new Error("vault key wrap: bad ciphertext");
    if (!(await ed25519Verify(b64uDecode(signer.signPub), await sigMsgV2(ad, enc, kem, ct), b64uDecode(wrap.sig)))) throw new Error(unsigned);
    vk = await hybridOpen({ skX: me.encPriv, kemSeed: me.kemSeed, label: VK_LABEL_V2, aad: ad, enc, kem, ct });
  } else {
    const ad = wrapAad(vaultId, { userId: me.userId, encPub: me.encPub, signPub: me.signPub }, wrap.by);
    if (!(await ed25519Verify(b64uDecode(signer.signPub), await sigMsg(ad, enc, ct), b64uDecode(wrap.sig)))) throw new Error(unsigned);
    vk = await hpkeOpen({ skR: me.encPriv, enc, info: VK_INFO, aad: ad, ct });
  }
  if (vk.length !== 32) throw new Error("vault key wrap: bad key");
  return vk;
}

/**
 * Public check (no private key needed): was this wrap for `member` signed with `signerSignPub`?
 * The server uses it to tell a browser WHICH of a person's keys (current, or one they replaced)
 * signed a wrap; the browser still verifies and pins for itself in unwrapVaultKey.
 * A v2 wrap needs the member's `kemPub` (it is part of what was signed).
 */
export async function wrapSignedBy(wrap: VaultWrap, vaultId: string, member: { userId: string; encPub: string; kemPub?: string | null }, signerSignPub: string): Promise<boolean> {
  try {
    if (wrap.v === 2) {
      if (!member.kemPub) return false;
      const ad = wrapAadV2(vaultId, { userId: member.userId, encPub: member.encPub, kemPub: member.kemPub }, wrap.by);
      return await ed25519Verify(b64uDecode(signerSignPub), await sigMsgV2(ad, b64uDecode(wrap.enc), b64uDecode(wrap.kem), b64uDecode(wrap.ct)), b64uDecode(wrap.sig));
    }
    const ad = wrapAad(vaultId, { ...member, signPub: "" }, wrap.by);
    return await ed25519Verify(b64uDecode(signerSignPub), await sigMsg(ad, b64uDecode(wrap.enc), b64uDecode(wrap.ct)), b64uDecode(wrap.sig));
  } catch {
    return false;
  }
}

/** Fingerprints as people type or paste them: case, spaces and dashes don't matter. */
export const normaliseFingerprint = (s: string) => s.toUpperCase().replace(/[^0-9A-F]/g, "");
/** Constant-time comparison of a typed fingerprint with a computed one (24 hex characters). */
export function fingerprintMatches(typed: string, fingerprint: string): boolean {
  const a = normaliseFingerprint(typed);
  const b = normaliseFingerprint(fingerprint);
  return b.length === 24 && a.length === b.length && ctEqual(utf8(a), utf8(b));
}

/**
 * A vault key wrapped to the workspace recovery kit. Classical: HPKE to the kit's X25519 key (no `v`).
 * v2: hybrid, to the kit's X25519 key and its ML-KEM-768 key (`kem` is the ML-KEM ciphertext).
 */
export type RecoveryWrapV1 = { v?: undefined; holderId: string; epoch: number; enc: string; ct: string };
export type RecoveryWrapV2 = { v: 2; holderId: string; epoch: number; enc: string; kem: string; ct: string };
export type RecoveryWrap = RecoveryWrapV1 | RecoveryWrapV2;
const RECOVERY_INFO = utf8("keysquid/pw/vault-key-recovery/v1");
const recAad = (vaultId: string, holderId: string) => aad("keysquid/pw/vault-key-recovery/v1", vaultId, holderId);
const RECOVERY_LABEL_V2 = "keysquid/pw/vault-key-recovery/v2-x25519-mlkem768";
const recAadV2 = (vaultId: string, holderId: string, pub: string, kemPub: string) => aad("keysquid/pw/vault-key-recovery/v2", vaultId, holderId, pub, kemPub);

// The kit's ML-KEM key: derived from the kit secret (so every kit ever printed has one; nothing to reprint), and
// published with a signature by the kit's own Ed25519 key, which the agent's key list or the owner's signed
// statement already vouches for.
const kitKemMsg = (h: { id: string; pub: string; spub: string }, kemPub: string) => aad("keysquid/pw/recovery-kit-kem/v1", h.id, h.pub, h.spub, kemPub);
/** The ML-KEM seed of a recovery kit, from its 32-byte secret. Independent of the kit's X25519 key (both come from the secret by one-way derivation). */
export const kitKemSeed = (kitSecret: Uint8Array) => hkdf(kitSecret, utf8("keysquid/pw/recovery-kit/v1"), utf8("keysquid/pw/recovery-kit/mlkem768-seed/v1"), KEM_SEED_BYTES);
export async function signKitKem(h: { id: string; pub: string; spub: string }, kit: { signSeed: Uint8Array; kemSeed: Uint8Array }): Promise<{ kemPub: string; kemSig: string }> {
  const kemPub = b64uEncode(kemPublicKey(kit.kemSeed));
  return { kemPub, kemSig: b64uEncode(await ed25519Sign(kit.signSeed, kitKemMsg(h, kemPub))) };
}
/** Is this the kit's own ML-KEM key? `h.spub` must come from a VERIFIED source (agent key list or owner-signed statement). */
export async function kitKemOk(h: { id: string; pub: string; spub: string }, k: { kemPub?: string | null; kemSig?: string | null } | null | undefined): Promise<boolean> {
  try {
    if (!k?.kemPub || !k.kemSig || b64uDecode(k.kemPub).length !== KEM_PUB_BYTES) return false;
    return await ed25519Verify(b64uDecode(h.spub), kitKemMsg(h, k.kemPub), b64uDecode(k.kemSig));
  } catch {
    return false;
  }
}

/**
 * Wrap a vault key to the workspace recovery holder (its pub from the VERIFIED keyset chain). Hybrid (v2) only
 * when the caller passes the kit's ML-KEM key, which it must have checked with kitKemOk().
 */
export async function wrapForRecovery(vk: Uint8Array, vaultId: string, holder: { id: string; pub: string; kemPub?: string | null }, epoch: number): Promise<RecoveryWrap> {
  if (holder.kemPub) {
    const { enc, kem, ct } = await hybridSeal({ pkX: b64uDecode(holder.pub), pkM: b64uDecode(holder.kemPub), label: RECOVERY_LABEL_V2, aad: recAadV2(vaultId, holder.id, holder.pub, holder.kemPub), pt: vk });
    return { v: 2, holderId: holder.id, epoch, enc: b64uEncode(enc), kem: b64uEncode(kem), ct: b64uEncode(ct) };
  }
  const { enc, ct } = await hpkeSeal({ pkR: b64uDecode(holder.pub), info: RECOVERY_INFO, aad: recAad(vaultId, holder.id), pt: vk });
  return { holderId: holder.id, epoch, enc: b64uEncode(enc), ct: b64uEncode(ct) };
}

/**
 * Owner side of "restore access": open with the recovery kit's X25519 key (recoveryKeys(kit).x25519Priv).
 * A v2 copy also needs the kit's ML-KEM seed (`kem`, from kitKemSeed).
 */
export async function recoverVaultKey(w: RecoveryWrap, vaultId: string, recoveryPriv: Uint8Array, kem?: { seed: Uint8Array } | null): Promise<Uint8Array> {
  let vk: Uint8Array;
  if (w.v === 2) {
    if (!kem?.seed) throw new Error("recovery wrap: this copy needs the kit's post-quantum key");
    const pub = b64uEncode(await x25519PublicKey(recoveryPriv));
    vk = await hybridOpen({ skX: recoveryPriv, kemSeed: kem.seed, label: RECOVERY_LABEL_V2, aad: recAadV2(vaultId, w.holderId, pub, b64uEncode(kemPublicKey(kem.seed))), enc: b64uDecode(w.enc), kem: b64uDecode(w.kem), ct: b64uDecode(w.ct) });
  } else {
    if ((w as { v?: unknown }).v != null) throw new Error("recovery wrap: unknown version");
    vk = await hpkeOpen({ skR: recoveryPriv, enc: b64uDecode(w.enc), info: RECOVERY_INFO, aad: recAad(vaultId, w.holderId), ct: b64uDecode(w.ct) });
  }
  if (vk.length !== 32) throw new Error("recovery wrap: bad key");
  return vk;
}

// ── Vault metadata and items ─────────────────────────────────────────────────

export type VaultMeta = { name: string; description?: string };
export async function sealVaultMeta(vk: Uint8Array, vaultId: string, meta: VaultMeta): Promise<string> {
  return box(vk, aad("keysquid/pw/vault-meta/v1", vaultId), utf8(JSON.stringify({ name: meta.name.slice(0, 100), description: (meta.description ?? "").slice(0, 500) })));
}
export async function openVaultMeta(vk: Uint8Array, vaultId: string, sealed: string): Promise<VaultMeta> {
  const m = JSON.parse(fromUtf8(await unbox(vk, aad("keysquid/pw/vault-meta/v1", vaultId), sealed))) as VaultMeta;
  return { name: String(m.name ?? "Vault").slice(0, 100), description: String(m.description ?? "").slice(0, 500) };
}

export type SealedItem = { id: string; vaultId: string; keyWrapped: string; sealed: string };
const ikAad = (vaultId: string, itemId: string) => aad("keysquid/pw/item-key/v1", vaultId, itemId);
const itemAad = (vaultId: string, itemId: string) => aad("keysquid/pw/item/v1", vaultId, itemId);

/** Encrypt an item: fresh per-item key (or the existing one, on edit) wrapped by the vault key. */
export async function sealItem(vk: Uint8Array, vaultId: string, itemId: string, payload: ItemPayload, itemKey?: Uint8Array): Promise<SealedItem & { itemKey: Uint8Array }> {
  const ik = itemKey ?? randomBytes(32);
  return {
    id: itemId,
    vaultId,
    keyWrapped: await box(vk, ikAad(vaultId, itemId), ik),
    sealed: await box(ik, itemAad(vaultId, itemId), utf8(JSON.stringify(payload))),
    itemKey: ik,
  };
}

export async function openItem(vk: Uint8Array, item: SealedItem): Promise<{ payload: ItemPayload; itemKey: Uint8Array }> {
  const ik = await unbox(vk, ikAad(item.vaultId, item.id), item.keyWrapped).catch(() => {
    throw new Error("tampered");
  });
  const pt = await unbox(ik, itemAad(item.vaultId, item.id), item.sealed).catch(() => {
    throw new Error("tampered");
  });
  return { payload: normaliseItem(JSON.parse(fromUtf8(pt))), itemKey: ik };
}

// ── Encrypted export (portable, password-based) ──────────────────────────────

export type ExportFile = { format: "keysquid-passwords"; v: 1; kdf: Kdf; createdAt: string; ct: string };
export type ExportBody = { vaults: { name: string; items: ItemPayload[] }[] };
const exportAad = (h: Omit<ExportFile, "ct">) => aad("keysquid/pw/export/v1", JSON.stringify([h.format, h.v, h.kdf.alg, h.kdf.iter, h.kdf.salt, h.createdAt]));

async function exportKey(password: string, kdf: Kdf) {
  if (preparePassword(password).length < 10) throw new Error("Use an export password of at least 10 characters.");
  return pbkdf2(utf8(preparePassword(password)), b64uDecode(kdf.salt), kdf.iter);
}
export async function encryptExport(body: ExportBody, password: string, now = new Date(), iter = PBKDF2_ITERATIONS): Promise<ExportFile> {
  const h = { format: "keysquid-passwords" as const, v: 1 as const, kdf: newKdf(iter), createdAt: now.toISOString() };
  const k = await exportKey(password, h.kdf);
  const ct = await box(k, exportAad(h), utf8(JSON.stringify(body)));
  wipe(k);
  return { ...h, ct };
}
export async function decryptExport(file: ExportFile, password: string, minIter = MIN_ITERATIONS): Promise<ExportBody> {
  if (file?.format !== "keysquid-passwords" || file.v !== 1) throw new Error("That isn't a Keysquid passwords export.");
  if (file.kdf.iter < minIter) throw new Error("This export uses a weaker key derivation than Keysquid allows.");
  const k = await exportKey(password, file.kdf);
  try {
    const pt = await unbox(k, exportAad(file), file.ct).catch(() => {
      throw new Error("Wrong export password, or the file was changed.");
    });
    const b = JSON.parse(fromUtf8(pt)) as ExportBody;
    return { vaults: (b.vaults ?? []).map((v) => ({ name: String(v.name ?? "Imported"), items: (v.items ?? []).map((i) => normaliseItem(i)) })) };
  } finally {
    wipe(k);
  }
}
