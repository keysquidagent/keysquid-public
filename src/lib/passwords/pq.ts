import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { concat, randomBytes, utf8, wipe } from "../crypto/bytes";
import { aesGcmOpen, aesGcmSeal, hkdf, sha256, x25519, x25519PublicKey } from "../crypto/curves";

/**
 * Hybrid (X25519 + ML-KEM-768) sealing for Keysquid Passwords: the building block of v2 vault-key wraps
 * and v2 recovery copies. Pure and isomorphic; nothing here talks to the network.
 *
 *   ssX  = X25519(ephPriv, pkX)                      enc = ephPub (32 bytes)
 *   ssM  = ML-KEM-768.Encaps(pkM)                    kem = ciphertext (1088 bytes)
 *   salt = SHA-256("keysquid/pw/hybrid/v1" ‖ 0 ‖ enc ‖ pkX ‖ kem ‖ pkM)
 *   okm  = HKDF-SHA-256(ikm = ssM ‖ ssX, salt, info = label ‖ 0 ‖ SHA-256(aad), 44 bytes)
 *   ct   = AES-256-GCM(key = okm[0:32], nonce = okm[32:44], aad, plaintext)
 *
 * The key stays secret while EITHER X25519 or ML-KEM holds (both shared secrets are fixed-length inputs
 * to one HKDF extract). The salt binds both ciphertexts and both public keys, so the construction does not
 * lean on special properties of ML-KEM (X-Wing leaves the ML-KEM parts out because ML-KEM binds them
 * itself; binding them anyway costs one hash and keeps the argument simple). The key and nonce are used once:
 * every seal has a fresh ephemeral X25519 key and a fresh encapsulation.
 *
 * ML-KEM itself is @noble/post-quantum (FIPS 203); nothing of it is implemented here.
 *
 * The ML-KEM private key is always a 64-byte FIPS 203 seed (d ‖ z) of its OWN randomness. It must never be
 * derived from an X25519 private key: a quantum computer recovers that one from its public key.
 */

export const KEM_PUB_BYTES = 1184;
export const KEM_CT_BYTES = 1088;
export const KEM_SEED_BYTES = 64;

const DOMAIN = concat(utf8("keysquid/pw/hybrid/v1"), new Uint8Array([0]));

export const newKemSeed = () => randomBytes(KEM_SEED_BYTES);

/** The ML-KEM-768 public (encapsulation) key of a 64-byte seed. */
export function kemPublicKey(seed: Uint8Array): Uint8Array {
  if (!(seed instanceof Uint8Array) || seed.length !== KEM_SEED_BYTES) throw new Error("ML-KEM seed must be 64 bytes");
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  wipe(secretKey);
  return publicKey;
}

async function schedule(o: { ssM: Uint8Array; ssX: Uint8Array; enc: Uint8Array; pkX: Uint8Array; kem: Uint8Array; pkM: Uint8Array; label: string; aad: Uint8Array }) {
  if (o.ssM.length !== 32 || o.ssX.length !== 32 || o.enc.length !== 32 || o.pkX.length !== 32 || o.kem.length !== KEM_CT_BYTES || o.pkM.length !== KEM_PUB_BYTES) throw new Error("hybrid: bad lengths");
  if (!o.label) throw new Error("hybrid: label is required");
  const salt = await sha256(concat(DOMAIN, o.enc, o.pkX, o.kem, o.pkM));
  const ikm = concat(o.ssM, o.ssX);
  const okm = await hkdf(ikm, salt, concat(utf8(o.label), new Uint8Array([0]), await sha256(o.aad)), 44);
  wipe(ikm);
  return { key: okm.slice(0, 32), nonce: okm.slice(32, 44), okm };
}

/** The 44 bytes (key ‖ nonce) the combiner derives. Exported for known-answer tests only. */
export async function hybridCombine(o: Parameters<typeof schedule>[0]): Promise<Uint8Array> {
  return (await schedule(o)).okm;
}

export type HybridSealed = { enc: Uint8Array; kem: Uint8Array; ct: Uint8Array };

/**
 * Seal `pt` to a recipient's X25519 key AND ML-KEM-768 key. `ephPriv` and `kemRand` exist for test
 * vectors only: production callers leave them out and get fresh randomness.
 */
export async function hybridSeal(o: { pkX: Uint8Array; pkM: Uint8Array; label: string; aad: Uint8Array; pt: Uint8Array; ephPriv?: Uint8Array; kemRand?: Uint8Array }): Promise<HybridSealed> {
  if (o.pkM.length !== KEM_PUB_BYTES) throw new Error("hybrid: bad ML-KEM public key");
  const ephPriv = o.ephPriv ?? randomBytes(32);
  const enc = await x25519PublicKey(ephPriv);
  const ssX = await x25519(ephPriv, o.pkX);
  // noble checks the encapsulation key (FIPS 203 §7.2 modulus check) and throws on a malformed one.
  const { cipherText: kem, sharedSecret: ssM } = o.kemRand ? ml_kem768.encapsulate(o.pkM, o.kemRand) : ml_kem768.encapsulate(o.pkM);
  const s = await schedule({ ssM, ssX, enc, pkX: o.pkX, kem, pkM: o.pkM, label: o.label, aad: o.aad });
  try {
    return { enc, kem, ct: await aesGcmSeal(s.key, s.nonce, o.aad, o.pt) };
  } finally {
    wipe(ssX, ssM, s.key, s.okm);
    if (!o.ephPriv) wipe(ephPriv);
  }
}

/** Open a hybrid seal with the recipient's X25519 private key and ML-KEM seed. Throws on any mismatch. */
export async function hybridOpen(o: { skX: Uint8Array; kemSeed: Uint8Array; label: string; aad: Uint8Array; enc: Uint8Array; kem: Uint8Array; ct: Uint8Array }): Promise<Uint8Array> {
  if (o.enc.length !== 32 || o.kem.length !== KEM_CT_BYTES || o.kemSeed.length !== KEM_SEED_BYTES) throw new Error("hybrid: bad ciphertext");
  const pkX = await x25519PublicKey(o.skX);
  const ssX = await x25519(o.skX, o.enc);
  const { publicKey: pkM, secretKey } = ml_kem768.keygen(o.kemSeed);
  // ML-KEM decapsulation never fails on a wrong ciphertext (implicit rejection): it returns an unrelated
  // secret, and the AES-GCM tag below is what rejects it.
  const ssM = ml_kem768.decapsulate(o.kem, secretKey);
  const s = await schedule({ ssM, ssX, enc: o.enc, pkX, kem: o.kem, pkM, label: o.label, aad: o.aad });
  try {
    return await aesGcmOpen(s.key, s.nonce, o.aad, o.ct);
  } finally {
    wipe(ssX, ssM, secretKey, s.key, s.okm);
  }
}
