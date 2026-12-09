import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  createCipheriv,
  createDecipheriv,
  createHash,
  type KeyObject,
} from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

/**
 * Keysquid vault: asymmetric "seal" so that the internet-facing web tier can
 * ENCRYPT credentials but can never DECRYPT them.
 *
 *   sealed = v1 || keyId(8) || ephemeralPub(32) || iv(12) || tag(16) || ct
 *
 *   shared = X25519(ephemeralPriv, recipientPub)
 *   key    = HKDF-SHA256(shared, salt = ephemeralPub || recipientPub, info = "keywheel/vault/v1")
 *   ct     = AES-256-GCM(key, iv, plaintext, aad = context)
 *
 * `context` binds a ciphertext to the row/column it belongs to (for example
 * "integration:<uuid>:credential"), so an attacker with DB write access
 * cannot swap ciphertexts between rows to trick the worker into pushing the
 * wrong credential somewhere.
 *
 * Multiple private keys may be loaded at once (keyed by keyId) so the vault
 * keypair itself can be rotated without downtime.
 */

const VERSION = 1;
const INFO = Buffer.from("keywheel/vault/v1");

/*
 * v2: hybrid post-quantum seal (X25519 + ML-KEM-768, FIPS 203). Same idea as v1, plus a KEM ciphertext:
 *
 *   sealed = v2 || keyId(8) || ephemeralPub(32) || kemCt(1088) || iv(12) || tag(16) || ct
 *
 *   ssX  = X25519(ephemeralPriv, recipientPub)
 *   ssK  = ML-KEM-768.Encaps(recipientKemPub)
 *   key  = HKDF-SHA256(ssX || ssK, salt = ephemeralPub || recipientPub || SHA-256(kemCt), info = "keysquid/vault/v2-x25519-mlkem768")
 *
 * The key stays secret as long as EITHER X25519 or ML-KEM holds, so v2 is never weaker than v1 and resists
 * "harvest now, decrypt later". The ML-KEM keypair is derived deterministically from the X25519 private key
 * (HKDF, 64-byte FIPS 203 seed), so existing agents need no new key storage: only the public half is published.
 * keyId stays the X25519 key id, so key pinning, rotation and lookups are unchanged. open() reads v1 and v2.
 */
const VERSION_PQ = 2;
const INFO_PQ = Buffer.from("keysquid/vault/v2-x25519-mlkem768");
const KEM_CT = 1088;
const KEM_PK = 1184;

/*
 * v3 (agent 0.5.1): the same hybrid idea as v2, but the ML-KEM-768 key pair comes from its OWN random 64-byte seed
 * (one per workspace key generation), never from the X25519 private key. v2's derived key gives no protection
 * against a quantum computer: whoever recovers the X25519 private key from its public key can recompute it.
 *
 *   sealed = v3 || keyId(8) || kemKid(8) || ephemeralPub(32) || kemCt(1088) || iv(12) || tag(16) || ct
 *
 *   kemKid = SHA-256(kemPub)[0:8]
 *   ssX  = X25519(ephemeralPriv, recipientPub)
 *   ssK  = ML-KEM-768.Encaps(kemPub)
 *   key  = HKDF-SHA256(ssX || ssK, salt = ephemeralPub || recipientPub || SHA-256(kemCt) || SHA-256(kemPub),
 *                      info = "keysquid/vault/v3-x25519-mlkem768-seeded")
 *
 * The seeds travel only inside hybrid (X25519 + ML-KEM-768) wraps (src/lib/crypto/pq-ring.ts). open() reads v1, v2
 * (with the old derived key: opening only, never sealing) and v3.
 */
const VERSION_PQ3 = 3;
const INFO_PQ3 = Buffer.from("keysquid/vault/v3-x25519-mlkem768-seeded");

/** `kem` + `kemV`: the ML-KEM-768 public key to seal with and the format it belongs to (3 = seeded; 2 = legacy, never sealed to). */
export type VaultPublicKey = { keyId: Buffer; raw: Buffer; key: KeyObject; kem?: Uint8Array; kemV?: 2 | 3 };
/** `kemSeeds`: the v3 ML-KEM seeds (64 bytes) of this generation, from the post-quantum ring; opening only. */
export type VaultPrivateKey = VaultPublicKey & { priv: KeyObject; kemSeeds?: Uint8Array[] };

function b64u(buf: Buffer) {
  return buf.toString("base64url");
}

export function keyIdFor(rawPub: Buffer): Buffer {
  return createHash("sha256").update(rawPub).digest().subarray(0, 8);
}

export function publicKeyFromRaw(rawPubB64u: string): VaultPublicKey {
  const raw = Buffer.from(rawPubB64u, "base64url");
  if (raw.length !== 32) throw new Error("Vault public key must be 32 bytes (base64url)");
  const key = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: b64u(raw) }, format: "jwk" });
  return { keyId: keyIdFor(raw), raw, key };
}

export function privateKeyFromRaw(rawPrivB64u: string): VaultPrivateKey {
  const d = Buffer.from(rawPrivB64u, "base64url");
  if (d.length !== 32) throw new Error("Vault private key must be 32 bytes (base64url)");
  const priv = derivePrivate(d);
  const pub = createPublicKey(priv);
  const jwk = pub.export({ format: "jwk" }) as { x: string };
  const raw = Buffer.from(jwk.x, "base64url");
  return { keyId: keyIdFor(raw), raw, key: pub, priv };
}

function derivePrivate(d: Buffer): KeyObject {
  // PKCS#8 DER prefix for an X25519 private key (RFC 8410).
  const prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  return createPrivateKey({ key: Buffer.concat([prefix, d]), format: "der", type: "pkcs8" });
}

export function generateVaultKeypair(): { publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const pubJwk = publicKey.export({ format: "jwk" }) as { x: string };
  const privJwk = privateKey.export({ format: "jwk" }) as { d: string };
  return { publicKey: pubJwk.x, privateKey: privJwk.d };
}

function deriveKey(shared: Buffer, ephPub: Buffer, recipientPub: Buffer): Buffer {
  return Buffer.from(hkdfSync("sha256", shared, Buffer.concat([ephPub, recipientPub]), INFO, 32));
}

/**
 * LEGACY (format v2, agent 0.5.0): the ML-KEM-768 keypair derived from an X25519 vault private key. NOT post-quantum
 * secure (it is a function of the X25519 private key). Kept ONLY to open existing v2 values; never seal to it.
 */
export function kemKeypairFor(x25519Priv: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const seed = new Uint8Array(hkdfSync("sha256", x25519Priv, Buffer.from("keysquid-vault-kem"), Buffer.from("keysquid/vault/mlkem768-seed/v1"), 64));
  const kp = ml_kem768.keygen(seed);
  seed.fill(0);
  return kp;
}

function privRaw(k: VaultPrivateKey): Buffer {
  return Buffer.from((k.priv.export({ format: "jwk" }) as { d: string }).d, "base64url");
}

/** LEGACY v2 (0.5.0) derived ML-KEM public key. Only tests use it now (to make old-format fixtures). */
export function kemPublicKeyFor(k: VaultPrivateKey): string {
  const d = privRaw(k);
  const { publicKey, secretKey } = kemKeypairFor(d);
  d.fill(0);
  secretKey.fill(0);
  return Buffer.from(publicKey).toString("base64url");
}

/**
 * Attach an ML-KEM-768 public key (base64url) to a vault public key; null/invalid leaves it classical.
 * Default v3 (seeded). `v = 2` only exists so tests can build legacy fixtures: seal() refuses to seal v2.
 */
export function withKem(pub: VaultPublicKey, kemB64u: string | null | undefined, v: 2 | 3 = 3): VaultPublicKey {
  if (!kemB64u) return pub;
  const kem = Buffer.from(kemB64u, "base64url");
  if (kem.length !== KEM_PK) return pub;
  return { ...pub, kem: new Uint8Array(kem), kemV: v };
}

export const kemKidOf = (kemPub: Uint8Array): Buffer => createHash("sha256").update(kemPub).digest().subarray(0, 8);

/** The v3 ML-KEM-768 public key of a 64-byte seed. */
export function kemPublicFromSeed(seed: Uint8Array): Uint8Array {
  if (seed.length !== 64) throw new Error("ML-KEM seed must be 64 bytes");
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  secretKey.fill(0);
  return publicKey;
}

function deriveKeyPq3(ssX: Buffer, ssK: Uint8Array, ephPub: Buffer, recipientPub: Buffer, kemCt: Uint8Array, kemPub: Uint8Array): Buffer {
  const ikm = Buffer.concat([ssX, Buffer.from(ssK)]);
  const salt = Buffer.concat([ephPub, recipientPub, createHash("sha256").update(kemCt).digest(), createHash("sha256").update(kemPub).digest()]);
  const key = Buffer.from(hkdfSync("sha256", ikm, salt, INFO_PQ3, 32));
  ikm.fill(0);
  return key;
}

function sealPq3(recipient: VaultPublicKey, plaintext: string, context: string): string {
  if (!context) throw new Error("seal: context is required");
  const kemPub = recipient.kem!;
  const eph = generateKeyPairSync("x25519");
  const ephPub = Buffer.from((eph.publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url");
  const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: recipient.key });
  const { cipherText: kemCt, sharedSecret: ssK } = ml_kem768.encapsulate(kemPub);
  const key = deriveKeyPq3(ssX, ssK, ephPub, recipient.raw, kemCt, kemPub);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(context, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  ssX.fill(0);
  ssK.fill(0);
  key.fill(0);
  return b64u(Buffer.concat([Buffer.from([VERSION_PQ3]), recipient.keyId, kemKidOf(kemPub), ephPub, Buffer.from(kemCt), iv, tag, ct]));
}

const V3_MIN = 1 + 8 + 8 + 32 + KEM_CT + 12 + 16;

function openPq3(keys: VaultPrivateKey[], buf: Buffer, context: string): string {
  if (buf.length < V3_MIN) throw new Error("vault: malformed ciphertext");
  const keyId = buf.subarray(1, 9);
  const kemKid = buf.subarray(9, 17);
  const ephPub = buf.subarray(17, 49);
  const kemCt = buf.subarray(49, 49 + KEM_CT);
  const iv = buf.subarray(49 + KEM_CT, 61 + KEM_CT);
  const tag = buf.subarray(61 + KEM_CT, 77 + KEM_CT);
  const ct = buf.subarray(77 + KEM_CT);
  const k = keys.find((x) => x.keyId.equals(keyId));
  if (!k) throw new Error("vault: no private key for this ciphertext");
  let seed: Uint8Array | undefined;
  let kemPub: Uint8Array | undefined;
  for (const s of k.kemSeeds ?? []) {
    const p = kemPublicFromSeed(s);
    if (kemKidOf(p).equals(kemKid)) {
      seed = s;
      kemPub = p;
      break;
    }
  }
  if (!seed || !kemPub) throw new Error("vault: this value is sealed with the post-quantum key, which this agent doesn't have yet (it is handed over by another agent or the recovery kit)");
  const ephKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: b64u(ephPub) }, format: "jwk" });
  const ssX = diffieHellman({ privateKey: k.priv, publicKey: ephKey });
  const { secretKey } = ml_kem768.keygen(seed);
  const ssK = ml_kem768.decapsulate(new Uint8Array(kemCt), secretKey);
  secretKey.fill(0);
  const key = deriveKeyPq3(ssX, ssK, ephPub, k.raw, kemCt, kemPub);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("vault: authentication failed (wrong key or context)");
  } finally {
    ssX.fill(0);
    ssK.fill(0);
    key.fill(0);
  }
}

function deriveKeyPq(ssX: Buffer, ssK: Uint8Array, ephPub: Buffer, recipientPub: Buffer, kemCt: Uint8Array): Buffer {
  const ikm = Buffer.concat([ssX, Buffer.from(ssK)]);
  const salt = Buffer.concat([ephPub, recipientPub, createHash("sha256").update(kemCt).digest()]);
  const key = Buffer.from(hkdfSync("sha256", ikm, salt, INFO_PQ, 32));
  ikm.fill(0);
  return key;
}

export function seal(recipient: VaultPublicKey, plaintext: string, context: string): string {
  if (recipient.kem) {
    if (recipient.kemV === 2) throw new Error("seal: the v2 (derived) post-quantum key is for opening old values only");
    return sealPq3(recipient, plaintext, context);
  }
  if (!context) throw new Error("seal: context is required");
  const eph = generateKeyPairSync("x25519");
  const ephPub = Buffer.from((eph.publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url");
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: recipient.key });
  const key = deriveKey(shared, ephPub, recipient.raw);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(context, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  shared.fill(0);
  key.fill(0);
  return b64u(Buffer.concat([Buffer.from([VERSION]), recipient.keyId, ephPub, iv, tag, ct]));
}

/** LEGACY v2 sealer, exported ONLY so tests can make 0.5.0-format fixtures. Never call it in product code. */
export function sealLegacyV2ForTests(recipient: VaultPublicKey, plaintext: string, context: string): string {
  if (!recipient.kem) throw new Error("needs a KEM key");
  return sealPq(recipient, plaintext, context);
}

function sealPq(recipient: VaultPublicKey, plaintext: string, context: string): string {
  if (!context) throw new Error("seal: context is required");
  const eph = generateKeyPairSync("x25519");
  const ephPub = Buffer.from((eph.publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url");
  const ssX = diffieHellman({ privateKey: eph.privateKey, publicKey: recipient.key });
  const { cipherText: kemCt, sharedSecret: ssK } = ml_kem768.encapsulate(recipient.kem!);
  const key = deriveKeyPq(ssX, ssK, ephPub, recipient.raw, kemCt);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(context, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  ssX.fill(0);
  ssK.fill(0);
  key.fill(0);
  return b64u(Buffer.concat([Buffer.from([VERSION_PQ]), recipient.keyId, ephPub, Buffer.from(kemCt), iv, tag, ct]));
}

function openPq(keys: VaultPrivateKey[], buf: Buffer, context: string): string {
  if (buf.length < 1 + 8 + 32 + KEM_CT + 12 + 16) throw new Error("vault: malformed ciphertext");
  const keyId = buf.subarray(1, 9);
  const ephPub = buf.subarray(9, 41);
  const kemCt = buf.subarray(41, 41 + KEM_CT);
  const iv = buf.subarray(41 + KEM_CT, 53 + KEM_CT);
  const tag = buf.subarray(53 + KEM_CT, 69 + KEM_CT);
  const ct = buf.subarray(69 + KEM_CT);
  const k = keys.find((x) => x.keyId.equals(keyId));
  if (!k) throw new Error("vault: no private key for this ciphertext");
  const ephKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: b64u(ephPub) }, format: "jwk" });
  const ssX = diffieHellman({ privateKey: k.priv, publicKey: ephKey });
  const d = privRaw(k);
  const { secretKey } = kemKeypairFor(d);
  d.fill(0);
  const ssK = ml_kem768.decapsulate(new Uint8Array(kemCt), secretKey);
  secretKey.fill(0);
  const key = deriveKeyPq(ssX, ssK, ephPub, k.raw, kemCt);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("vault: authentication failed (wrong key or context)");
  } finally {
    ssX.fill(0);
    ssK.fill(0);
    key.fill(0);
  }
}

/** The format version byte of a sealed value (1, 2 or 3), or null. */
export function sealedVersion(sealed: string): number | null {
  if (typeof sealed !== "string" || sealed.length < 4) return null;
  const v = Buffer.from(sealed.slice(0, 4), "base64url")[0];
  return v === VERSION || v === VERSION_PQ || v === VERSION_PQ3 ? v : null;
}

/** True when a sealed value uses a hybrid format (v2 legacy or v3). Only v3 is post-quantum secure. */
export function isPqSealed(sealed: string): boolean {
  const v = sealedVersion(sealed);
  return v === VERSION_PQ || v === VERSION_PQ3;
}
/** True when a sealed value uses the seeded v3 format (real post-quantum protection). */
export const isPq3Sealed = (sealed: string) => sealedVersion(sealed) === VERSION_PQ3;

export function open(keys: VaultPrivateKey[], sealed: string, context: string): string {
  const buf = Buffer.from(sealed, "base64url");
  if (buf[0] === VERSION_PQ3) return openPq3(keys, buf, context);
  if (buf[0] === VERSION_PQ) return openPq(keys, buf, context);
  if (buf.length < 1 + 8 + 32 + 12 + 16 || buf[0] !== VERSION) throw new Error("vault: malformed ciphertext");
  const keyId = buf.subarray(1, 9);
  const ephPub = buf.subarray(9, 41);
  const iv = buf.subarray(41, 53);
  const tag = buf.subarray(53, 69);
  const ct = buf.subarray(69);
  const k = keys.find((x) => x.keyId.equals(keyId));
  if (!k) throw new Error("vault: no private key for this ciphertext");
  const ephKey = createPublicKey({ key: { kty: "OKP", crv: "X25519", x: b64u(ephPub) }, format: "jwk" });
  const shared = diffieHellman({ privateKey: k.priv, publicKey: ephKey });
  const key = deriveKey(shared, ephPub, k.raw);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
    decipher.setAAD(Buffer.from(context, "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("vault: authentication failed (wrong key or context)");
  } finally {
    shared.fill(0);
    key.fill(0);
  }
}

/** Seal a JSON object. */
export function sealJson(recipient: VaultPublicKey, value: unknown, context: string) {
  return seal(recipient, JSON.stringify(value), context);
}
export function openJson<T>(keys: VaultPrivateKey[], sealed: string, context: string): T {
  return JSON.parse(open(keys, sealed, context)) as T;
}

export const ctx = {
  integration: (id: string) => `integration:${id}:credential`,
  destination: (id: string) => `destination:${id}:credential`,
  version: (secretId: string, versionId: string) => `secret:${secretId}:version:${versionId}`,
  alertWebhook: (workspaceId: string) => `workspace:${workspaceId}:alert_webhook`,
  /** A secrets-manager value; bound to the secret, not the version, so rollback can copy it. */
  kv: (secretId: string) => `kv:${secretId}`,
  /** Values revealed to one browser session, sealed to its one-time key. */
  reveal: (ephemeralPub: string) => `reveal:${ephemeralPub}`,
  /** A dynamic secret's admin connection (config + credential + where it lives), sealed together. */
  dynamic: (id: string) => `dynamic:${id}`,
  /** An X.509 CA's private key (plus what it was generated for), sealed by the agent to itself. */
  ca: (id: string) => `ca:${id}`,
  /** An SSH CA's private key, sealed by the agent to itself. */
  sshCa: (id: string) => `ssh-ca:${id}`,
  /** One version of a KMS key's material, sealed by the agent to itself. */
  kms: (id: string, version: number) => `kms:${id}:${version}`,
  /** Input a browser tab seals to the agent for a one-off KMS operation (bound to the tab's one-time key). */
  kmsInput: (ephemeralPub: string) => `kms-input:${ephemeralPub}`,
};

/**
 * Structural check for ciphertext sealed in the browser: right version, sealed
 * to the current vault key, sane size. The web tier can't decrypt it, so this
 * is all it can (and needs to) check.
 */
export function assertSealedFor(recipient: VaultPublicKey, sealed: string, maxBytes = 64 * 1024) {
  if (typeof sealed !== "string" || sealed.length > maxBytes * 1.4 || !/^[A-Za-z0-9_-]+$/.test(sealed)) throw new Error("Encrypted payload is malformed.");
  const buf = Buffer.from(sealed, "base64url");
  const min = buf[0] === VERSION_PQ3 ? V3_MIN + 2 : buf[0] === VERSION_PQ ? 1 + 8 + 32 + KEM_CT + 12 + 16 + 2 : 1 + 8 + 32 + 12 + 16 + 2;
  if (buf.length < min || (buf[0] !== VERSION && buf[0] !== VERSION_PQ && buf[0] !== VERSION_PQ3)) throw new Error("Encrypted payload is malformed.");
  if (!buf.subarray(1, 9).equals(recipient.keyId)) throw new Error("This page is out of date. Reload and try again.");
}
