/**
 * Customer-managed key (CMK) cryptography — pure functions.
 *
 * ## Key material formats (`material`, base64)
 *   aes-256-gcm   32 random bytes
 *   hmac-sha256   32 random bytes
 *   hmac-sha512   64 random bytes
 *   rsa-4096      PKCS#8 DER (RSA, e=65537)
 *   ecc-p256      PKCS#8 DER (EC P-256)
 *   ecc-p384      PKCS#8 DER (EC P-384)
 *   ed25519       PKCS#8 DER (Ed25519)
 * Raw-byte materials are ambiguous (AES vs HMAC-SHA256), so callers SHOULD
 * pass `{ algorithm, material }` (KeyRef) to get algorithm enforcement / key
 * separation; a bare string is accepted and its algorithm inferred.
 *
 * ## Ciphertext format
 *   "kwkms:v<version>:<base64(payload)>"  (also read: "r8kms:v<version>:…",
 *   which is what encrypt() wrote before the ROT8 → Keywheel rename finished)
 *   payload (aes-256-gcm) = 0x01 || iv[12] || ciphertext || tag[16]
 *     GCM AAD = "r8kms:v<version>:aes-256-gcm" || 0x00 || caller AAD
 *   payload (rsa-4096)    = 0x02 || RSAES-OAEP(SHA-256, MGF1-SHA-256) ciphertext
 *     OAEP label = "r8kms:v<version>:rsa-oaep-256" || 0x00 || caller AAD
 * The "r8kms" in the AAD / OAEP label is FROZEN: every ciphertext ever made
 * is bound to it, so changing it would make existing data undecryptable.
 *     (max plaintext 446 bytes — use an AES data key for larger payloads)
 * The version is bound into the AEAD/label so a blob cannot be replayed
 * under a different version prefix.
 *
 * ## Signatures
 * Returned/accepted as base64. ECDSA signatures are DER (X9.62) encoded, RSA
 * are raw PKCS#1 bytes, Ed25519 is 64 raw bytes. RSA-PSS uses salt length =
 * hash length. Digest mode (`isDigest: true`) is supported for RSA algorithms
 * only; Node's crypto has no prehashed ECDSA API, so ECDSA digest signing is
 * rejected (sign the message instead).
 */
import crypto from "node:crypto";

export type KmsAlgorithm = "aes-256-gcm" | "rsa-4096" | "ecc-p256" | "ecc-p384" | "ed25519" | "hmac-sha256" | "hmac-sha512";
export const KMS_ALGORITHMS: readonly KmsAlgorithm[] = ["aes-256-gcm", "rsa-4096", "ecc-p256", "ecc-p384", "ed25519", "hmac-sha256", "hmac-sha512"];

export type SigningAlgorithm =
  | "RSASSA_PSS_SHA_256"
  | "RSASSA_PSS_SHA_384"
  | "RSASSA_PSS_SHA_512"
  | "RSASSA_PKCS1_V1_5_SHA_256"
  | "RSASSA_PKCS1_V1_5_SHA_384"
  | "RSASSA_PKCS1_V1_5_SHA_512"
  | "ECDSA_SHA_256"
  | "ECDSA_SHA_384"
  | "ED25519";

export interface KeyRef {
  algorithm: KmsAlgorithm;
  material: string;
  /** Key version used when encrypting (default 1). */
  version?: number;
}
export type KeyInput = string | KeyRef;

export interface GeneratedKey {
  algorithm: KmsAlgorithm;
  material: string;
  publicKeyPem?: string;
}

export class KmsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KmsError";
  }
}

/** Prefix written on new ciphertexts. */
const PREFIX = "kwkms";
/** Domain-separation label bound into the AEAD / OAEP label. FROZEN — never rename. */
const LABEL = "r8kms";

export function generateKey(algorithm: KmsAlgorithm): GeneratedKey {
  const pkcs8 = (k: crypto.KeyObject) => (k.export({ type: "pkcs8", format: "der" }) as Buffer).toString("base64");
  const spki = (k: crypto.KeyObject) => k.export({ type: "spki", format: "pem" }).toString();
  switch (algorithm) {
    case "aes-256-gcm":
    case "hmac-sha256":
      return { algorithm, material: crypto.randomBytes(32).toString("base64") };
    case "hmac-sha512":
      return { algorithm, material: crypto.randomBytes(64).toString("base64") };
    case "rsa-4096": {
      const k = crypto.generateKeyPairSync("rsa", { modulusLength: 4096, publicExponent: 0x10001 });
      return { algorithm, material: pkcs8(k.privateKey), publicKeyPem: spki(k.publicKey) };
    }
    case "ecc-p256":
    case "ecc-p384": {
      const k = crypto.generateKeyPairSync("ec", { namedCurve: algorithm === "ecc-p256" ? "P-256" : "P-384" });
      return { algorithm, material: pkcs8(k.privateKey), publicKeyPem: spki(k.publicKey) };
    }
    case "ed25519": {
      const k = crypto.generateKeyPairSync("ed25519");
      return { algorithm, material: pkcs8(k.privateKey), publicKeyPem: spki(k.publicKey) };
    }
    default:
      throw new KmsError(`unsupported algorithm ${String(algorithm)}`);
  }
}

// ---------------------------------------------------------------- key resolution

interface Resolved {
  algorithm: KmsAlgorithm;
  raw?: Buffer;
  privateKey?: crypto.KeyObject;
  version: number;
}

function decodeB64(s: string): Buffer {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s.replace(/\s+/g, ""))) throw new KmsError("material must be base64");
  return Buffer.from(s, "base64");
}

function inferAsymmetric(der: Buffer): { algorithm: KmsAlgorithm; key: crypto.KeyObject } {
  let key: crypto.KeyObject;
  try {
    key = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } catch {
    throw new KmsError("material is not a valid PKCS#8 private key");
  }
  const t = key.asymmetricKeyType;
  const d = key.asymmetricKeyDetails ?? {};
  if (t === "rsa") {
    if ((d.modulusLength ?? 0) < 2048) throw new KmsError("RSA key too small");
    return { algorithm: "rsa-4096", key };
  }
  if (t === "ec" && (d.namedCurve === "prime256v1" || d.namedCurve === "P-256")) return { algorithm: "ecc-p256", key };
  if (t === "ec" && (d.namedCurve === "secp384r1" || d.namedCurve === "P-384")) return { algorithm: "ecc-p384", key };
  if (t === "ed25519") return { algorithm: "ed25519", key };
  throw new KmsError(`unsupported key type ${t}`);
}

function resolve(input: KeyInput, purpose: "encrypt" | "sign" | "mac" | "public"): Resolved {
  const ref: KeyRef = typeof input === "string" ? { algorithm: undefined as unknown as KmsAlgorithm, material: input } : input;
  if (!ref || typeof ref.material !== "string") throw new KmsError("key material required");
  const version = ref.version ?? 1;
  if (!Number.isInteger(version) || version < 1 || version > 999_999_999) throw new KmsError("version must be a positive integer");
  const bytes = decodeB64(ref.material);
  const declared = ref.algorithm;
  if (declared && !KMS_ALGORITHMS.includes(declared)) throw new KmsError(`unknown algorithm ${declared}`);

  if (declared === "aes-256-gcm" || declared === "hmac-sha256" || declared === "hmac-sha512") {
    const want = declared === "hmac-sha512" ? 64 : 32;
    if (bytes.length !== want) throw new KmsError(`${declared} material must be ${want} bytes`);
    return { algorithm: declared, raw: bytes, version };
  }
  if (declared) {
    const inf = inferAsymmetric(bytes);
    if (inf.algorithm !== declared) throw new KmsError(`material is ${inf.algorithm}, not ${declared}`);
    return { algorithm: declared, privateKey: inf.key, version };
  }
  // inference for bare strings
  if (bytes.length === 32) return { algorithm: purpose === "mac" ? "hmac-sha256" : "aes-256-gcm", raw: bytes, version };
  if (bytes.length === 64 && purpose === "mac") return { algorithm: "hmac-sha512", raw: bytes, version };
  const inf = inferAsymmetric(bytes);
  return { algorithm: inf.algorithm, privateKey: inf.key, version };
}

// ---------------------------------------------------------------- encryption

const toBuf = (d: Uint8Array | string) => (typeof d === "string" ? Buffer.from(d, "utf8") : Buffer.from(d));
const aesAad = (v: number, aad?: Uint8Array | string) => Buffer.concat([Buffer.from(`${LABEL}:v${v}:aes-256-gcm`), Buffer.of(0), aad === undefined ? Buffer.alloc(0) : toBuf(aad)]);
const oaepLabel = (v: number, aad?: Uint8Array | string) => Buffer.concat([Buffer.from(`${LABEL}:v${v}:rsa-oaep-256`), Buffer.of(0), aad === undefined ? Buffer.alloc(0) : toBuf(aad)]);

export const RSA_OAEP_MAX_PLAINTEXT = 512 - 2 * 32 - 2;

export function encrypt(key: KeyInput, plaintext: Uint8Array | string, aad?: Uint8Array | string): string {
  const k = resolve(key, "encrypt");
  const pt = toBuf(plaintext);
  let payload: Buffer;
  if (k.algorithm === "aes-256-gcm") {
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv("aes-256-gcm", k.raw!, iv, { authTagLength: 16 });
    c.setAAD(aesAad(k.version, aad));
    const ct = Buffer.concat([c.update(pt), c.final()]);
    payload = Buffer.concat([Buffer.of(0x01), iv, ct, c.getAuthTag()]);
  } else if (k.algorithm === "rsa-4096") {
    const pub = crypto.createPublicKey(k.privateKey!);
    const max = (pub.asymmetricKeyDetails!.modulusLength! >> 3) - 2 * 32 - 2;
    if (pt.length > max) throw new KmsError(`plaintext too large for RSA-OAEP-256 (max ${max} bytes)`);
    const ct = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256", oaepLabel: oaepLabel(k.version, aad) }, pt);
    payload = Buffer.concat([Buffer.of(0x02), ct]);
  } else throw new KmsError(`${k.algorithm} keys cannot encrypt`);
  return `${PREFIX}:v${k.version}:${payload.toString("base64")}`;
}

/** Encrypt to an RSA public key only (no private material needed). */
export function encryptWithPublicKey(publicKeyPem: string, plaintext: Uint8Array | string, opts: { version?: number; aad?: Uint8Array | string } = {}): string {
  const version = opts.version ?? 1;
  const pub = crypto.createPublicKey(publicKeyPem);
  if (pub.asymmetricKeyType !== "rsa") throw new KmsError("public-key encryption requires an RSA key");
  const pt = toBuf(plaintext);
  const max = (pub.asymmetricKeyDetails!.modulusLength! >> 3) - 66;
  if (pt.length > max) throw new KmsError(`plaintext too large for RSA-OAEP-256 (max ${max} bytes)`);
  const ct = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256", oaepLabel: oaepLabel(version, opts.aad) }, pt);
  return `${PREFIX}:v${version}:${Buffer.concat([Buffer.of(0x02), ct]).toString("base64")}`;
}

export interface ParsedCiphertext {
  version: number;
  scheme: "aes-256-gcm" | "rsa-oaep-256";
  payload: Buffer;
}

export function parseCiphertext(blob: string): ParsedCiphertext {
  // Accept both prefixes: "r8kms:" blobs were written before the rename completed.
  const m = /^(?:kwkms|r8kms):v([1-9]\d{0,8}):([A-Za-z0-9+/]+={0,2})$/.exec(typeof blob === "string" ? blob.trim() : "");
  if (!m) throw new KmsError("invalid ciphertext format");
  const payload = Buffer.from(m[2]!, "base64");
  const scheme = payload[0] === 0x01 ? "aes-256-gcm" : payload[0] === 0x02 ? "rsa-oaep-256" : undefined;
  if (!scheme) throw new KmsError("unknown ciphertext scheme");
  if (scheme === "aes-256-gcm" && payload.length < 1 + 12 + 16) throw new KmsError("ciphertext too short");
  return { version: Number(m[1]), scheme, payload };
}

export type KeyRing = KeyInput | Record<number, KeyInput> | ((version: number) => KeyInput | undefined);

function pickKey(ring: KeyRing, version: number): KeyInput {
  let k: KeyInput | undefined;
  if (typeof ring === "function") k = ring(version);
  else if (typeof ring === "string" || (typeof ring === "object" && "material" in ring)) k = ring as KeyInput;
  else k = (ring as Record<number, KeyInput>)[version];
  if (!k) throw new KmsError(`no key material for version ${version}`);
  return typeof k === "string" ? { material: k, version } as KeyRef & { algorithm: KmsAlgorithm } : { ...k, version };
}

/** Decrypt; the key version is taken from the ciphertext prefix. */
export function decrypt(keys: KeyRing, ciphertext: string, aad?: Uint8Array | string): Buffer {
  const c = parseCiphertext(ciphertext);
  const k = resolve(pickKey(keys, c.version), "encrypt");
  try {
    if (c.scheme === "aes-256-gcm") {
      if (k.algorithm !== "aes-256-gcm") throw new KmsError("key/ciphertext algorithm mismatch");
      const iv = c.payload.subarray(1, 13);
      const tag = c.payload.subarray(c.payload.length - 16);
      const ct = c.payload.subarray(13, c.payload.length - 16);
      const d = crypto.createDecipheriv("aes-256-gcm", k.raw!, iv, { authTagLength: 16 });
      d.setAAD(aesAad(c.version, aad));
      d.setAuthTag(tag);
      return Buffer.concat([d.update(ct), d.final()]);
    }
    if (k.algorithm !== "rsa-4096") throw new KmsError("key/ciphertext algorithm mismatch");
    return crypto.privateDecrypt(
      { key: k.privateKey!, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256", oaepLabel: oaepLabel(c.version, aad) },
      c.payload.subarray(1),
    );
  } catch (e) {
    if (e instanceof KmsError) throw e;
    throw new KmsError("decryption failed");
  }
}

// ---------------------------------------------------------------- signatures

const SIG: Record<SigningAlgorithm, { family: "pss" | "pkcs1" | "ecdsa" | "ed25519"; hash?: "sha256" | "sha384" | "sha512" }> = {
  RSASSA_PSS_SHA_256: { family: "pss", hash: "sha256" },
  RSASSA_PSS_SHA_384: { family: "pss", hash: "sha384" },
  RSASSA_PSS_SHA_512: { family: "pss", hash: "sha512" },
  RSASSA_PKCS1_V1_5_SHA_256: { family: "pkcs1", hash: "sha256" },
  RSASSA_PKCS1_V1_5_SHA_384: { family: "pkcs1", hash: "sha384" },
  RSASSA_PKCS1_V1_5_SHA_512: { family: "pkcs1", hash: "sha512" },
  ECDSA_SHA_256: { family: "ecdsa", hash: "sha256" },
  ECDSA_SHA_384: { family: "ecdsa", hash: "sha384" },
  ED25519: { family: "ed25519" },
};
const HASH_LEN = { sha256: 32, sha384: 48, sha512: 64 } as const;
const DIGEST_INFO_PREFIX: Record<string, string> = {
  sha256: "3031300d060960864801650304020105000420",
  sha384: "3041300d060960864801650304020205000430",
  sha512: "3051300d060960864801650304020305000440",
};

/** Signing algorithms valid for a key algorithm. */
export function signingAlgorithmsFor(alg: KmsAlgorithm): SigningAlgorithm[] {
  switch (alg) {
    case "rsa-4096":
      return ["RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512", "RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512"];
    case "ecc-p256":
      return ["ECDSA_SHA_256"];
    case "ecc-p384":
      return ["ECDSA_SHA_384"];
    case "ed25519":
      return ["ED25519"];
    default:
      return [];
  }
}

function mgf1(seed: Buffer, len: number, hash: string): Buffer {
  const out: Buffer[] = [];
  for (let c = 0; Buffer.concat(out).length < len; c++) {
    const C = Buffer.alloc(4);
    C.writeUInt32BE(c);
    out.push(crypto.createHash(hash).update(seed).update(C).digest());
  }
  return Buffer.concat(out).subarray(0, len);
}

function emsaPssEncode(mHash: Buffer, modBits: number, hash: "sha256" | "sha384" | "sha512"): Buffer {
  const hLen = HASH_LEN[hash];
  const sLen = hLen;
  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);
  if (emLen < hLen + sLen + 2) throw new KmsError("key too small for PSS");
  const salt = crypto.randomBytes(sLen);
  const H = crypto.createHash(hash).update(Buffer.concat([Buffer.alloc(8), mHash, salt])).digest();
  const db = Buffer.concat([Buffer.alloc(emLen - sLen - hLen - 2), Buffer.of(1), salt]);
  const mask = mgf1(H, emLen - hLen - 1, hash);
  for (let i = 0; i < db.length; i++) db[i]! ^= mask[i]!;
  db[0]! &= 0xff >> (8 * emLen - emBits);
  return Buffer.concat([db, H, Buffer.of(0xbc)]);
}

function emsaPssVerify(mHash: Buffer, em: Buffer, modBits: number, hash: "sha256" | "sha384" | "sha512"): boolean {
  const hLen = HASH_LEN[hash];
  const sLen = hLen;
  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);
  if (em.length !== emLen || emLen < hLen + sLen + 2 || em[emLen - 1] !== 0xbc) return false;
  const maskedDb = em.subarray(0, emLen - hLen - 1);
  const H = em.subarray(emLen - hLen - 1, emLen - 1);
  const topMask = 0xff << (8 - (8 * emLen - emBits)) & 0xff;
  if (8 * emLen - emBits > 0 && maskedDb[0]! & topMask) return false;
  const mask = mgf1(H, maskedDb.length, hash);
  const db = Buffer.from(maskedDb);
  for (let i = 0; i < db.length; i++) db[i]! ^= mask[i]!;
  db[0]! &= 0xff >> (8 * emLen - emBits);
  const psLen = emLen - hLen - sLen - 2;
  for (let i = 0; i < psLen; i++) if (db[i] !== 0) return false;
  if (db[psLen] !== 1) return false;
  const salt = db.subarray(db.length - sLen);
  const H2 = crypto.createHash(hash).update(Buffer.concat([Buffer.alloc(8), mHash, salt])).digest();
  return crypto.timingSafeEqual(H, H2);
}

export interface SignOptions {
  /** `data` is already a digest of the algorithm's hash (RSA algorithms only). */
  isDigest?: boolean;
}

function checkPair(alg: KmsAlgorithm, sa: SigningAlgorithm) {
  if (!SIG[sa]) throw new KmsError(`unknown signing algorithm ${sa}`);
  if (!signingAlgorithmsFor(alg).includes(sa)) throw new KmsError(`${sa} cannot be used with ${alg} keys`);
}

export function sign(key: KeyInput, algorithm: SigningAlgorithm, data: Uint8Array | string, opts: SignOptions = {}): string {
  const k = resolve(key, "sign");
  checkPair(k.algorithm, algorithm);
  const s = SIG[algorithm];
  const msg = toBuf(data);
  const pk = k.privateKey!;
  if (opts.isDigest) {
    if (s.family === "ed25519") throw new KmsError("Ed25519 (PureEdDSA) cannot sign a digest");
    if (s.family === "ecdsa") throw new KmsError("digest-mode ECDSA signing is not supported; sign the message");
    if (msg.length !== HASH_LEN[s.hash!]) throw new KmsError(`digest must be ${HASH_LEN[s.hash!]} bytes for ${algorithm}`);
    if (s.family === "pkcs1") {
      const di = Buffer.concat([Buffer.from(DIGEST_INFO_PREFIX[s.hash!]!, "hex"), msg]);
      return crypto.privateEncrypt({ key: pk, padding: crypto.constants.RSA_PKCS1_PADDING }, di).toString("base64");
    }
    const modBits = pk.asymmetricKeyDetails!.modulusLength!;
    const k8 = Math.ceil(modBits / 8);
    let em = emsaPssEncode(msg, modBits, s.hash!);
    if (em.length < k8) em = Buffer.concat([Buffer.alloc(k8 - em.length), em]);
    return crypto.privateEncrypt({ key: pk, padding: crypto.constants.RSA_NO_PADDING }, em).toString("base64");
  }
  if (s.family === "ed25519") return crypto.sign(null, msg, pk).toString("base64");
  if (s.family === "ecdsa") return crypto.sign(s.hash!, msg, { key: pk, dsaEncoding: "der" }).toString("base64");
  if (s.family === "pss") return crypto.sign(s.hash!, msg, { key: pk, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }).toString("base64");
  return crypto.sign(s.hash!, msg, { key: pk, padding: crypto.constants.RSA_PKCS1_PADDING }).toString("base64");
}

/**
 * Verify with private material (KeyInput) or a public key PEM. Never throws on
 * a bad signature; throws only on invalid arguments.
 */
export function verify(key: KeyInput | { publicKeyPem: string }, algorithm: SigningAlgorithm, data: Uint8Array | string, signature: string | Uint8Array, opts: SignOptions = {}): boolean {
  let pub: crypto.KeyObject;
  let alg: KmsAlgorithm;
  if (typeof key === "object" && "publicKeyPem" in key) {
    pub = crypto.createPublicKey(key.publicKeyPem);
    const t = pub.asymmetricKeyType;
    const curve = pub.asymmetricKeyDetails?.namedCurve;
    alg = t === "rsa" ? "rsa-4096" : t === "ed25519" ? "ed25519" : curve === "prime256v1" ? "ecc-p256" : curve === "secp384r1" ? "ecc-p384" : (() => { throw new KmsError("unsupported public key"); })();
  } else {
    const k = resolve(key, "sign");
    pub = crypto.createPublicKey(k.privateKey!);
    alg = k.algorithm;
  }
  checkPair(alg, algorithm);
  const s = SIG[algorithm];
  const msg = toBuf(data);
  const sig = typeof signature === "string" ? Buffer.from(signature, "base64") : Buffer.from(signature);
  try {
    if (opts.isDigest) {
      if (s.family === "ed25519" || s.family === "ecdsa") throw new KmsError(`digest-mode verification not supported for ${algorithm}`);
      if (msg.length !== HASH_LEN[s.hash!]) return false;
      const modBits = pub.asymmetricKeyDetails!.modulusLength!;
      if (sig.length !== Math.ceil(modBits / 8)) return false;
      if (s.family === "pkcs1") {
        const expected = Buffer.concat([Buffer.from(DIGEST_INFO_PREFIX[s.hash!]!, "hex"), msg]);
        const got = crypto.publicDecrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
        return got.length === expected.length && crypto.timingSafeEqual(got, expected);
      }
      const raw = crypto.publicDecrypt({ key: pub, padding: crypto.constants.RSA_NO_PADDING }, sig);
      const emLen = Math.ceil((modBits - 1) / 8);
      const lead = raw.subarray(0, raw.length - emLen);
      if (lead.some((b) => b !== 0)) return false;
      return emsaPssVerify(msg, raw.subarray(raw.length - emLen), modBits, s.hash!);
    }
    if (s.family === "ed25519") return crypto.verify(null, msg, pub, sig);
    if (s.family === "ecdsa") return crypto.verify(s.hash!, msg, { key: pub, dsaEncoding: "der" }, sig);
    if (s.family === "pss") return crypto.verify(s.hash!, msg, { key: pub, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST }, sig);
    return crypto.verify(s.hash!, msg, { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
  } catch (e) {
    if (e instanceof KmsError) throw e;
    return false;
  }
}

// ---------------------------------------------------------------- MAC

export type MacAlgorithm = "hmac-sha256" | "hmac-sha512";

export function mac(key: KeyInput, data: Uint8Array | string): string {
  const k = resolve(key, "mac");
  if (k.algorithm !== "hmac-sha256" && k.algorithm !== "hmac-sha512") throw new KmsError(`${k.algorithm} keys cannot compute MACs`);
  return crypto.createHmac(k.algorithm === "hmac-sha256" ? "sha256" : "sha512", k.raw!).update(toBuf(data)).digest("base64");
}

/** Constant-time MAC verification. */
export function verifyMac(key: KeyInput, data: Uint8Array | string, macValue: string | Uint8Array): boolean {
  const expected = Buffer.from(mac(key, data), "base64");
  const got = typeof macValue === "string" ? Buffer.from(macValue, "base64") : Buffer.from(macValue);
  // compare fixed-length digests of both so length differences don't short-circuit
  const a = crypto.createHash("sha256").update(expected).digest();
  const b = crypto.createHash("sha256").update(got).digest();
  return crypto.timingSafeEqual(a, b) && got.length === expected.length;
}

// ---------------------------------------------------------------- public key

export function getPublicKey(key: KeyInput): string {
  const k = resolve(key, "public");
  if (!k.privateKey) throw new KmsError(`${k.algorithm} keys have no public key`);
  return crypto.createPublicKey(k.privateKey).export({ type: "spki", format: "pem" }).toString();
}

/** Constant-time string/bytes equality helper (exported for callers). */
export function constantTimeEqual(a: Uint8Array | string, b: Uint8Array | string): boolean {
  const ha = crypto.createHash("sha256").update(toBuf(a)).digest();
  const hb = crypto.createHash("sha256").update(toBuf(b)).digest();
  return crypto.timingSafeEqual(ha, hb) && toBuf(a).length === toBuf(b).length;
}
