/**
 * Key helpers shared by the PKI modules. Everything is pure: keys come in as
 * PEM strings and go out as PEM strings. Uses node:crypto for key handling and
 * the platform WebCrypto for @peculiar/x509.
 */
import crypto from "node:crypto";
import * as x509 from "./x509";
import { OID, nul, oid, seq } from "./der";

let providerSet = false;
/** Ensure @peculiar/x509 uses Node's WebCrypto. Idempotent. */
export function ensureCryptoProvider(): void {
  if (providerSet) return;
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  providerSet = true;
}
ensureCryptoProvider();

export type KeyAlgorithm = "RSA-2048" | "RSA-4096" | "EC-P256" | "EC-P384";
export const KEY_ALGORITHMS: readonly KeyAlgorithm[] = ["RSA-2048", "RSA-4096", "EC-P256", "EC-P384"];

export interface KeyInfo {
  algorithm: KeyAlgorithm | "Ed25519";
  /** WebCrypto signing params to use with this key for X.509 objects. */
  signingAlgorithm: RsaHashedImportParams | EcdsaParams | Algorithm;
  importParams: RsaHashedImportParams | EcKeyImportParams | Algorithm;
  hash: "sha256" | "sha384";
}

export function generateKeyPairPem(alg: KeyAlgorithm): { privateKeyPem: string; publicKeyPem: string } {
  let kp: { privateKey: crypto.KeyObject; publicKey: crypto.KeyObject };
  switch (alg) {
    case "RSA-2048":
    case "RSA-4096":
      kp = crypto.generateKeyPairSync("rsa", { modulusLength: alg === "RSA-2048" ? 2048 : 4096, publicExponent: 0x10001 });
      break;
    case "EC-P256":
      kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      break;
    case "EC-P384":
      kp = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });
      break;
    default:
      throw new Error(`unsupported key algorithm ${String(alg)}`);
  }
  return {
    privateKeyPem: kp.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: kp.publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

/** Detect algorithm from a node KeyObject (public or private). */
export function keyInfoOf(key: crypto.KeyObject): KeyInfo {
  const t = key.asymmetricKeyType;
  const d = key.asymmetricKeyDetails ?? {};
  if (t === "rsa") {
    const bits = d.modulusLength ?? 0;
    if (bits < 2048) throw new Error(`RSA key too small (${bits} bits); minimum 2048`);
    const p = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    return { algorithm: bits >= 4096 ? "RSA-4096" : "RSA-2048", signingAlgorithm: p, importParams: p, hash: "sha256" };
  }
  if (t === "ec") {
    if (d.namedCurve === "prime256v1" || d.namedCurve === "P-256")
      return { algorithm: "EC-P256", signingAlgorithm: { name: "ECDSA", hash: "SHA-256" }, importParams: { name: "ECDSA", namedCurve: "P-256" }, hash: "sha256" };
    if (d.namedCurve === "secp384r1" || d.namedCurve === "P-384")
      return { algorithm: "EC-P384", signingAlgorithm: { name: "ECDSA", hash: "SHA-384" }, importParams: { name: "ECDSA", namedCurve: "P-384" }, hash: "sha384" };
    throw new Error(`unsupported EC curve ${d.namedCurve}`);
  }
  if (t === "ed25519") return { algorithm: "Ed25519", signingAlgorithm: { name: "Ed25519" }, importParams: { name: "Ed25519" }, hash: "sha256" };
  throw new Error(`unsupported key type ${t}`);
}

/** Bit length of an RSA modulus (or curve) — used for template checks. */
export function keyAlgorithmOfPublicKey(spkiDer: Uint8Array): KeyAlgorithm | "Ed25519" | "RSA-3072" {
  const k = crypto.createPublicKey({ key: Buffer.from(spkiDer), format: "der", type: "spki" });
  if (k.asymmetricKeyType === "rsa") {
    const bits = k.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < 2048) throw new Error(`RSA key too small (${bits} bits); minimum 2048`);
    if (bits >= 4096) return "RSA-4096";
    if (bits >= 3072) return "RSA-3072";
    return "RSA-2048";
  }
  return keyInfoOf(k).algorithm;
}

export interface LoadedPrivateKey {
  keyObject: crypto.KeyObject;
  publicKeyObject: crypto.KeyObject;
  cryptoKey: CryptoKey;
  publicCryptoKey: CryptoKey;
  info: KeyInfo;
  spkiDer: Uint8Array;
}

/** Import a PKCS#8 (or PKCS#1 / SEC1) PEM private key for signing. */
export async function loadPrivateKey(pem: string): Promise<LoadedPrivateKey> {
  const keyObject = crypto.createPrivateKey(pem);
  const info = keyInfoOf(keyObject);
  const pkcs8 = keyObject.export({ type: "pkcs8", format: "der" });
  const publicKeyObject = crypto.createPublicKey(keyObject);
  const spki = publicKeyObject.export({ type: "spki", format: "der" });
  const subtle = globalThis.crypto.subtle;
  const cryptoKey = await subtle.importKey("pkcs8", pkcs8, info.importParams, true, ["sign"]);
  const publicCryptoKey = await subtle.importKey("spki", spki, info.importParams, true, ["verify"]);
  return { keyObject, publicKeyObject, cryptoKey, publicCryptoKey, info, spkiDer: new Uint8Array(spki) };
}

export async function generateCryptoKeyPair(alg: KeyAlgorithm): Promise<{ loaded: LoadedPrivateKey; privateKeyPem: string }> {
  const { privateKeyPem } = generateKeyPairPem(alg);
  return { loaded: await loadPrivateKey(privateKeyPem), privateKeyPem };
}

/** DER AlgorithmIdentifier for signatures produced by `signDer`. */
export function signatureAlgorithmIdentifier(info: KeyInfo): Uint8Array {
  switch (info.algorithm) {
    case "RSA-2048":
    case "RSA-4096":
      return seq(oid(OID.sha256WithRSA), nul());
    case "EC-P256":
      return seq(oid(OID.ecdsaWithSHA256));
    case "EC-P384":
      return seq(oid(OID.ecdsaWithSHA384));
    case "Ed25519":
      return seq(oid(OID.ed25519));
  }
}

/** Sign arbitrary bytes the way X.509/CMS expects (ECDSA → DER-encoded sig). */
export function signDer(key: LoadedPrivateKey, data: Uint8Array): Uint8Array {
  const alg = key.info.algorithm === "Ed25519" ? null : key.info.hash;
  return new Uint8Array(crypto.sign(alg, data, key.keyObject));
}

export function publicKeysEqual(a: crypto.KeyObject, b: crypto.KeyObject): boolean {
  const da = a.export({ type: "spki", format: "der" });
  const db = b.export({ type: "spki", format: "der" });
  return da.length === db.length && crypto.timingSafeEqual(da, db);
}

/** 16 random bytes, positive and minimally encoded (first byte 0x01..0x7f). */
export function randomSerialHex(): string {
  const b = crypto.randomBytes(16);
  b[0] = (b[0]! & 0x7f) | 0x01;
  return b.toString("hex");
}

export function normalizeSerialHex(s: string): string {
  let h = s.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
  h = h.replace(/^(00)+/, "");
  if (h.length % 2) h = `0${h}`;
  return h || "00";
}
