/**
 * SSH key handling: public key blobs (RFC 4253 / 5656 / 8709), authorized_keys
 * lines, fingerprints, and unencrypted OpenSSH private keys (openssh-key-v1).
 */
import crypto from "node:crypto";
import { SshReader, SshWriter, b64u, fromB64u } from "./wire";

export type SshCaAlgorithm = "ed25519" | "rsa-4096" | "ecdsa-p256";
export type SshKeyType = "ssh-ed25519" | "ssh-rsa" | "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521";

const CURVES: Record<string, { ssh: string; jwk: string; keyType: SshKeyType; coordLen: number; hash: string }> = {
  nistp256: { ssh: "nistp256", jwk: "P-256", keyType: "ecdsa-sha2-nistp256", coordLen: 32, hash: "sha256" },
  nistp384: { ssh: "nistp384", jwk: "P-384", keyType: "ecdsa-sha2-nistp384", coordLen: 48, hash: "sha384" },
  nistp521: { ssh: "nistp521", jwk: "P-521", keyType: "ecdsa-sha2-nistp521", coordLen: 66, hash: "sha512" },
};
const curveByJwk = (crv?: string) => Object.values(CURVES).find((c) => c.jwk === crv);
export const curveByKeyType = (t: string) => Object.values(CURVES).find((c) => c.keyType === t);

const pad = (b: Buffer, len: number) => (b.length >= len ? b : Buffer.concat([Buffer.alloc(len - b.length), b]));

export interface SshPublicKey {
  keyType: SshKeyType;
  blob: Buffer;
  keyObject: crypto.KeyObject;
  comment?: string;
}

/** Wire-format public key blob for a node KeyObject (public or private). */
export function publicKeyBlob(key: crypto.KeyObject): { keyType: SshKeyType; blob: Buffer } {
  const pub = key.type === "private" ? crypto.createPublicKey(key) : key;
  const jwk = pub.export({ format: "jwk" }) as JsonWebKey;
  const w = new SshWriter();
  if (pub.asymmetricKeyType === "ed25519") {
    w.string("ssh-ed25519").string(fromB64u(jwk.x!));
    return { keyType: "ssh-ed25519", blob: w.bytes() };
  }
  if (pub.asymmetricKeyType === "rsa") {
    if ((pub.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error("ssh: RSA keys must be at least 2048 bits");
    w.string("ssh-rsa").mpint(fromB64u(jwk.e!)).mpint(fromB64u(jwk.n!));
    return { keyType: "ssh-rsa", blob: w.bytes() };
  }
  if (pub.asymmetricKeyType === "ec") {
    const c = curveByJwk(jwk.crv);
    if (!c) throw new Error(`ssh: unsupported curve ${jwk.crv}`);
    const q = Buffer.concat([Buffer.of(4), pad(fromB64u(jwk.x!), c.coordLen), pad(fromB64u(jwk.y!), c.coordLen)]);
    w.string(c.keyType).string(c.ssh).string(q);
    return { keyType: c.keyType, blob: w.bytes() };
  }
  throw new Error(`ssh: unsupported key type ${pub.asymmetricKeyType}`);
}

/** Parse a public key blob into a KeyObject. Rejects certificate blobs. */
export function parsePublicKeyBlob(blob: Buffer): SshPublicKey {
  const r = new SshReader(blob);
  const t = r.text();
  let keyObject: crypto.KeyObject;
  if (t === "ssh-ed25519") {
    const pk = r.string();
    if (pk.length !== 32) throw new Error("ssh: bad ed25519 key");
    keyObject = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64u(pk) }, format: "jwk" });
  } else if (t === "ssh-rsa") {
    const e = r.mpint();
    const n = r.mpint();
    keyObject = crypto.createPublicKey({ key: { kty: "RSA", e: b64u(e), n: b64u(n) }, format: "jwk" });
    if ((keyObject.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error("ssh: RSA keys must be at least 2048 bits");
  } else if (curveByKeyType(t)) {
    const c = curveByKeyType(t)!;
    if (r.text() !== c.ssh) throw new Error("ssh: curve mismatch");
    const q = r.string();
    if (q.length !== 1 + 2 * c.coordLen || q[0] !== 4) throw new Error("ssh: unsupported EC point encoding");
    keyObject = crypto.createPublicKey({
      key: { kty: "EC", crv: c.jwk, x: b64u(q.subarray(1, 1 + c.coordLen)), y: b64u(q.subarray(1 + c.coordLen)) },
      format: "jwk",
    });
  } else if (t.endsWith("-cert-v01@openssh.com")) {
    throw new Error("ssh: expected a plain public key, got a certificate");
  } else throw new Error(`ssh: unsupported key type ${t}`);
  if (!r.done()) throw new Error("ssh: trailing data in public key");
  return { keyType: t as SshKeyType, blob: Buffer.from(blob), keyObject };
}

/** Parse an authorized_keys style line: "<type> <base64> [comment]". */
export function parseSshPublicKey(line: string): SshPublicKey {
  const parts = line.trim().split(/\s+/);
  if (parts.length < 2) throw new Error("ssh: expected '<type> <base64> [comment]'");
  const blob = Buffer.from(parts[1]!, "base64");
  const pk = parsePublicKeyBlob(blob);
  if (pk.keyType !== parts[0]) throw new Error("ssh: key type does not match blob");
  pk.comment = parts.slice(2).join(" ") || undefined;
  return pk;
}

export function formatSshPublicKey(key: crypto.KeyObject, comment?: string): string {
  const { keyType, blob } = publicKeyBlob(key);
  return `${keyType} ${blob.toString("base64")}${comment ? ` ${comment}` : ""}`;
}

/** OpenSSH-style SHA256 fingerprint ("SHA256:<base64 without padding>"). */
export function sshFingerprint(blobOrLine: Buffer | string): string {
  const blob = typeof blobOrLine === "string" ? Buffer.from(blobOrLine.trim().split(/\s+/)[1] ?? "", "base64") : blobOrLine;
  return `SHA256:${crypto.createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`;
}

// ---------------------------------------------------------------- OpenSSH private key format

const MAGIC = Buffer.from("openssh-key-v1\0", "latin1");

export function encodeOpenSshPrivateKey(key: crypto.KeyObject, comment = ""): string {
  if (key.type !== "private") throw new Error("ssh: need a private key");
  const { keyType, blob } = publicKeyBlob(key);
  const jwk = key.export({ format: "jwk" }) as JsonWebKey;
  const check = crypto.randomBytes(4).readUInt32BE();
  const p = new SshWriter().uint32(check).uint32(check).string(keyType);
  if (keyType === "ssh-ed25519") {
    const pub = fromB64u(jwk.x!);
    p.string(pub).string(Buffer.concat([fromB64u(jwk.d!), pub]));
  } else if (keyType === "ssh-rsa") {
    p.mpint(fromB64u(jwk.n!)).mpint(fromB64u(jwk.e!)).mpint(fromB64u(jwk.d!)).mpint(fromB64u(jwk.qi!)).mpint(fromB64u(jwk.p!)).mpint(fromB64u(jwk.q!));
  } else {
    const c = curveByKeyType(keyType)!;
    const q = Buffer.concat([Buffer.of(4), pad(fromB64u(jwk.x!), c.coordLen), pad(fromB64u(jwk.y!), c.coordLen)]);
    p.string(c.ssh).string(q).mpint(fromB64u(jwk.d!));
  }
  p.string(comment);
  let priv = p.bytes();
  const padLen = (8 - (priv.length % 8)) % 8;
  priv = Buffer.concat([priv, Buffer.from(Array.from({ length: padLen }, (_, i) => i + 1))]);
  const body = new SshWriter().raw(MAGIC).string("none").string("none").string("").uint32(1).string(blob).string(priv).bytes();
  const b64 = body.toString("base64").match(/.{1,70}/g)!.join("\n");
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

const toBig = (b: Buffer) => (b.length ? BigInt(`0x${b.toString("hex")}`) : 0n);
const fromBig = (n: bigint) => {
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  return Buffer.from(h, "hex");
};

function decodeOpenSshPrivateKey(pem: string): crypto.KeyObject {
  const m = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/.exec(pem);
  if (!m) throw new Error("ssh: not an OpenSSH private key");
  const buf = Buffer.from(m[1]!.replace(/\s+/g, ""), "base64");
  if (!buf.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error("ssh: bad openssh-key-v1 magic");
  const r = new SshReader(buf.subarray(MAGIC.length));
  const cipher = r.text();
  const kdf = r.text();
  r.string();
  if (cipher !== "none" || kdf !== "none") throw new Error("ssh: encrypted OpenSSH private keys are not supported; decrypt first");
  if (r.uint32() !== 1) throw new Error("ssh: expected exactly one key");
  r.string(); // public blob
  const p = new SshReader(r.string());
  if (p.uint32() !== p.uint32()) throw new Error("ssh: private key check mismatch");
  const t = p.text();
  if (t === "ssh-ed25519") {
    const pub = p.string();
    const sk = p.string();
    if (sk.length !== 64) throw new Error("ssh: bad ed25519 private key");
    return crypto.createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x: b64u(pub), d: b64u(sk.subarray(0, 32)) }, format: "jwk" });
  }
  if (t === "ssh-rsa") {
    const n = p.mpint();
    const e = p.mpint();
    const d = p.mpint();
    const qi = p.mpint();
    const pp = p.mpint();
    const q = p.mpint();
    const D = toBig(d);
    const dp = fromBig(D % (toBig(pp) - 1n));
    const dq = fromBig(D % (toBig(q) - 1n));
    return crypto.createPrivateKey({ key: { kty: "RSA", n: b64u(n), e: b64u(e), d: b64u(d), p: b64u(pp), q: b64u(q), dp: b64u(dp), dq: b64u(dq), qi: b64u(qi) }, format: "jwk" });
  }
  const c = curveByKeyType(t);
  if (c) {
    if (p.text() !== c.ssh) throw new Error("ssh: curve mismatch");
    const q = p.string();
    const d = p.mpint();
    return crypto.createPrivateKey({
      key: { kty: "EC", crv: c.jwk, x: b64u(q.subarray(1, 1 + c.coordLen)), y: b64u(q.subarray(1 + c.coordLen)), d: b64u(pad(d, c.coordLen)) },
      format: "jwk",
    });
  }
  throw new Error(`ssh: unsupported private key type ${t}`);
}

/** Load a CA private key from PKCS#8/PKCS#1/SEC1 PEM or unencrypted OpenSSH format. */
export function loadSshPrivateKey(pem: string): crypto.KeyObject {
  if (pem.includes("BEGIN OPENSSH PRIVATE KEY")) return decodeOpenSshPrivateKey(pem);
  return crypto.createPrivateKey(pem);
}

export interface SshCa {
  algorithm: SshCaAlgorithm;
  /** PKCS#8 PEM. */
  privateKeyPem: string;
  /** Unencrypted OpenSSH private key (openssh-key-v1). */
  privateKeyOpenSsh: string;
  /** authorized_keys / TrustedUserCAKeys / @cert-authority line. */
  publicKey: string;
  fingerprint: string;
}

export function createSshCa(params: { algorithm: SshCaAlgorithm; comment?: string }): SshCa {
  let privateKey: crypto.KeyObject;
  switch (params.algorithm) {
    case "ed25519":
      ({ privateKey } = crypto.generateKeyPairSync("ed25519"));
      break;
    case "rsa-4096":
      ({ privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 4096, publicExponent: 0x10001 }));
      break;
    case "ecdsa-p256":
      ({ privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }));
      break;
    default:
      throw new Error(`unsupported SSH CA algorithm ${String(params.algorithm)}`);
  }
  const comment = params.comment ?? "keysquid-ssh-ca";
  const { blob } = publicKeyBlob(privateKey);
  return {
    algorithm: params.algorithm,
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    privateKeyOpenSsh: encodeOpenSshPrivateKey(privateKey, comment),
    publicKey: formatSshPublicKey(privateKey, comment),
    fingerprint: sshFingerprint(blob),
  };
}
