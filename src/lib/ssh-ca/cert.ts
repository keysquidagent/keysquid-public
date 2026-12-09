/**
 * OpenSSH certificates (PROTOCOL.certkeys, *-cert-v01@openssh.com).
 *
 * Wire layout (all certificate types):
 *   string  cert type name            e.g. "ssh-ed25519-cert-v01@openssh.com"
 *   string  nonce                     32 random bytes
 *   ...     subject public key fields (ed25519: string pk; rsa: mpint e, mpint n;
 *                                      ecdsa: string curve, string Q)
 *   uint64  serial
 *   uint32  type                      1 = user, 2 = host
 *   string  key id
 *   string  valid principals          packed strings
 *   uint64  valid after               seconds since epoch
 *   uint64  valid before              (0xffffffffffffffff = forever)
 *   string  critical options          sorted (name, data) pairs
 *   string  extensions                sorted (name, data) pairs
 *   string  reserved                  ""
 *   string  signature key             CA public key blob
 *   string  signature                 over all preceding bytes
 */
import crypto from "node:crypto";
import net from "node:net";
import { type SshKeyType, curveByKeyType, formatSshPublicKey, loadSshPrivateKey, parsePublicKeyBlob, publicKeyBlob, sshFingerprint } from "./keys";
import { SshReader, SshWriter, unpackStrings } from "./wire";

export const FOREVER = 0xffffffffffffffffn;

export const STANDARD_EXTENSIONS = [
  "no-touch-required",
  "permit-X11-forwarding",
  "permit-agent-forwarding",
  "permit-port-forwarding",
  "permit-pty",
  "permit-user-rc",
] as const;
export const STANDARD_CRITICAL_OPTIONS = ["force-command", "source-address", "verify-required"] as const;
/** What `ssh-keygen -s` grants by default for user certificates. */
export const DEFAULT_USER_EXTENSIONS = ["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"];

export type CertType = "user" | "host";

export interface SignSshCertificateParams {
  /** CA private key: PKCS#8 PEM or unencrypted OpenSSH private key. */
  caPrivateKey: string;
  /** Subject public key, authorized_keys format ("ssh-ed25519 AAAA... comment"). */
  publicKey: string;
  certType: CertType;
  keyId: string;
  principals: string[];
  /** Date or seconds since epoch. */
  validAfter: Date | number;
  /** Date, seconds since epoch, or "forever". */
  validBefore: Date | number | "forever";
  /** e.g. { "force-command": "/usr/bin/backup", "source-address": "10.0.0.0/8,192.168.1.1" } — user certs only. */
  criticalOptions?: Record<string, string>;
  /** Extension names (empty data) or name→data map. Defaults to DEFAULT_USER_EXTENSIONS for user certs, none for host certs. */
  extensions?: string[] | Record<string, string>;
  /** Defaults to a random 63-bit serial. */
  serial?: bigint | number;
  /** For RSA CA keys. Default rsa-sha2-512 (ssh-rsa/SHA-1 is not supported). */
  rsaSignatureAlgorithm?: "rsa-sha2-512" | "rsa-sha2-256";
  /** Allow an empty principals list (= valid for ANY principal). Default false. */
  allowAnyPrincipal?: boolean;
  /** Allow non-standard extension / option names (must contain "@"). Default true for names with "@". */
  comment?: string;
}

export interface SignedSshCertificate {
  /** One-line certificate, e.g. "ssh-ed25519-cert-v01@openssh.com AAAA... comment" */
  certificate: string;
  certType: string;
  serial: bigint;
  keyId: string;
  validAfter: bigint;
  validBefore: bigint;
  caFingerprint: string;
}

const toSeconds = (v: Date | number | "forever"): bigint => {
  if (v === "forever") return FOREVER;
  if (v instanceof Date) return BigInt(Math.floor(v.getTime() / 1000));
  if (!Number.isFinite(v) || v < 0) throw new Error("ssh: invalid timestamp");
  return BigInt(Math.floor(v));
};

function encodeOptions(opts: [string, string][]): Buffer {
  const w = new SshWriter();
  for (const [name, value] of [...opts].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    w.string(name);
    w.string(value === "" ? Buffer.alloc(0) : new SshWriter().string(value).bytes());
  }
  return w.bytes();
}

function decodeOptions(b: Buffer): Record<string, string> {
  const r = new SshReader(b);
  const out: Record<string, string> = {};
  let prev = "";
  while (!r.done()) {
    const name = r.text();
    if (name <= prev && prev !== "") throw new Error("ssh: options not sorted/unique");
    prev = name;
    const data = r.string();
    out[name] = data.length ? new SshReader(data).text() : "";
  }
  return out;
}

const NAME_RE = /^[\x21-\x7e]{1,64}$/;

function validateSourceAddress(v: string) {
  for (const raw of v.split(",")) {
    const entry = raw.trim();
    const [addr, bits] = entry.split("/");
    const fam = net.isIP(addr ?? "");
    if (!fam) throw new Error(`ssh: invalid source-address entry "${entry}"`);
    if (bits !== undefined) {
      const n = Number(bits);
      if (!Number.isInteger(n) || n < 0 || n > (fam === 4 ? 32 : 128)) throw new Error(`ssh: invalid prefix length in "${entry}"`);
    }
  }
}

function sign(caKey: crypto.KeyObject, data: Buffer, rsaAlg: "rsa-sha2-512" | "rsa-sha2-256"): Buffer {
  const { keyType } = publicKeyBlob(caKey);
  const w = new SshWriter();
  if (keyType === "ssh-ed25519") {
    w.string("ssh-ed25519").string(crypto.sign(null, data, caKey));
  } else if (keyType === "ssh-rsa") {
    w.string(rsaAlg).string(crypto.sign(rsaAlg === "rsa-sha2-512" ? "sha512" : "sha256", data, caKey));
  } else {
    const c = curveByKeyType(keyType)!;
    const sig = crypto.sign(c.hash, data, { key: caKey, dsaEncoding: "ieee-p1363" });
    const half = sig.length / 2;
    const inner = new SshWriter().mpint(sig.subarray(0, half)).mpint(sig.subarray(half)).bytes();
    w.string(keyType).string(inner);
  }
  return w.bytes();
}

/** Verify an SSH signature blob made by `signer` over `data`. */
export function verifySshSignature(signer: { keyType: SshKeyType; keyObject: crypto.KeyObject }, data: Buffer, sigBlob: Buffer): boolean {
  const r = new SshReader(sigBlob);
  const fmt = r.text();
  const sig = r.string();
  if (!r.done()) return false;
  if (signer.keyType === "ssh-ed25519") return fmt === "ssh-ed25519" && crypto.verify(null, data, signer.keyObject, sig);
  if (signer.keyType === "ssh-rsa") {
    if (fmt === "rsa-sha2-512") return crypto.verify("sha512", data, signer.keyObject, sig);
    if (fmt === "rsa-sha2-256") return crypto.verify("sha256", data, signer.keyObject, sig);
    return false; // ssh-rsa (SHA-1) rejected
  }
  const c = curveByKeyType(signer.keyType);
  if (!c || fmt !== signer.keyType) return false;
  const ir = new SshReader(sig);
  const pad = (b: Buffer) => Buffer.concat([Buffer.alloc(Math.max(0, c.coordLen - b.length)), b]);
  const rs = Buffer.concat([pad(ir.mpint()), pad(ir.mpint())]);
  if (!ir.done()) return false;
  return crypto.verify(c.hash, data, { key: signer.keyObject, dsaEncoding: "ieee-p1363" }, rs);
}

export function signSshCertificate(p: SignSshCertificateParams): SignedSshCertificate {
  const caKey = loadSshPrivateKey(p.caPrivateKey);
  const ca = publicKeyBlob(caKey);
  const subject = (() => {
    const parts = p.publicKey.trim().split(/\s+/);
    const pk = parsePublicKeyBlob(Buffer.from(parts[1] ?? "", "base64"));
    if (pk.keyType !== parts[0]) throw new Error("ssh: key type does not match blob");
    return pk;
  })();
  if (subject.blob.equals(ca.blob)) throw new Error("ssh: refusing to certify the CA key itself");

  if (p.certType !== "user" && p.certType !== "host") throw new Error("ssh: certType must be user or host");
  if (!p.keyId || p.keyId.length > 256 || /[\x00-\x1f]/.test(p.keyId)) throw new Error("ssh: keyId must be 1..256 printable characters");
  if (!Array.isArray(p.principals)) throw new Error("ssh: principals must be an array");
  if (p.principals.length === 0 && !p.allowAnyPrincipal) throw new Error("ssh: at least one principal is required (empty = any principal)");
  if (p.principals.length > 256) throw new Error("ssh: too many principals");
  for (const pr of p.principals) if (!pr || pr.length > 255 || /[\s,\x00-\x1f]/.test(pr)) throw new Error(`ssh: invalid principal "${pr}"`);
  if (new Set(p.principals).size !== p.principals.length) throw new Error("ssh: duplicate principals");

  const validAfter = toSeconds(p.validAfter);
  const validBefore = toSeconds(p.validBefore);
  if (validBefore <= validAfter) throw new Error("ssh: validBefore must be after validAfter");

  const crit = Object.entries(p.criticalOptions ?? {});
  if (p.certType === "host" && crit.length) throw new Error("ssh: host certificates do not support critical options");
  for (const [k, v] of crit) {
    if (!NAME_RE.test(k)) throw new Error(`ssh: invalid critical option name ${k}`);
    if (!(STANDARD_CRITICAL_OPTIONS as readonly string[]).includes(k) && !k.includes("@")) throw new Error(`ssh: unknown critical option ${k}`);
    if (k === "source-address") validateSourceAddress(v);
    if (k === "force-command" && !v) throw new Error("ssh: force-command requires a command");
    if (k === "verify-required" && v !== "") throw new Error("ssh: verify-required takes no value");
  }
  const extIn = p.extensions ?? (p.certType === "user" ? DEFAULT_USER_EXTENSIONS : []);
  const exts: [string, string][] = Array.isArray(extIn) ? extIn.map((e) => [e, ""]) : Object.entries(extIn);
  if (new Set(exts.map(([k]) => k)).size !== exts.length) throw new Error("ssh: duplicate extensions");
  for (const [k] of exts) {
    if (!NAME_RE.test(k)) throw new Error(`ssh: invalid extension name ${k}`);
    if (!(STANDARD_EXTENSIONS as readonly string[]).includes(k) && !k.includes("@")) throw new Error(`ssh: unknown extension ${k}`);
  }
  if (p.certType === "host" && exts.some(([k]) => (STANDARD_EXTENSIONS as readonly string[]).includes(k))) throw new Error("ssh: standard extensions apply to user certificates only");

  let serial: bigint;
  if (p.serial === undefined) serial = crypto.randomBytes(8).readBigUInt64BE() & 0x7fffffffffffffffn;
  else {
    serial = BigInt(p.serial);
    if (serial < 0n || serial > 0xffffffffffffffffn) throw new Error("ssh: serial out of range");
  }

  const certTypeName = `${subject.keyType}-cert-v01@openssh.com`;
  const w = new SshWriter().string(certTypeName).string(crypto.randomBytes(32));
  // subject key fields = blob minus its leading key-type string
  const subjReader = new SshReader(subject.blob);
  subjReader.string();
  w.raw(subjReader.rest());
  w.uint64(serial)
    .uint32(p.certType === "user" ? 1 : 2)
    .string(p.keyId)
    .string(Buffer.concat(p.principals.map((x) => new SshWriter().string(x).bytes())))
    .uint64(validAfter)
    .uint64(validBefore)
    .string(encodeOptions(crit))
    .string(encodeOptions(exts))
    .string("")
    .string(ca.blob);
  const tbs = w.bytes();
  const signature = sign(caKey, tbs, p.rsaSignatureAlgorithm ?? "rsa-sha2-512");
  const blob = Buffer.concat([tbs, new SshWriter().string(signature).bytes()]);
  const comment = p.comment ?? p.keyId.replace(/\s+/g, "_");
  return {
    certificate: `${certTypeName} ${blob.toString("base64")} ${comment}`,
    certType: certTypeName,
    serial,
    keyId: p.keyId,
    validAfter,
    validBefore,
    caFingerprint: sshFingerprint(ca.blob),
  };
}

export interface ParsedSshCertificate {
  certTypeName: string;
  keyType: SshKeyType;
  nonce: Buffer;
  /** Subject public key, authorized_keys format. */
  publicKey: string;
  serial: bigint;
  certType: CertType;
  keyId: string;
  principals: string[];
  validAfter: bigint;
  validBefore: bigint;
  criticalOptions: Record<string, string>;
  extensions: Record<string, string>;
  /** CA public key, authorized_keys format. */
  signatureKey: string;
  caFingerprint: string;
  signatureAlgorithm: string;
  signatureValid: boolean;
}

export function parseSshCertificate(line: string): ParsedSshCertificate {
  const parts = line.trim().split(/\s+/);
  const blob = Buffer.from(parts[1] ?? "", "base64");
  const r = new SshReader(blob);
  const certTypeName = r.text();
  if (certTypeName !== parts[0]) throw new Error("ssh: certificate type mismatch");
  const m = /^(.+)-cert-v01@openssh\.com$/.exec(certTypeName);
  if (!m) throw new Error("ssh: not an OpenSSH v01 certificate");
  const keyType = m[1] as SshKeyType;
  const nonce = r.string();
  const keyStart = r.offset;
  if (keyType === "ssh-ed25519") r.string();
  else if (keyType === "ssh-rsa") {
    r.mpint();
    r.mpint();
  } else if (curveByKeyType(keyType)) {
    r.string();
    r.string();
  } else throw new Error(`ssh: unsupported certificate key type ${keyType}`);
  const keyFields = blob.subarray(keyStart, r.offset);
  const subjectBlob = Buffer.concat([new SshWriter().string(keyType).bytes(), keyFields]);
  const subject = parsePublicKeyBlob(subjectBlob);
  const serial = r.uint64();
  const t = r.uint32();
  if (t !== 1 && t !== 2) throw new Error("ssh: bad certificate type");
  const keyId = r.text();
  const principals = unpackStrings(r.string());
  const validAfter = r.uint64();
  const validBefore = r.uint64();
  const criticalOptions = decodeOptions(r.string());
  const extensions = decodeOptions(r.string());
  r.string(); // reserved
  const sigKeyBlob = r.string();
  const signedLen = r.offset;
  const sigBlob = r.string();
  if (!r.done()) throw new Error("ssh: trailing data in certificate");
  const caKey = parsePublicKeyBlob(Buffer.from(sigKeyBlob));
  const signatureValid = verifySshSignature(caKey, blob.subarray(0, signedLen), Buffer.from(sigBlob));
  return {
    certTypeName,
    keyType,
    nonce: Buffer.from(nonce),
    publicKey: formatSshPublicKey(subject.keyObject),
    serial,
    certType: t === 1 ? "user" : "host",
    keyId,
    principals,
    validAfter,
    validBefore,
    criticalOptions,
    extensions,
    signatureKey: formatSshPublicKey(caKey.keyObject),
    caFingerprint: sshFingerprint(Buffer.from(sigKeyBlob)),
    signatureAlgorithm: new SshReader(Buffer.from(sigBlob)).text(),
    signatureValid,
  };
}

/** Full check: signature, CA pinning, validity window, type and principal. */
export function verifySshCertificate(
  line: string,
  opts: { caPublicKey: string; certType?: CertType; principal?: string; now?: Date },
): { valid: boolean; errors: string[]; cert?: ParsedSshCertificate } {
  const errors: string[] = [];
  let cert: ParsedSshCertificate;
  try {
    cert = parseSshCertificate(line);
  } catch (e) {
    return { valid: false, errors: [(e as Error).message] };
  }
  if (!cert.signatureValid) errors.push("signature invalid");
  if (sshFingerprint(opts.caPublicKey) !== cert.caFingerprint) errors.push("signed by an untrusted CA");
  const now = BigInt(Math.floor((opts.now ?? new Date()).getTime() / 1000));
  if (now < cert.validAfter) errors.push("not yet valid");
  if (now >= cert.validBefore) errors.push("expired");
  if (opts.certType && cert.certType !== opts.certType) errors.push(`expected a ${opts.certType} certificate`);
  if (opts.principal !== undefined && cert.principals.length && !cert.principals.includes(opts.principal)) errors.push("principal not listed");
  return { valid: errors.length === 0, errors, cert };
}
