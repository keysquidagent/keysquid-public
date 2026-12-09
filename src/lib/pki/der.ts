/**
 * Minimal, dependency-free DER encoder / BER-tolerant decoder.
 *
 * Used for the ASN.1 structures that @peculiar/x509 does not cover (OCSP,
 * PKCS#7 / CMS SignedData + EnvelopedData for EST/SCEP). Only single-byte tags
 * (tag number < 31) are supported, which covers every structure we touch.
 *
 * The decoder accepts BER indefinite lengths (some SCEP clients emit them) and
 * enforces sane limits: max depth 64, lengths must fit the buffer.
 */

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  ENUMERATED: 0x0a,
  UTF8_STRING: 0x0c,
  PRINTABLE_STRING: 0x13,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

export interface DerNode {
  /** Full identifier octet (class | constructed | number). */
  tag: number;
  cls: number; // 0 universal, 1 application, 2 context, 3 private
  constructed: boolean;
  tagNo: number;
  /** Raw bytes of the whole TLV (header + content; for indefinite length, includes EOC). */
  raw: Uint8Array;
  /** Content octets (for indefinite constructed nodes: concatenation of child raws). */
  content: Uint8Array;
  children: DerNode[];
}

// ------------------------------------------------------------------ encoding

function encodeLength(len: number): Uint8Array {
  if (len < 0x80) return Uint8Array.of(len);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function tlv(tag: number, content: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(tag), encodeLength(content.length), content);
}

export const seq = (...items: Uint8Array[]) => tlv(TAG.SEQUENCE, concat(...items));

/** DER SET OF: elements sorted by their encodings (X.690 11.6). */
export function setOf(...items: Uint8Array[]): Uint8Array {
  const sorted = [...items].sort(compareBytes);
  return tlv(TAG.SET, concat(...sorted));
}

export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

/** INTEGER from a non-negative bigint / number or big-endian unsigned bytes. */
export function int(v: bigint | number | Uint8Array): Uint8Array {
  let bytes: Uint8Array;
  if (v instanceof Uint8Array) {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    bytes = v.slice(i);
    if (bytes.length === 0) bytes = Uint8Array.of(0);
  } else {
    let n = BigInt(v);
    if (n < 0n) throw new Error("der: negative integers unsupported");
    const arr: number[] = [];
    do {
      arr.unshift(Number(n & 0xffn));
      n >>= 8n;
    } while (n > 0n);
    bytes = Uint8Array.from(arr);
  }
  if (bytes[0]! & 0x80) bytes = concat(Uint8Array.of(0), bytes);
  return tlv(TAG.INTEGER, bytes);
}

export const enumerated = (v: number) => {
  const i = int(v);
  i[0] = TAG.ENUMERATED;
  return i;
};

export function oid(dotted: string): Uint8Array {
  const parts = dotted.split(".").map((p) => BigInt(p));
  if (parts.length < 2) throw new Error(`der: bad oid ${dotted}`);
  const out: number[] = [];
  const first = parts[0]! * 40n + parts[1]!;
  const enc = (n: bigint) => {
    const b: number[] = [Number(n & 0x7fn)];
    n >>= 7n;
    while (n > 0n) {
      b.unshift(Number(n & 0x7fn) | 0x80);
      n >>= 7n;
    }
    out.push(...b);
  };
  enc(first);
  for (const p of parts.slice(2)) enc(p);
  return tlv(TAG.OID, Uint8Array.from(out));
}

export const octet = (b: Uint8Array) => tlv(TAG.OCTET_STRING, b);
export const bitString = (b: Uint8Array, unused = 0) => tlv(TAG.BIT_STRING, concat(Uint8Array.of(unused), b));
export const nul = () => Uint8Array.of(0x05, 0x00);
export const bool = (v: boolean) => Uint8Array.of(0x01, 0x01, v ? 0xff : 0x00);
const te = new TextEncoder();
export const utf8 = (s: string) => tlv(TAG.UTF8_STRING, te.encode(s));
export const printable = (s: string) => tlv(TAG.PRINTABLE_STRING, te.encode(s));
export const ia5 = (s: string) => tlv(TAG.IA5_STRING, te.encode(s));

function pad(n: number, w = 2) {
  return String(n).padStart(w, "0");
}
/** GeneralizedTime, UTC, whole seconds (RFC 5280 profile). */
export function generalizedTime(d: Date): Uint8Array {
  const s = `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return tlv(TAG.GENERALIZED_TIME, te.encode(s));
}
export function utcTime(d: Date): Uint8Array {
  const s = `${pad(d.getUTCFullYear() % 100)}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return tlv(TAG.UTC_TIME, te.encode(s));
}
/** RFC 5280 Time: UTCTime before 2050, GeneralizedTime after. */
export const time = (d: Date) => (d.getUTCFullYear() < 2050 ? utcTime(d) : generalizedTime(d));

/** Context-specific EXPLICIT [n] (always constructed). */
export const explicit = (n: number, inner: Uint8Array) => tlv(0xa0 | n, inner);
/** Context-specific IMPLICIT [n] wrapping raw content octets. */
export const implicit = (n: number, content: Uint8Array, constructed = false) => tlv((constructed ? 0xa0 : 0x80) | n, content);
/** Re-tag an already encoded TLV as IMPLICIT [n] (keeps constructed bit). */
export function retag(encoded: Uint8Array, newTag: number): Uint8Array {
  const c = encoded.slice();
  c[0] = newTag;
  return c;
}

// ------------------------------------------------------------------ decoding

const MAX_DEPTH = 64;

function parseAt(buf: Uint8Array, pos: number, depth: number): { node: DerNode; next: number } {
  if (depth > MAX_DEPTH) throw new Error("der: nesting too deep");
  const start = pos;
  if (pos >= buf.length) throw new Error("der: truncated (tag)");
  const tag = buf[pos++]!;
  if ((tag & 0x1f) === 0x1f) throw new Error("der: multi-byte tags unsupported");
  if (pos >= buf.length) throw new Error("der: truncated (length)");
  let lenByte = buf[pos++]!;
  const constructed = (tag & 0x20) !== 0;
  const cls = tag >> 6;
  const tagNo = tag & 0x1f;
  if (lenByte === 0x80) {
    // indefinite length (BER) — only valid for constructed
    if (!constructed) throw new Error("der: indefinite length on primitive");
    const children: DerNode[] = [];
    for (;;) {
      if (pos + 2 > buf.length) throw new Error("der: truncated (indefinite)");
      if (buf[pos] === 0 && buf[pos + 1] === 0) {
        pos += 2;
        break;
      }
      const r = parseAt(buf, pos, depth + 1);
      children.push(r.node);
      pos = r.next;
    }
    const content = concat(...children.map((c) => c.raw));
    return { node: { tag, cls, constructed, tagNo, raw: buf.subarray(start, pos), content, children }, next: pos };
  }
  let len = 0;
  if (lenByte & 0x80) {
    const n = lenByte & 0x7f;
    if (n > 4) throw new Error("der: length too large");
    for (let i = 0; i < n; i++) {
      if (pos >= buf.length) throw new Error("der: truncated (length bytes)");
      len = len * 256 + buf[pos++]!;
    }
  } else len = lenByte;
  if (pos + len > buf.length) throw new Error("der: truncated (content)");
  const content = buf.subarray(pos, pos + len);
  const end = pos + len;
  const children: DerNode[] = [];
  if (constructed) {
    let p = pos;
    while (p < end) {
      const r = parseAt(buf.subarray(0, end), p, depth + 1);
      children.push(r.node);
      p = r.next;
    }
  }
  return { node: { tag, cls, constructed, tagNo, raw: buf.subarray(start, end), content, children }, next: end };
}

/** Parse exactly one TLV spanning the whole buffer. */
export function parse(buf: Uint8Array): DerNode {
  const { node, next } = parseAt(buf, 0, 0);
  if (next !== buf.length) throw new Error("der: trailing data");
  return node;
}

export function expectTag(n: DerNode | undefined, tag: number, what = "node"): DerNode {
  if (!n) throw new Error(`der: missing ${what}`);
  if (n.tag !== tag) throw new Error(`der: ${what}: expected tag 0x${tag.toString(16)}, got 0x${n.tag.toString(16)}`);
  return n;
}

export function readOid(n: DerNode): string {
  expectTag(n, TAG.OID, "oid");
  const b = n.content;
  if (b.length === 0) throw new Error("der: empty oid");
  const out: bigint[] = [];
  let v = 0n;
  for (let i = 0; i < b.length; i++) {
    v = (v << 7n) | BigInt(b[i]! & 0x7f);
    if (!(b[i]! & 0x80)) {
      out.push(v);
      v = 0n;
    }
  }
  const first = out.shift()!;
  const a = first < 40n ? 0n : first < 80n ? 1n : 2n;
  // (Kept out of an array literal: Next's file tracer tries to fold it statically and trips on BigInt.)
  const second = first - a * BigInt(40);
  out.unshift(a, second);
  return out.join(".");
}

/** Unsigned big-endian magnitude of a (non-negative) INTEGER, leading zeros stripped. */
export function readIntBytes(n: DerNode): Uint8Array {
  if (n.tag !== TAG.INTEGER && n.tag !== TAG.ENUMERATED && n.cls !== 2) throw new Error("der: expected integer");
  let b = n.content;
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.subarray(i);
}

export function readInt(n: DerNode): bigint {
  const b = n.content;
  if (b.length === 0) throw new Error("der: empty integer");
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  if (b[0]! & 0x80) v -= 1n << BigInt(b.length * 8);
  return v;
}

/** OCTET STRING content, joining BER constructed segments. */
export function readOctets(n: DerNode): Uint8Array {
  if (!n.constructed) return n.content;
  return concat(...n.children.map(readOctets));
}

const td = new TextDecoder();
export const readString = (n: DerNode) => td.decode(n.content);

export function readTime(n: DerNode): Date {
  const s = readString(n);
  if (n.tag === TAG.UTC_TIME) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
    if (!m) throw new Error("der: bad UTCTime");
    const yy = Number(m[1]);
    return new Date(Date.UTC(yy >= 50 ? 1900 + yy : 2000 + yy, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? 0)));
  }
  if (n.tag === TAG.GENERALIZED_TIME) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(s);
    if (!m) throw new Error("der: bad GeneralizedTime");
    const ms = m[7] ? Math.floor(Number(`0.${m[7]}`) * 1000) : 0;
    return new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]), ms));
  }
  throw new Error("der: not a time");
}

// ------------------------------------------------------------------ helpers

export function toHex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}
export function fromHex(h: string): Uint8Array {
  const clean = h.replace(/[^0-9a-fA-F]/g, "");
  if (clean.length % 2) throw new Error("bad hex");
  return new Uint8Array(Buffer.from(clean, "hex"));
}

export function pemEncode(label: string, der: Uint8Array): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** Extract all PEM blocks with the given label (or any label if omitted). */
export function pemDecodeAll(pem: string, label?: string): Uint8Array[] {
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  const out: Uint8Array[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(pem))) {
    if (label && m[1] !== label) continue;
    out.push(new Uint8Array(Buffer.from(m[2]!.replace(/\s+/g, ""), "base64")));
  }
  return out;
}
export function pemDecode(pem: string, label?: string): Uint8Array {
  const all = pemDecodeAll(pem, label);
  if (!all[0]) throw new Error(`no PEM block${label ? ` labelled ${label}` : ""}`);
  return all[0];
}

export const OID = {
  rsaEncryption: "1.2.840.113549.1.1.1",
  sha256WithRSA: "1.2.840.113549.1.1.11",
  sha384WithRSA: "1.2.840.113549.1.1.12",
  sha512WithRSA: "1.2.840.113549.1.1.13",
  rsaesOaep: "1.2.840.113549.1.1.7",
  ecPublicKey: "1.2.840.10045.2.1",
  ecdsaWithSHA256: "1.2.840.10045.4.3.2",
  ecdsaWithSHA384: "1.2.840.10045.4.3.3",
  ecdsaWithSHA512: "1.2.840.10045.4.3.4",
  ed25519: "1.3.101.112",
  sha1: "1.3.14.3.2.26",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
  data: "1.2.840.113549.1.7.1",
  signedData: "1.2.840.113549.1.7.2",
  envelopedData: "1.2.840.113549.1.7.3",
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingTime: "1.2.840.113549.1.9.5",
  challengePassword: "1.2.840.113549.1.9.7",
  extensionRequest: "1.2.840.113549.1.9.14",
  aes128cbc: "2.16.840.1.101.3.4.1.2",
  aes192cbc: "2.16.840.1.101.3.4.1.22",
  aes256cbc: "2.16.840.1.101.3.4.1.42",
  desEde3cbc: "1.2.840.113549.3.7",
  ocspBasic: "1.3.6.1.5.5.7.48.1.1",
  ocspNonce: "1.3.6.1.5.5.7.48.1.2",
  crlReason: "2.5.29.21",
} as const;

export const HASH_OID_TO_NAME: Record<string, "sha1" | "sha256" | "sha384" | "sha512"> = {
  [OID.sha1]: "sha1",
  [OID.sha256]: "sha256",
  [OID.sha384]: "sha384",
  [OID.sha512]: "sha512",
};
export const HASH_NAME_TO_OID = { sha1: OID.sha1, sha256: OID.sha256, sha384: OID.sha384, sha512: OID.sha512 } as const;
