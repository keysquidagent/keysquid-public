/**
 * Minimal CMS / PKCS#7 (RFC 5652) support:
 *  - degenerate "certs-only" SignedData (EST /cacerts, SCEP GetCACert, CertRep)
 *  - SignedData with signed attributes (SCEP pkiMessage), sign + verify
 *  - EnvelopedData with RSA key transport + AES/3DES-CBC (SCEP)
 */
import crypto from "node:crypto";
import * as der from "./der";
import { type LoadedPrivateKey, signatureAlgorithmIdentifier, signDer } from "./keys";

const { OID, TAG } = der;

// ------------------------------------------------------------ cert helpers

export interface IssuerAndSerial {
  issuerRaw: Uint8Array;
  serialRaw: Uint8Array; // full INTEGER TLV
}

function tbsOf(certDer: Uint8Array) {
  const cert = der.expectTag(der.parse(certDer), TAG.SEQUENCE, "Certificate");
  return der.expectTag(cert.children[0], TAG.SEQUENCE, "TBSCertificate");
}

export function certIssuerAndSerial(certDer: Uint8Array): IssuerAndSerial {
  const tbs = tbsOf(certDer);
  const off = tbs.children[0]!.tag === 0xa0 ? 1 : 0;
  return { serialRaw: new Uint8Array(tbs.children[off]!.raw), issuerRaw: new Uint8Array(tbs.children[off + 2]!.raw) };
}

export function certSpki(certDer: Uint8Array): Uint8Array {
  const tbs = tbsOf(certDer);
  const off = tbs.children[0]!.tag === 0xa0 ? 1 : 0;
  return new Uint8Array(tbs.children[off + 5]!.raw);
}

const eqBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && Buffer.from(a).equals(Buffer.from(b));

// ------------------------------------------------------------ certs-only

/** Degenerate SignedData containing only certificates (RFC 5652 §5, RFC 7030 §4.1.3). */
export function buildCertsOnly(certDers: Uint8Array[]): Uint8Array {
  const signedData = der.seq(
    der.int(1),
    der.setOf(),
    der.seq(der.oid(OID.data)),
    der.implicit(0, der.concat(...certDers), true),
    der.setOf(),
  );
  return der.seq(der.oid(OID.signedData), der.explicit(0, signedData));
}

export function parseCertsOnly(input: Uint8Array): Uint8Array[] {
  return parseSignedData(input).certificates;
}

// ------------------------------------------------------------ SignedData

export interface Attribute {
  oid: string;
  values: der.DerNode[];
}

export interface ParsedSignerInfo {
  sid: IssuerAndSerial | { subjectKeyIdentifier: Uint8Array };
  digestAlgorithm: string;
  signedAttrs?: Attribute[];
  /** DER of the signed attributes re-tagged as SET (what was actually signed). */
  signedAttrsDer?: Uint8Array;
  signatureAlgorithm: string;
  signature: Uint8Array;
}

export interface ParsedSignedData {
  contentType: string;
  content?: Uint8Array;
  certificates: Uint8Array[];
  signers: ParsedSignerInfo[];
}

export function parseSignedData(input: Uint8Array): ParsedSignedData {
  const ci = der.expectTag(der.parse(input), TAG.SEQUENCE, "ContentInfo");
  if (der.readOid(ci.children[0]!) !== OID.signedData) throw new Error("cms: not SignedData");
  const sd = der.expectTag(ci.children[1]?.children[0], TAG.SEQUENCE, "SignedData");
  let i = 1; // skip version
  i++; // digestAlgorithms
  const encap = der.expectTag(sd.children[i++], TAG.SEQUENCE, "EncapsulatedContentInfo");
  const contentType = der.readOid(encap.children[0]!);
  const content = encap.children[1] ? der.readOctets(encap.children[1].children[0]!) : undefined;
  const certificates: Uint8Array[] = [];
  if (sd.children[i]?.tag === 0xa0) {
    for (const c of sd.children[i]!.children) if (c.tag === TAG.SEQUENCE) certificates.push(new Uint8Array(c.raw));
    i++;
  }
  if (sd.children[i]?.tag === 0xa1) i++; // crls
  const signerSet = der.expectTag(sd.children[i], TAG.SET, "signerInfos");
  const signers = signerSet.children.map((si): ParsedSignerInfo => {
    let j = 1;
    const sidNode = si.children[j++]!;
    const sid =
      sidNode.tag === TAG.SEQUENCE
        ? { issuerRaw: new Uint8Array(sidNode.children[0]!.raw), serialRaw: new Uint8Array(sidNode.children[1]!.raw) }
        : { subjectKeyIdentifier: new Uint8Array(sidNode.content) };
    const digestAlgorithm = der.readOid(si.children[j++]!.children[0]!);
    let signedAttrs: Attribute[] | undefined;
    let signedAttrsDer: Uint8Array | undefined;
    if (si.children[j]?.tag === 0xa0) {
      const node = si.children[j++]!;
      signedAttrs = node.children.map((a) => ({ oid: der.readOid(a.children[0]!), values: a.children[1]!.children }));
      signedAttrsDer = der.tlv(TAG.SET, node.content);
    }
    const signatureAlgorithm = der.readOid(si.children[j++]!.children[0]!);
    const signature = new Uint8Array(der.expectTag(si.children[j++], TAG.OCTET_STRING, "signature").content);
    return { sid, digestAlgorithm, signedAttrs, signedAttrsDer, signatureAlgorithm, signature };
  });
  return { contentType, content: content ? new Uint8Array(content) : undefined, certificates, signers };
}

export function findAttr(attrs: Attribute[] | undefined, oid: string): der.DerNode | undefined {
  return attrs?.find((a) => a.oid === oid)?.values[0];
}

function hashFromOid(o: string): "sha1" | "sha256" | "sha384" | "sha512" {
  const h = der.HASH_OID_TO_NAME[o];
  if (!h) throw new Error(`cms: unsupported digest ${o}`);
  return h;
}

function sigHash(sigOid: string, digestOid: string): string | null {
  switch (sigOid) {
    case OID.sha256WithRSA:
    case OID.ecdsaWithSHA256:
      return "sha256";
    case OID.sha384WithRSA:
    case OID.ecdsaWithSHA384:
      return "sha384";
    case OID.sha512WithRSA:
    case OID.ecdsaWithSHA512:
      return "sha512";
    case "1.2.840.113549.1.1.5": // sha1WithRSAEncryption
      return "sha1";
    case OID.ed25519:
      return null;
    case OID.rsaEncryption:
    case OID.ecPublicKey:
      return hashFromOid(digestOid);
    default:
      throw new Error(`cms: unsupported signature algorithm ${sigOid}`);
  }
}

/**
 * Verify one SignerInfo against a certificate. Checks the messageDigest
 * attribute against the content when signed attributes are present.
 */
export function verifySignerInfo(signer: ParsedSignerInfo, certDer: Uint8Array, content: Uint8Array | undefined, opts: { allowSha1?: boolean } = {}): boolean {
  const h = hashFromOid(signer.digestAlgorithm);
  if (h === "sha1" && !opts.allowSha1) throw new Error("cms: SHA-1 signatures not allowed");
  const pub = crypto.createPublicKey({ key: Buffer.from(certSpki(certDer)), format: "der", type: "spki" });
  let signedBytes: Uint8Array;
  if (signer.signedAttrsDer) {
    const md = findAttr(signer.signedAttrs, OID.messageDigest);
    if (!md || !content) return false;
    const actual = crypto.createHash(h).update(content).digest();
    const expected = Buffer.from(md.content);
    if (expected.length !== actual.length || !crypto.timingSafeEqual(actual, expected)) return false;
    signedBytes = signer.signedAttrsDer;
  } else {
    if (!content) return false;
    signedBytes = content;
  }
  const sh = sigHash(signer.signatureAlgorithm, signer.digestAlgorithm);
  if (sh === "sha1" && !opts.allowSha1) throw new Error("cms: SHA-1 signatures not allowed");
  return crypto.verify(sh, signedBytes, pub, signer.signature);
}

export function encodeAttribute(oid: string, ...values: Uint8Array[]): Uint8Array {
  return der.seq(der.oid(oid), der.setOf(...values));
}

export interface BuildSignedDataParams {
  content?: Uint8Array;
  contentType?: string;
  signerCertDer: Uint8Array;
  signerKey: LoadedPrivateKey;
  /** Extra signed attributes (contentType + messageDigest are added automatically). */
  signedAttrs?: Uint8Array[];
  certificates?: Uint8Array[];
}

export function buildSignedData(p: BuildSignedDataParams): Uint8Array {
  const contentType = p.contentType ?? OID.data;
  const content = p.content ?? new Uint8Array(0);
  const h = p.signerKey.info.hash;
  const digestOid = der.HASH_NAME_TO_OID[h];
  const attrs = [
    encodeAttribute(OID.contentType, der.oid(contentType)),
    encodeAttribute(OID.messageDigest, der.octet(new Uint8Array(crypto.createHash(h).update(content).digest()))),
    ...(p.signedAttrs ?? []),
  ];
  const signedAttrsSet = der.setOf(...attrs);
  const signature = signDer(p.signerKey, signedAttrsSet);
  const ias = certIssuerAndSerial(p.signerCertDer);
  const signerInfo = der.seq(
    der.int(1),
    der.seq(ias.issuerRaw, ias.serialRaw),
    der.seq(der.oid(digestOid), der.nul()),
    der.retag(signedAttrsSet, 0xa0),
    signatureAlgorithmIdentifier(p.signerKey.info),
    der.octet(signature),
  );
  const encap = p.content ? der.seq(der.oid(contentType), der.explicit(0, der.octet(content))) : der.seq(der.oid(contentType));
  const certs = p.certificates ?? [p.signerCertDer];
  const sd = der.seq(
    der.int(1),
    der.setOf(der.seq(der.oid(digestOid), der.nul())),
    encap,
    der.implicit(0, der.concat(...certs), true),
    der.setOf(signerInfo),
  );
  return der.seq(der.oid(OID.signedData), der.explicit(0, sd));
}

// ------------------------------------------------------------ EnvelopedData

export type ContentCipher = "aes-128-cbc" | "aes-256-cbc" | "des-ede3-cbc";
const CIPHER_OIDS: Record<ContentCipher, string> = { "aes-128-cbc": OID.aes128cbc, "aes-256-cbc": OID.aes256cbc, "des-ede3-cbc": OID.desEde3cbc };
const OID_CIPHERS: Record<string, { name: string; keyLen: number; ivLen: number }> = {
  [OID.aes128cbc]: { name: "aes-128-cbc", keyLen: 16, ivLen: 16 },
  [OID.aes192cbc]: { name: "aes-192-cbc", keyLen: 24, ivLen: 16 },
  [OID.aes256cbc]: { name: "aes-256-cbc", keyLen: 32, ivLen: 16 },
  [OID.desEde3cbc]: { name: "des-ede3-cbc", keyLen: 24, ivLen: 8 },
};

export function buildEnvelopedData(p: { content: Uint8Array; recipientCertDer: Uint8Array; cipher?: ContentCipher }): Uint8Array {
  const cipher = p.cipher ?? "aes-256-cbc";
  const info = OID_CIPHERS[CIPHER_OIDS[cipher]]!;
  const key = crypto.randomBytes(info.keyLen);
  const iv = crypto.randomBytes(info.ivLen);
  const c = crypto.createCipheriv(info.name, key, iv);
  const encrypted = Buffer.concat([c.update(p.content), c.final()]);
  const pub = crypto.createPublicKey({ key: Buffer.from(certSpki(p.recipientCertDer)), format: "der", type: "spki" });
  if (pub.asymmetricKeyType !== "rsa") throw new Error("cms: recipient must have an RSA key (key transport)");
  const encKey = crypto.publicEncrypt({ key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, key);
  const ias = certIssuerAndSerial(p.recipientCertDer);
  const ktri = der.seq(der.int(0), der.seq(ias.issuerRaw, ias.serialRaw), der.seq(der.oid(OID.rsaEncryption), der.nul()), der.octet(new Uint8Array(encKey)));
  const eci = der.seq(der.oid(OID.data), der.seq(der.oid(CIPHER_OIDS[cipher]), der.octet(new Uint8Array(iv))), der.implicit(0, new Uint8Array(encrypted)));
  const ed = der.seq(der.int(0), der.setOf(ktri), eci);
  return der.seq(der.oid(OID.envelopedData), der.explicit(0, ed));
}

/** Decrypt EnvelopedData addressed (by issuerAndSerial) to the given certificate. */
export function openEnvelopedData(input: Uint8Array, recipient: { certDer: Uint8Array; keyObject: crypto.KeyObject }): Uint8Array {
  return openEnvelopedDataDetailed(input, recipient).content;
}

export function openEnvelopedDataDetailed(
  input: Uint8Array,
  recipient: { certDer: Uint8Array; keyObject: crypto.KeyObject },
): { content: Uint8Array; cipher: ContentCipher } {
  const ci = der.expectTag(der.parse(input), TAG.SEQUENCE, "ContentInfo");
  if (der.readOid(ci.children[0]!) !== OID.envelopedData) throw new Error("cms: not EnvelopedData");
  const ed = der.expectTag(ci.children[1]?.children[0], TAG.SEQUENCE, "EnvelopedData");
  let i = 1;
  if (ed.children[i]?.tag === 0xa0) i++; // originatorInfo
  const ris = der.expectTag(ed.children[i++], TAG.SET, "recipientInfos");
  const eci = der.expectTag(ed.children[i++], TAG.SEQUENCE, "EncryptedContentInfo");
  const me = certIssuerAndSerial(recipient.certDer);
  let cek: Buffer | undefined;
  for (const ri of ris.children) {
    if (ri.tag !== TAG.SEQUENCE) continue; // only KeyTransRecipientInfo
    const rid = ri.children[1]!;
    if (rid.tag !== TAG.SEQUENCE) continue;
    if (!eqBytes(rid.children[0]!.raw, me.issuerRaw) || !eqBytes(rid.children[1]!.raw, me.serialRaw)) continue;
    const kea = der.readOid(ri.children[2]!.children[0]!);
    const encKey = Buffer.from(der.expectTag(ri.children[3], TAG.OCTET_STRING).content);
    if (kea === OID.rsaEncryption) cek = crypto.privateDecrypt({ key: recipient.keyObject, padding: crypto.constants.RSA_PKCS1_PADDING }, encKey);
    else if (kea === OID.rsaesOaep) cek = crypto.privateDecrypt({ key: recipient.keyObject, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, encKey);
    else throw new Error(`cms: unsupported key encryption algorithm ${kea}`);
    break;
  }
  if (!cek) throw new Error("cms: no recipientInfo for this certificate");
  const algNode = eci.children[1]!;
  const cipherOid = der.readOid(algNode.children[0]!);
  const cinfo = OID_CIPHERS[cipherOid];
  if (!cinfo) throw new Error("cms: unsupported content encryption algorithm");
  if (cek.length !== cinfo.keyLen) throw new Error("cms: decryption failed");
  const iv = der.readOctets(der.expectTag(algNode.children[1], TAG.OCTET_STRING, "iv"));
  if (iv.length !== cinfo.ivLen) throw new Error("cms: bad IV");
  const encNode = eci.children[2];
  if (!encNode || (encNode.tag !== 0x80 && encNode.tag !== 0xa0)) throw new Error("cms: missing encryptedContent");
  const encrypted = encNode.constructed ? der.concat(...encNode.children.map(der.readOctets)) : encNode.content;
  try {
    const d = crypto.createDecipheriv(cinfo.name, cek, iv);
    const content = new Uint8Array(Buffer.concat([d.update(encrypted), d.final()]));
    const cipher: ContentCipher = cipherOid === OID.desEde3cbc ? "des-ede3-cbc" : cipherOid === OID.aes128cbc ? "aes-128-cbc" : "aes-256-cbc";
    return { content, cipher };
  } catch {
    throw new Error("cms: decryption failed");
  }
}
