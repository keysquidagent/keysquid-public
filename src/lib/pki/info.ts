/**
 * Certificate inspection (for UI) and chain validation helpers.
 */
import crypto from "node:crypto";
import * as x509 from "./x509";
import { ensureCryptoProvider, keyAlgorithmOfPublicKey } from "./keys";

ensureCryptoProvider();

export const KEY_USAGE_FLAGS: Record<string, x509.KeyUsageFlags> = {
  digitalSignature: x509.KeyUsageFlags.digitalSignature,
  nonRepudiation: x509.KeyUsageFlags.nonRepudiation,
  keyEncipherment: x509.KeyUsageFlags.keyEncipherment,
  dataEncipherment: x509.KeyUsageFlags.dataEncipherment,
  keyAgreement: x509.KeyUsageFlags.keyAgreement,
  keyCertSign: x509.KeyUsageFlags.keyCertSign,
  cRLSign: x509.KeyUsageFlags.cRLSign,
  encipherOnly: x509.KeyUsageFlags.encipherOnly,
  decipherOnly: x509.KeyUsageFlags.decipherOnly,
};
export type KeyUsageName = keyof typeof KEY_USAGE_FLAGS;

export const EKU_OIDS = {
  serverAuth: "1.3.6.1.5.5.7.3.1",
  clientAuth: "1.3.6.1.5.5.7.3.2",
  codeSigning: "1.3.6.1.5.5.7.3.3",
  emailProtection: "1.3.6.1.5.5.7.3.4",
  timeStamping: "1.3.6.1.5.5.7.3.8",
  ocspSigning: "1.3.6.1.5.5.7.3.9",
} as const;
export type ExtendedKeyUsageName = keyof typeof EKU_OIDS;

export function splitPemChain(pem: string): string[] {
  const m = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  return m.map((s) => `${s.trim()}\n`);
}

export interface CertificateInfo {
  subject: string;
  issuer: string;
  commonName?: string;
  serialHex: string;
  notBefore: Date;
  notAfter: Date;
  sans: { dns: string[]; ip: string[]; email: string[]; uri: string[] };
  isCa: boolean;
  pathLength?: number;
  keyUsages: string[];
  extendedKeyUsages: string[];
  keyAlgorithm: string;
  signatureAlgorithm: string;
  fingerprints: { sha1: string; sha256: string };
  subjectKeyId?: string;
  authorityKeyId?: string;
  crlDistributionPoints: string[];
  ocspUrls: string[];
  caIssuerUrls: string[];
  selfSigned: boolean;
}

const colonHex = (b: Buffer) => b.toString("hex").toUpperCase().match(/.{2}/g)!.join(":");

export function parseCertificate(pem: string | Uint8Array): CertificateInfo {
  const cert = typeof pem === "string" ? new x509.X509Certificate(pem) : new x509.X509Certificate(new Uint8Array(pem));
  const raw = Buffer.from(cert.rawData);
  const sans = { dns: [] as string[], ip: [] as string[], email: [] as string[], uri: [] as string[] };
  const san = cert.getExtension(x509.SubjectAlternativeNameExtension);
  for (const n of san?.names.items ?? []) {
    if (n.type === "dns") sans.dns.push(n.value);
    else if (n.type === "ip") sans.ip.push(n.value);
    else if (n.type === "email") sans.email.push(n.value);
    else if (n.type === "url") sans.uri.push(n.value);
  }
  const bc = cert.getExtension(x509.BasicConstraintsExtension);
  const ku = cert.getExtension(x509.KeyUsagesExtension);
  const eku = cert.getExtension(x509.ExtendedKeyUsageExtension);
  const ski = cert.getExtension(x509.SubjectKeyIdentifierExtension);
  const aki = cert.getExtension(x509.AuthorityKeyIdentifierExtension);
  const cdp = cert.getExtension(x509.CRLDistributionPointsExtension);
  const aia = cert.getExtension(x509.AuthorityInfoAccessExtension);
  const ekuNames = Object.fromEntries(Object.entries(EKU_OIDS).map(([k, v]) => [v, k]));
  const crlUrls: string[] = [];
  for (const dp of cdp?.distributionPoints ?? []) {
    for (const gn of dp.distributionPoint?.fullName ?? []) if (gn.uniformResourceIdentifier) crlUrls.push(gn.uniformResourceIdentifier);
  }
  let keyAlgorithm: string;
  try {
    keyAlgorithm = keyAlgorithmOfPublicKey(new Uint8Array(cert.publicKey.rawData));
  } catch (e) {
    keyAlgorithm = `unsupported (${(e as Error).message})`;
  }
  return {
    subject: cert.subject,
    issuer: cert.issuer,
    commonName: cert.subjectName.getField("CN")[0],
    serialHex: cert.serialNumber.toLowerCase(),
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    sans,
    isCa: !!bc?.ca,
    pathLength: bc?.pathLength,
    keyUsages: ku ? Object.entries(KEY_USAGE_FLAGS).filter(([, f]) => ku.usages & f).map(([k]) => k) : [],
    extendedKeyUsages: (eku?.usages ?? []).map((u) => ekuNames[String(u)] ?? String(u)),
    keyAlgorithm,
    signatureAlgorithm: `${cert.signatureAlgorithm.name}${"hash" in cert.signatureAlgorithm && cert.signatureAlgorithm.hash ? `/${(cert.signatureAlgorithm.hash as Algorithm).name}` : ""}`,
    fingerprints: {
      sha1: colonHex(crypto.createHash("sha1").update(raw).digest()),
      sha256: colonHex(crypto.createHash("sha256").update(raw).digest()),
    },
    subjectKeyId: ski?.keyId,
    authorityKeyId: aki?.keyId,
    crlDistributionPoints: crlUrls,
    ocspUrls: (aia?.ocsp ?? []).map((g) => g.value),
    caIssuerUrls: (aia?.caIssuers ?? []).map((g) => g.value),
    selfSigned: Buffer.from(cert.subjectName.toArrayBuffer()).equals(Buffer.from(cert.issuerName.toArrayBuffer())),
  };
}

export interface VerifyChainParams {
  leafPem: string;
  /** Intermediates (issuer of leaf first), optionally ending with the root. Order is rebuilt if needed. */
  chainPem?: string;
  /** Trust anchors. If omitted, a self-signed certificate at the end of the supplied chain is trusted. */
  trustedRootsPem?: string;
  now?: Date;
}

export interface VerifyChainResult {
  valid: boolean;
  errors: string[];
  /** Subjects from leaf to anchor. */
  path: string[];
}

const nameBytes = (n: x509.Name) => Buffer.from(n.toArrayBuffer());

/**
 * RFC 5280-style path validation (subset): signature, validity, name chaining,
 * basicConstraints CA + pathLen, keyCertSign. Does not evaluate policies,
 * name constraints or revocation.
 */
export async function verifyChain(params: VerifyChainParams): Promise<VerifyChainResult> {
  const now = params.now ?? new Date();
  const errors: string[] = [];
  const leaf = new x509.X509Certificate(params.leafPem);
  const pool = splitPemChain(params.chainPem ?? "").map((p) => new x509.X509Certificate(p));
  const anchors = params.trustedRootsPem ? splitPemChain(params.trustedRootsPem).map((p) => new x509.X509Certificate(p)) : [];
  const isSelfSigned = (c: x509.X509Certificate) => nameBytes(c.subjectName).equals(nameBytes(c.issuerName));

  const path: x509.X509Certificate[] = [leaf];
  let current = leaf;
  let anchored = false;
  for (let depth = 0; depth < 10; depth++) {
    const isAnchor = anchors.some((a) => Buffer.from(a.rawData).equals(Buffer.from(current.rawData)));
    if (isAnchor) {
      anchored = true;
      break;
    }
    if (isSelfSigned(current) && current !== leaf) {
      if (!anchors.length) anchored = true;
      else errors.push(`self-signed root "${current.subject}" is not a trusted anchor`);
      break;
    }
    const want = nameBytes(current.issuerName);
    const candidates = [...pool, ...anchors].filter((c) => nameBytes(c.subjectName).equals(want) && c !== current);
    let issuer: x509.X509Certificate | undefined;
    for (const c of candidates) {
      if (await current.verify({ publicKey: c.publicKey, signatureOnly: true })) {
        issuer = c;
        break;
      }
    }
    if (!issuer) {
      if (isSelfSigned(current)) {
        // self-signed leaf; trust only if explicitly anchored
        errors.push("self-signed certificate is not trusted");
      } else errors.push(`no valid issuer found for "${current.subject}"`);
      break;
    }
    path.push(issuer);
    current = issuer;
  }
  if (!anchored && !errors.length) errors.push("chain does not terminate at a trust anchor");

  // per-certificate checks
  path.forEach((c, i) => {
    if (now < c.notBefore) errors.push(`"${c.subject}" is not yet valid`);
    if (now > c.notAfter) errors.push(`"${c.subject}" has expired`);
    if (i === 0) return;
    const bc = c.getExtension(x509.BasicConstraintsExtension);
    if (!bc?.ca) errors.push(`"${c.subject}" is not a CA`);
    const ku = c.getExtension(x509.KeyUsagesExtension);
    if (ku && !(ku.usages & x509.KeyUsageFlags.keyCertSign)) errors.push(`"${c.subject}" lacks keyCertSign`);
    // pathLen = max number of non-self-issued intermediates below this CA
    if (bc?.pathLength !== undefined) {
      const intermediatesBelow = i - 1;
      if (intermediatesBelow > bc.pathLength) errors.push(`pathLength constraint of "${c.subject}" violated`);
    }
  });
  // root self-signature
  const last = path[path.length - 1]!;
  if (path.length > 1 && isSelfSigned(last) && !(await last.verify({ publicKey: last.publicKey, signatureOnly: true })))
    errors.push(`root "${last.subject}" self-signature invalid`);

  return { valid: errors.length === 0, errors, path: path.map((c) => c.subject) };
}

/** PEM with exactly one trailing newline (x509's toString("pem") omits it). */
export function toPem(o: { toString(format: "pem"): string }): string {
  return `${o.toString("pem").trim()}\n`;
}
