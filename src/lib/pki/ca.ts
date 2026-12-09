/**
 * Certificate authority creation (root / intermediate) and import of an
 * externally-signed intermediate.
 */
import crypto from "node:crypto";
import * as x509 from "./x509";
import { type KeyAlgorithm, generateCryptoKeyPair, loadPrivateKey, publicKeysEqual, randomSerialHex } from "./keys";
import { splitPemChain, toPem, verifyChain } from "./info";

export interface SubjectFields {
  commonName: string;
  organization?: string;
  organizationalUnit?: string;
  country?: string;
  state?: string;
  locality?: string;
  email?: string;
  serialNumber?: string;
}
/** Either an RFC 4514-style string ("CN=Root, O=Acme") or structured fields. */
export type Subject = string | SubjectFields;

export function buildName(subject: Subject): x509.Name {
  if (typeof subject === "string") {
    if (!subject.trim()) throw new Error("subject must not be empty");
    return new x509.Name(subject);
  }
  if (!subject.commonName?.trim()) throw new Error("subject.commonName is required");
  if (subject.country && !/^[A-Z]{2}$/.test(subject.country)) throw new Error("subject.country must be a 2-letter ISO code");
  const json: x509.JsonName = [];
  const add = (k: string, v?: string) => {
    if (v !== undefined && v !== "") json.push({ [k]: [v] });
  };
  add("C", subject.country);
  add("ST", subject.state);
  add("L", subject.locality);
  add("O", subject.organization);
  add("OU", subject.organizationalUnit);
  add("CN", subject.commonName);
  add("E", subject.email);
  add("2.5.4.5", subject.serialNumber);
  return new x509.Name(json);
}

export interface CaMaterial {
  certPem: string;
  keyPem: string;
  /** Certificates above this CA (issuer first, root last). Optional. */
  chainPem?: string;
  /** URLs embedded into certificates issued by this CA. */
  crlDistributionPoints?: string[];
  ocspUrls?: string[];
  caIssuerUrls?: string[];
}

export interface CreateCaParams {
  type: "root" | "intermediate";
  subject: Subject;
  keyAlgorithm: KeyAlgorithm;
  ttlDays: number;
  /** basicConstraints pathLenConstraint; omitted = unlimited. */
  pathLength?: number;
  /** For intermediates: sign with this parent. If omitted, a CSR is returned instead. */
  parent?: CaMaterial;
  /** Clock override for deterministic tests. */
  now?: Date;
}

export interface CreateCaResult {
  keyPem: string;
  /** Present for roots and parent-signed intermediates. */
  certPem?: string;
  /** Issuer chain (parent first) for parent-signed intermediates. */
  chainPem?: string;
  /** Present for intermediates without a parent (sign externally, then importSignedIntermediate). */
  csrPem?: string;
  serialHex?: string;
}

const DAY = 86_400_000;

function caKeyUsage() {
  return new x509.KeyUsagesExtension(
    x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign | x509.KeyUsageFlags.digitalSignature,
    true,
  );
}

function validatePathLength(p?: number) {
  if (p === undefined) return;
  if (!Number.isInteger(p) || p < 0 || p > 32) throw new Error("pathLength must be an integer 0..32");
}

export async function createCa(params: CreateCaParams): Promise<CreateCaResult> {
  if (!Number.isFinite(params.ttlDays) || params.ttlDays <= 0 || params.ttlDays > 36500) throw new Error("ttlDays must be in (0, 36500]");
  validatePathLength(params.pathLength);
  const name = buildName(params.subject);
  const { loaded, privateKeyPem } = await generateCryptoKeyPair(params.keyAlgorithm);
  const keys: CryptoKeyPair = { privateKey: loaded.cryptoKey, publicKey: loaded.publicCryptoKey };
  const now = params.now ?? new Date();
  const notBefore = new Date(Math.floor(now.getTime() / 1000) * 1000);
  const notAfter = new Date(notBefore.getTime() + params.ttlDays * DAY);
  const ski = await x509.SubjectKeyIdentifierExtension.create(keys.publicKey);

  if (params.type === "root") {
    if (params.parent) throw new Error("root CA cannot have a parent");
    const serialHex = randomSerialHex();
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: serialHex,
      name,
      notBefore,
      notAfter,
      keys,
      signingAlgorithm: loaded.info.signingAlgorithm,
      extensions: [
        new x509.BasicConstraintsExtension(true, params.pathLength, true),
        caKeyUsage(),
        ski,
        await x509.AuthorityKeyIdentifierExtension.create(keys.publicKey),
      ],
    });
    return { keyPem: privateKeyPem, certPem: toPem(cert), serialHex };
  }

  if (params.type !== "intermediate") throw new Error("type must be root or intermediate");

  if (!params.parent) {
    const csr = await x509.Pkcs10CertificateRequestGenerator.create({
      name,
      keys,
      signingAlgorithm: loaded.info.signingAlgorithm,
      extensions: [new x509.BasicConstraintsExtension(true, params.pathLength, true), caKeyUsage(), ski],
    });
    return { keyPem: privateKeyPem, csrPem: toPem(csr) };
  }

  // Parent-signed intermediate
  const parentCert = new x509.X509Certificate(params.parent.certPem);
  const parentKey = await loadPrivateKey(params.parent.keyPem);
  assertKeyMatchesCert(parentKey.publicKeyObject, parentCert);
  const parentBc = parentCert.getExtension(x509.BasicConstraintsExtension);
  if (!parentBc?.ca) throw new Error("parent certificate is not a CA");
  const parentKu = parentCert.getExtension(x509.KeyUsagesExtension);
  if (parentKu && !(parentKu.usages & x509.KeyUsageFlags.keyCertSign)) throw new Error("parent CA lacks keyCertSign");
  let pathLength = params.pathLength;
  if (parentBc.pathLength !== undefined) {
    if (parentBc.pathLength < 1) throw new Error("parent pathLength constraint forbids further intermediates");
    const max = parentBc.pathLength - 1;
    if (pathLength === undefined) pathLength = max;
    else if (pathLength > max) throw new Error(`pathLength ${pathLength} exceeds parent's allowance (${max})`);
  }
  if (now < parentCert.notBefore || now > parentCert.notAfter) throw new Error("parent CA is not currently valid");
  if (notAfter > parentCert.notAfter) throw new Error("intermediate validity exceeds parent CA notAfter");

  const serialHex = randomSerialHex();
  const extensions: x509.Extension[] = [
    new x509.BasicConstraintsExtension(true, pathLength, true),
    caKeyUsage(),
    ski,
    await x509.AuthorityKeyIdentifierExtension.create(parentKey.publicCryptoKey),
  ];
  if (params.parent.crlDistributionPoints?.length) extensions.push(new x509.CRLDistributionPointsExtension(params.parent.crlDistributionPoints));
  if (params.parent.ocspUrls?.length || params.parent.caIssuerUrls?.length)
    extensions.push(new x509.AuthorityInfoAccessExtension({ ocsp: params.parent.ocspUrls, caIssuers: params.parent.caIssuerUrls }));

  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serialHex,
    subject: name,
    issuer: parentCert.subjectName,
    notBefore,
    notAfter,
    publicKey: keys.publicKey,
    signingKey: parentKey.cryptoKey,
    signingAlgorithm: parentKey.info.signingAlgorithm,
    extensions,
  });
  const chainPem = [toPem(parentCert), ...(params.parent.chainPem ? splitPemChain(params.parent.chainPem) : [])].join("");
  return { keyPem: privateKeyPem, certPem: toPem(cert), chainPem, serialHex };
}

export function assertKeyMatchesCert(pub: crypto.KeyObject, cert: x509.X509Certificate): void {
  const certPub = crypto.createPublicKey({ key: Buffer.from(cert.publicKey.rawData), format: "der", type: "spki" });
  if (!publicKeysEqual(pub, certPub)) throw new Error("private key does not match certificate");
}

export interface ImportSignedIntermediateParams {
  keyPem: string;
  /** The intermediate certificate signed by the external parent. */
  certPem: string;
  /** Parent chain: issuer first, then up to (and optionally including) the root. */
  chainPem: string;
  /** Optional trust anchors when the chain does not end in a self-signed root. */
  trustedRootsPem?: string;
  now?: Date;
}

/**
 * Validate an externally-signed intermediate against the private key generated
 * by createCa({type:"intermediate"}) and its issuer chain.
 */
export async function importSignedIntermediate(params: ImportSignedIntermediateParams): Promise<{ certPem: string; chainPem: string; notAfter: Date; serialHex: string }> {
  const key = await loadPrivateKey(params.keyPem);
  const cert = new x509.X509Certificate(params.certPem);
  assertKeyMatchesCert(key.publicKeyObject, cert);
  const bc = cert.getExtension(x509.BasicConstraintsExtension);
  if (!bc?.ca) throw new Error("certificate is not a CA (basicConstraints CA:true missing)");
  const ku = cert.getExtension(x509.KeyUsagesExtension);
  if (ku && !(ku.usages & x509.KeyUsageFlags.keyCertSign)) throw new Error("certificate lacks keyCertSign");
  const chain = splitPemChain(params.chainPem);
  if (!chain.length) throw new Error("chainPem must contain the issuing certificate");
  const res = await verifyChain({ leafPem: params.certPem, chainPem: params.chainPem, trustedRootsPem: params.trustedRootsPem, now: params.now });
  if (!res.valid) throw new Error(`chain validation failed: ${res.errors.join("; ")}`);
  return { certPem: toPem(cert), chainPem: chain.join(""), notAfter: cert.notAfter, serialHex: cert.serialNumber.toLowerCase() };
}
