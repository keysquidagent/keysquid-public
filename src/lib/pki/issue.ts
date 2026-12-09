/**
 * Leaf certificate issuance with strict template enforcement.
 */
import crypto from "node:crypto";
import net from "node:net";
import * as x509 from "./x509";
import { type CaMaterial, assertKeyMatchesCert } from "./ca";
import { EKU_OIDS, type ExtendedKeyUsageName, KEY_USAGE_FLAGS, type KeyUsageName, splitPemChain, toPem } from "./info";
import { type KeyAlgorithm, generateCryptoKeyPair, keyAlgorithmOfPublicKey, loadPrivateKey, publicKeysEqual, randomSerialHex } from "./keys";
import { type CertificateTemplate, PolicyError, enforceKeyAlgorithm, enforceNames, enforceUsages, validateDnsName } from "./template";

export interface SubjectAltNames {
  dns?: string[];
  ip?: string[];
  email?: string[];
  uri?: string[];
}

export interface IssueCertificateParams {
  ca: CaMaterial;
  /** PEM PKCS#10 request. Mutually exclusive with generateKey. */
  csrPem?: string;
  /** Generate a fresh key pair server-side (returned as keyPem). */
  generateKey?: KeyAlgorithm;
  /** Defaults to the CSR's CN when a CSR is supplied. */
  commonName?: string;
  /** Defaults to the CSR's SAN extension when a CSR is supplied and sans is omitted. */
  sans?: SubjectAltNames;
  /** Extra subject fields (O, OU, C...) as RFC 4514 string fragments, e.g. "O=Acme, C=US". */
  subjectSuffix?: string;
  /** Copy the CSR subject DN verbatim (CN must still pass the template). Ignores commonName/subjectSuffix. */
  useCsrSubject?: boolean;
  keyUsages?: KeyUsageName[];
  extendedKeyUsages?: ExtendedKeyUsageName[];
  ttlDays?: number;
  notAfter?: Date;
  /** Defaults to now. */
  notBefore?: Date;
  template?: CertificateTemplate;
  now?: Date;
}

export interface IssueCertificateResult {
  certPem: string;
  /** Issuing CA followed by its chain (no leaf). */
  chainPem: string;
  serialHex: string;
  notBefore: Date;
  notAfter: Date;
  keyPem?: string;
}

const DAY = 86_400_000;

function csrSans(csr: x509.Pkcs10CertificateRequest): Required<SubjectAltNames> {
  const out = { dns: [] as string[], ip: [] as string[], email: [] as string[], uri: [] as string[] };
  const ext = csr.getExtension(x509.SubjectAlternativeNameExtension.NAME) ?? csr.extensions.find((e) => e.type === "2.5.29.17");
  if (!ext) return out;
  const san = ext instanceof x509.SubjectAlternativeNameExtension ? ext : new x509.SubjectAlternativeNameExtension(ext.rawData);
  for (const n of san.names.items) {
    if (n.type === "dns") out.dns.push(n.value);
    else if (n.type === "ip") out.ip.push(n.value);
    else if (n.type === "email") out.email.push(n.value);
    else if (n.type === "url") out.uri.push(n.value);
    else throw new PolicyError(`unsupported SAN type in CSR: ${n.type}`);
  }
  return out;
}

export async function parseAndVerifyCsr(csrPem: string): Promise<x509.Pkcs10CertificateRequest> {
  let csr: x509.Pkcs10CertificateRequest;
  try {
    csr = new x509.Pkcs10CertificateRequest(csrPem);
  } catch (e) {
    throw new PolicyError(`invalid CSR: ${(e as Error).message}`);
  }
  let ok = false;
  try {
    ok = await csr.verify();
  } catch {
    ok = false;
  }
  if (!ok) throw new PolicyError("CSR signature verification failed");
  return csr;
}

function escapeRdn(v: string): string {
  return v.replace(/([,+"\\<>;=])/g, "\\$1").replace(/^([ #])/, "\\$1").replace(/ $/, "\\ ");
}

export async function issueCertificate(p: IssueCertificateParams): Promise<IssueCertificateResult> {
  const now = p.now ?? new Date();
  const t = p.template;
  if (!!p.csrPem === !!p.generateKey) throw new Error("exactly one of csrPem or generateKey is required");

  // --- CA material
  const caCert = new x509.X509Certificate(p.ca.certPem);
  const caKey = await loadPrivateKey(p.ca.keyPem);
  assertKeyMatchesCert(caKey.publicKeyObject, caCert);
  const caBc = caCert.getExtension(x509.BasicConstraintsExtension);
  if (!caBc?.ca) throw new Error("issuing certificate is not a CA");
  const caKu = caCert.getExtension(x509.KeyUsagesExtension);
  if (caKu && !(caKu.usages & x509.KeyUsageFlags.keyCertSign)) throw new Error("issuing CA lacks keyCertSign");
  if (now < caCert.notBefore || now > caCert.notAfter) throw new Error("issuing CA is not currently valid");

  // --- subject public key
  let publicKey: x509.PublicKey;
  let keyPem: string | undefined;
  let csr: x509.Pkcs10CertificateRequest | undefined;
  if (p.csrPem) {
    csr = await parseAndVerifyCsr(p.csrPem);
    publicKey = csr.publicKey;
  } else {
    const g = await generateCryptoKeyPair(p.generateKey!);
    keyPem = g.privateKeyPem;
    publicKey = await x509.PublicKey.create(g.loaded.publicCryptoKey);
  }
  const subjectKeyAlg = keyAlgorithmOfPublicKey(new Uint8Array(publicKey.rawData));
  if (t) enforceKeyAlgorithm(subjectKeyAlg, t);
  const subjectSpki = crypto.createPublicKey({ key: Buffer.from(publicKey.rawData), format: "der", type: "spki" });
  if (publicKeysEqual(subjectSpki, caKey.publicKeyObject)) throw new PolicyError("subject key must differ from CA key");

  // --- names
  if (p.useCsrSubject && !csr) throw new Error("useCsrSubject requires csrPem");
  if (csr && csr.subjectName.getField("CN").length > 1) throw new PolicyError("the CSR has more than one common name");
  const commonName = p.useCsrSubject ? csr!.subjectName.getField("CN")[0] : (p.commonName ?? csr?.subjectName.getField("CN")[0]);
  const fromCsr = csr ? csrSans(csr) : { dns: [], ip: [], email: [], uri: [] };
  const sans = {
    dns: (p.sans?.dns ?? (p.sans ? [] : fromCsr.dns)).map((d) => validateDnsName(d)),
    ip: (p.sans?.ip ?? (p.sans ? [] : fromCsr.ip)).map((ip) => {
      if (!net.isIP(ip)) throw new PolicyError(`invalid IP SAN ${ip}`);
      return ip;
    }),
    email: (p.sans?.email ?? (p.sans ? [] : fromCsr.email)).map((e) => {
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) throw new PolicyError(`invalid email SAN ${e}`);
      return e;
    }),
    uri: (p.sans?.uri ?? (p.sans ? [] : fromCsr.uri)).map((u) => {
      try {
        new URL(u);
      } catch {
        throw new PolicyError(`invalid URI SAN ${u}`);
      }
      return u;
    }),
  };
  if (!commonName && !sans.dns.length && !sans.ip.length && !sans.email.length && !sans.uri.length)
    throw new PolicyError("certificate needs a common name or at least one SAN");
  if (commonName !== undefined && (commonName.length === 0 || commonName.length > 64)) throw new PolicyError("common name must be 1..64 characters");
  if (t) enforceNames({ commonName, ...sans }, t);

  // --- usages
  const keyUsages = p.keyUsages ?? ["digitalSignature", "keyEncipherment"];
  const ekus = p.extendedKeyUsages ?? [];
  for (const u of keyUsages) if (!(u in KEY_USAGE_FLAGS)) throw new PolicyError(`unknown key usage ${u}`);
  for (const u of ekus) if (!(u in EKU_OIDS)) throw new PolicyError(`unknown extended key usage ${u}`);
  if (keyUsages.includes("keyCertSign") || keyUsages.includes("cRLSign")) throw new PolicyError("leaf certificates cannot have keyCertSign/cRLSign");
  if (t) enforceUsages(keyUsages, ekus, t);

  // --- validity
  const notBefore = new Date(Math.floor((p.notBefore ?? now).getTime() / 1000) * 1000);
  let notAfter: Date;
  if (p.notAfter) notAfter = new Date(Math.floor(p.notAfter.getTime() / 1000) * 1000);
  else if (p.ttlDays !== undefined) {
    if (!(p.ttlDays > 0)) throw new PolicyError("ttlDays must be > 0");
    notAfter = new Date(notBefore.getTime() + p.ttlDays * DAY);
  } else throw new PolicyError("ttlDays or notAfter is required");
  if (notAfter <= notBefore) throw new PolicyError("notAfter must be after notBefore");
  if (notBefore < caCert.notBefore) throw new PolicyError("notBefore precedes CA notBefore");
  if (notAfter > caCert.notAfter) throw new PolicyError("requested validity exceeds CA notAfter");
  if (t?.maxTtlDays !== undefined && notAfter.getTime() - notBefore.getTime() > t.maxTtlDays * DAY)
    throw new PolicyError(`requested TTL exceeds template maximum of ${t.maxTtlDays} days`);

  // --- build
  // The subject is built from the validated CN only (plus a configured suffix), never copied from the CSR:
  // O/OU/extra CNs in a CSR could otherwise smuggle group claims (e.g. O=system:masters) past the template.
  const subjectStr = [commonName ? `CN=${escapeRdn(commonName)}` : "", p.subjectSuffix ?? ""].filter(Boolean).join(", ");
  const subjectName = subjectStr ? new x509.Name(subjectStr) : new x509.Name([]);
  const extensions: x509.Extension[] = [
    new x509.BasicConstraintsExtension(false, undefined, true),
    new x509.KeyUsagesExtension(keyUsages.reduce((a, u) => a | KEY_USAGE_FLAGS[u]!, 0), true),
    await x509.SubjectKeyIdentifierExtension.create(publicKey),
    await x509.AuthorityKeyIdentifierExtension.create(caKey.publicCryptoKey),
  ];
  if (ekus.length) extensions.push(new x509.ExtendedKeyUsageExtension(ekus.map((u) => EKU_OIDS[u]), false));
  const gn: x509.JsonGeneralName[] = [
    ...sans.dns.map((v) => ({ type: "dns" as const, value: v })),
    ...sans.ip.map((v) => ({ type: "ip" as const, value: v })),
    ...sans.email.map((v) => ({ type: "email" as const, value: v })),
    ...sans.uri.map((v) => ({ type: "url" as const, value: v })),
  ];
  // RFC 5280: SAN must be critical when the subject is empty.
  if (gn.length) extensions.push(new x509.SubjectAlternativeNameExtension(gn, !subjectStr));
  if (p.ca.crlDistributionPoints?.length) extensions.push(new x509.CRLDistributionPointsExtension(p.ca.crlDistributionPoints));
  if (p.ca.ocspUrls?.length || p.ca.caIssuerUrls?.length)
    extensions.push(new x509.AuthorityInfoAccessExtension({ ocsp: p.ca.ocspUrls, caIssuers: p.ca.caIssuerUrls }));

  const serialHex = randomSerialHex();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: serialHex,
    subject: subjectName,
    issuer: caCert.subjectName,
    notBefore,
    notAfter,
    publicKey,
    signingKey: caKey.cryptoKey,
    signingAlgorithm: caKey.info.signingAlgorithm,
    extensions,
  });
  const chainPem = [toPem(caCert), ...(p.ca.chainPem ? splitPemChain(p.ca.chainPem) : [])].join("");
  return { certPem: toPem(cert), chainPem, serialHex, notBefore, notAfter, keyPem };
}
