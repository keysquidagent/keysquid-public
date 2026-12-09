/**
 * EST (RFC 7030) — minimal server operations: /cacerts, /simpleenroll,
 * /simplereenroll. Transport security and client authentication (TLS client
 * cert or HTTP basic) are the caller's responsibility; pass the authenticated
 * client certificate as `currentCertPem` for re-enrollment.
 *
 * Not implemented: /csrattrs (callers should answer 204), /serverkeygen,
 * /fullcmc, tls-unique channel binding.
 */
import * as x509 from "./x509";
import type { CaMaterial } from "./ca";
import { buildCertsOnly } from "./cms";
import { pemDecode, pemEncode } from "./der";
import { type HttpResponse, base64Wrapped, decodeBase64Body, textResponse } from "./http";
import { splitPemChain } from "./info";
import { type IssueCertificateParams, issueCertificate } from "./issue";
import { PolicyError } from "./template";

const PKCS7_HEADERS = {
  "Content-Type": "application/pkcs7-mime; smime-type=certs-only",
  "Content-Transfer-Encoding": "base64",
};

export type EstIssueOptions = Omit<IssueCertificateParams, "ca" | "csrPem" | "generateKey">;

/** GET /.well-known/est/cacerts */
export function estCaCerts(p: { caCertPem: string; chainPem?: string }): HttpResponse<string> {
  const ders = [p.caCertPem, ...(p.chainPem ? splitPemChain(p.chainPem) : [])].map((c) => pemDecode(c, "CERTIFICATE"));
  return { status: 200, headers: { "Content-Type": "application/pkcs7-mime", "Content-Transfer-Encoding": "base64" }, body: base64Wrapped(buildCertsOnly(ders)) };
}

function csrPemFromBody(body: string | Uint8Array): string {
  return pemEncode("CERTIFICATE REQUEST", decodeBase64Body(body));
}

async function enroll(csrPem: string, ca: CaMaterial, issue: EstIssueOptions): Promise<HttpResponse<string>> {
  try {
    const res = await issueCertificate({ useCsrSubject: true, ...issue, ca, csrPem });
    return { status: 200, headers: PKCS7_HEADERS, body: base64Wrapped(buildCertsOnly([pemDecode(res.certPem, "CERTIFICATE")])) };
  } catch (e) {
    if (e instanceof PolicyError) return textResponse(400, e.message);
    throw e;
  }
}

/** POST /.well-known/est/simpleenroll (body: base64 PKCS#10). */
export async function estSimpleEnroll(p: { body: string | Uint8Array; ca: CaMaterial; issue: EstIssueOptions }): Promise<HttpResponse<string>> {
  let csrPem: string;
  try {
    csrPem = csrPemFromBody(p.body);
    new x509.Pkcs10CertificateRequest(csrPem);
  } catch (e) {
    return textResponse(400, `invalid PKCS#10: ${(e as Error).message}`);
  }
  return enroll(csrPem, p.ca, p.issue);
}

function sanSet(ext: x509.Extension | null | undefined): string {
  if (!ext) return "";
  const san = new x509.SubjectAlternativeNameExtension(ext.rawData);
  return san.names.items
    .map((n) => `${n.type}:${n.value.toLowerCase()}`)
    .sort()
    .join(",");
}

/**
 * POST /.well-known/est/simplereenroll. `currentCertPem` is the certificate the
 * client authenticated with; the CSR subject and SANs must be identical
 * (RFC 7030 §4.2.2) and the current cert must have been issued by this CA.
 */
export async function estSimpleReenroll(p: { body: string | Uint8Array; ca: CaMaterial; currentCertPem: string; issue: EstIssueOptions; now?: Date }): Promise<HttpResponse<string>> {
  let csr: x509.Pkcs10CertificateRequest;
  let csrPem: string;
  try {
    csrPem = csrPemFromBody(p.body);
    csr = new x509.Pkcs10CertificateRequest(csrPem);
  } catch (e) {
    return textResponse(400, `invalid PKCS#10: ${(e as Error).message}`);
  }
  const current = new x509.X509Certificate(p.currentCertPem);
  const caCert = new x509.X509Certificate(p.ca.certPem);
  if (!(await current.verify({ publicKey: caCert.publicKey, signatureOnly: true }))) return textResponse(403, "current certificate was not issued by this CA");
  const now = p.now ?? new Date();
  if (now > current.notAfter) return textResponse(403, "current certificate has expired");
  if (!Buffer.from(csr.subjectName.toArrayBuffer()).equals(Buffer.from(current.subjectName.toArrayBuffer())))
    return textResponse(400, "CSR subject must match the certificate being renewed");
  const csrSan = csr.extensions.find((e) => e.type === "2.5.29.17");
  const curSan = current.extensions.find((e) => e.type === "2.5.29.17");
  if (sanSet(csrSan) !== sanSet(curSan)) return textResponse(400, "CSR subjectAltName must match the certificate being renewed");
  return enroll(csrPem, p.ca, { ...p.issue, now: p.now ?? p.issue.now });
}
