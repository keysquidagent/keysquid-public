/**
 * SCEP server core (RFC 8894).
 *
 * Supported: GetCACaps, GetCACert, PKIOperation with PKCSReq (19, challenge
 * password) and RenewalReq (17, authenticated by an unexpired certificate
 * previously issued by this CA). CertPoll / GetCert / GetCRL are answered with
 * a FAILURE CertRep (badRequest) — issuance is synchronous so polling is never
 * needed.
 *
 * Crypto constraints (inherent to SCEP): requests are encrypted to the CA (or
 * RA) with RSA key transport, so the decrypting certificate must have an RSA
 * key. If the CA is EC, configure an RSA RA certificate (`ra`). Responses are
 * encrypted to the requester's signing certificate, which must also be RSA.
 *
 * HTTP binding: GET ?operation=GetCACaps|GetCACert, GET/POST ?operation=PKIOperation
 * (POST body = DER; GET `message` = base64). Responses use the content types
 * returned in `headers`.
 */
import crypto from "node:crypto";
import type { CaMaterial } from "./ca";
import { assertKeyMatchesCert } from "./ca";
import {
  type ContentCipher,
  buildCertsOnly,
  buildEnvelopedData,
  buildSignedData,
  certIssuerAndSerial,
  encodeAttribute,
  findAttr,
  openEnvelopedDataDetailed,
  parseSignedData,
  verifySignerInfo,
} from "./cms";
import * as der from "./der";
import type { HttpResponse } from "./http";
import { splitPemChain, toPem } from "./info";
import { type EstIssueOptions } from "./est";
import { issueCertificate } from "./issue";
import { loadPrivateKey } from "./keys";
import { PolicyError } from "./template";
import * as x509 from "./x509";

const { OID } = der;

export const SCEP_OID = {
  messageType: "2.16.840.1.113733.1.9.2",
  pkiStatus: "2.16.840.1.113733.1.9.3",
  failInfo: "2.16.840.1.113733.1.9.4",
  senderNonce: "2.16.840.1.113733.1.9.5",
  recipientNonce: "2.16.840.1.113733.1.9.6",
  transactionID: "2.16.840.1.113733.1.9.7",
} as const;

export const MessageType = { CertRep: 3, RenewalReq: 17, PKCSReq: 19, CertPoll: 20, GetCert: 21, GetCRL: 22 } as const;
export const PkiStatus = { SUCCESS: 0, FAILURE: 2, PENDING: 3 } as const;
export const FailInfo = { badAlg: 0, badMessageCheck: 1, badRequest: 2, badTime: 3, badCertId: 4 } as const;
export type FailInfoName = keyof typeof FailInfo;

export interface ScepConfig {
  ca: CaMaterial;
  /** Optional RA (RSA) used to decrypt requests and sign responses. */
  ra?: { certPem: string; keyPem: string };
  /** Is this serial (hex) revoked? Checked for RenewalReq signers. */
  isRevoked?: (serialHex: string) => Promise<boolean>;
  /** Validates the CSR challengePassword for PKCSReq and RenewalReq. Return true to allow. */
  verifyChallenge: (password: string | undefined, csr: x509.Pkcs10CertificateRequest) => boolean | Promise<boolean>;
  issue: EstIssueOptions;
  /** Accept SHA-1 signed requests (legacy clients). Default false. */
  allowSha1?: boolean;
  now?: Date;
}

/** Constant-time static challenge check helper for verifyChallenge. */
export function staticChallenge(expected: string): (pw: string | undefined) => boolean {
  const e = crypto.createHash("sha256").update(expected).digest();
  return (pw) => pw !== undefined && crypto.timingSafeEqual(crypto.createHash("sha256").update(pw).digest(), e);
}

export function scepGetCaCaps(): HttpResponse<string> {
  return {
    status: 200,
    headers: { "Content-Type": "text/plain" },
    body: ["AES", "POSTPKIOperation", "Renewal", "SHA-256", "SHA-512", "SCEPStandard"].join("\n"),
  };
}

export function scepGetCaCert(p: { caCertPem: string; chainPem?: string; raCertPem?: string }): HttpResponse<Uint8Array> {
  const caDer = der.pemDecode(p.caCertPem, "CERTIFICATE");
  if (!p.raCertPem && !p.chainPem) return { status: 200, headers: { "Content-Type": "application/x-x509-ca-cert" }, body: caDer };
  const certs = [
    ...(p.raCertPem ? [der.pemDecode(p.raCertPem, "CERTIFICATE")] : []),
    caDer,
    ...(p.chainPem ? splitPemChain(p.chainPem).map((c) => der.pemDecode(c, "CERTIFICATE")) : []),
  ];
  return { status: 200, headers: { "Content-Type": "application/x-x509-ca-ra-cert" }, body: buildCertsOnly(certs) };
}

/** Decode the GET form `message` parameter. */
export function scepDecodeGetMessage(message: string): Uint8Array {
  return new Uint8Array(Buffer.from(decodeURIComponent(message), "base64"));
}

const printableAttr = (oid: string, v: string) => encodeAttribute(oid, der.printable(v));

interface ResponderKeys {
  certDer: Uint8Array;
  key: Awaited<ReturnType<typeof loadPrivateKey>>;
  extraCerts: Uint8Array[];
}

async function responderKeys(cfg: ScepConfig): Promise<ResponderKeys> {
  const caDer = der.pemDecode(cfg.ca.certPem, "CERTIFICATE");
  if (cfg.ra) {
    const key = await loadPrivateKey(cfg.ra.keyPem);
    assertKeyMatchesCert(key.publicKeyObject, new x509.X509Certificate(cfg.ra.certPem));
    const raDer = der.pemDecode(cfg.ra.certPem, "CERTIFICATE");
    return { certDer: raDer, key, extraCerts: [raDer, caDer] };
  }
  const key = await loadPrivateKey(cfg.ca.keyPem);
  return { certDer: caDer, key, extraCerts: [caDer] };
}

function certRep(
  r: ResponderKeys,
  t: { transactionId: string; senderNonce?: Uint8Array },
  outcome: { status: "success"; envelopedCerts: Uint8Array } | { status: "failure"; failInfo: FailInfoName },
): HttpResponse<Uint8Array> {
  const attrs = [
    printableAttr(SCEP_OID.messageType, String(MessageType.CertRep)),
    printableAttr(SCEP_OID.pkiStatus, String(outcome.status === "success" ? PkiStatus.SUCCESS : PkiStatus.FAILURE)),
    printableAttr(SCEP_OID.transactionID, t.transactionId),
    encodeAttribute(SCEP_OID.senderNonce, der.octet(new Uint8Array(crypto.randomBytes(16)))),
  ];
  if (t.senderNonce) attrs.push(encodeAttribute(SCEP_OID.recipientNonce, der.octet(t.senderNonce)));
  if (outcome.status === "failure") attrs.push(printableAttr(SCEP_OID.failInfo, String(FailInfo[outcome.failInfo])));
  const body = buildSignedData({
    content: outcome.status === "success" ? outcome.envelopedCerts : undefined,
    signerCertDer: r.certDer,
    signerKey: r.key,
    signedAttrs: attrs,
    certificates: r.extraCerts,
  });
  return { status: 200, headers: { "Content-Type": "application/x-pki-message" }, body };
}

export interface ScepOperationResult extends HttpResponse<Uint8Array> {
  /** Details for audit logs. */
  outcome: { messageType?: number; transactionId?: string; status: "success" | "failure" | "rejected"; reason?: string; serialHex?: string };
}

/** Handle PKIOperation. `message` is the DER pkiMessage. */
export async function scepPkiOperation(cfg: ScepConfig, message: Uint8Array): Promise<ScepOperationResult> {
  const now = cfg.now ?? new Date();
  const bad = (reason: string): ScepOperationResult => ({
    status: 400,
    headers: { "Content-Type": "text/plain" },
    body: new TextEncoder().encode(reason),
    outcome: { status: "rejected", reason },
  });

  let sd: ReturnType<typeof parseSignedData>;
  try {
    sd = parseSignedData(message);
  } catch (e) {
    return bad(`malformed pkiMessage: ${(e as Error).message}`);
  }
  const signer = sd.signers[0];
  if (!signer || sd.signers.length !== 1 || !signer.signedAttrs) return bad("pkiMessage must have exactly one signer with signed attributes");
  const txNode = findAttr(signer.signedAttrs, SCEP_OID.transactionID);
  const mtNode = findAttr(signer.signedAttrs, SCEP_OID.messageType);
  const nonceNode = findAttr(signer.signedAttrs, SCEP_OID.senderNonce);
  if (!txNode || !mtNode) return bad("missing transactionID or messageType");
  const transactionId = der.readString(txNode);
  if (!/^[\x20-\x7e]{1,128}$/.test(transactionId)) return bad("invalid transactionID");
  const messageType = Number(der.readString(mtNode));
  const senderNonce = nonceNode ? new Uint8Array(nonceNode.content) : undefined;
  if (senderNonce && senderNonce.length !== 16) return bad("senderNonce must be 16 bytes");

  // Locate the signer certificate in the message.
  if (!("issuerRaw" in signer.sid)) return bad("signer must be identified by issuerAndSerialNumber");
  const sid = signer.sid;
  const signerCertDer = sd.certificates.find((c) => {
    const ias = certIssuerAndSerial(c);
    return Buffer.from(ias.issuerRaw).equals(Buffer.from(sid.issuerRaw)) && Buffer.from(ias.serialRaw).equals(Buffer.from(sid.serialRaw));
  });
  if (!signerCertDer) return bad("signer certificate not included");

  const r = await responderKeys(cfg);
  const tx = { transactionId, senderNonce };
  const fail = (failInfo: FailInfoName, reason: string): ScepOperationResult => ({
    ...certRep(r, tx, { status: "failure", failInfo }),
    outcome: { messageType, transactionId, status: "failure", reason },
  });

  let sigOk = false;
  try {
    sigOk = verifySignerInfo(signer, signerCertDer, sd.content, { allowSha1: cfg.allowSha1 });
  } catch (e) {
    return fail("badAlg", (e as Error).message);
  }
  if (!sigOk) return fail("badMessageCheck", "pkiMessage signature invalid");

  if (messageType !== MessageType.PKCSReq && messageType !== MessageType.RenewalReq) return fail("badRequest", `unsupported messageType ${messageType}`);
  if (!sd.content) return fail("badRequest", "missing pkcsPKIEnvelope");

  // Decrypt the CSR.
  let csrDer: Uint8Array;
  let cipher: ContentCipher;
  try {
    const opened = openEnvelopedDataDetailed(sd.content, { certDer: r.certDer, keyObject: r.key.keyObject });
    csrDer = opened.content;
    cipher = opened.cipher;
  } catch {
    return fail("badMessageCheck", "could not decrypt pkcsPKIEnvelope");
  }
  let csr: x509.Pkcs10CertificateRequest;
  try {
    csr = new x509.Pkcs10CertificateRequest(new Uint8Array(csrDer));
    if (!(await csr.verify())) return fail("badMessageCheck", "CSR signature invalid");
  } catch {
    return fail("badRequest", "invalid CSR");
  }

  const signerCert = new x509.X509Certificate(new Uint8Array(signerCertDer));
  if (messageType === MessageType.PKCSReq) {
    // Signer is the requester's transient self-signed cert; its key must be the CSR key.
    if (!Buffer.from(signerCert.publicKey.rawData).equals(Buffer.from(csr.publicKey.rawData))) return fail("badRequest", "signer key does not match CSR key");
    const pwAttr = csr.getAttribute(OID.challengePassword);
    let password: string | undefined;
    if (pwAttr) password = new x509.ChallengePasswordAttribute(pwAttr.rawData).password;
    if (!(await cfg.verifyChallenge(password, csr))) return fail("badRequest", "challenge password rejected");
  } else {
    // RenewalReq: signer must be a valid cert previously issued by this CA with the same subject.
    const caCert = new x509.X509Certificate(cfg.ca.certPem);
    if (!(await signerCert.verify({ publicKey: caCert.publicKey, signatureOnly: true }))) return fail("badCertId", "renewal signer not issued by this CA");
    if (now < signerCert.notBefore || now > signerCert.notAfter) return fail("badTime", "renewal signer certificate is not valid");
    if (!Buffer.from(signerCert.subjectName.toArrayBuffer()).equals(Buffer.from(csr.subjectName.toArrayBuffer())))
      return fail("badRequest", "renewal subject mismatch");
    // A revoked certificate must not be able to renew itself: renewals need the challenge too.
    const pwAttr = csr.getAttribute(OID.challengePassword);
    const password = pwAttr ? new x509.ChallengePasswordAttribute(pwAttr.rawData).password : undefined;
    if (!(await cfg.verifyChallenge(password, csr))) return fail("badRequest", "challenge password rejected (also required for renewal)");
    if (cfg.isRevoked && (await cfg.isRevoked(signerCert.serialNumber))) return fail("badCertId", "renewal signer certificate is revoked");
  }

  const requesterPub = crypto.createPublicKey({ key: Buffer.from(signerCert.publicKey.rawData), format: "der", type: "spki" });
  if (requesterPub.asymmetricKeyType !== "rsa") return fail("badAlg", "requester certificate must be RSA for key transport");

  let issued: Awaited<ReturnType<typeof issueCertificate>>;
  try {
    issued = await issueCertificate({ useCsrSubject: true, ...cfg.issue, now: cfg.issue.now ?? cfg.now, ca: cfg.ca, csrPem: toPem(csr) });
  } catch (e) {
    if (e instanceof PolicyError) return fail("badRequest", e.message);
    throw e;
  }
  const degenerate = buildCertsOnly([der.pemDecode(issued.certPem, "CERTIFICATE")]);
  const envelopedCerts = buildEnvelopedData({ content: degenerate, recipientCertDer: signerCertDer, cipher });
  return {
    ...certRep(r, tx, { status: "success", envelopedCerts }),
    outcome: { messageType, transactionId, status: "success", serialHex: issued.serialHex },
  };
}

// ------------------------------------------------------------------ client side (tests / agent self-checks)

export async function buildScepRequest(p: {
  csrPem: string;
  /** Requester private key (RSA) matching the CSR. */
  keyPem: string;
  /** Certificate requests are encrypted to (CA, or RA). */
  recipientCertPem: string;
  messageType?: 19 | 17;
  /** For RenewalReq: existing certificate to sign with. Otherwise a self-signed cert is generated. */
  signerCertPem?: string;
  transactionId?: string;
  cipher?: ContentCipher;
}): Promise<{ message: Uint8Array; signerCertPem: string; transactionId: string; senderNonce: Uint8Array }> {
  const key = await loadPrivateKey(p.keyPem);
  const csr = new x509.Pkcs10CertificateRequest(p.csrPem);
  let signerCertPem = p.signerCertPem;
  if (!signerCertPem) {
    const self = await x509.X509CertificateGenerator.createSelfSigned({
      name: csr.subjectName,
      keys: { privateKey: key.cryptoKey, publicKey: key.publicCryptoKey },
      signingAlgorithm: key.info.signingAlgorithm,
      notBefore: new Date(Date.now() - 60_000),
      notAfter: new Date(Date.now() + 86_400_000),
    });
    signerCertPem = toPem(self);
  }
  const signerDer = der.pemDecode(signerCertPem, "CERTIFICATE");
  const transactionId = p.transactionId ?? crypto.createHash("sha256").update(key.spkiDer).digest("hex");
  const senderNonce = new Uint8Array(crypto.randomBytes(16));
  const env = buildEnvelopedData({ content: new Uint8Array(csr.rawData), recipientCertDer: der.pemDecode(p.recipientCertPem, "CERTIFICATE"), cipher: p.cipher });
  const message = buildSignedData({
    content: env,
    signerCertDer: signerDer,
    signerKey: key,
    signedAttrs: [
      printableAttr(SCEP_OID.messageType, String(p.messageType ?? MessageType.PKCSReq)),
      printableAttr(SCEP_OID.transactionID, transactionId),
      encodeAttribute(SCEP_OID.senderNonce, der.octet(senderNonce)),
    ],
    certificates: [signerDer],
  });
  return { message, signerCertPem, transactionId, senderNonce };
}

export async function parseScepResponse(
  message: Uint8Array,
  p: { responderCertPem: string; requesterCertPem: string; requesterKeyPem: string },
): Promise<{ pkiStatus: number; failInfo?: number; transactionId: string; recipientNonce?: Uint8Array; certificatesPem: string[]; signatureValid: boolean }> {
  const sd = parseSignedData(message);
  const s = sd.signers[0]!;
  const signatureValid = verifySignerInfo(s, der.pemDecode(p.responderCertPem, "CERTIFICATE"), sd.content ?? new Uint8Array(0));
  const get = (o: string) => findAttr(s.signedAttrs, o);
  const pkiStatus = Number(der.readString(get(SCEP_OID.pkiStatus)!));
  const fi = get(SCEP_OID.failInfo);
  const rn = get(SCEP_OID.recipientNonce);
  let certificatesPem: string[] = [];
  if (sd.content) {
    const key = await loadPrivateKey(p.requesterKeyPem);
    const inner = openEnvelopedDataDetailed(sd.content, { certDer: der.pemDecode(p.requesterCertPem, "CERTIFICATE"), keyObject: key.keyObject }).content;
    certificatesPem = parseSignedData(inner).certificates.map((c) => der.pemEncode("CERTIFICATE", c));
  }
  return {
    pkiStatus,
    failInfo: fi ? Number(der.readString(fi)) : undefined,
    transactionId: der.readString(get(SCEP_OID.transactionID)!),
    recipientNonce: rn ? new Uint8Array(rn.content) : undefined,
    certificatesPem,
    signatureValid,
  };
}
