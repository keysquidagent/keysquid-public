/**
 * OCSP responder core (RFC 6960), hand-encoded DER.
 *
 * Flow: parseOcspRequest(der) → look up statuses → buildOcspResponse(...).
 * HTTP binding (RFC 6960 Appendix A): POST body = DER request with
 * Content-Type application/ocsp-request; GET /{url-encoded base64}. Response
 * Content-Type is application/ocsp-response.
 */
import crypto from "node:crypto";
import * as x509 from "./x509";
import { assertKeyMatchesCert } from "./ca";
import { type RevocationReason, REASON_CODES } from "./crl";
import * as der from "./der";
import { loadPrivateKey, normalizeSerialHex, signatureAlgorithmIdentifier, signDer } from "./keys";

const { OID, TAG } = der;
type HashName = "sha1" | "sha256" | "sha384" | "sha512";

export interface OcspCertId {
  hashAlgorithm: HashName;
  issuerNameHash: string;
  issuerKeyHash: string;
  serialHex: string;
  /** Original DER of the CertID, echoed in the response. */
  raw: Uint8Array;
}

export interface ParsedOcspRequest {
  certIds: OcspCertId[];
  /** Raw extnValue OCTET STRING contents of the nonce extension, if any. */
  nonce?: Uint8Array;
  signed: boolean;
}

export const MAX_OCSP_REQUESTS = 64;

export class OcspMalformedError extends Error {}

export function parseOcspRequest(input: Uint8Array): ParsedOcspRequest {
  try {
    const root = der.expectTag(der.parse(input), TAG.SEQUENCE, "OCSPRequest");
    const tbs = der.expectTag(root.children[0], TAG.SEQUENCE, "TBSRequest");
    let i = 0;
    if (tbs.children[i]?.tag === 0xa0) {
      const v = der.readInt(tbs.children[i]!.children[0]!);
      if (v !== 0n) throw new Error("unsupported OCSP request version");
      i++;
    }
    if (tbs.children[i]?.tag === 0xa1) i++; // requestorName
    const list = der.expectTag(tbs.children[i++], TAG.SEQUENCE, "requestList");
    if (list.children.length === 0) throw new Error("empty requestList");
    if (list.children.length > MAX_OCSP_REQUESTS) throw new Error("too many requests");
    let nonce: Uint8Array | undefined;
    const extsWrap = tbs.children[i];
    if (extsWrap?.tag === 0xa2) {
      const exts = der.expectTag(extsWrap.children[0], TAG.SEQUENCE, "requestExtensions");
      for (const ext of exts.children) {
        const id = der.readOid(ext.children[0]!);
        const valueNode = ext.children[ext.children.length - 1]!;
        if (id === OID.ocspNonce) {
          nonce = valueNode.content;
          if (nonce.length > 128) throw new Error("nonce too long");
        } else if (ext.children.length === 3 && ext.children[1]!.tag === TAG.BOOLEAN && ext.children[1]!.content[0]) {
          throw new Error(`unsupported critical extension ${id}`);
        }
      }
    }
    const certIds = list.children.map((req) => {
      const cid = der.expectTag(req.children[0], TAG.SEQUENCE, "CertID");
      const alg = der.readOid(der.expectTag(cid.children[0], TAG.SEQUENCE, "hashAlgorithm").children[0]!);
      const hashAlgorithm = der.HASH_OID_TO_NAME[alg];
      if (!hashAlgorithm) throw new Error(`unsupported CertID hash ${alg}`);
      return {
        hashAlgorithm,
        issuerNameHash: der.toHex(der.expectTag(cid.children[1], TAG.OCTET_STRING).content),
        issuerKeyHash: der.toHex(der.expectTag(cid.children[2], TAG.OCTET_STRING).content),
        serialHex: normalizeSerialHex(der.toHex(der.expectTag(cid.children[3], TAG.INTEGER).content)),
        raw: new Uint8Array(cid.raw),
      };
    });
    return { certIds, nonce, signed: root.children[1]?.tag === 0xa0 };
  } catch (e) {
    throw new OcspMalformedError(`malformed OCSP request: ${(e as Error).message}`);
  }
}

/** Decode the GET form: the path component after the responder URL. */
export function decodeOcspGetRequest(pathComponent: string): Uint8Array {
  return new Uint8Array(Buffer.from(decodeURIComponent(pathComponent), "base64"));
}

export type OcspStatus =
  | "good"
  | "unknown"
  | { status: "good" }
  | { status: "unknown" }
  | { status: "revoked"; revokedAt: Date; reason?: RevocationReason };

export type OcspStatusLookup = (serialHex: string) => OcspStatus | Promise<OcspStatus>;

export interface BuildOcspResponseParams {
  /** Issuing CA whose certificates are being queried. */
  ca: { certPem: string; keyPem?: string };
  request: ParsedOcspRequest;
  statuses: OcspStatusLookup;
  producedAt: Date;
  /** Defaults to producedAt. */
  thisUpdate?: Date;
  nextUpdate?: Date;
  /**
   * Delegated responder (RFC 6960 §4.2.2.2): cert issued by `ca` with the
   * id-kp-OCSPSigning EKU. If omitted, the CA key signs (ca.keyPem required).
   */
  responder?: { certPem: string; keyPem: string };
}

export type OcspErrorStatus = "malformedRequest" | "internalError" | "tryLater" | "sigRequired" | "unauthorized";
const ERROR_CODES: Record<OcspErrorStatus, number> = { malformedRequest: 1, internalError: 2, tryLater: 3, sigRequired: 5, unauthorized: 6 };

export function buildOcspErrorResponse(status: OcspErrorStatus): Uint8Array {
  return der.seq(der.enumerated(ERROR_CODES[status]));
}

function spkiKeyBits(spkiDer: Uint8Array): Uint8Array {
  const spki = der.parse(spkiDer);
  const bits = der.expectTag(spki.children[1], TAG.BIT_STRING, "subjectPublicKey");
  return bits.content.subarray(1);
}

const hash = (alg: HashName, data: Uint8Array) => new Uint8Array(crypto.createHash(alg).update(data).digest());

export async function buildOcspResponse(p: BuildOcspResponseParams): Promise<Uint8Array> {
  const caCert = new x509.X509Certificate(p.ca.certPem);
  const caName = new Uint8Array(caCert.subjectName.toArrayBuffer());
  const caKeyBits = spkiKeyBits(new Uint8Array(caCert.publicKey.rawData));

  let signerCert: x509.X509Certificate;
  let signerKeyPem: string;
  const extraCerts: Uint8Array[] = [];
  if (p.responder) {
    signerCert = new x509.X509Certificate(p.responder.certPem);
    signerKeyPem = p.responder.keyPem;
    const eku = signerCert.getExtension(x509.ExtendedKeyUsageExtension);
    if (!eku?.usages.map(String).includes(x509.ExtendedKeyUsage.ocspSigning)) throw new Error("responder certificate lacks id-kp-OCSPSigning");
    if (!(await signerCert.verify({ publicKey: caCert.publicKey, signatureOnly: true }))) throw new Error("responder certificate not issued by CA");
    extraCerts.push(new Uint8Array(signerCert.rawData));
  } else {
    if (!p.ca.keyPem) throw new Error("ca.keyPem or responder is required");
    signerCert = caCert;
    signerKeyPem = p.ca.keyPem;
  }
  const key = await loadPrivateKey(signerKeyPem);
  assertKeyMatchesCert(key.publicKeyObject, signerCert);

  const thisUpdate = p.thisUpdate ?? p.producedAt;
  const responses: Uint8Array[] = [];
  for (const cid of p.request.certIds) {
    const matchesIssuer =
      der.toHex(hash(cid.hashAlgorithm, caName)) === cid.issuerNameHash && der.toHex(hash(cid.hashAlgorithm, caKeyBits)) === cid.issuerKeyHash;
    const raw: OcspStatus = matchesIssuer ? await p.statuses(cid.serialHex) : "unknown";
    const st: Exclude<OcspStatus, string> = typeof raw === "string" ? { status: raw } : raw;
    let certStatus: Uint8Array;
    if (st.status === "good") certStatus = Uint8Array.of(0x80, 0x00);
    else if (st.status === "unknown") certStatus = Uint8Array.of(0x82, 0x00);
    else {
      const inner = [der.generalizedTime(st.revokedAt)];
      if (st.reason && st.reason !== "unspecified") inner.push(der.explicit(0, der.enumerated(REASON_CODES[st.reason])));
      certStatus = der.tlv(0xa1, der.concat(...inner));
    }
    const parts = [cid.raw, certStatus, der.generalizedTime(thisUpdate)];
    if (p.nextUpdate) parts.push(der.explicit(0, der.generalizedTime(p.nextUpdate)));
    responses.push(der.seq(...parts));
  }

  const responderId = der.explicit(2, der.octet(hash("sha1", spkiKeyBits(key.spkiDer))));
  const rdParts = [responderId, der.generalizedTime(p.producedAt), der.seq(...responses)];
  if (p.request.nonce) {
    rdParts.push(der.explicit(1, der.seq(der.seq(der.oid(OID.ocspNonce), der.octet(p.request.nonce)))));
  }
  const tbs = der.seq(...rdParts);
  const sig = signDer(key, tbs);
  const basicParts = [tbs, signatureAlgorithmIdentifier(key.info), der.bitString(sig)];
  if (extraCerts.length) basicParts.push(der.explicit(0, der.seq(...extraCerts)));
  const basic = der.seq(...basicParts);
  return der.seq(der.enumerated(0), der.explicit(0, der.seq(der.oid(OID.ocspBasic), der.octet(basic))));
}

// ------------------------------------------------------------- client side

/** Build an (unsigned) OCSP request — useful for tests and health checks. */
export function buildOcspRequest(params: { issuerCertPem: string; serialHexes: string[]; nonce?: Uint8Array; hashAlgorithm?: HashName }): Uint8Array {
  const issuer = new x509.X509Certificate(params.issuerCertPem);
  const alg = params.hashAlgorithm ?? "sha1";
  const nameHash = hash(alg, new Uint8Array(issuer.subjectName.toArrayBuffer()));
  const keyHash = hash(alg, spkiKeyBits(new Uint8Array(issuer.publicKey.rawData)));
  const reqs = params.serialHexes.map((s) =>
    der.seq(der.seq(der.seq(der.oid(der.HASH_NAME_TO_OID[alg]), der.nul()), der.octet(nameHash), der.octet(keyHash), der.int(der.fromHex(s)))),
  );
  const tbsParts = [der.seq(...reqs)];
  if (params.nonce) tbsParts.push(der.explicit(2, der.seq(der.seq(der.oid(OID.ocspNonce), der.octet(der.octet(params.nonce))))));
  return der.seq(der.seq(...tbsParts));
}

export interface ParsedOcspResponse {
  status: number;
  producedAt?: Date;
  responses: { serialHex: string; status: "good" | "revoked" | "unknown"; revokedAt?: Date; reasonCode?: number; thisUpdate: Date; nextUpdate?: Date }[];
  nonce?: Uint8Array;
  signatureValid?: boolean;
}

/** Parse (and optionally verify against the signer's cert) an OCSP response. */
export async function parseOcspResponse(input: Uint8Array, signerCertPem?: string): Promise<ParsedOcspResponse> {
  const root = der.parse(input);
  const status = Number(der.readInt(root.children[0]!));
  if (status !== 0) return { status, responses: [] };
  const rb = root.children[1]!.children[0]!;
  const basic = der.parse(rb.children[1]!.content);
  const tbs = basic.children[0]!;
  let i = 0;
  if (tbs.children[0]!.tag === 0xa0) i++;
  i++; // responderID
  const producedAt = der.readTime(tbs.children[i++]!);
  const responses = tbs.children[i++]!.children.map((sr) => {
    const cid = sr.children[0]!;
    const cs = sr.children[1]!;
    const out: ParsedOcspResponse["responses"][number] = {
      serialHex: normalizeSerialHex(der.toHex(cid.children[3]!.content)),
      status: cs.tag === 0x80 ? "good" : cs.tag === 0xa1 ? "revoked" : "unknown",
      thisUpdate: der.readTime(sr.children[2]!),
    };
    if (cs.tag === 0xa1) {
      out.revokedAt = der.readTime(cs.children[0]!);
      if (cs.children[1]) out.reasonCode = Number(der.readInt(cs.children[1].children[0]!));
    }
    const nu = sr.children.find((c) => c.tag === 0xa0);
    if (nu) out.nextUpdate = der.readTime(nu.children[0]!);
    return out;
  });
  let nonce: Uint8Array | undefined;
  const ext = tbs.children[i];
  if (ext?.tag === 0xa1) {
    for (const e of ext.children[0]!.children) if (der.readOid(e.children[0]!) === OID.ocspNonce) nonce = e.children[e.children.length - 1]!.content;
  }
  let signatureValid: boolean | undefined;
  if (signerCertPem) {
    const cert = new x509.X509Certificate(signerCertPem);
    const pub = crypto.createPublicKey({ key: Buffer.from(cert.publicKey.rawData), format: "der", type: "spki" });
    const algOid = der.readOid(basic.children[1]!.children[0]!);
    const h = algOid === OID.ecdsaWithSHA384 ? "sha384" : algOid === OID.sha512WithRSA || algOid === OID.ecdsaWithSHA512 ? "sha512" : algOid === OID.ed25519 ? null : "sha256";
    signatureValid = crypto.verify(h, tbs.raw, pub, basic.children[2]!.content.subarray(1));
  }
  return { status, producedAt, responses, nonce, signatureValid };
}
