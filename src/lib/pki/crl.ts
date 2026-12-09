/**
 * X.509 v2 CRL generation (RFC 5280 §5).
 */
import * as x509 from "./x509";
import { assertKeyMatchesCert } from "./ca";
import { int, pemEncode } from "./der";
import { loadPrivateKey, normalizeSerialHex } from "./keys";

export type RevocationReason =
  | "unspecified"
  | "keyCompromise"
  | "cACompromise"
  | "affiliationChanged"
  | "superseded"
  | "cessationOfOperation"
  | "certificateHold"
  | "removeFromCRL"
  | "privilegeWithdrawn"
  | "aACompromise";

export const REASON_CODES: Record<RevocationReason, number> = {
  unspecified: 0,
  keyCompromise: 1,
  cACompromise: 2,
  affiliationChanged: 3,
  superseded: 4,
  cessationOfOperation: 5,
  certificateHold: 6,
  removeFromCRL: 8,
  privilegeWithdrawn: 9,
  aACompromise: 10,
};

export interface RevokedEntry {
  serialHex: string;
  revokedAt: Date;
  reason?: RevocationReason;
}

export interface BuildCrlParams {
  ca: { certPem: string; keyPem: string };
  revoked: RevokedEntry[];
  thisUpdate: Date;
  nextUpdate: Date;
  /** Monotonic CRL number; defaults to thisUpdate in seconds. */
  crlNumber?: bigint | number;
}

export async function buildCrl(p: BuildCrlParams): Promise<{ pem: string; der: Uint8Array; crlNumber: bigint }> {
  if (p.nextUpdate <= p.thisUpdate) throw new Error("nextUpdate must be after thisUpdate");
  const caCert = new x509.X509Certificate(p.ca.certPem);
  const key = await loadPrivateKey(p.ca.keyPem);
  assertKeyMatchesCert(key.publicKeyObject, caCert);
  const ku = caCert.getExtension(x509.KeyUsagesExtension);
  if (ku && !(ku.usages & x509.KeyUsageFlags.cRLSign)) throw new Error("CA certificate lacks cRLSign");
  const crlNumber = BigInt(p.crlNumber ?? Math.floor(p.thisUpdate.getTime() / 1000));
  const seen = new Set<string>();
  const entries: x509.X509CrlEntryParams[] = [];
  for (const r of p.revoked) {
    const s = normalizeSerialHex(r.serialHex);
    if (seen.has(s)) continue;
    seen.add(s);
    const code = r.reason ? REASON_CODES[r.reason] : undefined;
    if (r.reason && code === undefined) throw new Error(`unknown revocation reason ${r.reason}`);
    // reason "unspecified" SHOULD be omitted (RFC 5280 5.3.1)
    entries.push({ serialNumber: s, revocationDate: r.revokedAt, reason: code ? (code as x509.X509CrlReason) : undefined });
  }
  const crl = await x509.X509CrlGenerator.create({
    issuer: caCert.subjectName,
    thisUpdate: p.thisUpdate,
    nextUpdate: p.nextUpdate,
    signingKey: key.cryptoKey,
    signingAlgorithm: key.info.signingAlgorithm,
    entries,
    extensions: [
      await x509.AuthorityKeyIdentifierExtension.create(key.publicCryptoKey),
      new x509.Extension("2.5.29.20", false, new Uint8Array(int(crlNumber))), // cRLNumber
    ],
  });
  const der = new Uint8Array(crl.rawData);
  return { pem: pemEncode("X509 CRL", der), der, crlNumber };
}
