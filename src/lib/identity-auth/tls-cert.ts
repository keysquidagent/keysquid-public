// TLS client-certificate auth. The certificate comes from the agent's own TLS socket, or is forwarded by a TLS
// terminator. A forwarded certificate proves possession of the private key only if the terminator verified the
// handshake and the agent accepts the header solely from that terminator.

import { X509Certificate } from "node:crypto";
import type { TlsCertAuthConfig, TlsCertLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, matchesAny, toList } from "./util";

const PEM_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
const EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
const EKU_ANY = "2.5.29.37.0";
const MAX_INTERMEDIATES = 4;

/** Parse PEM (possibly URL-encoded, e.g. nginx $ssl_client_escaped_cert) or bare base64 DER certificates. */
export function parseCertificates(input: string, what: string): X509Certificate[] {
  if (typeof input !== "string" || !input.trim()) return [];
  if (input.length > 64 * 1024) fail("bad_request", `${what} too large`);
  let s = input.trim();
  if (/%[0-9A-Fa-f]{2}/.test(s)) {
    try {
      s = decodeURIComponent(s);
    } catch {
      return fail("bad_request", `${what} is not valid URL-encoded PEM`);
    }
  }
  const pems = s.match(PEM_RE);
  try {
    if (pems) return pems.map((p) => new X509Certificate(p));
    if (/^[A-Za-z0-9+/=\s]+$/.test(s)) return [new X509Certificate(Buffer.from(s.replace(/\s+/g, ""), "base64"))];
  } catch {
    return fail("bad_request", `${what} is not a valid certificate`);
  }
  return fail("bad_request", `${what} is not a valid certificate`);
}

function isTimeValid(c: X509Certificate, nowMs: number): boolean {
  return Date.parse(c.validFrom) <= nowMs && nowMs <= Date.parse(c.validTo);
}

function issuedBy(child: X509Certificate, parent: X509Certificate): boolean {
  try {
    return child.checkIssued(parent) && child.verify(parent.publicKey);
  } catch {
    return false;
  }
}

/** Parse Node's subjectAltName string, honouring the quoting Node applies to ambiguous values. */
export function parseSans(san: string | undefined): string[] {
  if (!san) return [];
  const out: string[] = [];
  let i = 0;
  while (i < san.length) {
    const colon = san.indexOf(":", i);
    if (colon === -1) break;
    const type = san.slice(i, colon);
    let j = colon + 1;
    let value = "";
    if (san[j] === '"') {
      // JSON-style quoted string
      let k = j + 1;
      while (k < san.length && san[k] !== '"') k += san[k] === "\\" ? 2 : 1;
      try {
        value = JSON.parse(san.slice(j, k + 1)) as string;
      } catch {
        value = san.slice(j + 1, k);
      }
      j = k + 1;
    } else {
      const comma = san.indexOf(", ", j);
      value = san.slice(j, comma === -1 ? san.length : comma);
      j = comma === -1 ? san.length : comma;
    }
    out.push(`${type}:${value}`);
    if (san.startsWith(", ", j)) j += 2;
    i = j;
  }
  return out;
}

export function commonNames(subject: string): string[] {
  return subject
    .split("\n")
    .filter((l) => l.startsWith("CN="))
    .map((l) => l.slice(3));
}

export async function verifyTlsCert(config: TlsCertAuthConfig, payload: TlsCertLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const roots = parseCertificates(config?.caCertificate ?? "", "caCertificate");
  if (roots.length === 0) fail("bad_config", "caCertificate required");
  const now = (deps.now ?? Date.now)();
  const [leaf, ...extra] = parseCertificates(payload?.clientCertificate ?? "", "clientCertificate");
  if (!leaf) return fail("bad_request", "clientCertificate required");
  const intermediates = [...extra, ...parseCertificates(payload.intermediates ?? "", "intermediates")];
  if (intermediates.length > MAX_INTERMEDIATES) fail("bad_request", "too many intermediate certificates");

  if (!isTimeValid(leaf, now)) fail("cert_expired", "client certificate is expired or not yet valid");
  if (leaf.ca) fail("bad_certificate", "client certificate must not be a CA certificate");
  const eku = leaf.keyUsage; // Node: extended key usage OIDs, or undefined when the extension is absent
  if (Array.isArray(eku) && !eku.includes(EKU_CLIENT_AUTH) && !eku.includes(EKU_ANY)) {
    fail("bad_certificate", "client certificate is not valid for client authentication");
  }

  // Build a path leaf -> (intermediates) -> configured CA. Every issuer must be a valid, unexpired CA.
  let current = leaf;
  let anchored = false;
  const used = new Set<X509Certificate>();
  for (let depth = 0; depth <= MAX_INTERMEDIATES && !anchored; depth++) {
    const root = roots.find((r) => r.ca && isTimeValid(r, now) && issuedBy(current, r));
    if (root) {
      anchored = true;
      break;
    }
    const next = intermediates.find((c) => !used.has(c) && c.ca && isTimeValid(c, now) && issuedBy(current, c));
    if (!next) break;
    used.add(next);
    current = next;
  }
  if (!anchored) fail("untrusted_certificate", "client certificate does not chain to the configured CA");

  const cns = commonNames(leaf.subject);
  if (cns.length > 1) fail("bad_certificate", "client certificate has multiple CNs");
  const cn = cns[0] ?? "";
  const sans = parseSans(leaf.subjectAltName);
  const allowedCns = toList(config.allowedCommonNames);
  const allowedSans = toList(config.allowedSans);
  if (allowedCns.length && !(cn && matchesAny(allowedCns, cn))) fail("cn_not_allowed", "certificate common name not allowed");
  if (allowedSans.length && !sans.some((s) => matchesAny(allowedSans, s))) fail("san_not_allowed", "certificate SAN not allowed");

  const subject = cn || sans[0] || leaf.fingerprint256;
  return {
    method: "tls-cert",
    subject,
    claims: { commonName: cn, sans: sans.join(","), serialNumber: leaf.serialNumber, fingerprint256: leaf.fingerprint256 },
  };
}
