/**
 * Certificate template (policy) enforcement. Everything is deny-by-default
 * once a template is supplied: any name, usage or lifetime not explicitly
 * allowed is rejected with a PolicyError.
 */
import net from "node:net";
import type { ExtendedKeyUsageName, KeyUsageName } from "./info";

export class PolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyError";
  }
}

export interface CertificateTemplate {
  /**
   * Allowed DNS names / CN. Entries are either exact names ("api.example.com")
   * or globs where `*` matches within a single label ("*.example.com",
   * "web-*.example.com"). Matching is case-insensitive.
   */
  allowedDomains?: string[];
  /** Allow any depth of subdomain below an allowed entry (e.g. a.b.example.com for "example.com"). */
  allowSubdomains?: boolean;
  /** Allow requesting wildcard certificates ("*.example.com"). */
  allowWildcards?: boolean;
  /** Allow a common name that is not a DNS name (e.g. "Jane Doe", service ids). Default false. */
  allowNonDnsCommonName?: boolean;
  /** Glob (`*` matches anything) patterns for non-DNS common names, if allowed. */
  allowedCommonNames?: string[];
  requireCommonName?: boolean;
  allowIpSans?: boolean;
  /** CIDRs IP SANs must fall in (if allowIpSans). Empty/undefined = any. */
  allowedIpRanges?: string[];
  /** Allowed e-mail SAN patterns, glob on the full address ("*@example.com"). */
  allowedEmails?: string[];
  /** Allowed URI SAN patterns, glob on the full URI ("spiffe://prod/*"). */
  allowedUriSans?: string[];
  maxTtlDays?: number;
  allowedKeyUsages?: KeyUsageName[];
  allowedExtendedKeyUsages?: ExtendedKeyUsageName[];
  /** Restrict subject key algorithms, e.g. ["EC-P256","RSA-2048"]. */
  allowedKeyAlgorithms?: string[];
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/i;

/** Validate a DNS name (optionally wildcard, "*.x.y" only). Returns lowercase. */
export function validateDnsName(name: string, allowWildcard = true): string {
  const n = name.trim().toLowerCase().replace(/\.$/, "");
  if (!n || n.length > 253) throw new PolicyError(`invalid DNS name "${name}"`);
  const labels = n.split(".");
  labels.forEach((l, i) => {
    if (l === "*" && i === 0 && allowWildcard) return;
    // punycode xn-- is fine via LDH rule
    if (!LABEL.test(l)) throw new PolicyError(`invalid DNS name "${name}"`);
  });
  if (labels[0] === "*" && labels.length < 3) throw new PolicyError(`wildcard "${name}" must have at least two labels after *`);
  return n;
}

export const isWildcard = (n: string) => n.startsWith("*.");

function globToRegex(pattern: string, starMatches: string): RegExp {
  const esc = pattern
    .toLowerCase()
    .split("*")
    .map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(starMatches);
  return new RegExp(`^${esc}$`);
}

/** Match a (validated) DNS name against template domain rules. */
export function dnsNameAllowed(name: string, t: CertificateTemplate): boolean {
  const n = name.toLowerCase();
  if (isWildcard(n) && !t.allowWildcards) return false;
  for (const raw of t.allowedDomains ?? []) {
    const p = raw.toLowerCase().replace(/\.$/, "");
    const hasGlob = p.includes("*");
    // label-scoped glob: `*` never crosses a dot. A literal "*" label in the
    // requested name (wildcard cert) can match a "*" in the pattern only.
    const re = globToRegex(p, "[^.]*");
    if (!hasGlob ? n === p : re.test(n)) {
      // a requested wildcard must be matched by a pattern position that is itself `*`
      if (isWildcard(n) && hasGlob && !p.startsWith("*.")) continue;
      return true;
    }
    if (t.allowSubdomains) {
      // strip leading labels and retry exact / glob match on the suffix
      const labels = n.split(".");
      for (let i = 1; i < labels.length; i++) {
        const suffix = labels.slice(i).join(".");
        if (!hasGlob ? suffix === p : re.test(suffix)) return true;
      }
    }
  }
  return false;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [range, bitsStr] = cidr.split("/");
  const fam = net.isIP(range ?? "");
  if (!fam || fam !== net.isIP(ip)) return false;
  const bits = bitsStr === undefined ? (fam === 4 ? 32 : 128) : Number(bitsStr);
  const bl = new net.BlockList();
  bl.addSubnet(range!, bits, fam === 4 ? "ipv4" : "ipv6");
  return bl.check(ip, fam === 4 ? "ipv4" : "ipv6");
}

export interface RequestedNames {
  commonName?: string;
  dns: string[];
  ip: string[];
  email: string[];
  uri: string[];
}

/** Throws PolicyError if any requested name violates the template. */
export function enforceNames(req: RequestedNames, t: CertificateTemplate): void {
  if (t.requireCommonName && !req.commonName) throw new PolicyError("common name is required by template");
  if (req.commonName) {
    let isDns = false;
    try {
      validateDnsName(req.commonName);
      isDns = req.commonName.includes(".") || isWildcard(req.commonName);
    } catch {
      isDns = false;
    }
    const dnsOk = isDns && dnsNameAllowed(req.commonName, t);
    const emailOk = req.email.includes(req.commonName) || (req.commonName.includes("@") && emailAllowed(req.commonName, t));
    const otherOk =
      !!t.allowNonDnsCommonName && (t.allowedCommonNames ?? []).some((p) => globToRegex(p, ".*").test(req.commonName!.toLowerCase()));
    if (!dnsOk && !otherOk && !emailOk) throw new PolicyError(`common name "${req.commonName}" not allowed by template`);
  }
  for (const d of req.dns) if (!dnsNameAllowed(d, t)) throw new PolicyError(`DNS name "${d}" not allowed by template`);
  if (req.ip.length) {
    if (!t.allowIpSans) throw new PolicyError("IP SANs not allowed by template");
    if (t.allowedIpRanges?.length)
      for (const ip of req.ip) if (!t.allowedIpRanges.some((c) => ipInCidr(ip, c))) throw new PolicyError(`IP SAN ${ip} not in allowed ranges`);
  }
  for (const e of req.email) if (!emailAllowed(e, t)) throw new PolicyError(`email SAN "${e}" not allowed by template`);
  for (const u of req.uri)
    if (!(t.allowedUriSans ?? []).some((p) => globToRegex(p, ".*").test(u.toLowerCase()))) throw new PolicyError(`URI SAN "${u}" not allowed by template`);
}

function emailAllowed(e: string, t: CertificateTemplate) {
  return (t.allowedEmails ?? []).some((p) => globToRegex(p, "[^@]*").test(e.toLowerCase()));
}

export function enforceUsages(ku: string[], eku: string[], t: CertificateTemplate): void {
  if (t.allowedKeyUsages) for (const u of ku) if (!t.allowedKeyUsages.includes(u as KeyUsageName)) throw new PolicyError(`key usage ${u} not allowed by template`);
  if (t.allowedExtendedKeyUsages)
    for (const u of eku) if (!t.allowedExtendedKeyUsages.includes(u as ExtendedKeyUsageName)) throw new PolicyError(`extended key usage ${u} not allowed by template`);
}

export function enforceKeyAlgorithm(alg: string, t: CertificateTemplate): void {
  if (t.allowedKeyAlgorithms && !t.allowedKeyAlgorithms.includes(alg)) throw new PolicyError(`key algorithm ${alg} not allowed by template`);
}
