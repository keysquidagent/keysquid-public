// LDAP machine-identity login: bind as the service account, find exactly one entry with `searchFilter`
// ({{username}} replaced by the RFC 4515-escaped username), bind as that entry's DN with the presented password on
// a separate connection, then apply the optional group-membership and attribute checks.
//
// Transport: ldaps://, or ldap:// upgraded with StartTLS (always, the certificate is verified). Plain ldap:// is only
// accepted when `allowInsecureLocalhost` is true AND the host is a loopback address (local development).
// Empty passwords are refused before any network I/O: an empty simple bind is an "unauthenticated bind" that many
// servers report as success (RFC 4513 §5.1.2).

import net from "node:net";
import type tls from "node:tls";
import type { LdapAuthConfig, LdapLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, IdentityAuthError, requireString, toList } from "./util";

export const LDAP_AVAILABLE = true;

/** Extra, optional settings on top of the stored LdapAuthConfig. */
export type LdapAuthOptions = {
  /** DN of a group the user must belong to (checked via member / uniqueMember / memberUid on the group entry). */
  groupDN?: string | null;
  /** Allow plain ldap:// without StartTLS, only for localhost / 127.0.0.1 / ::1. */
  allowInsecureLocalhost?: boolean;
};

export type LdapEntryLike = { dn: string } & Record<string, unknown>;
export interface LdapAuthClient {
  startTLS(opts: tls.ConnectionOptions): Promise<void>;
  bind(dn: string, password: string): Promise<void>;
  search(base: string, opts: { scope: "base" | "sub"; filter: string; attributes: string[]; sizeLimit: number; timeLimit: number }): Promise<{ searchEntries: LdapEntryLike[] }>;
  unbind(): Promise<void>;
}
export type LdapAuthClientFactory = (opts: { url: string; tlsOptions: tls.ConnectionOptions; timeoutMs: number }) => LdapAuthClient | Promise<LdapAuthClient>;
export type LdapVerifyDeps = VerifyDeps & { ldapClient?: LdapAuthClientFactory };

/** RFC 4515 §3: escape a value placed in a search filter. Also escapes every byte outside printable ASCII. */
export function escapeLdapFilter(value: string): string {
  let out = "";
  for (const b of Buffer.from(value, "utf8")) {
    if (b === 0x5c || b === 0x2a || b === 0x28 || b === 0x29 || b < 0x20 || b > 0x7e) out += "\\" + b.toString(16).padStart(2, "0");
    else out += String.fromCharCode(b);
  }
  return out;
}

export function buildLdapFilter(template: string, username: string): string {
  const t = (template ?? "").trim();
  if (!t.includes("{{username}}")) fail("bad_config", "LDAP search filter must contain {{username}}");
  if (!/^\(.*\)$/s.test(t)) fail("bad_config", "LDAP search filter must be wrapped in parentheses");
  return t.split("{{username}}").join(escapeLdapFilter(username));
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1"]);

export function ldapAuthUrl(raw: string, allowInsecureLocalhost: boolean): { url: URL; startTls: boolean } {
  let url: URL;
  try {
    url = new URL((raw ?? "").trim());
  } catch {
    return fail("bad_config", "LDAP url is invalid");
  }
  if (url.username || url.password || (url.pathname && url.pathname !== "/") || url.search) fail("bad_config", "LDAP url must be ldaps://host[:port]");
  if (url.protocol === "ldaps:") return { url, startTls: false };
  if (url.protocol !== "ldap:") return fail("bad_config", "LDAP url must start with ldaps:// or ldap://");
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (allowInsecureLocalhost && LOOPBACK.has(host)) return { url, startTls: false };
  return { url, startTls: true };
}

function strs(v: unknown): string[] {
  if (v == null) return [];
  const arr = Array.isArray(v) ? v : [v];
  return arr.map((x) => (Buffer.isBuffer(x) ? x.toString("utf8") : String(x)));
}
const normDn = (dn: string) => dn.replace(/\s*([,=+])\s*/g, "$1").trim().toLowerCase();

const defaultFactory: LdapAuthClientFactory = async ({ url, tlsOptions, timeoutMs }) => {
  const { Client } = await import("ldapts");
  return new Client({ url, timeout: timeoutMs, connectTimeout: timeoutMs, tlsOptions, strictDN: true }) as unknown as LdapAuthClient;
};

async function open(factory: LdapAuthClientFactory, url: URL, startTls: boolean, tlsOptions: tls.ConnectionOptions, timeoutMs: number) {
  const c = await factory({ url: url.toString(), tlsOptions, timeoutMs });
  if (startTls) {
    try {
      await c.startTLS(tlsOptions);
    } catch {
      await c.unbind().catch(() => {});
      fail("upstream_error", "LDAP StartTLS failed");
    }
  }
  return c;
}

export async function verifyLdap(config: LdapAuthConfig & LdapAuthOptions, payload: LdapLoginPayload, deps: LdapVerifyDeps = {}): Promise<Verified> {
  // Payload first, before any I/O. requireString rejects empty strings => no unauthenticated binds.
  const username = requireString(payload?.username, "username", 256);
  const password = requireString(payload?.password, "password", 1024);
  if (/[\0\r\n]/.test(username)) fail("bad_request", "username contains invalid characters");
  if (password.includes("\0")) fail("bad_request", "password contains invalid characters");

  if (!config || typeof config !== "object") return fail("bad_config", "ldap auth not configured");
  if (!config.bindDN || typeof config.bindDN !== "string") fail("bad_config", "ldap bindDN is required");
  // An empty service password would be an anonymous bind; never allow it.
  if (!config.bindPass || typeof config.bindPass !== "string") fail("bad_config", "ldap bindPass is required");
  if (!config.searchBase || typeof config.searchBase !== "string") fail("bad_config", "ldap searchBase is required");
  const filter = buildLdapFilter(config.searchFilter, username);
  const { url, startTls } = ldapAuthUrl(config.url, config.allowInsecureLocalhost === true);

  const host = url.hostname.replace(/^\[|\]$/g, "");
  const tlsOptions: tls.ConnectionOptions = {
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
    ...(net.isIP(host) ? {} : { servername: host }),
    ...(config.caCert ? { ca: config.caCert } : {}),
  };
  const timeoutMs = deps.timeoutMs ?? 10_000;
  const factory = deps.ldapClient ?? defaultFactory;
  const allowed = Object.entries(config.allowedFields ?? {}).map(([k, v]) => [k, toList(v)] as const).filter(([, v]) => v.length > 0);
  for (const [attr] of allowed) if (!/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(attr)) fail("bad_config", "invalid attribute name in allowedFields");

  // 1. Service bind + search.
  let entry: LdapEntryLike;
  const svc = await open(factory, url, startTls, tlsOptions, timeoutMs).catch((e) => {
    if (e instanceof IdentityAuthError) throw e;
    return fail("upstream_unreachable", "could not connect to LDAP server");
  });
  try {
    try {
      await svc.bind(config.bindDN, config.bindPass);
    } catch {
      fail("upstream_denied", "LDAP service bind failed");
    }
    let res: { searchEntries: LdapEntryLike[] };
    try {
      res = await svc.search(config.searchBase, { scope: "sub", filter, attributes: ["dn", ...allowed.map(([k]) => k)], sizeLimit: 2, timeLimit: 10 });
    } catch {
      return fail("upstream_error", "LDAP search failed");
    }
    // None and several look the same to the caller (no user enumeration).
    if (res.searchEntries.length !== 1 || !res.searchEntries[0]?.dn) fail("invalid_credentials", "invalid username or password");
    entry = res.searchEntries[0]!;
  } finally {
    await svc.unbind().catch(() => {});
  }

  // 2. Bind as the user on a fresh connection. Re-check the password right before the bind (defense in depth).
  if (!password) fail("invalid_credentials", "invalid username or password");
  const user = await open(factory, url, startTls, tlsOptions, timeoutMs).catch((e) => {
    if (e instanceof IdentityAuthError) throw e;
    return fail("upstream_unreachable", "could not connect to LDAP server");
  });
  try {
    await user.bind(entry.dn, password);
  } catch {
    fail("invalid_credentials", "invalid username or password");
  } finally {
    await user.unbind().catch(() => {});
  }

  // 3. Authorization: only after the password is proven, so membership isn't revealed to unauthenticated callers.
  for (const [attr, values] of allowed) {
    const have = strs(entry[attr]).map((s) => s.toLowerCase());
    if (!values.some((v) => have.includes(v.toLowerCase()))) fail("claim_mismatch", `attribute ${attr} not allowed`);
  }
  if (config.groupDN) {
    const svc2 = await open(factory, url, startTls, tlsOptions, timeoutMs).catch((e) => {
      if (e instanceof IdentityAuthError) throw e;
      return fail("upstream_unreachable", "could not connect to LDAP server");
    });
    let member = false;
    try {
      try {
        await svc2.bind(config.bindDN, config.bindPass);
      } catch {
        fail("upstream_denied", "LDAP service bind failed");
      }
      const dnEsc = escapeLdapFilter(entry.dn);
      const groupFilter = `(|(member=${dnEsc})(uniqueMember=${dnEsc})(memberUid=${escapeLdapFilter(username)}))`;
      try {
        const r = await svc2.search(config.groupDN, { scope: "base", filter: groupFilter, attributes: ["dn"], sizeLimit: 1, timeLimit: 10 });
        member = r.searchEntries.length === 1 && normDn(r.searchEntries[0]!.dn) === normDn(config.groupDN);
      } catch {
        member = false;
      }
    } finally {
      await svc2.unbind().catch(() => {});
    }
    if (!member) fail("principal_not_allowed", "user is not a member of the required group");
  }

  const claims: Record<string, string> = { dn: entry.dn, username };
  for (const [attr] of allowed) {
    const v = strs(entry[attr]);
    if (v.length) claims[attr] = v.join(",").slice(0, 1024);
  }
  return { method: "ldap", subject: entry.dn, claims };
}
