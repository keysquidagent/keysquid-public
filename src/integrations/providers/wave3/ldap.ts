import { createHash } from "node:crypto";
import { requireField } from "../../http";
import { IntegrationError, type ProviderContext, type ProviderDefinition } from "../../types";
import { wave3Deps, type LdapClientLike } from "./drivers";
import { assertSafePassword, caField, generatePassword, parseHost, redactError } from "./util";

// ── LDAP service-account passwords (OpenLDAP, 389 DS, Active Directory) ─────
// One account: the password is replaced in place (the old one stops working
// at once). Two accounts: Keysquid alternates, setting the new password on the
// account the app ISN'T using, and revoke scrambles the old account's
// password to a random value nobody keeps — zero downtime.

export const PASSWD_MODIFY_OID = "1.3.6.1.4.1.4203.1.11.1";
const DN_RE = /^(?=.*=)[^\0\r\n]{3,1024}$/;
type Mode = "ad" | "exop" | "userPassword";

function berLen(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  if (n < 0x100) return Buffer.from([0x81, n]);
  if (n < 0x10000) return Buffer.from([0x82, n >> 8, n & 0xff]);
  throw new IntegrationError("Value too long");
}
const tlv = (tag: number, body: Buffer) => Buffer.concat([Buffer.from([tag]), berLen(body.length), body]);

/** RFC 3062 PasswdModifyRequestValue: SEQUENCE { [0] userIdentity, [2] newPasswd }. */
export function passwdModifyValue(dn: string, newPassword: string): Buffer {
  return tlv(0x30, Buffer.concat([tlv(0x80, Buffer.from(dn, "utf8")), tlv(0x82, Buffer.from(newPassword, "utf8"))]));
}

/** Active Directory wants the password in double quotes, UTF-16LE. */
export const adUnicodePwd = (pw: string) => Buffer.from(`"${pw}"`, "utf16le");

function dnField(v: string | undefined, label: string): string {
  const s = (v ?? "").trim();
  if (!s) throw new IntegrationError(`Missing required field: ${label}`);
  if (!DN_RE.test(s)) throw new IntegrationError(`${label} must be a distinguished name, e.g. cn=app,ou=services,dc=example,dc=com`);
  return s;
}
const sameDn = (a: string, b: string) => a.replace(/\s*([,=])\s*/g, "$1").toLowerCase() === b.replace(/\s*([,=])\s*/g, "$1").toLowerCase();

export function ldapTarget(config: Record<string, string>): URL {
  const raw = (config.url ?? "").trim();
  if (!/^ldaps?:\/\/[^/?#@]+\/?$/i.test(raw)) throw new IntegrationError("LDAP URL must look like ldaps://ldap.example.com:636 (or ldap://…:389, which Keysquid upgrades with StartTLS).");
  const u = new URL(raw);
  parseHost(u.hostname, "LDAP host");
  return u;
}

const mode = (config: Record<string, string>): Mode => (config.directory === "ad" ? "ad" : config.directory === "userPassword" ? "userPassword" : "exop");

async function withLdap<T>(config: Record<string, string>, credential: Record<string, string>, fn: (c: LdapClientLike) => Promise<T>, extraSecrets: string[] = []): Promise<T> {
  const url = ldapTarget(config);
  const ip = await wave3Deps.resolve(url.hostname.replace(/^\[|\]$/g, ""));
  const bindDn = dnField(config.bindDn, "Bind DN");
  // requireField refuses an empty password: an empty simple bind is an anonymous bind on most servers.
  const bindPassword = requireField(credential, "bindPassword", "Bind password");
  let c: LdapClientLike;
  try {
    c = await wave3Deps.ldap({ url, ip, ca: config.caCert?.trim() || undefined });
    await c.bind(bindDn, bindPassword);
  } catch (e) {
    throw redactError(e, [bindPassword, ...extraSecrets], "Couldn't bind to LDAP");
  }
  try {
    return await fn(c);
  } catch (e) {
    throw redactError(e, [bindPassword, ...extraSecrets], "LDAP error");
  } finally {
    await c.close().catch(() => {});
  }
}

async function setPassword(c: LdapClientLike, m: Mode, dn: string, pw: string) {
  assertSafePassword(pw);
  if (m === "ad") await c.modify(dn, [{ operation: "replace", type: "unicodePwd", values: [adUnicodePwd(pw)] }]);
  else if (m === "userPassword") await c.modify(dn, [{ operation: "replace", type: "userPassword", values: [pw] }]);
  else await c.exop(PASSWD_MODIFY_OID, passwdModifyValue(dn, pw));
}

/** pwdLastSet (AD) / pwdChangedTime (ppolicy): tells revoke whether the account was re-rotated since. */
async function changedMarker(c: LdapClientLike, dn: string): Promise<string> {
  try {
    const [e] = await c.search(dn, { scope: "base", filter: "(objectClass=*)", attributes: ["pwdLastSet", "pwdChangedTime"], sizeLimit: 1 });
    const v = e?.pwdLastSet ?? e?.pwdChangedTime;
    return String(Array.isArray(v) ? v[0] ?? "" : v ?? "");
  } catch {
    return "";
  }
}

function accounts(config: Record<string, string>, secretConfig: Record<string, string>) {
  const primary = dnField(secretConfig.accountDn, "Service account DN");
  const secondary = secretConfig.secondaryDn?.trim() ? dnField(secretConfig.secondaryDn, "Second service account DN") : undefined;
  const bindDn = dnField(config.bindDn, "Bind DN");
  for (const dn of [primary, secondary]) if (dn && sameDn(dn, bindDn)) throw new IntegrationError("That's Keysquid's own bind account.");
  if (secondary && sameDn(primary, secondary)) throw new IntegrationError("The two service accounts must be different.");
  return { primary, secondary };
}

/** Which account gets the new password: the one the app is NOT using now. */
export function nextAccount(primary: string, secondary: string | undefined, previous: ProviderContext["previous"]): string {
  if (!secondary) return primary;
  const prev = previous?.meta?.dn;
  // No history (or an adopted password): the app is on the primary account, so start on the secondary.
  return prev && sameDn(prev, secondary) ? primary : secondary;
}

export const ldapPassword: ProviderDefinition = {
  id: "ldap-password",
  name: "LDAP service account",
  category: "database",
  color: "#2E5C8A",
  description: "Passwords of LDAP / Active Directory service accounts. With two accounts, Keysquid alternates between them so old and new overlap.",
  docsUrl: "https://datatracker.ietf.org/doc/html/rfc3062",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "url", label: "LDAP URL", required: true, placeholder: "ldaps://ldap.example.com:636", help: "ldaps://, or ldap:// which Keysquid always upgrades with StartTLS. Plaintext is never used." },
    caField,
    {
      key: "directory",
      label: "How to set passwords",
      type: "select",
      default: "exop",
      options: [
        { value: "exop", label: "Password Modify extended operation (OpenLDAP, 389 DS): server hashes it" },
        { value: "ad", label: "Active Directory (unicodePwd)" },
        { value: "userPassword", label: "Replace userPassword (server must hash on write)" },
      ],
    },
    { key: "bindDn", label: "Keysquid's bind DN", required: true, placeholder: "cn=keysquid,ou=services,dc=example,dc=com" },
    { key: "bindPassword", label: "Bind password", type: "password", secret: true, required: true },
  ],
  secretFields: [
    { key: "accountDn", label: "Service account DN", required: true, placeholder: "cn=app,ou=services,dc=example,dc=com" },
    { key: "secondaryDn", label: "Second service account DN (for zero-downtime alternation)", placeholder: "cn=app-b,ou=services,dc=example,dc=com", help: "Optional. Give it the same groups/permissions as the first account." },
  ],
  outputs: [
    { key: "password", label: "Password", defaultEnv: "LDAP_BIND_PASSWORD" },
    { key: "bindDn", label: "Bind DN", defaultEnv: "LDAP_BIND_DN" },
  ],
  setup: [
    "Create a bind account for Keysquid that may only reset passwords on the service accounts (OpenLDAP: an olcAccess rule granting write on userPassword for those DNs; AD: delegate “Reset password” on the service accounts' OU).",
    "Active Directory only accepts password changes over LDAPS or StartTLS; Keysquid never sends one in clear.",
    "For zero downtime, create a second service account with the same permissions and enter both DNs. Your app must read the bind DN from Keysquid's output, not hard-code it.",
  ],
  caution: "With one account the old password stops working the moment Keysquid sets the new one, until your app picks up the new value. Enter a second account to avoid that.",
  async validate({ credential, config }) {
    await withLdap(config, credential, async () => {});
    return { account: dnField(config.bindDn, "Bind DN") };
  },
  async create({ credential, config, secretConfig, previous }) {
    const { primary, secondary } = accounts(config, secretConfig);
    const dn = nextAccount(primary, secondary, previous);
    const password = generatePassword(40);
    const changed = await withLdap(config, credential, async (c) => {
      await setPassword(c, mode(config), dn, password);
      return changedMarker(c, dn);
    }, [password]);
    return {
      values: { password, bindDn: dn },
      externalId: `sha256:${createHash("sha256").update(password).digest("hex")}`,
      meta: { dn, alternate: secondary ? "true" : "false", ...(changed ? { changed } : {}) },
    };
  },
  async revoke({ credential, config, secretConfig, log }, { meta }) {
    const { primary, secondary } = accounts(config, secretConfig);
    if (meta.alternate !== "true" || !secondary) {
      log("revoke", "Single account: the old password was replaced when the new one was set.");
      return;
    }
    const dn = dnField(meta.dn, "Account DN");
    if (!sameDn(dn, primary) && !sameDn(dn, secondary)) throw new IntegrationError("Refusing to reset an account that isn't configured for this key.");
    await withLdap(config, credential, async (c) => {
      const now = await changedMarker(c, dn);
      if (meta.changed && now && now !== meta.changed) {
        log("revoke", "That account's password was set again since; leaving it alone.");
        return;
      }
      // Scramble: a fresh random password that is never stored or returned.
      await setPassword(c, mode(config), dn, generatePassword(40));
    });
  },
  adoptMeta: () => ({}),
  async verify({ config }, values) {
    const url = ldapTarget(config);
    const ip = await wave3Deps.resolve(url.hostname.replace(/^\[|\]$/g, ""));
    if (!values.password) throw new IntegrationError("Empty password.");
    const c = await wave3Deps.ldap({ url, ip, ca: config.caCert?.trim() || undefined });
    try {
      await c.bind(dnField(values.bindDn, "Bind DN"), values.password);
    } catch (e) {
      throw redactError(e, [values.password], "The new password didn't work");
    } finally {
      await c.close().catch(() => {});
    }
  },
};
