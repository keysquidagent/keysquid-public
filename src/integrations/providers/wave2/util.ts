import { IntegrationError } from "../../types";
import { assertHttpsPublicUrl } from "../../ssrf";

/**
 * Normalise a user-supplied vendor host ("acme.okta.com", "https://acme.okta.com/")
 * to an https origin. When `suffixes` is given the host must be one of the
 * vendor's own domains, which keeps the admin credential from being sent
 * anywhere else even if the config is tampered with.
 */
export function vendorOrigin(raw: string | undefined, label: string, suffixes?: string[]): string {
  const v = (raw ?? "").trim();
  if (!v) throw new IntegrationError(`Missing required field: ${label}`);
  let u: URL;
  try {
    u = new URL(v.includes("://") ? v : `https://${v}`);
  } catch {
    throw new IntegrationError(`${label} isn't a valid URL.`);
  }
  if (u.protocol !== "https:") throw new IntegrationError(`${label} must use https://`);
  if (u.username || u.password) throw new IntegrationError(`${label} must not contain credentials.`);
  const host = u.hostname.toLowerCase();
  if (suffixes && !suffixes.some((s) => host === s || host.endsWith(`.${s}`))) {
    throw new IntegrationError(`${label} must be a ${suffixes.map((s) => `*.${s}`).join(" or ")} address.`);
  }
  try {
    assertHttpsPublicUrl(u.origin);
  } catch (e) {
    throw new IntegrationError(`${label}: ${(e as Error).message}`);
  }
  return u.origin;
}

/** Path segment that must be a plain ID (no slashes, no traversal). */
export function idSeg(v: string | undefined, label: string, re = /^[A-Za-z0-9._@:\-]+$/): string {
  const s = (v ?? "").trim();
  if (!s) throw new IntegrationError(`Missing required field: ${label}`);
  if (!re.test(s) || s === "." || s === "..") throw new IntegrationError(`${label} doesn't look like a valid ID.`);
  return encodeURIComponent(s);
}

/** "a, b\nc" → ["a","b","c"] */
export function csv(v: string | undefined): string[] {
  return (v ?? "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

/** Hint for an ID-like value, never the full thing. */
export function idHint(id: string): string {
  return id.length > 10 ? `${id.slice(0, 4)}…${id.slice(-4)}` : id;
}
