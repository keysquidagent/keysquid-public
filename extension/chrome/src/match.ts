/**
 * Which saved logins belong to the page you're on. Pure functions, unit tested
 * (tests/extension-match.test.ts). The rule is strict on purpose, because a
 * password manager that fills on a look-alike site is worse than none:
 *
 * - only http(s) pages; an https login never fills on an http page
 * - the page's host must equal the saved host or be a subdomain of it
 *   (saved "github.com" fills on github.com and gist.github.com, never on
 *   github.com.evil.io or evil-github.com)
 * - a saved port must match; IP addresses and localhost match exactly
 */

export type Page = { origin: string; scheme: "http:" | "https:"; host: string; port: string };

const stripWww = (h: string) => h.replace(/^www\./, "");

export function pageOf(url: string | undefined | null): Page | null {
  if (!url) return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (!u.hostname || u.username || u.password) return null;
  return { origin: u.origin, scheme: u.protocol, host: u.hostname.toLowerCase().replace(/\.$/, ""), port: u.port };
}

/** A saved URL as the item stores it ("github.com", "https://github.com/login"…). */
export function savedOf(raw: string): { scheme: "http:" | "https:" | null; host: string; port: string } | null {
  const s = raw.trim();
  if (!s) return null;
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(s);
  let u: URL;
  try {
    u = new URL(hasScheme ? s : `https://${s}`);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (!u.hostname) return null;
  return { scheme: hasScheme ? (u.protocol as "http:" | "https:") : null, host: u.hostname.toLowerCase().replace(/\.$/, ""), port: u.port };
}

const isIp = (h: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.startsWith("[");

/** Very common two-label public suffixes: a saved "co.uk" must never match every British site. */
const SUFFIXES = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "co.za", "com.br", "com.mx", "com.tr", "co.in", "co.kr", "com.cn", "com.sg", "github.io", "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "blogspot.com", "workers.dev", "onrender.com", "up.railway.app", "fly.dev"]);

/** "exact" (same host), "sub" (page is a subdomain of the saved host) or null. */
export function matchKind(savedUrl: string, page: Page): "exact" | "sub" | null {
  const s = savedOf(savedUrl);
  if (!s) return null;
  if (s.scheme === "https:" && page.scheme === "http:") return null;
  if (s.scheme === null && page.scheme === "http:" && !(page.host === "localhost" || isIp(page.host))) return null;
  if (s.port && s.port !== page.port) return null;
  const sh = stripWww(s.host);
  const ph = stripWww(page.host);
  if (sh === ph) return "exact";
  if (isIp(sh) || isIp(ph) || sh === "localhost" || !sh.includes(".") || SUFFIXES.has(sh)) return null;
  return ph.endsWith(`.${sh}`) ? "sub" : null;
}

/** Best match of an item's URLs for a page. */
export function itemMatch(urls: string[], page: Page): "exact" | "sub" | null {
  let best: "exact" | "sub" | null = null;
  for (const u of urls) {
    const k = matchKind(u, page);
    if (k === "exact") return "exact";
    if (k === "sub") best = "sub";
  }
  return best;
}

/** The registrable part of a host ("accounts.google.com" → "google.com", "shop.co.uk" stays "shop.co.uk"). */
export function siteOf(host: string): string {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (isIp(h) || h === "localhost" || !h.includes(".")) return h;
  const parts = h.split(".");
  const two = parts.slice(-2).join(".");
  return SUFFIXES.has(two) && parts.length > 2 ? parts.slice(-3).join(".") : two;
}

/**
 * An embedded frame of the same site as the page around it, both over https (accounts.example.com inside
 * www.example.com). Only such frames get login buttons and fills: a login form of site A embedded in site B
 * could be a trap set by B.
 */
export function sameSite(top: Page | null, frame: Page | null): boolean {
  if (!top || !frame) return false;
  if (top.scheme !== "https:" || frame.scheme !== "https:") return false;
  return siteOf(top.host) === siteOf(frame.host);
}

/** Display host for a page ("github.com"). */
export const displayHost = (p: Page) => stripWww(p.host) + (p.port ? `:${p.port}` : "");
