import { bs } from "../crypto/bytes";

/**
 * RFC 6238 TOTP (and RFC 4226 HOTP) on WebCrypto, for live codes in the
 * browser. Accepts an otpauth:// URI or a bare base32 seed (RFC 4648).
 */

export type Totp = { secret: Uint8Array; digits: number; period: number; algorithm: "SHA-1" | "SHA-256" | "SHA-512"; issuer?: string; account?: string };

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Seed(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s-]/g, "").replace(/=+$/, "");
  if (!clean || !/^[A-Z2-7]+$/.test(clean)) throw new Error("That isn't a valid one-time password secret.");
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const ch of clean) {
    acc = (acc << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((acc >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
    acc &= 0xff;
  }
  return new Uint8Array(out);
}

export function parseTotp(input: string): Totp {
  const v = input.trim();
  if (/^otpauth:\/\//i.test(v)) {
    const u = new URL(v);
    if (u.host.toLowerCase() !== "totp") throw new Error("Only time-based (TOTP) codes are supported.");
    const p = u.searchParams;
    const alg = (p.get("algorithm") ?? "SHA1").toUpperCase().replace(/^SHA(\d)/, "SHA-$1");
    const label = decodeURIComponent(u.pathname.replace(/^\//, ""));
    const [iss, acct] = label.includes(":") ? label.split(":", 2) : [undefined, label];
    return {
      secret: base32Seed(p.get("secret") ?? ""),
      digits: Math.min(Math.max(Number(p.get("digits") ?? 6) || 6, 6), 8),
      period: Math.min(Math.max(Number(p.get("period") ?? 30) || 30, 10), 300),
      algorithm: (["SHA-1", "SHA-256", "SHA-512"].includes(alg) ? alg : "SHA-1") as Totp["algorithm"],
      issuer: p.get("issuer") ?? iss?.trim(),
      account: acct?.trim() || undefined,
    };
  }
  return { secret: base32Seed(v), digits: 6, period: 30, algorithm: "SHA-1" };
}

export function isValidTotp(input: string): boolean {
  try {
    return parseTotp(input).secret.length >= 5;
  } catch {
    return false;
  }
}

export async function hotp(secret: Uint8Array, counter: number, digits = 6, algorithm: Totp["algorithm"] = "SHA-1"): Promise<string> {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const k = await crypto.subtle.importKey("raw", bs(secret), { name: "HMAC", hash: algorithm }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, bs(msg)));
  const o = h[h.length - 1]! & 0x0f;
  const bin = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(bin % 10 ** digits).padStart(digits, "0");
}

/** The code for time `now` (ms), plus seconds left in this period. */
export async function totpCode(t: Totp | string, now = Date.now()): Promise<{ code: string; remaining: number; period: number }> {
  const p = typeof t === "string" ? parseTotp(t) : t;
  const step = Math.floor(now / 1000 / p.period);
  return { code: await hotp(p.secret, step, p.digits, p.algorithm), remaining: p.period - (Math.floor(now / 1000) % p.period), period: p.period };
}
