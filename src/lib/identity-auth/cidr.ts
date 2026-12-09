// Minimal IPv4/IPv6 CIDR matcher. IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) are matched as IPv4.

import { isIPv4, isIPv6 } from "node:net";

type Addr = { v: 4 | 6; bytes: Uint8Array };

function parseV4(s: string): Uint8Array | null {
  if (!isIPv4(s)) return null;
  return Uint8Array.from(s.split(".").map((x) => Number(x)));
}

function parseV6(input: string): Uint8Array | null {
  const s = input.toLowerCase();
  if (!isIPv6(s) || s.includes("%")) return null;
  let head = s;
  let tailV4: Uint8Array | null = null;
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    tailV4 = parseV4(s.slice(lastColon + 1));
    if (!tailV4) return null;
    head = s.slice(0, lastColon + 1) + "0:0"; // placeholder 2 groups
  }
  const [left, right, ...rest] = head.split("::");
  if (rest.length) return null;
  const lg = left ? left.split(":") : [];
  const rg = right !== undefined ? (right ? right.split(":") : []) : null;
  let groups: string[];
  if (rg === null) {
    groups = lg;
  } else {
    const fill = 8 - lg.length - rg.length;
    if (fill < 0) return null;
    groups = [...lg, ...Array<string>(fill).fill("0"), ...rg];
  }
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  groups.forEach((g, i) => {
    const n = parseInt(g, 16);
    out[i * 2] = (n >> 8) & 0xff;
    out[i * 2 + 1] = n & 0xff;
  });
  if (tailV4) out.set(tailV4, 12);
  return out;
}

export function parseIp(raw: string): Addr | null {
  const s = raw.trim().replace(/^\[|\]$/g, "");
  const v4 = parseV4(s);
  if (v4) return { v: 4, bytes: v4 };
  const v6 = parseV6(s);
  if (!v6) return null;
  // IPv4-mapped ::ffff:0:0/96
  const mapped = v6.slice(0, 10).every((b) => b === 0) && v6[10] === 0xff && v6[11] === 0xff;
  if (mapped) return { v: 4, bytes: v6.slice(12) };
  return { v: 6, bytes: v6 };
}

export type Cidr = { v: 4 | 6; bytes: Uint8Array; prefix: number };

export function parseCidr(raw: string): Cidr | null {
  const [ipPart, prefixPart, ...rest] = raw.trim().split("/");
  if (rest.length || !ipPart) return null;
  const s = ipPart.replace(/^\[|\]$/g, "");
  // Do not collapse IPv4-mapped notation in the CIDR itself unless prefix covers it; keep it simple:
  const v4 = parseV4(s);
  const addr: Addr | null = v4 ? { v: 4, bytes: v4 } : (() => {
    const b = parseV6(s);
    return b ? { v: 6 as const, bytes: b } : null;
  })();
  if (!addr) return null;
  const max = addr.v === 4 ? 32 : 128;
  let prefix = max;
  if (prefixPart !== undefined) {
    if (!/^\d{1,3}$/.test(prefixPart)) return null;
    prefix = Number(prefixPart);
    if (prefix > max) return null;
  }
  // Normalise an IPv4-mapped IPv6 CIDR (::ffff:10.0.0.0/104) to IPv4.
  if (addr.v === 6 && prefix >= 96) {
    const b = addr.bytes;
    if (b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) {
      return { v: 4, bytes: b.slice(12), prefix: prefix - 96 };
    }
  }
  return { v: addr.v, bytes: addr.bytes, prefix };
}

export function cidrContains(cidr: Cidr, ip: Addr): boolean {
  if (cidr.v !== ip.v) return false;
  let bits = cidr.prefix;
  for (let i = 0; i < cidr.bytes.length && bits > 0; i++) {
    const take = Math.min(8, bits);
    const mask = (0xff << (8 - take)) & 0xff;
    if (((cidr.bytes[i] ?? 0) & mask) !== ((ip.bytes[i] ?? 0) & mask)) return false;
    bits -= take;
  }
  return true;
}

/** True if `ip` is inside any of the CIDRs/IPs. Invalid entries never match; an invalid ip never matches. */
export function ipInAnyCidr(ip: string, cidrs: string[]): boolean {
  const addr = parseIp(ip);
  if (!addr) return false;
  return cidrs.some((c) => {
    const parsed = parseCidr(c);
    return parsed ? cidrContains(parsed, addr) : false;
  });
}
