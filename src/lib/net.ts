import { isIP } from "node:net";

/** IPv4/IPv6 CIDR matching for trusted-IP lists ("10.0.0.0/8, 2001:db8::/32, 203.0.113.7"). */

function toBytes(ip: string): Buffer | null {
  const v = isIP(ip);
  if (v === 4) return Buffer.from(ip.split(".").map(Number));
  if (v === 6) {
    let s = ip;
    const v4 = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
    if (v4) {
      const b = v4[1]!.split(".").map(Number);
      s = s.replace(v4[1]!, `${((b[0]! << 8) | b[1]!).toString(16)}:${((b[2]! << 8) | b[3]!).toString(16)}`);
    }
    const [head, tail] = s.split("::");
    const h = head ? head.split(":") : [];
    const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
    const groups = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
    if (groups.length !== 8) return null;
    const out = Buffer.alloc(16);
    groups.forEach((g, i) => out.writeUInt16BE(parseInt(g || "0", 16), i * 2));
    return out;
  }
  return null;
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const [net, bitsRaw] = cidr.split("/");
  const a = toBytes(ip.replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, "$1"));
  const b = toBytes(net!);
  if (!a || !b || a.length !== b.length) return false;
  const bits = bitsRaw === undefined ? a.length * 8 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > a.length * 8) return false;
  for (let i = 0; i < bits; i++) {
    const byte = i >> 3;
    const mask = 0x80 >> (i & 7);
    if ((a[byte]! & mask) !== (b[byte]! & mask)) return false;
  }
  return true;
}

export function ipInAny(ip: string, cidrs: string[]): boolean {
  return cidrs.some((c) => ipInCidr(ip, c));
}

/**
 * The caller's IP from a Request's headers, by the same rules as lib/auth/session.clientIp: a single-value header
 * set by the edge when TRUSTED_IP_HEADER names one, otherwise the X-Forwarded-For entry added by our own proxy
 * (counted from the right: the left side is whatever the caller sent). Never the first entry.
 */
export function requestIp(req: Request, env: Record<string, string | undefined> = process.env): string | null {
  const trusted = env.TRUSTED_IP_HEADER;
  if (trusted && trusted !== "x-forwarded-for") return req.headers.get(trusted)?.trim() || null;
  const parts = (req.headers.get("x-forwarded-for") ?? "").split(",").map((p) => p.trim()).filter(Boolean);
  const hops = Math.max(1, Number(env.TRUSTED_PROXY_HOPS ?? 1));
  return parts[parts.length - hops] ?? null;
}
