import { lookup as dnsLookup } from "node:dns";
import net from "node:net";
import { Agent } from "undici";

/**
 * Guard for user-supplied hosts (self-hosted Coolify, Postgres hosts, alert
 * webhooks). Blocks loopback, private, link-local (cloud metadata), CGNAT and
 * other non-public ranges. The check runs inside the socket's DNS lookup, so
 * DNS-rebinding between "check" and "connect" is not possible.
 */
export function isPublicIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number) as [number, number, number, number];
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 169 && b === 254) return false; // link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a >= 224) return false; // multicast + reserved
    return true;
  }
  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    if (x === "::1" || x === "::") return false;
    if (x.startsWith("fe8") || x.startsWith("fe9") || x.startsWith("fea") || x.startsWith("feb")) return false;
    if (x.startsWith("fc") || x.startsWith("fd")) return false;
    if (x.startsWith("ff")) return false;
    const mapped = x.match(/^(?:0*:)*:?ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPublicIp(mapped[1]!);
    // Hex-form IPv4-mapped (::ffff:a9fe:a9fe) and NAT64 (64:ff9b::/96) embed an IPv4 address.
    const hex = x.match(/^(?:0*:)*:?(?:ffff|64:ff9b:(?:0*:)*):?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hex) {
      const a = parseInt(hex[1]!, 16), b = parseInt(hex[2]!, 16);
      return isPublicIp(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
    }
    if (x.startsWith("64:ff9b:") || x.startsWith("2001:db8") || x.startsWith("100::")) return false;
    // Site-local (fec0::/10), 6to4 (2002::/16), Teredo (2001:0::/32) and IPv4-compatible (::a.b.c.d) forms
    // can all carry or reach an internal IPv4 address: never public for this purpose.
    if (/^fe[c-f]/.test(x) || x.startsWith("2002:") || /^2001:0*:/.test(x) || /^::(\d+\.\d+\.\d+\.\d+|[0-9a-f]{1,4}:[0-9a-f]{1,4})$/.test(x)) return false;
    return true;
  }
  return false;
}

export function safeLookup(
  hostname: string,
  options: object,
  cb: (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void,
) {
  dnsLookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return cb(err, "", 0);
    const list = addresses as { address: string; family: number }[];
    const bad = list.find((a) => !isPublicIp(a.address));
    if (bad || list.length === 0) {
      const e = new Error(`Blocked connection to non-public address for ${hostname}`) as NodeJS.ErrnoException;
      e.code = "EBLOCKED";
      return cb(e, "", 0);
    }
    if ((options as { all?: boolean }).all) return cb(null, list);
    return cb(null, list[0]!.address, list[0]!.family);
  });
}

let _agent: Agent | null = null;
export function publicOnlyAgent(): Agent {
  if (!_agent) _agent = new Agent({ connect: { lookup: safeLookup as never }, headersTimeout: 20_000, bodyTimeout: 20_000 });
  return _agent;
}

export function assertHttpsPublicUrl(raw: string): URL {
  const u = new URL(raw);
  if (u.protocol !== "https:") throw new Error("URL must use https://");
  // URL keeps IPv6 literals bracketed ("[::1]"); strip them or isIP() misses them.
  // Node skips custom DNS lookup for IP literals, so this static check is the guard for them.
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) && !isPublicIp(host)) throw new Error("URL points to a non-public address");
  if (/^(localhost|.*\.localhost|.*\.local|.*\.internal)$/i.test(host)) throw new Error("URL points to a non-public host");
  return u;
}

/** Resolve a host and return one public address to connect to (pinning defeats DNS rebinding). */
export async function resolvePublic(hostname: string): Promise<string> {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    if (!isPublicIp(host)) throw new Error("That host is a non-public address");
    return host;
  }
  const { lookup } = await import("node:dns/promises");
  const addrs = await lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => !isPublicIp(a.address))) throw new Error("That host resolves to a private address, which Keysquid can't reach");
  return addrs[0]!.address;
}
