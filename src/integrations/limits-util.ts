import { IntegrationError } from "./types";

/** "1.2.3.4, 10.0.0.0/8\n2001:db8::/32" → ["1.2.3.4", "10.0.0.0/8", "2001:db8::/32"] */
export function listOf(v: string | undefined): string[] {
  return (v ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}(\/([12]?\d|3[0-2]))?$/;
const IPV6 = /^[0-9a-fA-F:]+(\/(\d|[1-9]\d|1[01]\d|12[0-8]))?$/;

/** Validate an IP / CIDR allowlist. Throws a readable error. */
export function ipList(v: string | undefined, max = 50): string[] {
  const out = listOf(v);
  if (out.length > max) throw new IntegrationError(`At most ${max} IP addresses or ranges.`);
  for (const ip of out) if (!IPV4.test(ip) && !(ip.includes(":") && IPV6.test(ip))) throw new IntegrationError(`“${ip}” isn't an IP address or CIDR range.`);
  return out;
}

/** Positive hours → seconds, or undefined when unset. */
export function hoursToSeconds(v: string | undefined): number | undefined {
  if (!v) return undefined;
  const h = Number(v);
  if (!Number.isFinite(h) || h <= 0) throw new IntegrationError("Expiry must be a positive number of hours.");
  return Math.round(h * 3600);
}

/** ISO 8601 with seconds and Z, e.g. 2026-10-23T18:00:00Z. */
export function isoIn(seconds: number, now = Date.now()): string {
  return new Date(now + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function usd(v: string | undefined): number | undefined {
  if (!v) return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) throw new IntegrationError("Amounts must be positive numbers.");
  return n;
}

export const EXPIRY_FIELD = {
  key: "expireHours",
  label: "Key expires after (hours)",
  type: "number" as const,
  placeholder: "e.g. 26",
  help: "The provider kills the key on its own after this long, even if Keysquid is unreachable. Make it longer than the rotation interval.",
};

export const IP_FIELD = {
  key: "allowedIps",
  label: "Only allow these IPs",
  type: "textarea" as const,
  placeholder: "203.0.113.10\n198.51.100.0/24",
  help: "Requests from anywhere else are rejected, so a leaked key is useless off your servers. One IP or CIDR range per line.",
};
