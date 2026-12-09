import { randomInt } from "node:crypto";
import net from "node:net";
import { IntegrationError } from "../../types";

// ── Passwords ────────────────────────────────────────────────────────────────

/**
 * Symbols that are safe inside every quoting context the wave 3 providers use
 * (SQL '…' and "…" literals, Oracle quoted passwords, LDAP values, URLs once
 * percent-encoded): no quotes, backslash, semicolon, @, /, :, ?, #, %, space.
 */
export const PASSWORD_SYMBOLS = "-_.~+=^";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const ALPHABET = UPPER + LOWER + DIGITS + PASSWORD_SYMBOLS;
export const PASSWORD_RE = /^[A-Za-z0-9\-_.~+=^]+$/;

/**
 * Uniformly random password (crypto.randomInt, no modulo bias) with at least
 * one upper, lower, digit and symbol so it passes SQL Server / AD complexity
 * policies. ≥32 characters always.
 */
export function generatePassword(length = 40): string {
  const n = Math.max(32, Math.min(length, 128));
  for (;;) {
    let pw = "";
    for (let i = 0; i < n; i++) pw += ALPHABET[randomInt(ALPHABET.length)];
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /[0-9]/.test(pw) && /[-_.~+=^]/.test(pw)) return pw;
  }
}

/** Defense in depth before a password is placed in a quoted literal. */
export function assertSafePassword(pw: string): string {
  if (!PASSWORD_RE.test(pw) || pw.length < 32 || pw.length > 128) throw new IntegrationError("Internal error: generated password has an unexpected shape.");
  return pw;
}

// ── Names ────────────────────────────────────────────────────────────────────

/** Validate a user-supplied identifier against a strict pattern. */
export function strictName(v: string | undefined, re: RegExp, label: string, hint: string): string {
  const s = (v ?? "").trim();
  if (!s) throw new IntegrationError(`Missing required field: ${label}`);
  if (!re.test(s)) throw new IntegrationError(`${label} ${hint}`);
  return s;
}

/** `<prefix>_r8_<base36 time><2 random>`, the shape revoke() insists on. */
export function rotatedName(prefix: string, max: number, upper = false): string {
  const suffix = `_r8_${Date.now().toString(36)}${randomInt(36 * 36).toString(36).padStart(2, "0")}`;
  const name = `${prefix.slice(0, Math.max(1, max - suffix.length))}${suffix}`;
  return upper ? name.toUpperCase() : name.toLowerCase();
}

/** Escape LIKE wildcards with backslash (use with ESCAPE '\'). */
export const likeEscape = (s: string) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

// ── Hosts / TLS ──────────────────────────────────────────────────────────────

export type DbTarget = {
  /** Host name as entered (used for TLS verification / SNI and in output URLs). */
  host: string;
  /** Address to actually connect to (DNS-pinned public IP unless private hosts are allowed). */
  ip: string;
  port: number;
  tls: boolean;
  ca?: string;
};

const HOST_RE = /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\.?|\[?[0-9A-Fa-f:.]+\]?)$/;

export function parseHost(raw: string | undefined, label = "Host"): string {
  const h = (raw ?? "").trim();
  if (!h || h.length > 253 || !HOST_RE.test(h)) throw new IntegrationError(`${label} must be a plain host name or IP address.`);
  const bare = h.replace(/^\[|\]$/g, "");
  if (bare.includes(":") && !net.isIP(bare)) throw new IntegrationError(`${label} must be a plain host name or IP address.`);
  return bare;
}

export function parsePort(raw: string | undefined, def: number): number {
  const port = Number(raw || def);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new IntegrationError("Port must be 1–65535.");
  return port;
}

/** TLS is on unless the connection explicitly says "off". */
export const tlsOn = (config: Record<string, string>) => config.tls !== "off";

export const tlsField = {
  key: "tls",
  label: "TLS",
  type: "select" as const,
  default: "on",
  options: [
    { value: "on", label: "On (certificate verified)" },
    { value: "off", label: "Off: passwords cross the network in clear" },
  ],
};
export const caField = { key: "caCert", label: "Server CA certificate (PEM)", type: "textarea" as const, help: "Only if the server uses a private CA." };

/** Hide anything secret-looking from a driver error before it reaches logs or the UI. */
export function redactError(e: unknown, secrets: (string | undefined)[], prefix: string): IntegrationError {
  if (e instanceof IntegrationError) return e;
  let msg = e instanceof Error ? e.message : String(e);
  for (const s of secrets) if (s && s.length >= 4) msg = msg.split(s).join("[redacted]");
  return new IntegrationError(`${prefix}: ${msg.slice(0, 300)}`);
}
