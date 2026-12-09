import { createHash, createHmac } from "node:crypto";
import { http, requireField } from "../../http";
import { assertHttpsPublicUrl } from "../../ssrf";
import { IntegrationError } from "../../types";

/** User-supplied base URL: https only, public host, no trailing slash, no query/fragment. */
export function selfHostedBase(config: Record<string, string>, key: string, label: string): string {
  const raw = requireField(config, key, label);
  let u: URL;
  try {
    u = assertHttpsPublicUrl(raw);
  } catch (e) {
    throw new IntegrationError(`${label}: ${(e as Error).message}`);
  }
  if (u.username || u.password) throw new IntegrationError(`${label} must not contain credentials`);
  return `${u.origin}${u.pathname}`.replace(/\/+$/, "");
}

/** Base URL that is normally a SaaS default but may be self-hosted. */
export function optionalBase(config: Record<string, string>, key: string, label: string, fallback: string): { base: string; untrusted: boolean } {
  const raw = config[key]?.trim();
  if (!raw) return { base: fallback, untrusted: false };
  const base = selfHostedBase(config, key, label);
  return { base, untrusted: base !== fallback };
}

/** Restrict a URL to a set of vendor-owned domain suffixes (stronger than the public-IP guard). */
export function vendorUrl(raw: string, suffixes: string[], label: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new IntegrationError(`${label} isn't a valid URL`);
  }
  if (u.protocol !== "https:") throw new IntegrationError(`${label} must use https://`);
  if (!suffixes.some((s) => u.hostname.toLowerCase().endsWith(s))) throw new IntegrationError(`${label} must be a ${suffixes.join(" / ")} address`);
  return u.origin;
}

/** Names that are safe as a path segment / CLI token everywhere: letters, digits, _ . - */
export function assertVarName(name: string, re = /^[A-Za-z_][A-Za-z0-9_.-]*$/, hint = "letters, digits, _ . -"): string {
  if (!re.test(name)) throw new IntegrationError(`Variable name "${name.slice(0, 64)}" isn't allowed here (${hint}).`);
  return name;
}

export const enc = encodeURIComponent;

// ── Microsoft Entra ID (client credentials) ──────────────────────────────────
export async function azureToken(credential: Record<string, string>, config: Record<string, string>, scope: string): Promise<string> {
  const tenant = requireField(config, "tenantId", "Tenant ID");
  if (!/^[A-Za-z0-9.-]{1,100}$/.test(tenant)) throw new IntegrationError("Tenant ID must be a GUID or a domain");
  const clientSecret = requireField(credential, "clientSecret", "Client secret");
  const { data } = await http<{ access_token?: string }>(`https://login.microsoftonline.com/${enc(tenant)}/oauth2/v2.0/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: requireField(config, "clientId", "Client ID"), client_secret: clientSecret, scope },
    retry: true,
    redact: [clientSecret],
  });
  if (!data?.access_token) throw new IntegrationError("Microsoft Entra ID returned no access token");
  return data.access_token;
}

// ── AWS Signature Version 4 (JSON-RPC style services such as SSM) ────────────
const sha256hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hmac = (key: Buffer | string, s: string) => createHmac("sha256", key).update(s, "utf8").digest();

export function sigV4Headers(opts: {
  method: string;
  url: string;
  region: string;
  service: string;
  body: string;
  headers: Record<string, string>;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  now?: Date;
}): Record<string, string> {
  const u = new URL(opts.url);
  const amzDate = (opts.now ?? new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const headers: Record<string, string> = { ...opts.headers, host: u.host, "x-amz-date": amzDate };
  if (opts.sessionToken) headers["x-amz-security-token"] = opts.sessionToken;
  const names = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v.trim().replace(/\s+/g, " ")]));
  const canonicalHeaders = names.map((n) => `${n}:${lower[n]}\n`).join("");
  const signedHeaders = names.join(";");
  const canonicalQuery = [...u.searchParams.entries()].map(([k, v]) => `${enc(k)}=${enc(v)}`).sort().join("&");
  const canonical = [opts.method, u.pathname || "/", canonicalQuery, canonicalHeaders, signedHeaders, sha256hex(opts.body)].join("\n");
  const scope = `${date}/${opts.region}/${opts.service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonical)].join("\n");
  const kSigning = hmac(hmac(hmac(hmac(`AWS4${opts.secretAccessKey}`, date), opts.region), opts.service), "aws4_request");
  const signature = createHmac("sha256", kSigning).update(toSign, "utf8").digest("hex");
  const out: Record<string, string> = { ...opts.headers, "x-amz-date": amzDate, authorization: `AWS4-HMAC-SHA256 Credential=${opts.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}` };
  if (opts.sessionToken) out["x-amz-security-token"] = opts.sessionToken;
  return out;
}

// ── .env file editing (Laravel Forge) ────────────────────────────────────────
/** Quote a value so phpdotenv / docker-compose dotenv read it back verbatim. */
export function dotenvQuote(value: string): string {
  if (/[\r\n]/.test(value)) throw new IntegrationError("Multi-line values can't be written to a .env file safely.");
  if (!value.includes("'")) return `'${value}'`;
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\$/g, "\\$")}"`;
}

/**
 * Replace (or append) only the given keys in a .env file. Every other line —
 * comments, blank lines, other variables, multi-line values — is kept byte for byte.
 */
export function upsertDotenv(content: string, vars: Record<string, string>): string {
  const lines = content.split("\n");
  const remaining = new Map(Object.entries(vars));
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = line.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.]*)(\s*=\s*)(.*)$/);
    if (!m || !remaining.has(m[2]!)) {
      out.push(line);
      continue;
    }
    // Skip continuation lines of a multi-line quoted value we are replacing.
    const rest = m[4]!;
    const q = rest[0];
    if ((q === '"' || q === "'") && !closesQuote(rest.slice(1), q)) {
      while (i + 1 < lines.length && !closesQuote(lines[i + 1]!, q)) i++;
      if (i + 1 < lines.length) i++;
    }
    out.push(`${m[1]}${m[2]}=${dotenvQuote(remaining.get(m[2]!)!)}`);
    remaining.delete(m[2]!);
  }
  if (remaining.size) {
    while (out.length && out[out.length - 1] === "") out.pop();
    for (const [k, v] of remaining) out.push(`${k}=${dotenvQuote(v)}`);
    out.push("");
  }
  return out.join("\n");
}
function closesQuote(s: string, q: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && q === '"') {
      i++;
      continue;
    }
    if (s[i] === q) return true;
  }
  return false;
}

/** GraphQL over the hardened client; `untrusted` enables the SSRF-safe agent for self-hosted endpoints. */
export async function gql<T>(url: string, query: string, variables: Record<string, unknown>, headers: Record<string, string>, opts: { untrusted?: boolean; redact?: string[] } = {}): Promise<T> {
  const { data } = await http<{ data?: T; errors?: { message: string }[] }>(url, { method: "POST", headers, json: { query, variables }, retry: true, untrustedHost: opts.untrusted, redact: opts.redact });
  if (data?.errors?.length) throw new IntegrationError(`GraphQL error: ${data.errors.map((e) => e.message).join("; ").slice(0, 400)}`);
  if (!data?.data) throw new IntegrationError("GraphQL: empty response");
  return data.data;
}
