import { createHash, createHmac, createSign, randomBytes } from "node:crypto";
import { Agent } from "undici";
import { assertHttpsPublicUrl, publicOnlyAgent, safeLookup } from "@/integrations/ssrf";
import { redact } from "@/integrations/http";
import { dynamicDeps } from "./deps";
import { DynamicError } from "./util";

/**
 * Where a URL came from:
 *  - vendor:     fixed, well-known API host (api.github.com, iam.amazonaws.com…)
 *  - public:     user-supplied URL of an internet service (OAuth token URL…) → SSRF-guarded
 *  - selfhosted: user-supplied URL of infrastructure that may live inside the
 *                customer network (Elasticsearch, RabbitMQ, Kubernetes API…).
 *                SSRF-guarded unless ALLOW_PRIVATE_DB_HOSTS=true (set on agents
 *                running inside the customer network), the same switch the
 *                database engines use.
 */
export type HostPolicy = "vendor" | "public" | "selfhosted";

export type HttpOpts = {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  json?: unknown;
  form?: Record<string, string> | URLSearchParams;
  body?: string;
  timeoutMs?: number;
  /** Statuses that count as success (e.g. 404 on delete = already gone). */
  okStatuses?: number[];
  policy?: HostPolicy;
  /** PEM CA bundle for self-signed/private-CA servers. */
  ca?: string;
  /** Strings that must never appear in errors. */
  redact?: string[];
};

export type HttpResult<T> = { status: number; data: T; text: string; headers: Headers };

export const privateHostsAllowed = () => process.env.ALLOW_PRIVATE_DB_HOSTS === "true";

const caAgents = new Map<string, Agent>();
function dispatcherFor(policy: HostPolicy, ca?: string): unknown {
  const guard = policy === "public" || (policy === "selfhosted" && !privateHostsAllowed());
  if (!ca) return guard ? publicOnlyAgent() : undefined;
  const key = `${guard ? "g" : "o"}:${createHash("sha256").update(ca).digest("hex")}`;
  let a = caAgents.get(key);
  if (!a) {
    a = new Agent({ connect: { ca, ...(guard ? { lookup: safeLookup as never } : {}) }, headersTimeout: 20_000, bodyTimeout: 20_000 });
    caAgents.set(key, a);
  }
  return a;
}

/** Validate a user-supplied base URL according to `policy`. Returns it without a trailing slash. */
export function checkUrl(raw: string, policy: HostPolicy, label = "URL"): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new DynamicError(`${label} isn't a valid URL.`);
  }
  if (u.protocol !== "https:") throw new DynamicError(`${label} must use https://`);
  if (u.username || u.password) throw new DynamicError(`${label} must not contain credentials; use the credential fields.`);
  if (policy === "public" || (policy === "selfhosted" && !privateHostsAllowed())) {
    try {
      assertHttpsPublicUrl(u.toString());
    } catch (e) {
      throw new DynamicError(`${label}: ${(e as Error).message}${policy === "selfhosted" ? " (run this through a Keysquid agent inside your network to reach private hosts)" : ""}`);
    }
  }
  return u.toString().replace(/\/+$/, "");
}

/** HTTP with a hard timeout, no redirects, SSRF policy and secret-scrubbed errors. Never retries. */
export async function request<T = unknown>(url: string, opts: HttpOpts = {}): Promise<HttpResult<T>> {
  const policy = opts.policy ?? "vendor";
  if (policy !== "vendor") checkUrl(url, policy);
  else if (!url.startsWith("https://")) throw new DynamicError("Refusing non-HTTPS request.");
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { "user-agent": "Keysquid-dynamic/1.0", accept: "application/json", ...opts.headers };
  let body: string | undefined = opts.body;
  if (opts.json !== undefined) {
    body = JSON.stringify(opts.json);
    headers["content-type"] ??= "application/json";
  } else if (opts.form) {
    body = new URLSearchParams(opts.form as Record<string, string>).toString();
    headers["content-type"] ??= "application/x-www-form-urlencoded";
  }
  const secrets = [...(opts.redact ?? []), ...Object.values(opts.headers ?? {}).map((h) => h.replace(/^(Bearer|Basic|Token|ApiKey|Digest)\s+/i, ""))];
  const u = new URL(url);
  const where = `${method} ${u.host}${redact(u.pathname, secrets)}`;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), opts.timeoutMs ?? 15_000);
  let res: Response;
  let text: string;
  try {
    const dispatcher = dispatcherFor(policy, opts.ca);
    res = await dynamicDeps.fetch(url, { method, headers, body, signal: ac.signal, redirect: "manual", ...(dispatcher ? { dispatcher } : {}) });
    text = await res.text();
  } catch (e) {
    const msg = ac.signal.aborted ? "timed out" : redact(String((e as Error)?.message ?? e), secrets);
    throw new DynamicError(`${where} failed: ${msg}`, undefined, ac.signal.aborted ? "TIMEOUT" : "NETWORK", true);
  } finally {
    clearTimeout(timer);
  }
  let data: unknown = text;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      /* not JSON */
    }
  }
  if (res.status >= 300 && res.status < 400) throw new DynamicError(`${where}: unexpected redirect (${res.status})`, res.status);
  if (!res.ok && !opts.okStatuses?.includes(res.status)) {
    const d = (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
    const code = d.errorCode ?? d.code ?? (d.error as { type?: string })?.type ?? d.error;
    throw new DynamicError(`${where} → ${res.status}: ${redact(text.slice(0, 400), secrets)}`, res.status, typeof code === "string" || typeof code === "number" ? String(code) : undefined, res.status === 429 || res.status >= 500);
  }
  return { status: res.status, data: data as T, text, headers: res.headers };
}

export const basicAuth = (user: string, pass: string) => `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;

// ── HTTP Digest (RFC 7616, MD5 + qop=auth) — MongoDB Atlas Admin API keys ──

function parseChallenge(h: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of h.replace(/^Digest\s+/i, "").matchAll(/([a-z0-9_-]+)=(?:"([^"]*)"|([^,\s]*))/gi)) out[m[1]!.toLowerCase()] = m[2] ?? m[3] ?? "";
  return out;
}

export function digestHeader(method: string, url: string, challenge: string, user: string, pass: string, cnonce = randomBytes(8).toString("hex")): string {
  const c = parseChallenge(challenge);
  const md5 = (s: string) => createHash("md5").update(s).digest("hex");
  const u = new URL(url);
  const uri = u.pathname + u.search;
  const nc = "00000001";
  const ha1 = md5(`${user}:${c.realm ?? ""}:${pass}`);
  const ha2 = md5(`${method}:${uri}`);
  const qop = (c.qop ?? "").split(",").map((s) => s.trim()).includes("auth") ? "auth" : "";
  const response = qop ? md5(`${ha1}:${c.nonce}:${nc}:${cnonce}:${qop}:${ha2}`) : md5(`${ha1}:${c.nonce}:${ha2}`);
  const parts = [`username="${user}"`, `realm="${c.realm ?? ""}"`, `nonce="${c.nonce ?? ""}"`, `uri="${uri}"`, `algorithm=MD5`, `response="${response}"`];
  if (qop) parts.push(`qop=${qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  if (c.opaque) parts.push(`opaque="${c.opaque}"`);
  return `Digest ${parts.join(", ")}`;
}

export async function digestRequest<T>(url: string, user: string, pass: string, opts: HttpOpts = {}): Promise<HttpResult<T>> {
  const first = await request<T>(url, { ...opts, okStatuses: [...(opts.okStatuses ?? []), 401], redact: [pass, ...(opts.redact ?? [])] });
  if (first.status !== 401) return first;
  const challenge = first.headers.get("www-authenticate");
  if (!challenge || !/^Digest/i.test(challenge)) throw new DynamicError("Authentication failed: server didn't offer HTTP Digest.", 401);
  return request<T>(url, { ...opts, headers: { ...opts.headers, authorization: digestHeader(opts.method ?? "GET", url, challenge, user, pass) }, redact: [pass, ...(opts.redact ?? [])] });
}

// ── JWT (RS256) ────────────────────────────────────────────────────────────

export function signJwtRs256(claims: Record<string, unknown>, privateKeyPem: string, header: Record<string, unknown> = {}): string {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const input = `${b64({ alg: "RS256", typ: "JWT", ...header })}.${b64(claims)}`;
  try {
    const sig = createSign("RSA-SHA256").update(input).sign(privateKeyPem.replace(/\\n/g, "\n")).toString("base64url");
    return `${input}.${sig}`;
  } catch {
    throw new DynamicError("The private key couldn't be used to sign a JWT. Paste the full PEM, including the BEGIN/END lines.");
  }
}

// ── AWS Signature Version 4 ────────────────────────────────────────────────

export type AwsCreds = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

const rfc3986 = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
const sha256hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
const hmac = (k: Buffer | string, s: string) => createHmac("sha256", k).update(s, "utf8").digest();

/** Returns the headers to add (authorization, x-amz-date, x-amz-security-token). */
export function sigv4(o: { method: string; url: string; region: string; service: string; headers: Record<string, string>; body: string; creds: AwsCreds; now: Date }): Record<string, string> {
  const u = new URL(o.url);
  const amzDate = o.now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const all: Record<string, string> = { ...Object.fromEntries(Object.entries(o.headers).map(([k, v]) => [k.toLowerCase(), v])), host: u.host, "x-amz-date": amzDate };
  if (o.creds.sessionToken) all["x-amz-security-token"] = o.creds.sessionToken;
  const names = Object.keys(all).sort();
  const canonicalHeaders = names.map((n) => `${n}:${all[n]!.trim().replace(/\s+/g, " ")}\n`).join("");
  const signedHeaders = names.join(";");
  const path = u.pathname.split("/").map((seg) => rfc3986(decodeURIComponent(seg))).map(rfc3986).join("/") || "/";
  const query = [...u.searchParams.entries()]
    .map(([k, v]) => [rfc3986(k), rfc3986(v)] as const)
    .sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : 1) : a[0] < b[0] ? -1 : 1))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  const canonical = [o.method, path, query, canonicalHeaders, signedHeaders, sha256hex(o.body)].join("\n");
  const scope = `${date}/${o.region}/${o.service}/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonical)].join("\n");
  const kSigning = hmac(hmac(hmac(hmac(`AWS4${o.creds.secretAccessKey}`, date), o.region), o.service), "aws4_request");
  const signature = createHmac("sha256", kSigning).update(toSign, "utf8").digest("hex");
  const out: Record<string, string> = {
    "x-amz-date": amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${o.creds.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  if (o.creds.sessionToken) out["x-amz-security-token"] = o.creds.sessionToken;
  return out;
}

export function xmlText(xml: string, tag: string): string | undefined {
  const m = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`).exec(xml);
  return m ? decodeXml(m[1]!) : undefined;
}
export function xmlAll(xml: string, tag: string): string[] {
  return [...xml.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, "g"))].map((m) => decodeXml(m[1]!));
}
function decodeXml(s: string) {
  return s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

export const AWS_REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
export function awsRegion(r: string): string {
  if (!AWS_REGION.test(r)) throw new DynamicError(`"${r.slice(0, 32)}" isn't an AWS region (e.g. us-east-1).`);
  return r;
}

/** AWS Query protocol (IAM, STS, ElastiCache): form-encoded POST, XML response. */
export async function awsQuery(o: { endpoint: string; region: string; service: string; action: string; version: string; params: Record<string, string>; creds: AwsCreds; now?: Date; okCodes?: string[] }): Promise<{ xml: string; code?: string }> {
  const body = new URLSearchParams({ Action: o.action, Version: o.version, ...o.params }).toString();
  const headers = { "content-type": "application/x-www-form-urlencoded; charset=utf-8" };
  const signed = sigv4({ method: "POST", url: o.endpoint, region: o.region, service: o.service, headers, body, creds: o.creds, now: o.now ?? new Date() });
  const r = await request<string>(o.endpoint, { method: "POST", headers: { ...headers, ...signed, accept: "text/xml" }, body, okStatuses: [400, 403, 404, 409], redact: [o.creds.secretAccessKey, o.creds.sessionToken ?? ""] });
  if (r.status >= 400) {
    const code = xmlText(r.text, "Code") ?? `HTTP${r.status}`;
    if (o.okCodes?.includes(code)) return { xml: r.text, code };
    throw new DynamicError(`AWS ${o.action} failed: ${code}: ${xmlText(r.text, "Message")?.slice(0, 300) ?? ""}`, r.status, code);
  }
  return { xml: r.text };
}

/** AWS JSON 1.1 protocol (MemoryDB). */
export async function awsJson<T>(o: { endpoint: string; region: string; service: string; target: string; body: unknown; creds: AwsCreds; now?: Date; okCodes?: string[] }): Promise<{ data: T; code?: string }> {
  const body = JSON.stringify(o.body);
  const headers = { "content-type": "application/x-amz-json-1.1", "x-amz-target": o.target };
  const signed = sigv4({ method: "POST", url: o.endpoint, region: o.region, service: o.service, headers, body, creds: o.creds, now: o.now ?? new Date() });
  const r = await request<Record<string, unknown>>(o.endpoint, { method: "POST", headers: { ...headers, ...signed }, body, okStatuses: [400, 403, 404, 409], redact: [o.creds.secretAccessKey, o.creds.sessionToken ?? ""] });
  if (r.status >= 400) {
    const raw = String(r.data?.__type ?? r.headers.get("x-amzn-errortype") ?? `HTTP${r.status}`);
    const code = raw.split("#").pop()!.split(":")[0]!;
    if (o.okCodes?.includes(code)) return { data: r.data as T, code };
    throw new DynamicError(`AWS ${o.target.split(".").pop()} failed: ${code}: ${String(r.data?.message ?? r.data?.Message ?? "").slice(0, 300)}`, r.status, code);
  }
  return { data: r.data as T };
}
