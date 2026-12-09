import { createHash, createHmac } from "node:crypto";

/** AWS credentials. `sessionToken` is set for temporary (STS / instance-role) credentials. */
export type AwsCredentials = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

const sha256Hex = (data: string) => createHash("sha256").update(data, "utf8").digest("hex");
const hmac = (key: Buffer | string, data: string) => createHmac("sha256", key).update(data, "utf8").digest();

/** RFC 3986 encoding as SigV4 requires (encodeURIComponent leaves !'()* unescaped). */
export function uriEncode(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

/** `20150830T123600Z` */
export function amzDate(d: Date): string {
  return d.toISOString().replace(/[:-]|\.\d{3}/g, "");
}

export type SignInput = {
  method: string;
  url: string;
  /** Header names are case-insensitive. `host` is added from the URL if missing. */
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
  date?: Date;
};

/**
 * Sign a request with AWS Signature Version 4. Returns the full header set to send (including `Host`,
 * `X-Amz-Date`, `X-Amz-Security-Token` when present, and `Authorization`), using the casing the caller supplied.
 */
export function signV4(i: SignInput): Record<string, string> {
  const u = new URL(i.url);
  const date = i.date ?? new Date();
  const stamp = amzDate(date);
  const day = stamp.slice(0, 8);

  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(i.headers)) out[k] = v;
  const has = (name: string) => Object.keys(out).some((k) => k.toLowerCase() === name);
  if (!has("host")) out["Host"] = u.host;
  if (!has("x-amz-date")) out["X-Amz-Date"] = stamp;
  if (i.credentials.sessionToken && !has("x-amz-security-token")) out["X-Amz-Security-Token"] = i.credentials.sessionToken;

  const canon = new Map<string, string>();
  for (const [k, v] of Object.entries(out)) {
    const name = k.toLowerCase();
    if (name === "authorization") continue;
    const value = v.trim().replace(/\s+/g, " ");
    canon.set(name, canon.has(name) ? `${canon.get(name)},${value}` : value);
  }
  const names = [...canon.keys()].sort();
  const canonicalHeaders = names.map((n) => `${n}:${canon.get(n)}\n`).join("");
  const signedHeaders = names.join(";");

  const query = [...u.searchParams.entries()]
    .map(([k, v]) => [uriEncode(k), uriEncode(v)] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  const path = u.pathname
    .split("/")
    .map((seg) => uriEncode(decodeURIComponent(seg)))
    .join("/") || "/";

  const canonicalRequest = [i.method.toUpperCase(), path, query, canonicalHeaders, signedHeaders, sha256Hex(i.body)].join("\n");
  const scope = `${day}/${i.region}/${i.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", stamp, scope, sha256Hex(canonicalRequest)].join("\n");

  const kDate = hmac(`AWS4${i.credentials.secretAccessKey}`, day);
  const kRegion = hmac(kDate, i.region);
  const kService = hmac(kRegion, i.service);
  const kSigning = hmac(kService, "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  out["Authorization"] = `AWS4-HMAC-SHA256 Credential=${i.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return out;
}

export const STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15";

/**
 * Build the login payload for Keysquid's `aws` auth method: a SigV4-signed sts:GetCallerIdentity request that the agent
 * replays to STS. The request is never sent by the client.
 */
export function signedGetCallerIdentity(credentials: AwsCredentials, region: string, date?: Date) {
  const url = `https://sts.${region}.amazonaws.com/`;
  const headers = signV4({
    method: "POST",
    url,
    headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
    body: STS_BODY,
    region,
    service: "sts",
    credentials,
    date,
  });
  const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
  return {
    iamHttpRequestMethod: "POST",
    iamRequestUrl: b64(url),
    iamRequestBody: b64(STS_BODY),
    iamRequestHeaders: b64(JSON.stringify(headers)),
  };
}
