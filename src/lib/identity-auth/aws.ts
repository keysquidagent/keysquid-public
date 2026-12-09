// AWS IAM auth (Vault/Infisical style): the client signs sts:GetCallerIdentity with SigV4 and sends us the signed
// request. We replay it to STS (pinned host only) and trust STS's answer about who signed it.

import { httpRequest } from "./http";
import type { AwsAuthConfig, AwsLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, globMatch, requireString, toList } from "./util";

const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const GLOBAL_STS_HOST = "sts.amazonaws.com";
const ACCOUNT_RE = /^\d{12}$/;
const ARN_PATTERN_PREFIX_RE = /^arn:aws(-us-gov|-cn)?:(iam|sts)::\d{12}:/;

// Derived by the HTTP client or hop-by-hop; forwarding them could desync the connection.
const STRIPPED = new Set([
  "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade", "expect",
]);

export function isAllowedStsHost(host: string): boolean {
  if (host === GLOBAL_STS_HOST) return true;
  const m = /^sts\.([a-z0-9-]+)\.amazonaws\.com$/.exec(host);
  return !!m && REGION_RE.test(m[1]!);
}

function regionFromAuthorization(auth: string): string | null {
  const cred = auth.split(/[\s,]+/).find((f) => f.startsWith("Credential="));
  const parts = cred?.split("/");
  return parts && parts.length >= 5 ? parts[2]! : null;
}

function decodeB64(s: string, field: string): string {
  if (!/^[A-Za-z0-9+/=_-]*$/.test(s)) fail("bad_request", `${field} must be base64`);
  return Buffer.from(s, "base64").toString("utf8");
}

export type ParsedStsRequest = { url: string; headers: Record<string, string>; body: string; host: string };

export function parseSignedGetCallerIdentity(payload: AwsLoginPayload, config: AwsAuthConfig): ParsedStsRequest {
  const method = requireString(payload?.iamHttpRequestMethod, "iamHttpRequestMethod", 16);
  const rawHeaders = requireString(payload.iamRequestHeaders, "iamRequestHeaders", 16384);
  const rawBody = requireString(payload.iamRequestBody, "iamRequestBody", 4096);
  if (method.toUpperCase() !== "POST") fail("bad_request", "signed STS request must be POST");

  const body = decodeB64(rawBody, "iamRequestBody");
  const params = new URLSearchParams(body);
  const keys = [...params.keys()];
  const actions = params.getAll("Action");
  if (actions.length !== 1 || actions[0] !== "GetCallerIdentity") fail("bad_request", "signed STS request must be Action=GetCallerIdentity");
  if (keys.some((k) => k !== "Action" && k !== "Version") || params.getAll("Version").length > 1) {
    fail("bad_request", "signed STS request has unexpected parameters");
  }

  let parsedHeaders: unknown;
  try {
    parsedHeaders = JSON.parse(decodeB64(rawHeaders, "iamRequestHeaders"));
  } catch {
    return fail("bad_request", "iamRequestHeaders must be base64-encoded JSON");
  }
  if (!parsedHeaders || typeof parsedHeaders !== "object" || Array.isArray(parsedHeaders)) {
    fail("bad_request", "iamRequestHeaders must be a JSON object");
  }
  const headers: Record<string, string> = {};
  let signedHost: string | undefined;
  for (const [rawName, rawValue] of Object.entries(parsedHeaders as Record<string, unknown>)) {
    const name = rawName.trim().toLowerCase();
    if (!/^[a-z0-9-]{1,64}$/.test(name)) fail("bad_request", "signed STS request has an invalid header name");
    // Vault/Go SDK encode headers as string[]; Infisical as string.
    let value: string;
    if (typeof rawValue === "string") value = rawValue;
    else if (Array.isArray(rawValue) && rawValue.length >= 1 && rawValue.every((v) => typeof v === "string")) value = rawValue.join(",");
    else return fail("bad_request", `signed STS request has an invalid ${name} header`);
    if (/[\r\n\0]/.test(value)) fail("bad_request", `signed STS request has an invalid ${name} header`);
    if (name === "host") {
      if (signedHost !== undefined) fail("bad_request", "duplicate host header");
      signedHost = value.trim().toLowerCase();
      continue;
    }
    if (STRIPPED.has(name)) continue;
    if (name in headers) fail("bad_request", `duplicate ${name} header`);
    headers[name] = value;
  }
  if (!headers.authorization) fail("bad_request", "signed STS request has no authorization header");
  const region = regionFromAuthorization(headers.authorization!);
  if (!region || !REGION_RE.test(region)) fail("bad_request", "invalid AWS signing region");

  // SigV4 signs Host, so the destination is derived from the signed host and pinned to STS.
  const regionalHost = `sts.${region}.amazonaws.com`;
  let host: string;
  if (signedHost === undefined || signedHost === regionalHost) host = regionalHost;
  else if (signedHost === GLOBAL_STS_HOST && region === "us-east-1") host = GLOBAL_STS_HOST;
  else return fail("ssrf_blocked", "signed STS request host is not an allowed STS endpoint");
  if (!isAllowedStsHost(host)) fail("ssrf_blocked", "signed STS request host is not an allowed STS endpoint");

  if (config.stsEndpoint) {
    let pinned: URL;
    try {
      pinned = new URL(config.stsEndpoint);
    } catch {
      return fail("bad_config", "invalid stsEndpoint");
    }
    if (pinned.protocol !== "https:" || !isAllowedStsHost(pinned.host)) fail("bad_config", "stsEndpoint must be an AWS STS host");
    if (pinned.host !== host) fail("ssrf_blocked", "signed STS request host does not match the configured STS endpoint");
  }

  if (payload.iamRequestUrl) {
    const rawUrl = payload.iamRequestUrl.startsWith("https://") ? payload.iamRequestUrl : decodeB64(payload.iamRequestUrl, "iamRequestUrl");
    let u: URL;
    try {
      u = new URL(rawUrl);
    } catch {
      return fail("bad_request", "invalid iamRequestUrl");
    }
    if (u.protocol !== "https:" || u.host !== host || (u.pathname !== "/" && u.pathname !== "") || u.search || u.username) {
      fail("ssrf_blocked", "iamRequestUrl is not an allowed STS endpoint");
    }
  }
  return { url: `https://${host}/`, headers, body, host };
}

/** Extract Arn/Account/UserId from an STS JSON or XML GetCallerIdentity response. */
export function parseCallerIdentity(text: string): { Arn: string; Account: string; UserId: string } {
  const t = text.trim();
  if (t.startsWith("{")) {
    try {
      const j = JSON.parse(t) as { GetCallerIdentityResponse?: { GetCallerIdentityResult?: Record<string, unknown> } };
      const r = j.GetCallerIdentityResponse?.GetCallerIdentityResult;
      if (r && typeof r.Arn === "string" && typeof r.Account === "string") {
        return { Arn: r.Arn, Account: r.Account, UserId: typeof r.UserId === "string" ? r.UserId : "" };
      }
    } catch {
      /* fallthrough */
    }
    return fail("upstream_bad_response", "unexpected STS response");
  }
  const result = /<GetCallerIdentityResult>([\s\S]*?)<\/GetCallerIdentityResult>/.exec(t)?.[1];
  const one = (tag: string) => {
    if (!result) return undefined;
    const all = [...result.matchAll(new RegExp(`<${tag}>([^<]{1,2048})</${tag}>`, "g"))];
    return all.length === 1 ? all[0]![1]!.trim() : undefined;
  };
  const Arn = one("Arn");
  const Account = one("Account");
  if (!Arn || !Account) return fail("upstream_bad_response", "unexpected STS response");
  return { Arn, Account, UserId: one("UserId") ?? "" };
}

/** Forms of the caller ARN we match patterns against: raw, normalised (no path / no session), and IAM-role form. */
export function principalArnForms(arn: string): string[] {
  const parts = arn.split(":");
  if (parts.length !== 6 || parts[0] !== "arn") fail("upstream_bad_response", "unrecognised principal ARN");
  const [, partition, service, , account, resource] = parts as [string, string, string, string, string, string];
  const seg = resource.split("/");
  const type = seg[0];
  const forms = new Set<string>([arn]);
  if (type === "assumed-role" && seg.length >= 3) {
    forms.add(`arn:${partition}:sts::${account}:assumed-role/${seg[1]}`);
    forms.add(`arn:${partition}:iam::${account}:role/${seg[1]}`);
  } else if ((type === "user" || type === "role") && seg.length >= 2) {
    forms.add(`arn:${partition}:${service}::${account}:${type}/${seg[seg.length - 1]}`);
  }
  return [...forms];
}

export async function verifyAws(config: AwsAuthConfig, payload: AwsLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const accounts = toList(config?.allowedAccountIds);
  const arnPatterns = toList(config?.allowedPrincipalArns);
  // Fail closed: with neither list set, any AWS principal in the world could log in.
  if (accounts.length === 0 && arnPatterns.length === 0) fail("bad_config", "configure allowedAccountIds or allowedPrincipalArns");
  if (accounts.some((a) => !ACCOUNT_RE.test(a))) fail("bad_config", "allowedAccountIds must be 12-digit IDs");
  if (arnPatterns.some((p) => !ARN_PATTERN_PREFIX_RE.test(p))) {
    fail("bad_config", "allowedPrincipalArns must start with arn:aws:(iam|sts)::<12-digit account>:");
  }

  const req = parseSignedGetCallerIdentity(payload, config);
  const res = await httpRequest(
    req.url,
    {
      method: "POST",
      headers: { accept: "application/json", ...req.headers, "content-type": req.headers["content-type"] ?? "application/x-www-form-urlencoded; charset=utf-8" },
      body: req.body,
      maxBytes: 64 * 1024,
    },
    deps
  );
  if (res.status !== 200) fail("invalid_credentials", `STS rejected the signed request (status ${res.status})`);
  const { Arn, Account, UserId } = parseCallerIdentity(res.text);
  if (!ACCOUNT_RE.test(Account)) fail("upstream_bad_response", "unexpected STS account");

  if (accounts.length && !accounts.includes(Account)) fail("account_not_allowed", "AWS account not allowed");
  if (arnPatterns.length) {
    const forms = principalArnForms(Arn);
    if (!arnPatterns.some((p) => forms.some((f) => globMatch(p, f)))) fail("principal_not_allowed", "AWS principal ARN not allowed");
  }
  return { method: "aws", subject: Arn, claims: { arn: Arn, accountId: Account, userId: UserId, stsHost: req.host } };
}
