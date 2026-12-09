// Alibaba Cloud auth (Infisical-style): the client signs an STS GetCallerIdentity RPC request (signature v1.0);
// we replay it to the pinned host sts.aliyuncs.com and check the returned ARN.

import { httpJson } from "./http";
import type { AliCloudAuthConfig, AliCloudLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, globMatch, toList } from "./util";

export const ALICLOUD_STS_URL = "https://sts.aliyuncs.com/";
const ARN_PATTERN_RE = /^acs:ram::\d{16}:(user|role|assumed-role)\//;
const REQUIRED = ["Action", "Format", "Version", "AccessKeyId", "SignatureMethod", "Timestamp", "SignatureVersion", "SignatureNonce", "Signature"] as const;
const OPTIONAL = ["SecurityToken"] as const;
const FIXED: Record<string, string> = {
  Action: "GetCallerIdentity",
  Format: "JSON",
  Version: "2015-04-01",
  SignatureMethod: "HMAC-SHA1",
  SignatureVersion: "1.0",
};

export async function verifyAliCloud(config: AliCloudAuthConfig, payload: AliCloudLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const allowed = toList(config?.allowedArns);
  if (allowed.length === 0) fail("bad_config", "allowedArns required");
  if (allowed.some((a) => !ARN_PATTERN_RE.test(a))) fail("bad_config", "allowedArns must be acs:ram::<16-digit account>:(user|role|assumed-role)/...");
  if (!payload || typeof payload !== "object") fail("bad_request", "payload required");

  const url = new URL(ALICLOUD_STS_URL);
  const known = new Set<string>([...REQUIRED, ...OPTIONAL]);
  for (const k of Object.keys(payload)) if (!known.has(k)) fail("bad_request", `unexpected parameter ${k.slice(0, 32)}`);
  for (const k of [...REQUIRED, ...OPTIONAL]) {
    const v = (payload as Record<string, unknown>)[k];
    if (v === undefined && (OPTIONAL as readonly string[]).includes(k)) continue;
    if (typeof v !== "string" || !v || v.length > 2048) fail("bad_request", `${k} is required`);
    if (FIXED[k] !== undefined && v !== FIXED[k]) fail("bad_request", `${k} must be ${FIXED[k]}`);
    url.searchParams.set(k, v as string);
  }

  const { status, json } = await httpJson<{ Arn?: string; AccountId?: string; UserId?: string; IdentityType?: string }>(
    url.toString(),
    { headers: { accept: "application/json" }, maxBytes: 64 * 1024 },
    deps
  );
  if (status !== 200) fail("invalid_credentials", `Alibaba Cloud STS rejected the signed request (status ${status})`);
  const arn = typeof json?.Arn === "string" ? json.Arn : "";
  if (!arn.startsWith("acs:ram::")) fail("upstream_bad_response", "unexpected STS response");
  if (!allowed.some((p) => globMatch(p, arn))) fail("arn_not_allowed", "Alibaba Cloud ARN not allowed");
  return {
    method: "alicloud",
    subject: arn,
    claims: { arn, accountId: String(json.AccountId ?? ""), userId: String(json.UserId ?? ""), identityType: String(json.IdentityType ?? "") },
  };
}
