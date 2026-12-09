import { readFileSync } from "node:fs";
import type { AwsCredentials } from "./sigv4.js";

type FetchFn = typeof fetch;
type Expiring = AwsCredentials & { expiresAt?: number };

async function timed(fetchFn: FetchFn, url: string, init: RequestInit, ms: number): Promise<Response> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), ms);
  try {
    return await fetchFn(url, { ...init, signal: ac.signal });
  } finally {
    clearTimeout(t);
  }
}

const xmlTag = (xml: string, tag: string) => new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(xml)?.[1]?.trim();

function fromJson(j: Record<string, unknown>): Expiring {
  const accessKeyId = String(j.AccessKeyId ?? "");
  const secretAccessKey = String(j.SecretAccessKey ?? "");
  if (!accessKeyId || !secretAccessKey) throw new Error("AWS credentials endpoint returned no keys");
  const exp = j.Expiration ? Date.parse(String(j.Expiration)) : NaN;
  return { accessKeyId, secretAccessKey, sessionToken: j.Token ? String(j.Token) : undefined, expiresAt: Number.isFinite(exp) ? exp : undefined };
}

/**
 * Resolve AWS credentials the way the AWS SDKs do, in this order:
 * environment variables → web identity (EKS IRSA) → container credentials (ECS / EKS Pod Identity) → EC2 IMDSv2.
 */
export async function resolveAwsCredentials(region: string, fetchFn: FetchFn, env: NodeJS.ProcessEnv = process.env): Promise<Expiring> {
  if (env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    return { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN || undefined };
  }

  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN) {
    const token = readFileSync(env.AWS_WEB_IDENTITY_TOKEN_FILE, "utf8").trim();
    const body = new URLSearchParams({
      Action: "AssumeRoleWithWebIdentity",
      Version: "2011-06-15",
      RoleArn: env.AWS_ROLE_ARN,
      RoleSessionName: env.AWS_ROLE_SESSION_NAME || `keysquid-sdk-${Date.now()}`,
      WebIdentityToken: token,
    });
    const res = await timed(fetchFn, `https://sts.${region}.amazonaws.com/`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" }, body: body.toString() }, 10_000);
    const xml = await res.text();
    if (!res.ok) throw new Error(`AssumeRoleWithWebIdentity failed (${res.status})`);
    const accessKeyId = xmlTag(xml, "AccessKeyId");
    const secretAccessKey = xmlTag(xml, "SecretAccessKey");
    if (!accessKeyId || !secretAccessKey) throw new Error("AssumeRoleWithWebIdentity returned no credentials");
    const exp = Date.parse(xmlTag(xml, "Expiration") ?? "");
    return { accessKeyId, secretAccessKey, sessionToken: xmlTag(xml, "SessionToken"), expiresAt: Number.isFinite(exp) ? exp : undefined };
  }

  const rel = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
  const full = env.AWS_CONTAINER_CREDENTIALS_FULL_URI;
  if (rel || full) {
    const url = rel ? `http://169.254.170.2${rel}` : full!;
    const headers: Record<string, string> = {};
    const tok = env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE ? readFileSync(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, "utf8").trim() : env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
    if (tok) headers.authorization = tok;
    const res = await timed(fetchFn, url, { headers }, 5_000);
    if (!res.ok) throw new Error(`container credentials endpoint returned ${res.status}`);
    return fromJson((await res.json()) as Record<string, unknown>);
  }

  if (env.AWS_EC2_METADATA_DISABLED !== "true") {
    const base = "http://169.254.169.254/latest";
    const tr = await timed(fetchFn, `${base}/api/token`, { method: "PUT", headers: { "x-aws-ec2-metadata-token-ttl-seconds": "300" } }, 1_000);
    if (!tr.ok) throw new Error(`IMDSv2 token request failed (${tr.status})`);
    const imdsToken = await tr.text();
    const h = { "x-aws-ec2-metadata-token": imdsToken };
    const rr = await timed(fetchFn, `${base}/meta-data/iam/security-credentials/`, { headers: h }, 1_000);
    if (!rr.ok) throw new Error("no IAM role attached to this instance");
    const role = (await rr.text()).split("\n")[0]!.trim();
    const cr = await timed(fetchFn, `${base}/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers: h }, 1_000);
    if (!cr.ok) throw new Error(`IMDS credentials request failed (${cr.status})`);
    return fromJson((await cr.json()) as Record<string, unknown>);
  }

  throw new Error("no AWS credentials found (env, web identity, container or instance metadata)");
}
