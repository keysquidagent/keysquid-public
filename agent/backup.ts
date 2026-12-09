import { createHash, createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { open, type VaultPrivateKey } from "../src/lib/crypto/vault";
import { decodeBundle, encodeBundle, objectName, type Bundle } from "../src/lib/backup/bundle";

/**
 * Nightly resilience run, all on the customer's side:
 *
 * 1. Fetch this workspace's backup bundle (ciphertext only, plus the workspace-key
 *    wrapped key blobs) from Keysquid and check its digest.
 * 2. Test decrypt: open a sample of the real values with this agent's key and
 *    throw the plaintext away at once. Proves the agent can still read the
 *    workspace, not just that it is online.
 * 3. Optional backup: write the bundle to the customer's own bucket
 *    (KEYSQUID_BACKUP), using credentials from the customer's own cloud. New
 *    object every night, never overwritten; Object Lock if asked.
 * 4. Check the customer KMS key that wraps the agent key (KEYSQUID_KEY_WRAP):
 *    disabled or scheduled for deletion means the agent can't start again.
 * 5. Report the outcome (no plaintext, no credentials) for the Resilience card.
 *
 * Where the backup goes comes only from the agent's own environment. Keysquid
 * can't point it anywhere else.
 *
 *   KEYSQUID_BACKUP=s3://bucket/prefix            AWS S3 (env keys, ECS/EKS role or EC2 instance role)
 *   KEYSQUID_BACKUP=r2://<account-id>/bucket/prefix   Cloudflare R2 (R2 access key in AWS_* or R2_* env)
 *   KEYSQUID_BACKUP=gs://bucket/prefix            Google Cloud Storage (metadata server or GOOGLE_OAUTH_ACCESS_TOKEN)
 *   KEYSQUID_BACKUP=azure://<account>/<container>/prefix   Azure Blob (managed identity, or AZURE_STORAGE_SAS_TOKEN)
 *   KEYSQUID_BACKUP_ENDPOINT     S3-compatible endpoint (MinIO, Wasabi…) for s3://
 *   KEYSQUID_BACKUP_REGION       S3 region (default AWS_REGION, then us-east-1)
 *   KEYSQUID_BACKUP_LOCK_DAYS    S3/R2 Object Lock retention in compliance mode (bucket must have Object Lock on)
 *   KEYSQUID_BACKUP_HOUR         UTC hour for the nightly run (default 3)
 */

export type BackupTarget =
  | { kind: "s3"; bucket: string; prefix: string; endpoint: string | null; region: string; display: string }
  | { kind: "gcs"; bucket: string; prefix: string; display: string }
  | { kind: "azure"; account: string; container: string; prefix: string; display: string };

export function parseBackupTarget(raw: string | undefined, env: NodeJS.ProcessEnv = process.env): BackupTarget | null {
  const v = (raw ?? "").trim();
  if (!v || v === "off") return null;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    throw new Error(`KEYSQUID_BACKUP "${v.slice(0, 40)}" isn't a URL like s3://bucket/prefix`);
  }
  if (u.username || u.password || u.search) throw new Error("KEYSQUID_BACKUP must not contain credentials or a query string: use your cloud's own identity or env vars");
  const parts = u.pathname.split("/").filter(Boolean);
  const name = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
  switch (u.protocol) {
    case "s3:": {
      if (!name.test(u.hostname)) throw new Error("KEYSQUID_BACKUP: bad S3 bucket name");
      const endpoint = env.KEYSQUID_BACKUP_ENDPOINT?.trim() || null;
      if (endpoint && !/^https:\/\//.test(endpoint) && !/^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(endpoint)) throw new Error("KEYSQUID_BACKUP_ENDPOINT must be https://");
      return { kind: "s3", bucket: u.hostname, prefix: parts.join("/"), endpoint, region: env.KEYSQUID_BACKUP_REGION || env.AWS_REGION || env.AWS_DEFAULT_REGION || "us-east-1", display: `s3://${u.hostname}/${parts.join("/")}` };
    }
    case "r2:": {
      const [bucket, ...rest] = parts;
      if (!/^[a-f0-9]{32}$/.test(u.hostname) || !bucket || !name.test(bucket)) throw new Error("KEYSQUID_BACKUP: use r2://<32-character account id>/<bucket>/<prefix>");
      return { kind: "s3", bucket, prefix: rest.join("/"), endpoint: `https://${u.hostname}.r2.cloudflarestorage.com`, region: "auto", display: `r2://${bucket}/${rest.join("/")}` };
    }
    case "gs:":
      if (!name.test(u.hostname)) throw new Error("KEYSQUID_BACKUP: bad GCS bucket name");
      return { kind: "gcs", bucket: u.hostname, prefix: parts.join("/"), display: `gs://${u.hostname}/${parts.join("/")}` };
    case "azure:": {
      const [container, ...rest] = parts;
      if (!/^[a-z0-9]{3,24}$/.test(u.hostname) || !container || !/^[a-z0-9-]{3,63}$/.test(container)) throw new Error("KEYSQUID_BACKUP: use azure://<storage account>/<container>/<prefix>");
      return { kind: "azure", account: u.hostname, container, prefix: rest.join("/"), display: `azure://${u.hostname}/${container}/${rest.join("/")}` };
    }
    default:
      throw new Error(`KEYSQUID_BACKUP: unsupported scheme ${u.protocol} (use s3, r2, gs or azure)`);
  }
}

// ── Test decrypt ─────────────────────────────────────────────────────────────

export type SelfTest = { at: string; tested: number; ok: number; failed: number; error?: string | null };

/** Open up to `max` values (current ones first) and discard the plaintext. */
export function selfTest(b: Bundle, keys: VaultPrivateKey[], max = 20, now = new Date()): SelfTest {
  const live = b.items.filter((i) => i.source === "live" && !i.deleted && i.kind !== "kv_version");
  const pool = live.length ? live : b.items;
  const sample = [...pool].sort(() => Math.random() - 0.5).slice(0, max);
  let ok = 0;
  let error: string | null = null;
  for (const i of sample) {
    try {
      const plain = open(keys, i.ct, i.aad);
      if (typeof plain === "string") ok++;
    } catch (e) {
      error ??= `${i.kind} ${i.id.slice(0, 8)}: ${(e as Error).message}`;
    }
  }
  return { at: now.toISOString(), tested: sample.length, ok, failed: sample.length - ok, error };
}

// ── Uploads ──────────────────────────────────────────────────────────────────

type Fetch = typeof fetch;
const sha256hex = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const hmac = (k: Buffer | string, s: string) => createHmac("sha256", k).update(s, "utf8").digest();
const encPath = (k: string) => k.split("/").map(encodeURIComponent).join("/");

async function req(f: Fetch, url: string, init: RequestInit, what: string): Promise<Response> {
  const res = await f(url, { ...init, signal: AbortSignal.timeout(120_000) });
  if (!res.ok) {
    const text = (await res.text().catch(() => "")).replace(/\s+/g, " ").slice(0, 300);
    throw new Error(`${what} ${res.status}${text ? `: ${text}` : ""}`);
  }
  return res;
}

type AwsCreds = { accessKeyId: string; secretAccessKey: string; sessionToken?: string };

/** Credentials from the customer's own cloud: env keys, ECS/EKS container role, EKS web identity, or EC2 instance role. */
export async function awsCredentials(env: NodeJS.ProcessEnv = process.env, f: Fetch = fetch): Promise<AwsCreds> {
  const id = env.AWS_ACCESS_KEY_ID || env.R2_ACCESS_KEY_ID;
  const secret = env.AWS_SECRET_ACCESS_KEY || env.R2_SECRET_ACCESS_KEY;
  if (id && secret) return { accessKeyId: id, secretAccessKey: secret, sessionToken: env.AWS_SESSION_TOKEN || undefined };
  if (env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI || env.AWS_CONTAINER_CREDENTIALS_FULL_URI) {
    const url = env.AWS_CONTAINER_CREDENTIALS_FULL_URI || `http://169.254.170.2${env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI}`;
    const token = env.AWS_CONTAINER_AUTHORIZATION_TOKEN || (env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE ? readFileSync(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, "utf8").trim() : "");
    const j = (await (await req(f, url, { headers: token ? { authorization: token } : {} }, "AWS container credentials")).json()) as Record<string, string>;
    return { accessKeyId: j.AccessKeyId!, secretAccessKey: j.SecretAccessKey!, sessionToken: j.Token };
  }
  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN) {
    const q = new URLSearchParams({ Action: "AssumeRoleWithWebIdentity", Version: "2011-06-15", RoleArn: env.AWS_ROLE_ARN, RoleSessionName: "keysquid-agent-backup", WebIdentityToken: readFileSync(env.AWS_WEB_IDENTITY_TOKEN_FILE, "utf8").trim() });
    const xml = await (await req(f, `https://sts.amazonaws.com/?${q}`, { headers: { accept: "application/xml" } }, "AWS STS")).text();
    const tag = (t: string) => xml.match(new RegExp(`<${t}>([^<]+)</${t}>`))?.[1] ?? "";
    return { accessKeyId: tag("AccessKeyId"), secretAccessKey: tag("SecretAccessKey"), sessionToken: tag("SessionToken") };
  }
  // EC2 instance role (IMDSv2).
  const tok = await (await req(f, "http://169.254.169.254/latest/api/token", { method: "PUT", headers: { "x-aws-ec2-metadata-token-ttl-seconds": "300" } }, "AWS instance metadata")).text();
  const h = { "x-aws-ec2-metadata-token": tok };
  const role = (await (await req(f, "http://169.254.169.254/latest/meta-data/iam/security-credentials/", { headers: h }, "AWS instance role")).text()).split("\n")[0]!.trim();
  const j = (await (await req(f, `http://169.254.169.254/latest/meta-data/iam/security-credentials/${encodeURIComponent(role)}`, { headers: h }, "AWS instance role")).json()) as Record<string, string>;
  return { accessKeyId: j.AccessKeyId!, secretAccessKey: j.SecretAccessKey!, sessionToken: j.Token };
}

/** SigV4 for a single S3 PutObject with a signed payload hash. */
export function signS3Put(o: { url: string; region: string; body: Buffer; headers: Record<string, string>; creds: AwsCreds; now?: Date }): Record<string, string> {
  const u = new URL(o.url);
  const amzDate = (o.now ?? new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const payload = sha256hex(o.body);
  const headers: Record<string, string> = { ...o.headers, host: u.host, "x-amz-date": amzDate, "x-amz-content-sha256": payload };
  if (o.creds.sessionToken) headers["x-amz-security-token"] = o.creds.sessionToken;
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/\s+/g, " ")]));
  const names = Object.keys(lower).sort();
  const canonical = ["PUT", u.pathname, "", names.map((n) => `${n}:${lower[n]}\n`).join(""), names.join(";"), payload].join("\n");
  const scope = `${date}/${o.region}/s3/aws4_request`;
  const toSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonical)].join("\n");
  const key = hmac(hmac(hmac(hmac(`AWS4${o.creds.secretAccessKey}`, date), o.region), "s3"), "aws4_request");
  const sig = createHmac("sha256", key).update(toSign, "utf8").digest("hex");
  const { host: _h, ...rest } = headers;
  return { ...rest, authorization: `AWS4-HMAC-SHA256 Credential=${o.creds.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${sig}` };
}

async function googleToken(env: NodeJS.ProcessEnv, f: Fetch) {
  if (env.GOOGLE_OAUTH_ACCESS_TOKEN) return env.GOOGLE_OAUTH_ACCESS_TOKEN;
  const j = (await (await req(f, "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", { headers: { "Metadata-Flavor": "Google" } }, "GCP metadata")).json()) as { access_token: string };
  return j.access_token;
}

async function azureToken(resource: string, env: NodeJS.ProcessEnv, f: Fetch) {
  if (env.AZURE_ACCESS_TOKEN && resource.includes("storage")) return env.AZURE_ACCESS_TOKEN;
  // App Service / Container Apps expose IDENTITY_ENDPOINT; VMs and AKS use IMDS.
  const url = env.IDENTITY_ENDPOINT
    ? `${env.IDENTITY_ENDPOINT}?api-version=2019-08-01&resource=${encodeURIComponent(resource)}`
    : `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=${encodeURIComponent(resource)}`;
  const headers: Record<string, string> = env.IDENTITY_ENDPOINT ? { "X-IDENTITY-HEADER": env.IDENTITY_HEADER ?? "" } : { Metadata: "true" };
  const j = (await (await req(f, url, { headers }, "Azure managed identity")).json()) as { access_token: string };
  return j.access_token;
}

/** Write a new object (refusing to overwrite one). Returns the object key. */
export async function upload(t: BackupTarget, key: string, body: Buffer, opts: { env?: NodeJS.ProcessEnv; fetch?: Fetch; now?: Date } = {}): Promise<void> {
  const env = opts.env ?? process.env;
  const f = opts.fetch ?? fetch;
  const md5 = createHash("md5").update(body).digest("base64");
  if (t.kind === "s3") {
    const base = t.endpoint ? `${t.endpoint.replace(/\/$/, "")}/${t.bucket}` : `https://${t.bucket}.s3.${t.region}.amazonaws.com`;
    const url = `${base}/${encPath(key)}`;
    const headers: Record<string, string> = { "content-type": "application/gzip", "content-md5": md5, "if-none-match": "*" };
    const lock = Number(env.KEYSQUID_BACKUP_LOCK_DAYS ?? 0);
    if (lock > 0) {
      headers["x-amz-object-lock-mode"] = "COMPLIANCE";
      headers["x-amz-object-lock-retain-until-date"] = new Date((opts.now ?? new Date()).getTime() + lock * 86_400_000).toISOString().replace(/\.\d{3}Z$/, "Z");
    }
    const signed = signS3Put({ url, region: t.region, body, headers, creds: await awsCredentials(env, f), now: opts.now });
    await req(f, url, { method: "PUT", headers: signed, body: new Uint8Array(body) }, "S3 PutObject");
    return;
  }
  if (t.kind === "gcs") {
    const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(t.bucket)}/o?uploadType=media&ifGenerationMatch=0&name=${encodeURIComponent(key)}`;
    await req(f, url, { method: "POST", headers: { authorization: `Bearer ${await googleToken(env, f)}`, "content-type": "application/gzip", "x-goog-hash": `md5=${md5}` }, body: new Uint8Array(body) }, "GCS upload");
    return;
  }
  const sas = env.AZURE_STORAGE_SAS_TOKEN?.replace(/^\?/, "");
  const url = `https://${t.account}.blob.core.windows.net/${t.container}/${encPath(key)}${sas ? `?${sas}` : ""}`;
  const headers: Record<string, string> = { "x-ms-version": "2021-08-06", "x-ms-blob-type": "BlockBlob", "content-type": "application/gzip", "content-md5": md5, "if-none-match": "*" };
  if (!sas) headers.authorization = `Bearer ${await azureToken("https://storage.azure.com/", env, f)}`;
  await req(f, url, { method: "PUT", headers, body: new Uint8Array(body) }, "Azure Blob upload");
}

// ── Customer KMS key that wraps the agent key ────────────────────────────────

export type KmsStatus = { provider: string | null; state: string | null; checkedAt: string; error?: string | null };

/** Read-only check of KEYSQUID_KEY_WRAP's key: Enabled / Disabled / PendingDeletion (names as the cloud reports them). */
export async function kmsStatus(spec: string | undefined, env: NodeJS.ProcessEnv = process.env, f: Fetch = fetch, now = new Date()): Promise<KmsStatus> {
  const at = now.toISOString();
  const v = (spec ?? "").trim();
  if (!v) return { provider: null, state: null, checkedAt: at };
  const i = v.indexOf(":");
  const provider = i < 0 ? v : v.slice(0, i);
  const ref = i < 0 ? "" : v.slice(i + 1);
  try {
    if (provider === "aws-kms") {
      const { KMSClient, DescribeKeyCommand } = await import("@aws-sdk/client-kms");
      const r = await new KMSClient({}).send(new DescribeKeyCommand({ KeyId: ref }));
      const m = r.KeyMetadata;
      return { provider, state: m?.KeyState ? `${m.KeyState}${m.DeletionDate ? ` (deletion ${m.DeletionDate.toISOString().slice(0, 10)})` : ""}` : "unknown", checkedAt: at };
    }
    if (provider === "gcp-kms") {
      const j = (await (await req(f, `https://cloudkms.googleapis.com/v1/${ref}`, { headers: { authorization: `Bearer ${await googleToken(env, f)}` } }, "GCP KMS")).json()) as { primary?: { state?: string; destroyTime?: string } };
      return { provider, state: j.primary?.state ?? "unknown", checkedAt: at };
    }
    if (provider === "azure-kv") {
      const u = new URL(ref);
      const j = (await (await req(f, `${u.origin}${u.pathname.replace(/\/$/, "")}?api-version=7.4`, { headers: { authorization: `Bearer ${await azureToken("https://vault.azure.net", env, f)}` } }, "Azure Key Vault")).json()) as { attributes?: { enabled?: boolean; exp?: number } };
      const expired = j.attributes?.exp && j.attributes.exp * 1000 < now.getTime();
      return { provider, state: j.attributes?.enabled === false ? "Disabled" : expired ? "Disabled (expired)" : "Enabled", checkedAt: at };
    }
    if (provider === "vault-transit") {
      const u = new URL(ref);
      const parts = u.pathname.split("/").filter(Boolean);
      const key = parts.pop()!;
      const j = (await (await req(f, `${u.origin}/v1/${parts.join("/")}/keys/${key}`, { headers: { "x-vault-token": env.VAULT_TOKEN ?? "" } }, "Vault transit")).json()) as { data?: { deletion_allowed?: boolean } };
      return { provider, state: j.data?.deletion_allowed ? "Enabled (deletion allowed)" : "Enabled", checkedAt: at };
    }
    return { provider, state: null, checkedAt: at, error: "unknown wrapper" };
  } catch (e) {
    // A role that may unwrap but not describe is common; report it as unchecked, not as broken.
    return { provider, state: null, checkedAt: at, error: (e as Error).message.slice(0, 200) };
  }
}

// ── The nightly run ──────────────────────────────────────────────────────────

export type RunDeps = {
  call: (op: string, args: unknown[]) => Promise<unknown>;
  keys: VaultPrivateKey[];
  workspaceId: string;
  target: BackupTarget | null;
  wrapSpec?: string;
  log: (msg: string, extra?: Record<string, unknown>) => void;
  env?: NodeJS.ProcessEnv;
  fetch?: Fetch;
  now?: () => Date;
};

export async function runResilience(d: RunDeps) {
  const now = d.now?.() ?? new Date();
  const report: Record<string, unknown> = { enabled: !!d.target, target: d.target?.display ?? null, ok: false, error: null };
  try {
    const r = (await d.call("backupBundle", [])) as { body?: string };
    if (typeof r?.body !== "string") throw new Error("Keysquid returned no bundle");
    const bundle = decodeBundle(Buffer.from(r.body, "utf8"));
    if (bundle.workspace.id !== d.workspaceId) throw new Error("the bundle is for another workspace; not writing it");
    report.selftest = selfTest(bundle, d.keys, 20, now);
    if (d.target) {
      const body = encodeBundle(bundle);
      const key = objectName(d.target.prefix, d.workspaceId, now);
      await upload(d.target, key, body, { env: d.env, fetch: d.fetch, now });
      Object.assign(report, { ok: true, objectKey: key, sha256: createHash("sha256").update(body).digest("hex"), bytes: body.length, items: bundle.items.length });
      d.log("backup written", { target: d.target.display, key, items: bundle.items.length, bytes: body.length });
    }
  } catch (e) {
    report.error = (e as Error).message.slice(0, 400);
    d.log(`backup: ${report.error}`);
  }
  report.kms = await kmsStatus(d.wrapSpec, d.env, d.fetch, now);
  if (!report.selftest) report.selftest = { at: now.toISOString(), tested: 0, ok: 0, failed: 0, error: String(report.error ?? "not run") };
  await d.call("backupReport", [report]).catch((e) => d.log(`backup report: ${(e as Error).message}`));
  return report;
}

/** Next run: today at `hour` UTC if that's still ahead (and at least a minute away), else tomorrow. */
export function nextRun(now: Date, hour: number): Date {
  const t = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), hour, 0, 0));
  return t.getTime() - now.getTime() > 60_000 ? t : new Date(t.getTime() + 86_400_000);
}

/** Start the schedule: once shortly after start (so the card fills in), then nightly. */
export function startResilience(d: RunDeps & { isStopping: () => boolean }) {
  const hour = Math.min(23, Math.max(0, Number(d.env?.KEYSQUID_BACKUP_HOUR ?? process.env.KEYSQUID_BACKUP_HOUR ?? 3) || 0));
  let busy = false;
  const go = () => {
    if (busy || d.isStopping()) return;
    busy = true;
    void runResilience(d).finally(() => (busy = false));
  };
  const first = setTimeout(go, 5 * 60_000);
  first.unref?.();
  let timer: ReturnType<typeof setTimeout>;
  const schedule = () => {
    const ms = nextRun(new Date(), hour).getTime() - Date.now();
    timer = setTimeout(() => {
      go();
      schedule();
    }, ms);
    timer.unref?.();
  };
  schedule();
  return { stop: () => (clearTimeout(first), clearTimeout(timer)) };
}
