/**
 * Keysquid agent — runs in YOUR infrastructure.
 *
 * It generates its own X25519 keypair on first start and only ever sends
 * Keysquid the public half. Credentials you enter in the dashboard are sealed
 * in your browser to this agent's key, so only this process can open them:
 * Keysquid's servers store ciphertext and schedule work, nothing more.
 *
 *   docker run -d --name keysquid-agent --restart unless-stopped \
 *     -e KEYSQUID_AGENT_TOKEN=kwa_… -v keysquid-agent:/data ghcr.io/keysquidagent/agent
 *
 * Environment:
 *   KEYSQUID_AGENT_TOKEN   token from Keysquid → Agent (or use KEYSQUID_ENROLL)
 *   KEYSQUID_ENROLL        single-use enrollment code from a deploy button (expires in 15 minutes);
 *                          swapped once for the agent token, which is kept next to the key file
 *   KEYSQUID_URL           control plane URL (default https://keysquid.com)
 *   KEYSQUID_KEY_FILE      where the private key lives (default /data/agent.key, mode 0600)
 *   KEYSQUID_KEY_WRAP      wrap the private key with your KMS so it's never on disk in
 *                      plaintext: aws-kms:alias/keysquid-agent | gcp-kms:projects/… |
 *                      azure-kv:https://….vault.azure.net/keys/… | vault-transit:https://vault/transit/keysquid
 *   KEYSQUID_PRIVATE_KEY   alternatively, the private key itself (base64url), e.g. from your secret store
 *   KEYSQUID_KEM_SEED      0.5.1: this agent's post-quantum (ML-KEM-768) seed, 64 bytes base64url. Unset: kept in
 *                          <key file>.kem (wrapped by KEYSQUID_KEY_WRAP when set), made on first start
 *   KEYSQUID_ALLOW         allowlist of where rotated keys may be written, e.g.
 *                          "railway:projectId=abc123,vercel,doppler:project=api". Unset (0.4+):
 *                          learned during the first KEYSQUID_ALLOW_LEARN_HOURS (default 72), then
 *                          new targets are refused unless approvers are pinned; "*" = allow all
 *   KEYSQUID_APPROVERS     passkeys (from Keysquid → Agent) whose signatures this agent requires
 *                      before it uses any credential, writes anywhere or revokes anything
 *   KEYSQUID_HIGH_RISK     approve | refuse | allow: reveals, KMS decrypts, PAM sessions, dynamic
 *                          leases, certificates, exports (see src/lib/approvals/high-risk.ts).
 *                          Default: approve with approvers pinned, refuse without
 *   KEYSQUID_REVEAL_MAX    values one dashboard reveal may return without a bulk approval (default 50)
 *   KEYSQUID_TOKEN_FILE    where a renewed agent token is kept (default next to the key file)
 *   KEYSQUID_GATEWAY / KEYSQUID_GATEWAY_FILE, KEYSQUID_GATEWAY_PORT, KEYSQUID_GATEWAY_HOST,
 *   KEYSQUID_GATEWAY_TLS_CERT, KEYSQUID_GATEWAY_TLS_KEY   key gateway (see gateway.ts)
 *   KEYSQUID_MAX_CREATES_PER_HOUR, KEYSQUID_MAX_REVOKES_PER_HOUR, KEYSQUID_MAX_WRITES_PER_HOUR,
 *   KEYSQUID_BREAKER_COOLDOWN_MIN   circuit breaker (see breaker.ts)
 *   KEYSQUID_BACKUP        nightly encrypted backup to your own bucket: s3://, r2://, gs:// or azure://
 *                          (see backup.ts; also KEYSQUID_BACKUP_ENDPOINT/_REGION/_LOCK_DAYS/_HOUR)
 *   KEYSQUID_TICK_MS, KEYSQUID_CONCURRENCY, KEYSQUID_HEALTH_PORT
 *   KEYSQUID_PKI_URL       public base URL of the local API (ACME directory URLs; default: the request's Host)
 *   KEYSQUID_KMIP_PORT, KEYSQUID_KMIP_HOST, KEYSQUID_KMIP_TLS_CERT, KEYSQUID_KMIP_TLS_KEY, KEYSQUID_KMIP_CLIENT_CA,
 *   KEYSQUID_KMIP_KEYS ("name,name" or "*"), KEYSQUID_KMIP_EXPORT=1   KMIP listener (see kmip.ts; Enterprise)
 *   KEYSQUID_PAM_SSH_PORT, KEYSQUID_PAM_PG_PORT, KEYSQUID_PAM_MYSQL_PORT, KEYSQUID_PAM_HOST, KEYSQUID_PAM_PUBLIC_HOST,
 *   KEYSQUID_PAM_IDLE_MINUTES, KEYSQUID_PAM_RETENTION_DAYS, KEYSQUID_PAM_SSH_HOST_KEY, KEYSQUID_PAM_TLS_CERT,
 *   KEYSQUID_PAM_TLS_KEY   privileged-access session listeners (see pam/index.ts; Pro)
 *   KEYSQUID_VAULT_PORT, KEYSQUID_VAULT_HOST, KEYSQUID_VAULT_PUBLIC_URL,
 *   KEYSQUID_VAULT_TLS_CERT, KEYSQUID_VAULT_TLS_KEY   Agent Vault proxy for AI agents (see vault.ts)
 *
 * Commands:
 *   gateway-token <route> <client>   print the gateway token for one client
 */
import "@/lib/env-compat";
import { checkHoneyTokens } from "../src/engine/honey";
import { sweepLeases } from "../src/engine/dynamic";
import { createServer } from "node:http";
import { persistentDir } from "./persist";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { ctx as vctx, openJson, privateKeyFromRaw } from "../src/lib/crypto/vault";
import { canonical, parseApproversLenient } from "../src/lib/approvals/core";
import { highRiskRefusal, resolveHighRiskMode, revealMaxFromEnv } from "../src/lib/approvals/high-risk";
import { bindContext, bindMessage } from "../src/lib/agent-pop";
import { open as vaultOpen } from "../src/lib/crypto/vault";
import { deriveAgentSigningKey, type AgentSigner } from "./signing";
import { createHash } from "node:crypto";
import { getDestination, getProvider } from "../src/integrations/registry";
import { httpTransport, rpcStore } from "../src/engine/store-rpc";
import { startRunner } from "../src/engine/runner";
import { destinationCtx } from "../src/engine/rotate";
import type { EngineDeps } from "../src/engine/deps";
import { checkAllowed, checkConnection, learnedAllowlist, parseAllowlist, type FieldKinds } from "./allowlist";
import { fingerprint } from "./fingerprint";
import { loadAgentKey, loadHolderKemSeed } from "./keystore";
import { makeApprovals } from "./approvals";
import { fileState } from "./state";
import { dirname, join } from "node:path";
import { limitsFromEnv, makeBreaker } from "./breaker";
import { gatewayHandler, gatewayKey, parseGatewayConfig, startAgentServer, tokenFor, type GatewayConfig } from "./gateway";
import { secretsApi } from "./secrets-api";
import { refreshCrls } from "../src/engine/pki";
import { startKmip } from "./kmip";
import { startPam, pamEnabled, type PamEnv } from "./pam";
import { pamHttpTransport, pamRpcStore } from "../src/engine/pam-store";
import { createVault } from "./vault";
import { fetchRoot, startKeyring } from "./keyring";
import { holderFingerprint } from "../src/lib/crypto/keyset";
import { multiRootVersionAuth } from "../src/lib/keys/root-auth";
import { parseBackupTarget, startResilience } from "./backup";

export const AGENT_VERSION = "0.5.1";

const URL_BASE = process.env.KEYSQUID_URL ?? "https://keysquid.com";
let TOKEN = process.env.KEYSQUID_AGENT_TOKEN ?? "";
const KEY_FILE = process.env.KEYSQUID_KEY_FILE ?? "/data/agent.key";
const TICK_MS = Number(process.env.KEYSQUID_TICK_MS ?? 15_000);
const CONCURRENCY = Number(process.env.KEYSQUID_CONCURRENCY ?? 2);

let stopping = false;
let lastTick = Date.now();

function log(msg: string, extra: Record<string, unknown> = {}) {
  // Structured, secret-free logs. Every write to a platform is logged here, so
  // your own log pipeline is a complete record of what the agent touched.
  console.log(JSON.stringify({ t: new Date().toISOString(), svc: "keysquid-agent", msg, ...extra }));
}

async function loadKey() {
  return loadAgentKey({ keyFile: KEY_FILE, wrapSpec: process.env.KEYSQUID_KEY_WRAP || undefined, envKey: process.env.KEYSQUID_PRIVATE_KEY, log: (m) => log(m) });
}

function gatewayConfig(): GatewayConfig | null {
  const raw = process.env.KEYSQUID_GATEWAY || (process.env.KEYSQUID_GATEWAY_FILE ? readFileSync(process.env.KEYSQUID_GATEWAY_FILE, "utf8") : existsSync("/data/gateway.json") ? readFileSync("/data/gateway.json", "utf8") : "");
  return raw.trim() ? parseGatewayConfig(raw) : null;
}

type Registered = { status: string; fingerprint: string; workspace: string; workspaceId: string; signing: string; tokenExpiresAt: string | null };

async function registerOnce(publicKey: string, signer: AgentSigner, bind?: { challenge: string; signature: string }) {
  const url = new URL("/api/agent/v1/register", URL_BASE).toString();
  const body = JSON.stringify({ publicKey, version: AGENT_VERSION, hostname: hostname(), signingKey: signer.publicKey, ...(bind ? { bind } : {}) });
  const res = await fetch(url, {
    method: "POST",
    headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json", "user-agent": "keysquid-agent", ...signer.headers({ method: "POST", url, body, token: TOKEN }) },
    body,
    signal: AbortSignal.timeout(30_000),
  });
  const data = (await res.json().catch(() => ({}))) as { status?: string; fingerprint?: string; workspace?: string; workspaceId?: string; agentId?: string; signing?: string; challenge?: string; tokenExpiresAt?: string | null; error?: string };
  if (!res.ok) throw new Error(data.error ?? `register failed (${res.status})`);
  return data;
}

/**
 * Register, and bind this agent's request-signing key (0.4+): the server seals
 * a challenge to our X25519 key; we open it and sign it with the signing key.
 * An older control plane just ignores the signing key (legacy bearer auth).
 */
async function register(publicKey: string, priv: ReturnType<typeof privateKeyFromRaw>, signer: AgentSigner): Promise<Registered> {
  let data = await registerOnce(publicKey, signer);
  if (data.signing === "challenge" && data.challenge && data.agentId) {
    const opened = JSON.parse(vaultOpen([priv], data.challenge, bindContext(data.agentId))) as { c?: unknown; a?: unknown };
    // Only ever echo a challenge made for this agent row, in the exact shape the server sends.
    if (typeof opened.c !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(opened.c) || opened.a !== data.agentId) throw new Error("The control plane sent a malformed signing-key challenge. Refusing to start.");
    data = await registerOnce(publicKey, signer, { challenge: opened.c, signature: signer.sign(bindMessage({ agentId: data.agentId, publicKey, signingKey: signer.publicKey, challenge: opened.c })) });
    if (data.signing === "bound") log("request signing key bound: a stolen agent token alone can no longer call Keysquid's agent API");
  }
  return { status: data.status ?? "unknown", fingerprint: data.fingerprint ?? "", workspace: data.workspace ?? "", workspaceId: data.workspaceId ?? "", signing: data.signing ?? "legacy", tokenExpiresAt: data.tokenExpiresAt ?? null };
}

// ── Agent token: renewal and where a renewed token is kept ───────────────────
const TOKEN_FILE = process.env.KEYSQUID_TOKEN_FILE ?? join(dirname(KEY_FILE), "agent.token");
/** Which env token a renewed token in TOKEN_FILE descends from (sha256), so a NEW env token always wins. */
const TOKEN_ORIGIN_FILE = `${TOKEN_FILE}.origin`;
const RENEW_DAYS = 20;
const sha256 = (v: string) => createHash("sha256").update(v).digest("hex");

/** With KEYSQUID_AGENT_TOKEN set: use the renewed token on the volume if it descends from this env token. */
function tokenFromEnvLineage(envToken: string): string {
  try {
    if (existsSync(TOKEN_FILE) && existsSync(TOKEN_ORIGIN_FILE) && readFileSync(TOKEN_ORIGIN_FILE, "utf8").trim() === sha256(envToken)) {
      const t = readFileSync(TOKEN_FILE, "utf8").trim();
      if (t.startsWith("kwa_")) return t;
    }
  } catch {
    /* fall back to the env token */
  }
  return envToken;
}

function writeAtomic(file: string, data: string) {
  mkdirSync(dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, data, { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, file);
}

/** Renew the token before it expires. Switch only after the new one is safely on disk. */
async function maybeRenewToken(call: (op: string, args: unknown[]) => Promise<unknown>, expiresAt: string | null, envToken: string): Promise<string | null> {
  if (!expiresAt) return null;
  const left = new Date(expiresAt).getTime() - Date.now();
  if (left > RENEW_DAYS * 86400_000) return expiresAt;
  const r = (await call("rotateToken", [])) as { token?: string; expiresAt?: string };
  if (!r?.token?.startsWith("kwa_") || !r.expiresAt) throw new Error("the control plane didn't return a new token");
  try {
    writeAtomic(TOKEN_FILE, r.token);
    if (envToken) writeAtomic(TOKEN_ORIGIN_FILE, sha256(envToken));
  } catch (e) {
    // The old token keeps working until it expires; the new one is never used, so nothing is lost.
    throw new Error(`can't save the renewed agent token to ${TOKEN_FILE} (${(e as Error).message}). Mount a writable volume there, or the token expires on ${expiresAt.slice(0, 10)}.`);
  }
  TOKEN = r.token;
  log("agent token renewed", { expiresAt: r.expiresAt, tokenFile: TOKEN_FILE });
  return r.expiresAt;
}

/**
 * Deploy buttons pass a single-use enrollment code instead of the token. Swap
 * it once and keep the token on the agent's own volume (mode 0600); later
 * starts read it from there.
 */
async function tokenFromEnrollment(): Promise<string> {
  const file = TOKEN_FILE;
  if (existsSync(file)) return readFileSync(file, "utf8").trim();
  const code = (process.env.KEYSQUID_ENROLL ?? "").trim();
  if (!code) return "";
  // Check the volume is persistent and writable BEFORE spending the single-use code: otherwise the key and
  // token are gone on the next restart and the code can't be used again (the agent would crash in a loop).
  const persist = persistentDir(dirname(file));
  if (persist === false && process.env.KEYSQUID_ALLOW_EPHEMERAL !== "1") {
    throw new Error(`No volume is mounted at ${dirname(file)}, so the agent's key would be lost on every restart. Attach a volume at ${dirname(file)} (on Railway: right-click the service, Attach volume), then redeploy. Your setup code is still unused. (Running on a server where ${dirname(file)} is a normal disk? Set KEYSQUID_ALLOW_EPHEMERAL=1.)`);
  }
  mkdirSync(dirname(file), { recursive: true });
  const probe = join(dirname(file), `.write-test-${process.pid}`);
  try {
    writeFileSync(probe, "ok", { mode: 0o600 });
    unlinkSync(probe);
  } catch (e) {
    throw new Error(`Can't write to ${dirname(file)} (${(e as Error).message}). Mount a writable volume there for the agent's user (uid 65532), then restart. Your setup code is still unused.`);
  }
  const res = await fetch(new URL("/api/agent/v1/enroll", URL_BASE), {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": "keysquid-agent" },
    body: JSON.stringify({ code }),
    signal: AbortSignal.timeout(30_000),
  });
  const data = (await res.json().catch(() => ({}))) as { token?: string; error?: string };
  if (!res.ok || !data.token) throw new Error(data.error ?? `enrollment failed (${res.status})`);
  writeFileSync(file, data.token, { mode: 0o600 });
  log("enrolled: agent token saved next to the key file", { tokenFile: file });
  return data.token;
}

async function main() {
  if (process.argv[2] === "gateway-token") return printGatewayToken();
  const envToken = TOKEN;
  TOKEN = envToken ? tokenFromEnvLineage(envToken) : await tokenFromEnrollment();
  if (!TOKEN.startsWith("kwa_")) throw new Error("Set KEYSQUID_AGENT_TOKEN (or KEYSQUID_ENROLL) to the value shown in Keysquid → Agent.");
  // Parse every local policy before touching the network: a typo must stop the agent, not weaken it.
  const allowRaw = (process.env.KEYSQUID_ALLOW ?? "").trim();
  const allow = parseAllowlist(allowRaw);
  // A bad approver entry must not crash the agent (that just makes people delete the variable):
  // it is logged, and high-risk jobs are refused until it's fixed.
  const { approvers, errors: approverErrors } = parseApproversLenient(process.env.KEYSQUID_APPROVERS);
  for (const e of approverErrors) log(e);
  const highRisk = resolveHighRiskMode({ env: process.env.KEYSQUID_HIGH_RISK, approvers: approvers?.length ?? 0, approverErrors: approverErrors.length });
  for (const w of highRisk.warnings) log(w);
  const revealMax = revealMaxFromEnv(process.env.KEYSQUID_REVEAL_MAX);
  const breakerLimits = limitsFromEnv(process.env);
  const gw = gatewayConfig();
  // Customer-held backups: the target comes only from this environment.
  const backupTarget = parseBackupTarget(process.env.KEYSQUID_BACKUP);

  const loaded = await loadKey();
  const priv = privateKeyFromRaw(loaded.privateKey);
  const publicKey = priv.raw.toString("base64url");
  const fp = fingerprint(publicKey);
  // Proof of possession: requests are signed with a key derived from the agent key (see signing.ts).
  const signer = deriveAgentSigningKey(loaded.privateKey);
  // The holder fingerprint covers BOTH the encryption and the signing key; the browser computes
  // the same value from the exact keys it wraps to. `fingerprint` (encryption key only) stays for older dashboards.
  const holderFp = await holderFingerprint(publicKey, signer.publicKey);
  log(`agent ${AGENT_VERSION} starting`, { holderFingerprint: holderFp, fingerprint: fp, controlPlane: URL_BASE, keyStorage: loaded.storage });
  if (loaded.storage === "file") log("the private key is stored in plaintext. Set KEYSQUID_KEY_WRAP to wrap it with your cloud KMS.");
  const state = fileState(process.env.KEYSQUID_STATE_FILE ?? join(dirname(KEY_FILE), "state.json"));

  // Wait for the workspace owner to confirm this fingerprint in the dashboard.
  let tokenExpiresAt: string | null = null;
  for (;;) {
    try {
      const r = await register(publicKey, priv, signer);
      tokenExpiresAt = r.tokenExpiresAt;
      if (r.fingerprint && r.fingerprint !== fp) throw new Error("Fingerprint mismatch between agent and control plane. Refusing to start.");
      if (r.status === "active") {
        if (!r.workspaceId) throw new Error("The control plane didn't say which workspace this agent belongs to. Update Keysquid.");
        // Pin the workspace on first activation; a later change means someone is replaying this token elsewhere.
        state.pinWorkspace(r.workspaceId);
        log(`active for workspace "${r.workspace}"`, { fingerprint: fp, workspaceId: r.workspaceId });
        break;
      }
      log(`waiting for confirmation: open Keysquid → Agent and check that the fingerprint reads ${holderFp} (older dashboards show ${fp})`);
    } catch (e) {
      log(`registration: ${(e as Error).message}`);
      if (/already bound|Fingerprint mismatch|paired with workspace|didn't say which workspace|malformed signing-key challenge/.test((e as Error).message)) process.exit(1);
    }
    await new Promise((r) => setTimeout(r, 10_000));
    if (stopping) return;
  }

  const sign = (o: { method: string; url: string; body: string; token: string }) => signer.headers(o);
  const call = httpTransport(URL_BASE, () => TOKEN, fetch, sign);
  // Token lifetime: renew now if due, then check twice a day.
  const renew = () =>
    maybeRenewToken(call, tokenExpiresAt, envToken)
      .then((e) => void (tokenExpiresAt = e ?? tokenExpiresAt))
      .catch((e) => log(`token renewal: ${(e as Error).message}`));
  await renew();
  const renewTimer = setInterval(() => void renew(), 12 * 3600_000);
  renewTimer.unref();

  // Trust-on-first-use memory in our own state file (legacy KMS versions, learned destinations).
  const trust = { get: (k: string) => state.highWater(`trust:${k}`), set: (k: string, v: number) => state.setHighWater(`trust:${k}`, v) };
  const kindsOf = (platform: string): FieldKinds | undefined => {
    const def = getDestination(platform);
    return def ? { connect: def.connectFields.map((f) => f.key), target: def.targetFields.map((f) => f.key) } : undefined;
  };
  // Where keys may be written. KEYSQUID_ALLOW wins; "*" allows all; unset: approvals (signed write targets) or learned.
  const allowMode: "env" | "off" | "approvals" | "learned" = allow ? "env" : allowRaw === "*" ? "off" : approvers ? "approvals" : "learned";
  const learnHours = Number(process.env.KEYSQUID_ALLOW_LEARN_HOURS ?? 72);
  const learned =
    allowMode === "learned" ? learnedAllowlist({ store: trust, now: Date.now, learnHours: Number.isFinite(learnHours) && learnHours >= 0 ? learnHours : 72, hash: sha256, canonical }) : null;
  if (allowMode === "off") log("KEYSQUID_ALLOW=*: the agent will write to any platform configured in Keysquid.");
  if (allowMode === "approvals") log("KEYSQUID_ALLOW is not set: write targets must carry your passkey approval.");
  if (learned) log(`KEYSQUID_ALLOW is not set: learning write targets until ${new Date(learned.windowEnds).toISOString()}, then refusing new ones. Set KEYSQUID_ALLOW (Keysquid → Agent builds it) or turn on approvals.`);
  if (!approvers) log(highRisk.mode === "allow" ? "KEYSQUID_APPROVERS is not set and KEYSQUID_HIGH_RISK=allow: the agent trusts what Keysquid's servers ask for." : "KEYSQUID_APPROVERS is not set: reveals, KMS decrypts, sessions and other high-risk jobs are refused. Turn on approvals in Keysquid → Agent.");
  else log(`requiring passkey approval from ${approvers.length} approver(s)`);
  const alertSafe = (title: string, body: string) => void call("alert", [title, body]).catch(() => {});
  const breaker = makeBreaker(breakerLimits, {
    onTrip: (reason) => {
      log("circuit breaker tripped", { reason });
      alertSafe("Keysquid agent paused changes", `The circuit breaker tripped: ${reason}. For the next ${breakerLimits.cooldownMinutes} minutes the agent won't create, revoke or write any key. Your current keys keep working. If you didn't expect this much activity, revoke the agent in Keysquid → Agent and check the agent's logs.`);
    },
  });

  // Workspace keys: the local key is this agent's HOLDER key. The workspace key generations and the
  // workspace root secret come from the keyring (wrapped to each holder); an upgraded agent's own key becomes
  // generation 1 and root 1, so nothing is re-encrypted and every tag and client token keeps working.
  const keyApprovals = approvers ? makeApprovals({ approvers, origin: URL_BASE, workspaceId: state.workspaceId()!, state, log }) : undefined;
  const kr = await startKeyring({
    call,
    holderPrivateKey: loaded.privateKey,
    workspaceId: state.workspaceId()!,
    pinFile: process.env.KEYSQUID_KEYSET_FILE ?? join(dirname(KEY_FILE), "keyset.json"),
    log,
    alert: alertSafe,
    checkApproval: keyApprovals ? (j) => keyApprovals.checkJob(j) : undefined,
    onRootChange: () => {
      log("the workspace root secret changed (rekey): restarting to re-derive client tokens");
      setTimeout(() => process.exit(75), 1000);
    },
    onRemoved: () => setTimeout(() => process.exit(0), 1000),
    holderKemSeed: await loadHolderKemSeed({ keyFile: KEY_FILE, wrapSpec: process.env.KEYSQUID_KEY_WRAP || undefined, envSeed: process.env.KEYSQUID_KEM_SEED, log: (m) => log(m) }).catch((e) => {
      log(`post-quantum key unavailable, staying on the classical format: ${(e as Error).message}`);
      return undefined;
    }),
  });
  const root = kr.root();

  const deps: EngineDeps = {
    store: rpcStore(call),
    get pub() {
      return kr.pub();
    },
    keys: kr.keys,
    provider: (id) => breaker.provider(getProvider(id)),
    destination: (id) => breaker.destination(getDestination(id)),
    approvals: keyApprovals,
    // Tag every version this agent makes; with approvals on, refuse to revoke, restore or serve untagged ones.
    versionAuth: multiRootVersionAuth(kr.roots(), !!approvers),
    alert: async (_ws, title, body) => {
      await call("alert", [title, body]);
    },
    now: () => new Date(),
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    allowDestination: (platform, target, config) => {
      const verdict = allow ? checkAllowed(allow, platform, target, config, kindsOf(platform)) : learned ? learned.check(platform, target, config, kindsOf(platform)) : null;
      log(verdict ? "refused write" : "write", { platform, target, reason: verdict ?? undefined });
      return verdict;
    },
    allowConnection: (platform, config) => {
      const verdict = checkConnection(allow, platform, config, kindsOf(platform));
      if (verdict) log("refused connection", { platform, reason: verdict });
      return verdict;
    },
    // Only trust connection settings that were sealed together with their credential.
    requireBoundConfig: true,
    // High-risk jobs (reveal, KMS decrypt, sessions, leases, certificates, exports): agent-local policy.
    jobPolicy: { check: (job) => highRiskRefusal(highRisk.mode, job.kind), revealMax },
    trust,
  };

  // Learning window: remember every write target configured today, not only the ones that rotate in the window.
  if (learned && Date.now() < learned.windowEnds) {
    void learnCurrentTargets(deps, state.workspaceId()!, (platform, target, config) => learned.check(platform, target, config, kindsOf(platform)))
      .then((n) => log(`allowlist: learned ${n} existing write target(s)`))
      .catch((e) => log(`allowlist learning: ${(e as Error).message}`));
  }

  // Agent Vault: a proxy that adds credentials to AI agents' requests (off unless KEYSQUID_VAULT_PORT is set).
  const vaultPort = Number(process.env.KEYSQUID_VAULT_PORT ?? 0);
  const vaultHost = process.env.KEYSQUID_VAULT_HOST ?? "127.0.0.1";
  const vault = vaultPort
    ? createVault({
        deps,
        call,
        workspaceId: state.workspaceId()!,
        agentPrivateKey: root,
        dataDir: dirname(KEY_FILE),
        publicUrl: process.env.KEYSQUID_VAULT_PUBLIC_URL ?? `${process.env.KEYSQUID_VAULT_TLS_CERT ? "https" : "http"}://${vaultHost}:${vaultPort}`,
        log,
      })
    : null;
  if (vault) {
    deps.vault = { mintForJob: (job) => vault.mintForJob(job) };
    await vault.start({ port: vaultPort, host: vaultHost, tlsCert: process.env.KEYSQUID_VAULT_TLS_CERT, tlsKey: process.env.KEYSQUID_VAULT_TLS_KEY });
    if (vaultHost !== "127.0.0.1" && vaultHost !== "::1" && !process.env.KEYSQUID_VAULT_TLS_CERT) log("the Agent Vault proxy is reachable on your network over plain HTTP. Session tokens travel in the clear to it: keep it on a private network or set KEYSQUID_VAULT_TLS_CERT/KEYSQUID_VAULT_TLS_KEY.");
  }

  // Local API: the secrets API (/v1/…) for apps, CI and the keysquid CLI, plus key-gateway routes.
  const apiPort = Number(process.env.KEYSQUID_API_PORT ?? process.env.KEYSQUID_GATEWAY_PORT ?? 8787);
  const apiHost = process.env.KEYSQUID_API_HOST ?? process.env.KEYSQUID_GATEWAY_HOST ?? "127.0.0.1";
  const tlsCert = process.env.KEYSQUID_API_TLS_CERT ?? process.env.KEYSQUID_GATEWAY_TLS_CERT;
  const tlsKey = process.env.KEYSQUID_API_TLS_KEY ?? process.env.KEYSQUID_GATEWAY_TLS_KEY;
  const gatewayH = gw
    ? gatewayHandler({
        config: gw,
        key: gatewayKey(root),
        log,
        providerOf: async (secretId) => (await deps.store.getSecretWithIntegration(secretId))?.i.provider ?? null,
        valuesOf: async (secretId) => {
          const v = await deps.store.getActiveVersion(secretId);
          if (!v?.valueSealed || v.secretId !== secretId) return null;
          if (deps.versionAuth?.strict) {
            // Serve only a value this agent minted or distributed, for a key the owner approved.
            if (!deps.versionAuth.ok(v)) return log("gateway: live version isn't tagged by this agent, not serving it", { secretId }), null;
            const s = await deps.store.getSecret(secretId);
            const refused = s ? deps.approvals?.check({ kind: "secret", row: s }) : "not found";
            if (refused) return log("gateway: key isn't approved, not serving it", { secretId, reason: refused }), null;
          }
          return openJson<Record<string, string>>(deps.keys, v.valueSealed, vctx.version(secretId, v.id));
        },
      })
    : undefined;
  const secretsH = secretsApi({
    deps,
    workspaceId: state.workspaceId()!,
    agentPrivateKey: root,
    log,
    trustProxy: process.env.KEYSQUID_TRUST_PROXY === "1",
    verifyFederated: async (method, config, payload) => {
      const mod = (await import("../src/lib/identity-auth/index")) as { verifyLogin: (m: string, c: unknown, p: unknown, d?: unknown) => Promise<{ subject: string }> };
      return mod.verifyLogin(method, config, payload);
    },
    pki: { publicUrl: process.env.KEYSQUID_PKI_URL || undefined },
    vault: vault ? { create: (identity, b) => vault.createForIdentity(identity, b), revoke: (identity, id) => vault.revoke(identity, id) } : undefined,
  });
  if (process.env.KEYSQUID_API !== "off") {
    startAgentServer({ gateway: gatewayH, secrets: secretsH }, { port: apiPort, host: apiHost, tlsCert, tlsKey });
    log(`local API listening on ${tlsCert ? "https" : "http"}://${apiHost}:${apiPort}`, { secretsApi: true, gatewayRoutes: (gw?.routes ?? []).map((r) => r.name) });
    if (apiHost !== "127.0.0.1" && apiHost !== "::1" && !tlsCert) log("the local API is reachable on your network over plain HTTP. Put it on a private network or set KEYSQUID_API_TLS_CERT/KEYSQUID_API_TLS_KEY.");
  }
  for (const r of gw?.routes ?? []) {
    const b = await deps.store.getBindings(r.secret).catch(() => []);
    if (b.length) log(`gateway route "${r.name}": this key is ALSO written to ${b.length} platform target(s). Remove those bindings so apps only ever see the gateway token.`);
  }

  // 0.5.1: post-quantum (format v3). The agent publishes its own signed ML-KEM key (hkem, to receive the workspace's
  // post-quantum ring) and, once every holder has the ring, the signed ML-KEM key browsers seal v3 to (kem3).
  // It no longer publishes the 0.5.0 `kem` (derived from the X25519 private key, not post-quantum secure).
  const info = () => ({
    ...kr.pqInfo(),
    keyStorage: loaded.storage,
    allowlist: allow?.length ?? 0,
    allowMode,
    highRisk: highRisk.mode,
    approverErrors: approverErrors.length,
    approvers: (approvers ?? []).map((a) => a.credentialId),
    gateway: (gw?.routes ?? []).map((r) => ({ route: r.name, secretId: r.secret, clients: r.clients.length })),
    breaker: breaker.status(),
  });
  const onBeat = (r: unknown) => {
    const pq = !!(r && typeof r === "object" && (r as { pq?: unknown }).pq === true);
    kr.setPq(pq);
  };
  const beat = setInterval(() => void call("heartbeat", [AGENT_VERSION, info()]).then(onBeat).catch((e) => log(`heartbeat: ${(e as Error).message}`)), 30_000);
  beat.unref();
  // Follow keyset changes (verified against the local pin), run key tasks and the background re-seal.
  let keyBusy = false;
  const keyLoop = setInterval(() => {
    if (keyBusy || stopping) return;
    keyBusy = true;
    void kr.refresh().then(() => kr.work()).catch((e) => log(`workspace keys: ${(e as Error).message}`)).finally(() => (keyBusy = false));
  }, 30_000);
  keyLoop.unref();
  onBeat(await call("heartbeat", [AGENT_VERSION, info()]));
  // Nightly: test decrypt of real ciphertext, optional encrypted backup to your own bucket, KMS key check.
  startResilience({ call, keys: deps.keys, workspaceId: state.workspaceId()!, target: backupTarget, wrapSpec: process.env.KEYSQUID_KEY_WRAP || process.env.KEYSQUID_KEY_WRAP || undefined, log, isStopping: () => stopping });
  if (backupTarget) log(`nightly encrypted backup to ${backupTarget.display}`);
  // Dynamic secrets: revoke leases as they expire.
  let sweeping = false;
  const sweep = setInterval(() => {
    if (sweeping || stopping) return;
    sweeping = true;
    void sweepLeases(deps, state.workspaceId()!)
      .then((r) => (r.revoked || r.failed ? log("expired dynamic leases", r) : undefined))
      .catch((e) => log(`lease sweep: ${(e as Error).message}`))
      .finally(() => (sweeping = false));
  }, 30_000);
  sweep.unref();
  // AWS honey tokens: poll IAM for any use of the decoy keys.
  const honey = setInterval(() => {
    if (stopping) return;
    void checkHoneyTokens(deps, state.workspaceId()!).then((r) => (r.tripped ? log("HONEY TOKEN USED", r) : undefined)).catch((e) => log(`honey check: ${(e as Error).message}`));
  }, 10 * 60_000);
  honey.unref();
  // PKI: re-sign every active CA's CRL hourly (revocations also trigger an immediate rebuild job).
  let crlBusy = false;
  const crls = () => {
    if (crlBusy || stopping) return;
    crlBusy = true;
    void refreshCrls(deps, state.workspaceId()!, { log })
      .then((r) => (r.published || r.failed ? log("CRLs refreshed", r) : undefined))
      .catch((e) => log(`CRL refresh: ${(e as Error).message}`))
      .finally(() => (crlBusy = false));
  };
  const crlTimer = setInterval(crls, 10 * 60_000);
  crlTimer.unref();
  crls();
  // KMIP (beta, Enterprise): only with mutual TLS fully configured.
  const kmipEnv = [process.env.KEYSQUID_KMIP_PORT, process.env.KEYSQUID_KMIP_TLS_CERT, process.env.KEYSQUID_KMIP_TLS_KEY, process.env.KEYSQUID_KMIP_CLIENT_CA];
  if (kmipEnv.every(Boolean)) {
    const keysEnv = (process.env.KEYSQUID_KMIP_KEYS ?? "").trim();
    startKmip({
      deps,
      workspaceId: state.workspaceId()!,
      port: Number(process.env.KEYSQUID_KMIP_PORT),
      host: process.env.KEYSQUID_KMIP_HOST ?? "0.0.0.0",
      cert: process.env.KEYSQUID_KMIP_TLS_CERT!,
      key: process.env.KEYSQUID_KMIP_TLS_KEY!,
      clientCa: process.env.KEYSQUID_KMIP_CLIENT_CA!,
      allowedKeys: keysEnv === "*" ? "*" : keysEnv.split(/[\s,]+/).filter(Boolean),
      exportable: process.env.KEYSQUID_KMIP_EXPORT === "1",
      allowed: async () => (await call("kmipAllowed", [])) === true,
      log,
    });
    if (!keysEnv) log("KEYSQUID_KMIP_KEYS is empty: KMIP clients can't see any key. List key names, or * for every AES key.");
  } else if (kmipEnv.some(Boolean)) log("KMIP is off: set KEYSQUID_KMIP_PORT, KEYSQUID_KMIP_TLS_CERT, KEYSQUID_KMIP_TLS_KEY and KEYSQUID_KMIP_CLIENT_CA (mutual TLS is required).");

  // ── Privileged access (PAM): session listeners are off unless KEYSQUID_PAM_*_PORT is set (see agent/pam/index.ts). ──
  try {
    const pam = await startPam({ deps, store: pamRpcStore(pamHttpTransport(URL_BASE, () => TOKEN, fetch, sign)), dataDir: dirname(KEY_FILE), workspaceId: state.workspaceId()!, agentPrivateKey: root, env: process.env as PamEnv, log });
    if (pam.sshFingerprint) log(`PAM ssh host key ${pam.sshFingerprint} (users see this on first connect)`);
  } catch (e) {
    log(`PAM failed to start: ${(e as Error).message}`);
    if (pamEnabled(process.env as PamEnv)) process.exit(1);
  }

  await startRunner(deps, {
    tickMs: TICK_MS,
    concurrency: CONCURRENCY,
    log: (m) => log(m),
    isStopping: () => stopping,
    onTick: () => {
      lastTick = Date.now();
    },
  });
}

/** Every key's write targets, as rotation would check them (sealed connection settings + target fields). */
async function learnCurrentTargets(deps: EngineDeps, workspaceId: string, learn: (platform: string, target: Record<string, string>, config: Record<string, string>) => string | null): Promise<number> {
  let n = 0;
  for (const secretId of await deps.store.listEnabledSecrets(workspaceId)) {
    for (const { b, d: dest } of await deps.store.getBindings(secretId).catch(() => [])) {
      const def = deps.destination(dest.platform);
      if (!def || dest.workspaceId !== workspaceId) continue;
      try {
        const config = destinationCtx(deps, dest, () => {}).config;
        const target = Object.fromEntries(def.targetFields.filter((f) => b.target[f.key] !== undefined).map((f) => [f.key, String(b.target[f.key])]));
        if (learn(dest.platform, target, config) === null) n++;
      } catch {
        /* unreadable or unapproved: rotation would refuse it too */
      }
    }
  }
  return n;
}

async function printGatewayToken() {
  const [route, client] = process.argv.slice(3);
  const gw = gatewayConfig();
  if (!gw) throw new Error("No gateway configured (KEYSQUID_GATEWAY or KEYSQUID_GATEWAY_FILE).");
  const r = gw.routes.find((x) => x.name === route);
  if (!r) throw new Error(`No gateway route "${route}". Routes: ${gw.routes.map((x) => x.name).join(", ")}`);
  if (!client || !r.clients.includes(client)) throw new Error(`"${client}" isn't a client of route "${route}". Add it to "clients" first.`);
  const { privateKey } = await loadAgentKey({ keyFile: KEY_FILE, wrapSpec: process.env.KEYSQUID_KEY_WRAP || undefined, envKey: process.env.KEYSQUID_PRIVATE_KEY, log: (m) => console.error(m) });
  // Gateway tokens derive from the workspace root secret, which comes from the keyring.
  const st = fileState(process.env.KEYSQUID_STATE_FILE ?? join(dirname(KEY_FILE), "state.json"));
  const token = TOKEN || (existsSync(TOKEN_FILE) ? readFileSync(TOKEN_FILE, "utf8").trim() : "");
  const signer = deriveAgentSigningKey(privateKey);
  const rootKey = token && st.workspaceId()
    ? await fetchRoot({ call: httpTransport(URL_BASE, () => token, fetch, (o) => signer.headers(o)), holderPrivateKey: privateKey, workspaceId: st.workspaceId()!, pinFile: process.env.KEYSQUID_KEYSET_FILE ?? join(dirname(KEY_FILE), "keyset.json") })
    : privateKey;
  process.stdout.write(tokenFor(gatewayKey(rootKey), r.name, client, gw.epoch ?? 0) + "\n");
  process.exit(0);
}

const port = Number(process.env.KEYSQUID_HEALTH_PORT ?? 0);
if (port) {
  createServer((_req, res) => {
    const healthy = Date.now() - lastTick < TICK_MS * 4 + 120_000;
    res.writeHead(healthy ? 200 : 503, { "content-type": "text/plain" }).end(healthy ? "ok" : "stalled");
  }).listen(port, process.env.KEYSQUID_HEALTH_HOST ?? "127.0.0.1");
}

for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    stopping = true;
    log(`received ${sig}, finishing current work`);
    setTimeout(() => process.exit(0), 25_000).unref();
  });
}

main().catch((e) => {
  log(`fatal: ${(e as Error).message}`);
  // Don't let a host's restart policy hammer Keysquid: stay up at least 30 seconds before exiting.
  const wait = Math.max(0, 30_000 - process.uptime() * 1000);
  setTimeout(() => process.exit(1), wait);
});
