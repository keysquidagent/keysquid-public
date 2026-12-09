import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync, mkdirSync, chmodSync, openSync, writeSync, closeSync, statSync } from "node:fs";
import { dirname } from "node:path";
import { randomBytes } from "node:crypto";
import { generateVaultKeypair } from "../src/lib/crypto/vault";

/**
 * Where the agent's private key lives.
 *
 *   KEYSQUID_KEY_WRAP unset   plaintext file (mode 0600). Anyone who copies the
 *                         volume, an image snapshot or a backup has the key.
 *   KEYSQUID_KEY_WRAP=...     the key is generated in memory, wrapped by your
 *                         cloud KMS and only the ciphertext is written. Each
 *                         start unwraps it with the machine's own cloud
 *                         identity, so a copied disk or backup is useless
 *                         and every unwrap is in your cloud audit log.
 *
 *   aws-kms:<key id, ARN or alias/...>
 *   gcp-kms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>
 *   azure-kv:https://<vault>.vault.azure.net/keys/<name>
 *   vault-transit:https://vault.internal:8200/<mount>/<key>   (VAULT_TOKEN)
 */

export type Wrapper = {
  name: string;
  wrap(plain: Buffer): Promise<{ ct: string; ref?: string }>;
  unwrap(ct: string, ref?: string): Promise<Buffer>;
};

const CONTEXT = { app: "keywheel-agent", purpose: "agent-private-key" };

type SealedFile = { v: 1; wrap: string; spec: string; ref?: string; ct: string };

export async function loadAgentKey(o: {
  keyFile: string;
  wrapSpec?: string;
  envKey?: string;
  makeWrapper?: (spec: string) => Wrapper;
  log: (msg: string) => void;
}): Promise<{ privateKey: string; storage: string }> {
  if (o.envKey) return { privateKey: o.envKey.trim(), storage: "env" };
  const sealedPath = o.keyFile.endsWith(".sealed") ? o.keyFile : `${o.keyFile}.sealed`;
  const plainPath = o.keyFile.endsWith(".sealed") ? o.keyFile.slice(0, -7) : o.keyFile;

  if (!o.wrapSpec) {
    if (existsSync(sealedPath)) throw new Error(`${sealedPath} is wrapped by a KMS but KEYSQUID_KEY_WRAP isn't set. Set it to the same key you used before.`);
    if (existsSync(plainPath)) {
      const mode = statSync(plainPath).mode & 0o777;
      if (mode & 0o077) o.log(`${plainPath} is readable by other users (mode ${mode.toString(8)}). Run: chmod 600 ${plainPath}`);
      return { privateKey: readFileSync(plainPath, "utf8").trim(), storage: "file" };
    }
    const { privateKey } = generateVaultKeypair();
    writePrivate(plainPath, privateKey + "\n");
    o.log(`generated a new agent key at ${plainPath}. Back it up, or better: set KEYSQUID_KEY_WRAP so it's never stored in plaintext.`);
    return { privateKey, storage: "file" };
  }

  const wrapper = (o.makeWrapper ?? makeWrapper)(o.wrapSpec);
  if (existsSync(sealedPath)) {
    const f = JSON.parse(readFileSync(sealedPath, "utf8")) as SealedFile;
    if (f.v !== 1 || f.wrap !== wrapper.name) throw new Error(`${sealedPath} was wrapped with ${f.wrap}, not ${wrapper.name}`);
    const raw = await wrapper.unwrap(f.ct, f.ref);
    const privateKey = raw.toString("base64url");
    raw.fill(0);
    if (existsSync(plainPath)) {
      // Only remove a plaintext copy of THIS key; anything else is left for a human to look at.
      if (readFileSync(plainPath, "utf8").trim() === privateKey) shred(plainPath, o.log);
      else o.log(`${plainPath} holds a different key than ${sealedPath}. Using the wrapped key; check and remove ${plainPath} yourself.`);
    }
    return { privateKey, storage: wrapper.name };
  }
  // First start with wrapping on: adopt an existing plaintext key (then shred it) or make a new one.
  let privateKey: string;
  if (existsSync(plainPath)) {
    privateKey = readFileSync(plainPath, "utf8").trim();
    o.log(`wrapping the existing key in ${plainPath} with ${wrapper.name}`);
  } else {
    privateKey = generateVaultKeypair().privateKey;
    o.log(`generated a new agent key, wrapped with ${wrapper.name}`);
  }
  const raw = Buffer.from(privateKey, "base64url");
  const { ct, ref } = await wrapper.wrap(raw);
  // Prove the round trip before trusting the wrapped copy.
  const back = await wrapper.unwrap(ct, ref);
  if (!back.equals(raw)) throw new Error(`${wrapper.name} returned a different key on unwrap`);
  back.fill(0);
  raw.fill(0);
  const file: SealedFile = { v: 1, wrap: wrapper.name, spec: o.wrapSpec, ref, ct };
  writePrivate(sealedPath, JSON.stringify(file) + "\n");
  if (existsSync(plainPath)) shred(plainPath, o.log);
  return { privateKey, storage: wrapper.name };
}

/**
 * 0.5.1: the agent's own ML-KEM-768 seed (64 random bytes), used ONLY to receive the workspace's post-quantum ring
 * (src/lib/crypto/pq-ring.ts). It is independent of the X25519 agent key on purpose: a quantum computer can
 * recover that one from its public key. Stored like the agent key: KEYSQUID_KEM_SEED (env), or `<key file>.kem`
 * (mode 0600), or `<key file>.kem.sealed` wrapped by the same KMS when KEYSQUID_KEY_WRAP is set.
 * If it is lost, the agent makes a new one and another holder (agent or the recovery kit) hands the ring over again.
 */
export async function loadHolderKemSeed(o: { keyFile: string; wrapSpec?: string; envSeed?: string; makeWrapper?: (spec: string) => Wrapper; log: (msg: string) => void }): Promise<Uint8Array> {
  const check = (b: Buffer, where: string) => {
    if (b.length !== 64) throw new Error(`${where}: the post-quantum seed must be 64 bytes (base64url)`);
    return new Uint8Array(b);
  };
  if (o.envSeed) return check(Buffer.from(o.envSeed.trim(), "base64url"), "KEYSQUID_KEM_SEED");
  const base = o.keyFile.endsWith(".sealed") ? o.keyFile.slice(0, -7) : o.keyFile;
  const plainPath = `${base}.kem`;
  const sealedPath = `${base}.kem.sealed`;
  if (!o.wrapSpec) {
    if (existsSync(sealedPath)) throw new Error(`${sealedPath} is wrapped by a KMS but KEYSQUID_KEY_WRAP isn't set.`);
    if (existsSync(plainPath)) return check(Buffer.from(readFileSync(plainPath, "utf8").trim(), "base64url"), plainPath);
    const seed = randomBytes(64);
    writePrivate(plainPath, seed.toString("base64url") + "\n");
    o.log(`generated this agent's post-quantum key at ${plainPath} (keep it with the agent key)`);
    return check(seed, plainPath);
  }
  const wrapper = (o.makeWrapper ?? makeWrapper)(o.wrapSpec);
  if (existsSync(sealedPath)) {
    const f = JSON.parse(readFileSync(sealedPath, "utf8")) as SealedFile;
    if (f.v !== 1 || f.wrap !== wrapper.name) throw new Error(`${sealedPath} was wrapped with ${f.wrap}, not ${wrapper.name}`);
    return check(await wrapper.unwrap(f.ct, f.ref), sealedPath);
  }
  const seed = existsSync(plainPath) ? Buffer.from(readFileSync(plainPath, "utf8").trim(), "base64url") : randomBytes(64);
  check(seed, plainPath);
  const { ct, ref } = await wrapper.wrap(seed);
  const back = await wrapper.unwrap(ct, ref);
  if (!back.equals(seed)) throw new Error(`${wrapper.name} returned a different seed on unwrap`);
  back.fill(0);
  writePrivate(sealedPath, JSON.stringify({ v: 1, wrap: wrapper.name, spec: o.wrapSpec, ref, ct } satisfies SealedFile) + "\n");
  if (existsSync(plainPath)) shred(plainPath, o.log);
  return check(seed, sealedPath);
}

function writePrivate(path: string, data: string) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data, { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, path);
}

/** Overwrite then delete (best effort: SSDs and copy-on-write filesystems may keep old blocks). */
function shred(path: string, log: (m: string) => void) {
  try {
    const len = statSync(path).size;
    const fd = openSync(path, "r+");
    writeSync(fd, Buffer.alloc(len, 0), 0, len, 0);
    closeSync(fd);
    unlinkSync(path);
    log(`removed the plaintext key at ${path}. Also delete any backups or snapshots that contain it.`);
  } catch (e) {
    log(`couldn't remove the plaintext key at ${path}: ${(e as Error).message}. Delete it yourself.`);
  }
}

// ── Cloud wrappers ───────────────────────────────────────────────────────────

export function makeWrapper(spec: string): Wrapper {
  const i = spec.indexOf(":");
  const kind = i < 0 ? spec : spec.slice(0, i);
  const ref = i < 0 ? "" : spec.slice(i + 1);
  if (!ref) throw new Error(`KEYSQUID_KEY_WRAP "${spec}" needs a key after the colon`);
  switch (kind) {
    case "aws-kms":
      return awsKms(ref);
    case "gcp-kms":
      return gcpKms(ref);
    case "azure-kv":
      return azureKv(ref);
    case "vault-transit":
      return vaultTransit(ref);
    default:
      throw new Error(`KEYSQUID_KEY_WRAP: unknown wrapper "${kind}" (use aws-kms, gcp-kms, azure-kv or vault-transit)`);
  }
}

function awsKms(keyId: string): Wrapper {
  return {
    name: "aws-kms",
    async wrap(plain) {
      const { KMSClient, EncryptCommand } = await import("@aws-sdk/client-kms");
      const r = await new KMSClient({}).send(new EncryptCommand({ KeyId: keyId, Plaintext: plain, EncryptionContext: CONTEXT }));
      return { ct: Buffer.from(r.CiphertextBlob!).toString("base64") };
    },
    async unwrap(ct) {
      const { KMSClient, DecryptCommand } = await import("@aws-sdk/client-kms");
      const r = await new KMSClient({}).send(new DecryptCommand({ KeyId: keyId, CiphertextBlob: Buffer.from(ct, "base64"), EncryptionContext: CONTEXT }));
      return Buffer.from(r.Plaintext!);
    },
  };
}

async function json(url: string, init: RequestInit, what: string) {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(20_000) });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(`${what} ${res.status}: ${JSON.stringify((body.error as { message?: string })?.message ?? body.errors ?? body.error ?? "").slice(0, 300)}`);
  return body;
}

function gcpKms(name: string): Wrapper {
  if (!/^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/.test(name)) throw new Error("gcp-kms needs projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>");
  const token = async () => {
    if (process.env.GOOGLE_OAUTH_ACCESS_TOKEN) return process.env.GOOGLE_OAUTH_ACCESS_TOKEN;
    const r = await json("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", { headers: { "Metadata-Flavor": "Google" } }, "GCP metadata");
    return String(r.access_token);
  };
  const aad = Buffer.from(JSON.stringify(CONTEXT)).toString("base64");
  const call = async (op: string, body: Record<string, string>) =>
    json(`https://cloudkms.googleapis.com/v1/${name}:${op}`, { method: "POST", headers: { authorization: `Bearer ${await token()}`, "content-type": "application/json" }, body: JSON.stringify({ ...body, additionalAuthenticatedData: aad }) }, `GCP KMS ${op}`);
  return {
    name: "gcp-kms",
    async wrap(plain) {
      return { ct: String((await call("encrypt", { plaintext: plain.toString("base64") })).ciphertext) };
    },
    async unwrap(ct) {
      return Buffer.from(String((await call("decrypt", { ciphertext: ct })).plaintext), "base64");
    },
  };
}

function azureKv(keyUrl: string): Wrapper {
  const u = new URL(keyUrl);
  if (u.protocol !== "https:" || !/^\/keys\/[^/]+(\/[^/]+)?\/?$/.test(u.pathname)) throw new Error("azure-kv needs https://<vault>.vault.azure.net/keys/<name>");
  const token = async () => {
    if (process.env.AZURE_ACCESS_TOKEN) return process.env.AZURE_ACCESS_TOKEN;
    const r = await json("http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net", { headers: { Metadata: "true" } }, "Azure managed identity");
    return String(r.access_token);
  };
  const call = async (base: string, op: string, value: string) =>
    json(`${base.replace(/\/$/, "")}/${op}?api-version=7.4`, { method: "POST", headers: { authorization: `Bearer ${await token()}`, "content-type": "application/json" }, body: JSON.stringify({ alg: "RSA-OAEP-256", value }) }, `Azure Key Vault ${op}`);
  return {
    name: "azure-kv",
    async wrap(plain) {
      const r = await call(keyUrl, "wrapkey", plain.toString("base64url"));
      return { ct: String(r.value), ref: String(r.kid) }; // kid pins the key version used
    },
    async unwrap(ct, ref) {
      // The key file says which key version wrapped it; it may only name a version of the configured key.
      let target = keyUrl;
      if (ref) {
        const r = new URL(ref);
        if (r.origin !== u.origin || !r.pathname.startsWith(u.pathname.replace(/\/$/, "") + "/") && r.pathname !== u.pathname) throw new Error("the wrapped key names a different Azure key than KEYSQUID_KEY_WRAP");
        target = ref;
      }
      return Buffer.from(String((await call(target, "unwrapkey", ct)).value), "base64url");
    },
  };
}

function vaultTransit(spec: string): Wrapper {
  const u = new URL(spec);
  if (u.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(u.hostname)) throw new Error("vault-transit needs an https:// Vault address");
  const parts = u.pathname.split("/").filter(Boolean);
  if (parts.length < 2) throw new Error("vault-transit needs https://vault:8200/<mount>/<key>");
  const key = parts.pop()!;
  const mount = parts.join("/");
  const base = `${u.origin}/v1/${mount}`;
  const headers = () => {
    const t = process.env.VAULT_TOKEN;
    if (!t) throw new Error("vault-transit needs VAULT_TOKEN (a token that can only encrypt/decrypt with this key)");
    return { "x-vault-token": t, "content-type": "application/json", ...(process.env.VAULT_NAMESPACE ? { "x-vault-namespace": process.env.VAULT_NAMESPACE } : {}) };
  };
  return {
    name: "vault-transit",
    async wrap(plain) {
      const r = await json(`${base}/encrypt/${key}`, { method: "POST", headers: headers(), body: JSON.stringify({ plaintext: plain.toString("base64") }) }, "Vault transit encrypt");
      return { ct: String((r.data as { ciphertext: string }).ciphertext) };
    },
    async unwrap(ct) {
      const r = await json(`${base}/decrypt/${key}`, { method: "POST", headers: headers(), body: JSON.stringify({ ciphertext: ct }) }, "Vault transit decrypt");
      return Buffer.from((r.data as { plaintext: string }).plaintext, "base64");
    },
  };
}
