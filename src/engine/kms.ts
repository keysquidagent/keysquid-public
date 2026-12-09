import { createHash, timingSafeEqual } from "node:crypto";
import { ctx as vctx, openJson, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { decrypt, encrypt, generateKey, getPublicKey, KmsError, mac, sign, signingAlgorithmsFor, verify, verifyMac, KMS_ALGORITHMS, type KeyRef, type KmsAlgorithm, type SigningAlgorithm } from "@/lib/kms";
import type { EngineDeps } from "./deps";
import type { JobRow, KmsKeyRow } from "./store";
import { ApprovalError, requireApproved } from "./rotate";

/**
 * KMS keys, inside the agent. Every version's material is generated here and
 * sealed to the agent itself (context kms:<id>:<version>) together with which
 * key, algorithm and usage it belongs to, so the control plane can't move a
 * version to another key or relabel an encryption key as a signing key.
 */

export const USAGE_ALGORITHMS: Record<KmsKeyRow["usage"], KmsAlgorithm[]> = {
  "encrypt-decrypt": ["aes-256-gcm", "rsa-4096"],
  "sign-verify": ["ecc-p256", "ecc-p384", "ed25519", "rsa-4096"],
  mac: ["hmac-sha256", "hmac-sha512"],
};

type KmsSealed = { keyId: string; algorithm: string; usage: string; version: number; material: string };

export type KeyHandle = { key: KmsKeyRow; ref(version?: number): KeyRef; ring(version: number): KeyRef | undefined };

/** Open a key for use: approved (strict mode), enabled, this workspace, versions untampered. */
export function openKmsKey(d: EngineDeps, key: KmsKeyRow, workspaceId: string): KeyHandle {
  if (key.workspaceId !== workspaceId) throw new KmsError("key not found");
  if (d.approvals) requireApproved(d, { kind: "kmskey", row: key }, key.name);
  if (!key.enabled) {
    // Once the agent has seen it disabled, re-enabling needs a fresh owner approval.
    d.approvals?.invalidate?.("kmskey", key.id);
    throw new KmsError(`key “${key.name}” is disabled`);
  }
  if (!key.versions.length || !key.currentVersion) throw new KmsError(`key “${key.name}” has no key material yet`);
  const cache = new Map<number, KeyRef>();
  const ring = (version: number): KeyRef | undefined => {
    if (cache.has(version)) return cache.get(version);
    const e = key.versions.find((x) => x.version === version);
    if (!e) return undefined;
    const forged = kmsVersionRefusal(d, key, e);
    if (forged) throw new KmsError(forged);
    let s: KmsSealed;
    try {
      s = openJson<KmsSealed>(d.keys, e.sealed, vctx.kms(key.id, version));
    } catch {
      throw new KmsError(`version ${version} of “${key.name}” wasn't sealed for this key by this agent`);
    }
    if (s.keyId !== key.id || s.algorithm !== key.algorithm || s.usage !== key.usage || s.version !== version) throw new KmsError(`version ${version} of “${key.name}” doesn't match what was sealed`);
    const ref: KeyRef = { algorithm: s.algorithm as KmsAlgorithm, material: s.material, version };
    cache.set(version, ref);
    return ref;
  };
  return {
    key,
    ring,
    ref(version) {
      const r = ring(version ?? key.currentVersion);
      if (!r) throw new KmsError(`version ${version} not found`);
      return r;
    },
  };
}

/**
 * Version MACs. Anyone with the agent's PUBLIC key can seal key material to it,
 * and every field inside the sealed box is public, so "it decrypts" doesn't
 * mean "this agent made it". Each version the agent generates carries the
 * agent's MAC over (key id, version, ciphertext, public key). A version
 * without a valid MAC is refused, except legacy versions written by agents
 * before 0.4: the first time this agent sees a key it remembers the highest
 * legacy version (trust on first use) and refuses any un-MAC'd version above it.
 */
export function kmsVersionMac(d: EngineDeps, keyId: string, version: number, sealed: string, publicKey?: string | null): string | undefined {
  return d.versionAuth?.mac?.("kms-version", { k: keyId, v: version, d: createHash("sha256").update(sealed).digest("hex"), p: publicKey ? createHash("sha256").update(publicKey).digest("hex") : "" });
}

const macEq = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

/** null = this version may be used; otherwise why not. */
export function kmsVersionRefusal(d: EngineDeps, key: KmsKeyRow, e: KmsKeyRow["versions"][number]): string | null {
  if (!d.versionAuth?.mac) return null; // hosted worker / no agent key: nothing to check against
  if (e.mac) {
    const want = kmsVersionMac(d, key.id, e.version, e.sealed, e.publicKey);
    return want && macEq(want, e.mac) ? null : `version ${e.version} of “${key.name}” wasn't created by this agent (bad MAC). Someone may be tampering with Keysquid; don't use this key until you've checked it.`;
  }
  // Legacy (pre-0.4) versions: never one numbered above a MAC'd version, and never above what this agent first saw.
  const firstMacd = key.versions.filter((v) => v.mac).reduce((m, v) => Math.min(m, v.version), Infinity);
  const structural = Number.isFinite(firstMacd) ? firstMacd - 1 : key.versions.reduce((m, v) => Math.max(m, v.version), 0);
  let watermark = structural;
  if (d.trust) {
    const seen = d.trust.get(`kms-legacy:${key.id}`);
    if (seen === undefined) d.trust.set(`kms-legacy:${key.id}`, structural);
    else watermark = Math.min(seen, structural);
  }
  return e.version <= watermark ? null : `version ${e.version} of “${key.name}” has no MAC from this agent, so it may have been injected. Your agent refuses it; rotate the key from the dashboard once you've checked it.`;
}

async function addVersion(d: EngineDeps, key: KmsKeyRow, workspaceId: string) {
  if (key.workspaceId !== workspaceId) throw new Error("Key not found");
  if (d.approvals) requireApproved(d, { kind: "kmskey", row: key }, key.name);
  const alg = key.algorithm as KmsAlgorithm;
  if (!KMS_ALGORITHMS.includes(alg) || !USAGE_ALGORITHMS[key.usage]?.includes(alg)) throw new Error(`${key.algorithm} can't be used for ${key.usage}`);
  const version = key.versions.reduce((m, v) => Math.max(m, v.version), 0) + 1;
  const g = generateKey(alg);
  const sealed = sealJson(d.pub, { keyId: key.id, algorithm: alg, usage: key.usage, version, material: g.material } satisfies KmsSealed, vctx.kms(key.id, version));
  const mac = kmsVersionMac(d, key.id, version, sealed, g.publicKeyPem);
  const versions = [...key.versions, { version, sealed, ...(g.publicKeyPem ? { publicKey: g.publicKeyPem } : {}), ...(mac ? { mac } : {}), createdAt: d.now().toISOString() }];
  await d.store.setKmsVersions(key.id, versions, version);
  await d.store.audit({ workspaceId, actor: "worker", action: version === 1 ? "kms.key_created" : "kms.key_rotated", targetType: "kms_key", targetId: key.id, meta: { version, algorithm: alg } });
  return { version, publicKey: g.publicKeyPem ?? null };
}

/** Jobs kms_create_key / kms_rotate_key. */
export async function kmsVersionJob(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const key = await d.store.getKmsKey(String(p.keyId ?? ""));
  if (!key || key.workspaceId !== job.workspaceId) throw new Error("Key not found");
  if (job.kind === "kms_create_key" && key.versions.length) return { version: key.currentVersion, already: true };
  if (job.kind === "kms_rotate_key" && !key.versions.length) throw new Error("This key has no material yet.");
  try {
    return await addVersion(d, key, job.workspaceId);
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this KMS key with your passkey first (${e.message}).`);
    throw e;
  }
}

export type KmsOp = "encrypt" | "decrypt" | "sign" | "verify" | "mac" | "public-key";

const b64 = (v: unknown, name: string, max = 4 * 1024 * 1024): Buffer => {
  if (typeof v !== "string" || v.length > max * 1.4 || !/^[A-Za-z0-9+/=_-]*$/.test(v)) throw new KmsError(`${name} must be base64`);
  return Buffer.from(v, v.includes("-") || v.includes("_") ? "base64url" : "base64");
};
const optB64 = (v: unknown, name: string) => (v === undefined || v === null || v === "" ? undefined : b64(v, name, 64 * 1024));

const need = (key: KmsKeyRow, usage: KmsKeyRow["usage"], op: string) => {
  if (key.usage !== usage) throw new KmsError(`“${key.name}” is a ${key.usage} key; it can't ${op}`);
};

/** One cryptographic operation on a key. Inputs and outputs are base64. */
export function kmsOperation(d: EngineDeps, workspaceId: string, key: KmsKeyRow, op: KmsOp, args: Record<string, unknown>): Record<string, unknown> {
  const h = openKmsKey(d, key, workspaceId);
  const version = args.version === undefined ? undefined : Number(args.version);
  switch (op) {
    case "encrypt": {
      need(key, "encrypt-decrypt", "encrypt");
      const ref = h.ref();
      return { ciphertext: encrypt(ref, b64(args.plaintext, "plaintext"), optB64(args.aad, "aad")), keyVersion: ref.version };
    }
    case "decrypt": {
      need(key, "encrypt-decrypt", "decrypt");
      if (typeof args.ciphertext !== "string" || args.ciphertext.length > 6 * 1024 * 1024) throw new KmsError("ciphertext must be a string");
      return { plaintext: decrypt((v) => h.ring(v), args.ciphertext, optB64(args.aad, "aad")).toString("base64") };
    }
    case "sign": {
      need(key, "sign-verify", "sign");
      const ref = h.ref(version);
      const algorithm = (args.algorithm ?? signingAlgorithmsFor(ref.algorithm)[0]) as SigningAlgorithm;
      return { signature: sign(ref, algorithm, b64(args.data, "data"), { isDigest: args.isDigest === true }), algorithm, keyVersion: ref.version };
    }
    case "verify": {
      need(key, "sign-verify", "verify");
      const ref = h.ref(version);
      const algorithm = (args.algorithm ?? signingAlgorithmsFor(ref.algorithm)[0]) as SigningAlgorithm;
      if (typeof args.signature !== "string") throw new KmsError("signature must be base64");
      return { valid: verify(ref, algorithm, b64(args.data, "data"), args.signature, { isDigest: args.isDigest === true }), keyVersion: ref.version };
    }
    case "mac": {
      need(key, "mac", "compute a MAC");
      const ref = h.ref(version);
      const data = b64(args.data, "data");
      if (typeof args.mac === "string") return { valid: verifyMac(ref, data, args.mac), keyVersion: ref.version };
      return { mac: mac(ref, data), keyVersion: ref.version };
    }
    case "public-key": {
      if (key.usage === "mac" || key.algorithm === "aes-256-gcm") throw new KmsError(`“${key.name}” is a symmetric key; it has no public key`);
      const ref = h.ref(version);
      // Derived from the sealed private key, never the cleartext copy in Keysquid's database.
      return { publicKey: getPublicKey(ref), algorithm: ref.algorithm, keyVersion: ref.version };
    }
  }
}

/** Job kms_crypt: the dashboard's try-it box. Input sealed in the tab to the agent, output sealed back to the tab. */
export async function kmsCryptJob(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const key = await d.store.getKmsKey(String(p.keyId ?? ""));
  if (!key || key.workspaceId !== job.workspaceId) throw new Error("Key not found");
  if (p.op !== "encrypt" && p.op !== "decrypt") throw new Error("bad operation");
  const tab = publicKeyFromRaw(String(p.ephemeralPub ?? ""));
  const input = openJson<{ input: string }>(d.keys, String(p.inputSealed ?? ""), vctx.kmsInput(p.ephemeralPub!));
  try {
    const out =
      p.op === "encrypt"
        ? (kmsOperation(d, job.workspaceId, key, "encrypt", { plaintext: Buffer.from(String(input.input), "utf8").toString("base64") }).ciphertext as string)
        : Buffer.from(kmsOperation(d, job.workspaceId, key, "decrypt", { ciphertext: String(input.input) }).plaintext as string, "base64").toString("utf8");
    await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: `kms.${p.op}`, targetType: "kms_key", targetId: key.id, meta: { by: String(p.by ?? "dashboard").slice(0, 120), via: "dashboard" } });
    return { sealed: sealJson(tab, { output: out }, vctx.reveal(p.ephemeralPub!)) };
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this KMS key with your passkey first (${e.message}).`);
    throw e;
  }
}
