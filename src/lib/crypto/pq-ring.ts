import { b64uDecode, b64uEncode, concat, ctEqual, fromHex, hex, readU32be, u32be, utf8, uuidBytes, uuidFromBytes, wipe } from "./bytes";
import { ed25519Sign, ed25519Verify } from "./curves";
import { KEM_CT_BYTES, KEM_PUB_BYTES, KEM_SEED_BYTES, hybridOpen, hybridSeal, kemPublicKey, newKemSeed } from "../passwords/pq";
import { kitKemOk } from "../passwords/crypto";

/**
 * The workspace's post-quantum ring (agent 0.5.1): one ML-KEM-768 seed of its own randomness
 * per workspace key generation. Format v3 values (vault.ts) are sealed to the ML-KEM public key of the current
 * generation's seed. The seeds never travel under classical-only public-key encryption: the ring is wrapped to each
 * holder of the workspace key (agents, the recovery kit) with the hybrid X25519 + ML-KEM-768 seal that Passwords
 * uses (src/lib/passwords/pq.ts), to the holder's X25519 key AND the holder's own ML-KEM key:
 *
 *   - an agent's ML-KEM key comes from a random seed the agent keeps next to its own key (agent/keystore.ts), and is
 *     signed with the agent's Ed25519 key that the signed keyset lists (holderKemMsg);
 *   - the recovery kit's ML-KEM key is derived from the kit's 32-byte secret (kitKemSeed, the one Passwords uses),
 *     signed with the kit's Ed25519 key (kitKemOk). The kit's X25519 key is a separate one-way derivation of the same
 *     secret, so recovering it from its public key does not reveal the ML-KEM key.
 *
 * This ring is separate from the classical keyring (src/lib/crypto/keyring.ts), so agents 0.5.0 and older keep
 * working unchanged: they simply never see it, and v3 sealing only starts once every holder has it.
 *
 * Ring encoding:  "KSPQ" || 1 || ws(16) || u32 version || n || n × (u32 gen || x25519Pub(32) || seed(64))
 * Wrap blob:      1 || holderId(8) || u32 version || enc(32) || kemCt(1088) || ct        (base64url)
 */

export type PqRing = { ws: string; version: number; entries: { gen: number; pub: string; seed: Uint8Array }[] };

const MAGIC = utf8("KSPQ");
const WRAP_LABEL = "keysquid/vault/pq-ring-wrap/v1";
const HEADER = 1 + 8 + 4;

export function encodePqRing(r: PqRing): Uint8Array {
  if (!r.entries.length || r.entries.length > 255 || !Number.isSafeInteger(r.version) || r.version < 1) throw new Error("pq ring: needs 1..255 entries and a version");
  const parts: Uint8Array[] = [MAGIC, new Uint8Array([1]), uuidBytes(r.ws), u32be(r.version), new Uint8Array([r.entries.length])];
  let last = 0;
  for (const e of r.entries) {
    const pub = b64uDecode(e.pub);
    if (e.gen <= last || pub.length !== 32 || e.seed.length !== KEM_SEED_BYTES) throw new Error("pq ring: entries must ascend, with 32-byte keys and 64-byte seeds");
    last = e.gen;
    parts.push(u32be(e.gen), pub, e.seed);
  }
  return concat(...parts);
}

export function decodePqRing(b: Uint8Array): PqRing {
  const bad = () => new Error("pq ring: malformed");
  if (b.length < 4 + 1 + 16 + 4 + 1 || !ctEqual(b.subarray(0, 4), MAGIC) || b[4] !== 1) throw bad();
  const ws = uuidFromBytes(b.subarray(5, 21));
  const version = readU32be(b, 21);
  const n = b[25]!;
  const per = 4 + 32 + KEM_SEED_BYTES;
  if (!n || b.length !== 26 + n * per) throw bad();
  const entries: PqRing["entries"] = [];
  for (let i = 0, o = 26; i < n; i++, o += per) {
    const gen = readU32be(b, o);
    if (entries.length && gen <= entries[entries.length - 1]!.gen) throw bad();
    entries.push({ gen, pub: b64uEncode(b.slice(o + 4, o + 36)), seed: b.slice(o + 36, o + per) });
  }
  return { ws, version, entries };
}

export const wipePqRing = (r: PqRing | null | undefined) => {
  if (r) for (const e of r.entries) wipe(e.seed);
};

/** A new ring version with a fresh random seed for `gen`, keeping only the generations in `keep`. */
export function addGeneration(r: PqRing | null, ws: string, gen: number, pub: string, keep: number[]): PqRing {
  const kept = (r?.entries ?? []).filter((e) => keep.includes(e.gen) && e.gen !== gen).map((e) => ({ ...e, seed: e.seed.slice() }));
  const entries = [...kept, { gen, pub, seed: newKemSeed() }].sort((a, b) => a.gen - b.gen);
  return { ws, version: (r?.version ?? 0) + 1, entries };
}

/** The ML-KEM-768 public key (b64u) of a generation's seed. */
export const ringKemPub = (seed: Uint8Array) => b64uEncode(kemPublicKey(seed));

// ── Wrapping the ring to a holder (hybrid) ───────────────────────────────────

export type PqHolder = { id: string; pub: string; kemPub: string };

const wrapAad = (ws: string, h: PqHolder, version: number) => concat(utf8(WRAP_LABEL), new Uint8Array([0]), uuidBytes(ws), fromHex(h.id), b64uDecode(h.pub), b64uDecode(h.kemPub), u32be(version));

export async function wrapPqRing(r: PqRing, h: PqHolder): Promise<string> {
  if (!/^[0-9a-f]{16}$/.test(h.id)) throw new Error("pq wrap: bad holder id");
  const pkM = b64uDecode(h.kemPub);
  if (pkM.length !== KEM_PUB_BYTES) throw new Error("pq wrap: bad ML-KEM key");
  const pt = encodePqRing(r);
  try {
    const s = await hybridSeal({ pkX: b64uDecode(h.pub), pkM, label: WRAP_LABEL, aad: wrapAad(r.ws, h, r.version), pt });
    return b64uEncode(concat(new Uint8Array([1]), fromHex(h.id), u32be(r.version), s.enc, s.kem, s.ct));
  } finally {
    wipe(pt);
  }
}

/** Header only (the server reads this; it can't open the wrap). */
export function pqWrapHeader(blob: string): { holderId: string; version: number } {
  const b = b64uDecode(blob);
  if (b.length < HEADER + 32 + KEM_CT_BYTES + 16 + 26 || b[0] !== 1) throw new Error("pq wrap: unsupported format");
  return { holderId: hex(b.subarray(1, 9)), version: readU32be(b, 9) };
}

/** Open a ring wrap with the holder's X25519 private key and ML-KEM seed. */
export async function unwrapPqRing(blob: string, ws: string, h: { id: string; pub: string }, skX: Uint8Array, kemSeed: Uint8Array): Promise<PqRing> {
  const { holderId, version } = pqWrapHeader(blob);
  if (holderId !== h.id) throw new Error("pq wrap: not for this holder");
  const b = b64uDecode(blob);
  const kemPub = ringKemPub(kemSeed);
  const pt = await hybridOpen({ skX, kemSeed, label: WRAP_LABEL, aad: wrapAad(ws, { id: h.id, pub: h.pub, kemPub }, version), enc: b.subarray(HEADER, HEADER + 32), kem: b.subarray(HEADER + 32, HEADER + 32 + KEM_CT_BYTES), ct: b.subarray(HEADER + 32 + KEM_CT_BYTES) });
  try {
    const r = decodePqRing(pt);
    if (r.ws !== ws || r.version !== version) throw new Error("pq wrap: workspace or version doesn't match");
    return r;
  } finally {
    wipe(pt);
  }
}

// ── Binding ML-KEM keys to holders ───────────────────────────────────────────

const holderKemMsg = (ws: string, h: { id: string; pub: string; spub: string }, kemPub: string) =>
  concat(utf8("keysquid/vault/holder-kem/v1"), new Uint8Array([0]), uuidBytes(ws), fromHex(h.id), b64uDecode(h.pub), b64uDecode(h.spub), b64uDecode(kemPub));

/** An agent signs its own ML-KEM public key with its Ed25519 holder signing key. */
export async function signHolderKem(ws: string, h: { id: string; pub: string; spub: string }, signSeed: Uint8Array, kemPub: string): Promise<string> {
  return b64uEncode(await ed25519Sign(signSeed, holderKemMsg(ws, h, kemPub)));
}

/**
 * Is `k` this holder's own ML-KEM key? `h` must come from the VERIFIED keyset. Agents sign with holderKemMsg;
 * the recovery kit uses the Passwords kit signature (kitKemOk), so one published kit key serves both.
 */
export async function holderKemOk(ws: string, h: { id: string; kind: string; pub: string; spub: string }, k: { kemPub?: string | null; kemSig?: string | null } | null | undefined): Promise<boolean> {
  if (!k?.kemPub || !k.kemSig) return false;
  if (h.kind === "recovery") return kitKemOk(h, k);
  try {
    if (b64uDecode(k.kemPub).length !== KEM_PUB_BYTES) return false;
    return await ed25519Verify(b64uDecode(h.spub), holderKemMsg(ws, h, k.kemPub), b64uDecode(k.kemSig));
  } catch {
    return false;
  }
}

// ── Announcing the workspace's v3 ML-KEM key to browsers ─────────────────────

const vaultKemMsg = (ws: string, pub: string, kem: string) => concat(utf8("keysquid/vault/v3-kem/v1"), new Uint8Array([0]), uuidBytes(ws), b64uDecode(pub), b64uDecode(kem));

export type VaultKemAnnouncement = { pub: string; kem: string; holder: string; sig: string };

/** Signed by an agent holder: "seal v3 to (pub, kem)". */
export async function signVaultKem(ws: string, holderId: string, signSeed: Uint8Array, pub: string, kem: string): Promise<VaultKemAnnouncement> {
  return { pub, kem, holder: holderId, sig: b64uEncode(await ed25519Sign(signSeed, vaultKemMsg(ws, pub, kem))) };
}

export async function vaultKemOk(ws: string, a: VaultKemAnnouncement, spub: string): Promise<boolean> {
  try {
    if (b64uDecode(a.kem).length !== KEM_PUB_BYTES || b64uDecode(a.pub).length !== 32) return false;
    return await ed25519Verify(b64uDecode(spub), vaultKemMsg(ws, a.pub, a.kem), b64uDecode(a.sig));
  } catch {
    return false;
  }
}
