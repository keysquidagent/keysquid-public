import { b64uDecode, b64uEncode, concat, ctEqual, fromHex, hex, readU16be, readU32be, u16be, u32be, utf8, uuidBytes, uuidFromBytes, wipe } from "./bytes";
import { ed25519PublicKey, hkdf, x25519PublicKey } from "./curves";
import { AEAD_AES_256_GCM, KDF_HKDF_SHA256, KEM_X25519_SHA256, hpkeOpen, hpkeSeal } from "./hpke";
import { statementHash, type Holder, type Statement } from "./keyset";

/**
 * The workspace keyring: every live workspace key generation (private
 * halves) and every live workspace root secret, wrapped with HPKE to each
 * holder of a keyset epoch (design §4).
 */

export type Keyring = { ws: string; epoch: number; keys: { gen: number; priv: Uint8Array }[]; roots: { gen: number; secret: Uint8Array }[] };

const MAGIC = utf8("KWKR");
const WRAP_INFO = concat(utf8("keywheel/keyring-wrap/v1"), new Uint8Array([0]));

export function encodeKeyring(k: Keyring): Uint8Array {
  if (!k.keys.length || !k.roots.length || k.keys.length > 255 || k.roots.length > 255) throw new Error("keyring: needs 1..255 keys and roots");
  const parts: Uint8Array[] = [MAGIC, new Uint8Array([1]), uuidBytes(k.ws), u32be(k.epoch), new Uint8Array([k.keys.length])];
  let last = 0;
  for (const x of k.keys) {
    if (x.gen <= last || x.priv.length !== 32) throw new Error("keyring: keys must ascend and be 32 bytes");
    last = x.gen;
    parts.push(u32be(x.gen), x.priv);
  }
  parts.push(new Uint8Array([k.roots.length]));
  last = 0;
  for (const r of k.roots) {
    if (r.gen <= last || r.secret.length !== 32) throw new Error("keyring: roots must ascend and be 32 bytes");
    last = r.gen;
    parts.push(u32be(r.gen), r.secret);
  }
  return concat(...parts);
}

export function decodeKeyring(b: Uint8Array): Keyring {
  const bad = () => new Error("keyring: malformed");
  if (b.length < 4 + 1 + 16 + 4 + 1 || !ctEqual(b.subarray(0, 4), MAGIC) || b[4] !== 1) throw bad();
  const ws = uuidFromBytes(b.subarray(5, 21));
  const epoch = readU32be(b, 21);
  let o = 25;
  const nk = b[o++]!;
  const keys: Keyring["keys"] = [];
  for (let i = 0; i < nk; i++) {
    if (o + 36 > b.length) throw bad();
    keys.push({ gen: readU32be(b, o), priv: b.slice(o + 4, o + 36) });
    o += 36;
  }
  if (o >= b.length) throw bad();
  const nr = b[o++]!;
  const roots: Keyring["roots"] = [];
  for (let i = 0; i < nr; i++) {
    if (o + 36 > b.length) throw bad();
    roots.push({ gen: readU32be(b, o), secret: b.slice(o + 4, o + 36) });
    o += 36;
  }
  if (o !== b.length || !nk || !nr) throw bad();
  for (let i = 1; i < keys.length; i++) if (keys[i]!.gen <= keys[i - 1]!.gen) throw bad();
  for (let i = 1; i < roots.length; i++) if (roots[i]!.gen <= roots[i - 1]!.gen) throw bad();
  return { ws, epoch, keys, roots };
}

export const wipeKeyring = (k: Keyring | null | undefined) => {
  if (!k) return;
  for (const x of k.keys) wipe(x.priv);
  for (const r of k.roots) wipe(r.secret);
};

/** Check a keyring against the (verified) statement of its epoch: same workspace, epoch and exactly its keys. */
export async function checkKeyringMatches(k: Keyring, s: Statement): Promise<void> {
  if (k.ws !== s.ws || k.epoch !== s.epoch) throw new Error("keyring: workspace or epoch doesn't match the keyset");
  if (k.keys.length !== s.keys.length) throw new Error("keyring: key generations don't match the keyset");
  for (let i = 0; i < s.keys.length; i++) {
    const want = s.keys[i]!;
    const got = k.keys[i]!;
    if (got.gen !== want.gen) throw new Error("keyring: key generations don't match the keyset");
    if (b64uEncode(await x25519PublicKey(got.priv)) !== want.pub) throw new Error(`keyring: key generation ${got.gen} doesn't match the keyset's public key`);
  }
}

const wrapInfo = (ws: string, epoch: number, holderId: string) => concat(WRAP_INFO, uuidBytes(ws), u32be(epoch), fromHex(holderId));
const HEADER_LEN = 1 + 2 + 2 + 2 + 8 + 32;

/** HPKE-wrap the keyring to one holder of statement `s` (blob format §4.2). */
export async function wrapKeyring(k: Keyring, s: Statement, holder: Pick<Holder, "id" | "pub">): Promise<string> {
  if (k.epoch !== s.epoch || k.ws !== s.ws) throw new Error("wrap: keyring and keyset disagree");
  if (!s.holders.some((h) => h.id === holder.id && h.pub === holder.pub)) throw new Error("wrap: not a holder of this keyset");
  const pt = encodeKeyring(k);
  try {
    const { enc, ct } = await hpkeSeal({ pkR: b64uDecode(holder.pub), info: wrapInfo(s.ws, s.epoch, holder.id), aad: await statementHash(s), pt, aead: AEAD_AES_256_GCM });
    return b64uEncode(concat(new Uint8Array([1]), u16be(KEM_X25519_SHA256), u16be(KDF_HKDF_SHA256), u16be(AEAD_AES_256_GCM), fromHex(holder.id), enc, ct));
  } finally {
    wipe(pt);
  }
}

/** Parse just the header (the server checks this without being able to open it). */
export function wrapHeader(blob: string): { holderId: string } {
  const b = b64uDecode(blob);
  if (b.length < HEADER_LEN + 16 + 26 || b[0] !== 1 || readU16be(b, 1) !== KEM_X25519_SHA256 || readU16be(b, 3) !== KDF_HKDF_SHA256 || readU16be(b, 5) !== AEAD_AES_256_GCM) throw new Error("wrap: unsupported format");
  return { holderId: hex(b.subarray(7, 15)) };
}

/** Open a wrap with the holder's X25519 private key and check it against the statement. */
export async function unwrapKeyring(blob: string, s: Statement, holderPriv: Uint8Array): Promise<Keyring> {
  const { holderId } = wrapHeader(blob);
  const b = b64uDecode(blob);
  const holder = s.holders.find((h) => h.id === holderId);
  if (!holder) throw new Error("wrap: not for a holder of this keyset");
  if (b64uEncode(await x25519PublicKey(holderPriv)) !== holder.pub) throw new Error("wrap: this key isn't the holder it was wrapped to");
  const pt = await hpkeOpen({ skR: holderPriv, enc: b.subarray(15, 47), info: wrapInfo(s.ws, s.epoch, holderId), aad: await statementHash(s), ct: b.subarray(47), aead: AEAD_AES_256_GCM });
  try {
    const k = decodeKeyring(pt);
    await checkKeyringMatches(k, s);
    return k;
  } finally {
    wipe(pt);
  }
}

/** The keyring for epoch `s.epoch` with the same secrets (re-wrapping after a holder change). */
export const reEpoch = (k: Keyring, epoch: number): Keyring => ({ ws: k.ws, epoch, keys: k.keys.map((x) => ({ gen: x.gen, priv: x.priv.slice() })), roots: k.roots.map((r) => ({ gen: r.gen, secret: r.secret.slice() })) });

export const currentRoot = (k: Keyring) => k.roots[k.roots.length - 1]!;
export const currentWk = (k: Keyring) => k.keys[k.keys.length - 1]!;

// ── Holder key derivations (design §2) ───────────────────────────────────────

/**
 * An agent's Ed25519 signing seed, derived from its own X25519 holder key.
 * This is the same key the agent binds at registration and uses for request
 * proof of possession (agent/signing.ts: HKDF-SHA256, salt "keywheel-signing",
 * info "keywheel/agent-request-signing/v1"); keyset statements and acks use
 * their own domain-separated message prefixes.
 */
export const agentSigningSeed = (holderPriv: Uint8Array) => hkdf(holderPriv, utf8("keywheel-signing"), utf8("keywheel/agent-request-signing/v1"), 32);

export async function agentHolderKeys(holderPriv: Uint8Array): Promise<{ pub: string; spub: string; signSeed: Uint8Array }> {
  const signSeed = await agentSigningSeed(holderPriv);
  return { pub: b64uEncode(await x25519PublicKey(holderPriv)), spub: b64uEncode(await ed25519PublicKey(signSeed)), signSeed };
}
