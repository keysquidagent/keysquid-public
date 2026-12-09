import { b64uEncode, concat, ctEqual, fromHex, hex, randomBytes, utf8, wipe } from "./bytes";
import { deriveSubkey, ed25519PublicKey, kidOf, sha256, x25519PublicKey } from "./curves";
import { combine, split } from "./shamir";

/**
 * The offline recovery kit (design §5): a 32-byte secret S generated in the
 * owner's browser, printed as text + QR, optionally split 2-of-3. Only the
 * public halves derived from S ever reach Keysquid.
 */

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32
const KIT_PREFIX = "KWR1";
const SHARE_PREFIX = "KWS1";
const KIT_DOMAIN = concat(utf8("keywheel/recovery-kit/v1"), new Uint8Array([0]));
const SHARE_DOMAIN = concat(utf8("keywheel/recovery-share/v1"), new Uint8Array([0]));

export function base32Encode(b: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const x of b) {
    acc = (acc << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(acc >>> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(acc << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string, byteLen: number): Uint8Array {
  const out = new Uint8Array(byteLen);
  let acc = 0;
  let bits = 0;
  let o = 0;
  if (s.length !== Math.ceil((byteLen * 8) / 5)) throw new Error("wrong length");
  for (const ch of s) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new Error(`"${ch}" isn't a valid character`);
    acc = ((acc << 5) | v) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      if (o < byteLen) out[o++] = (acc >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  // Unused trailing bits must be zero: a non-zero value means the last character was mistyped.
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) throw new Error("the last character looks like a typo");
  return out;
}

/** Normalise typed input: case, spaces, hyphens and the usual look-alikes. */
export function normalise(text: string): string {
  return text.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}
const group = (s: string) => s.match(/.{1,4}/g)!.join("-");

async function check(domain: Uint8Array, body: Uint8Array, n = 2) {
  return (await sha256(concat(domain, body))).slice(0, n);
}

// ── Kit ──────────────────────────────────────────────────────────────────────

export const newRecoverySecret = () => randomBytes(32);

export async function encodeKit(secret: Uint8Array): Promise<string> {
  if (secret.length !== 32) throw new Error("recovery secret must be 32 bytes");
  const body = concat(new Uint8Array([1]), secret);
  const payload = concat(body, await check(KIT_DOMAIN, body));
  const s = base32Encode(payload);
  wipe(body, payload);
  return `${KIT_PREFIX}-${group(s)}`;
}

/** The 56 characters of the kit without prefix and separators (what "last 6" refers to). */
export function kitBody(text: string): string {
  const n = normalise(text);
  return n.startsWith(KIT_PREFIX) ? n.slice(KIT_PREFIX.length) : n;
}

export async function parseKit(text: string): Promise<Uint8Array> {
  const body = kitBody(text);
  if (body.length !== 56) throw new Error("A recovery key has 56 characters after KWR1. Check that you copied all of it.");
  let payload: Uint8Array;
  try {
    payload = base32Decode(body, 35);
  } catch (e) {
    throw new Error(`That isn't a recovery key: ${(e as Error).message}.`);
  }
  if (payload[0] !== 1) throw new Error("Unknown recovery key version.");
  const want = await check(KIT_DOMAIN, payload.subarray(0, 33));
  if (!ctEqual(want, payload.subarray(33))) throw new Error("The recovery key has a typo (its checksum doesn't match).");
  return payload.slice(1, 33);
}

/** Verify step: the user re-enters the last 6 characters. Constant-time. */
export function lastSixMatches(kitText: string, typed: string): boolean {
  const want = kitBody(kitText).slice(-6);
  const got = normalise(typed);
  return got.length === 6 && ctEqual(utf8(want), utf8(got));
}

// ── Keys derived from the kit ────────────────────────────────────────────────

export type RecoveryKeys = { x25519Priv: Uint8Array; pub: string; signSeed: Uint8Array; spub: string; holderId: string };

export async function recoveryKeys(secret: Uint8Array): Promise<RecoveryKeys> {
  if (secret.length !== 32) throw new Error("recovery secret must be 32 bytes");
  const x25519Priv = await deriveSubkey(secret, "keywheel/recovery/x25519/v1");
  const signSeed = await deriveSubkey(secret, "keywheel/recovery/sign/v1");
  const pubB = await x25519PublicKey(x25519Priv);
  return { x25519Priv, pub: b64uEncode(pubB), signSeed, spub: b64uEncode(await ed25519PublicKey(signSeed)), holderId: hex(await kidOf(pubB)) };
}

// ── 2-of-3 (t-of-n) shares ───────────────────────────────────────────────────

export type ParsedShare = { t: number; n: number; x: number; setId: string; holderId: string; y: Uint8Array };

export async function makeShares(secret: Uint8Array, o: { n?: number; t?: number; holderId: string }): Promise<string[]> {
  const n = o.n ?? 3;
  const t = o.t ?? 2;
  if (!/^[0-9a-f]{16}$/.test(o.holderId)) throw new Error("holder id must be 16 hex characters");
  const setId = randomBytes(4);
  const shares = split(secret, n, t);
  const out: string[] = [];
  for (const sh of shares) {
    const body = concat(new Uint8Array([2, t, n, sh.x]), setId, fromHex(o.holderId), sh.y);
    out.push(`${SHARE_PREFIX}-${group(base32Encode(concat(body, await check(SHARE_DOMAIN, body))))}`);
    wipe(sh.y, body);
  }
  return out;
}

export async function parseShare(text: string): Promise<ParsedShare> {
  let n = normalise(text);
  if (n.startsWith(SHARE_PREFIX)) n = n.slice(SHARE_PREFIX.length);
  if (n.length !== 80) throw new Error("A recovery share has 80 characters after KWS1. Check that you copied all of it.");
  let b: Uint8Array;
  try {
    b = base32Decode(n, 50);
  } catch (e) {
    throw new Error(`That isn't a recovery share: ${(e as Error).message}.`);
  }
  if (b[0] !== 2) throw new Error("Unknown recovery share version.");
  if (!ctEqual(await check(SHARE_DOMAIN, b.subarray(0, 48)), b.subarray(48))) throw new Error("This share has a typo (its checksum doesn't match).");
  const [t, total, x] = [b[1]!, b[2]!, b[3]!];
  if (t < 2 || total < t || x < 1 || x > total) throw new Error("This share is malformed.");
  return { t, n: total, x, setId: hex(b.subarray(4, 8)), holderId: hex(b.subarray(8, 16)), y: b.slice(16, 48) };
}

/**
 * Pasted or typed shares → one string per share, or null when the text isn't shares. Works on the
 * normalised text and the fixed share length, so shares may be separated by new lines, spaces or
 * nothing at all (a pattern match can't do this reliably: the separators and the letters K, W, S
 * are all valid inside a share).
 */
export function splitShares(text: string): string[] | null {
  const n = normalise(text);
  const len = SHARE_PREFIX.length + 80;
  if (!n.startsWith(SHARE_PREFIX) || n.length % len !== 0) return null;
  const out = n.match(new RegExp(`.{${len}}`, "g")) ?? [];
  return out.every((x) => x.startsWith(SHARE_PREFIX)) ? out : null;
}

/** Rebuild S from shares and prove it: the derived recovery key must be the one the shares name. */
export async function combineShares(texts: string[]): Promise<Uint8Array> {
  const parsed = await Promise.all(texts.map(parseShare));
  const first = parsed[0];
  if (!first) throw new Error("Enter at least two shares.");
  if (parsed.some((p) => p.setId !== first.setId || p.holderId !== first.holderId || p.t !== first.t || p.n !== first.n)) throw new Error("These shares come from different recovery kits.");
  if (parsed.length < first.t) throw new Error(`This kit needs ${first.t} shares.`);
  if (new Set(parsed.map((p) => p.x)).size !== parsed.length) throw new Error("The same share was entered twice.");
  const secret = combine(parsed.slice(0, first.t).map((p) => ({ x: p.x, y: p.y })));
  const keys = await recoveryKeys(secret);
  wipe(keys.x25519Priv, keys.signSeed);
  if (keys.holderId !== first.holderId) throw new Error("The shares don't combine to the recovery key they belong to. One of them is wrong.");
  return secret;
}

/** The characters of a kit or share, without prefix and separators. */
export function partBody(text: string): string {
  const n = normalise(text);
  return n.startsWith(KIT_PREFIX) || n.startsWith(SHARE_PREFIX) ? n.slice(4) : n;
}

/** Two (or more) random 1-based positions to ask for in the quick "did you save it?" check. */
export function pickPositions(length: number, count = 2): number[] {
  const out = new Set<number>();
  while (out.size < count) out.add(1 + (randomBytes(1)[0]! % length));
  return [...out].sort((a, b) => a - b);
}

/** Quick save check: the typed characters at `positions` (1-based). Constant-time over the answer. */
export function charsMatch(text: string, positions: number[], typed: string): boolean {
  const body = partBody(text);
  const want = positions.map((p) => body[p - 1] ?? "").join("");
  const got = normalise(typed);
  return want.length === positions.length && got.length === want.length && ctEqual(utf8(want), utf8(got));
}
