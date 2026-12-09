import { b64uDecode, b64uEncode, concat, utf8 } from "../crypto/bytes";
import { ed25519Sign, ed25519Verify } from "../crypto/curves";
import { idOf } from "../crypto/keyset";
import { userFingerprint, type PublicKeyset, type Unlocked } from "./crypto";

/**
 * The Passwords recovery kit for a workspace WITHOUT an agent.
 *
 * Same kit as Agent → Recovery kit (KWR1 key or KWS1 shares, made and printed in the owner's browser,
 * checked by typing its last 6 characters). What differs is who vouches for its public key: with an
 * agent, the agent's signed key list does; without one, the OWNER who made it signs a short statement
 * with their Passwords signing key. A member's browser makes recovery copies for the kit only after it
 * checked that signature, and only for an owner key this device trusts (the same "trust on first use,
 * warn if it changes" as sharing a vault). Keysquid stores the statement and the public key only.
 */

export type PwKitStatement = {
  v: 1;
  workspaceId: string;
  /** 1 for the first kit, +1 for every replacement: a device never goes back to an older kit. */
  epoch: number;
  holderId: string;
  pub: string;
  spub: string;
  shares: 0 | 3;
  createdBy: string;
  createdAt: string;
};
export type SignedPwKit = { statement: PwKitStatement; sig: string };

const DOMAIN = "keysquid/pw/recovery-kit-statement/v1";
const SEP = new Uint8Array([0]);

export function pwKitBytes(s: PwKitStatement): Uint8Array {
  const parts = [String(s.v), s.workspaceId, String(s.epoch), s.holderId, s.pub, s.spub, String(s.shares), s.createdBy, s.createdAt];
  return concat(utf8(DOMAIN), ...parts.flatMap((p) => [SEP, utf8(p)]));
}

/** Owner's browser: sign the kit it just made (only the public halves are in the statement). */
export async function signPwKit(s: PwKitStatement, by: Unlocked): Promise<SignedPwKit> {
  if (s.createdBy !== by.userId) throw new Error("A kit statement is signed by the person who made it.");
  if ((await idOf(s.pub)) !== s.holderId) throw new Error("kit statement: holder id doesn't match its key");
  return { statement: s, sig: b64uEncode(await ed25519Sign(by.signSeed, pwKitBytes(s))) };
}

/** Anyone: is this statement well formed and signed with `signerSignPub`? (The server checks this too.) */
export async function pwKitSignatureOk(k: SignedPwKit, signerSignPub: string): Promise<boolean> {
  try {
    const s = k.statement;
    if (s.v !== 1 || !Number.isSafeInteger(s.epoch) || s.epoch < 1 || ![0, 3].includes(s.shares)) return false;
    if ((await idOf(s.pub)) !== s.holderId) return false;
    if (b64uDecode(s.spub).length !== 32) return false;
    return await ed25519Verify(b64uDecode(signerSignPub), pwKitBytes(s), b64uDecode(k.sig));
  } catch {
    return false;
  }
}

export type PwKitTrust =
  | { ok: true; holder: { id: string; pub: string }; epoch: number; signerFingerprint: string }
  | { ok: false; reason: string };

/**
 * A member's browser decides whether to make recovery copies for this kit.
 *   - signed by the owner named in it, with the keys the server says that owner has (or had);
 *   - for the workspace this page is about;
 *   - signer is me, or a person whose fingerprint this device has not seen differently (`signerKnown`);
 *   - never an older kit than one this device already used (`pinnedEpoch`), so a server can't roll back
 *     to a kit that was replaced because it may have been seen.
 */
export async function trustPwKit(o: {
  kit: SignedPwKit;
  signer: PublicKeyset;
  workspaceId: string;
  me: { userId: string; signPub: string };
  signerKnown: (fingerprint: string) => boolean;
  pinned: { epoch: number; holderId: string } | null;
}): Promise<PwKitTrust> {
  const s = o.kit.statement;
  if (s.workspaceId !== o.workspaceId) return { ok: false, reason: "The recovery kit belongs to another workspace." };
  if (o.signer.userId !== s.createdBy) return { ok: false, reason: "The recovery kit isn't signed by the owner who made it." };
  if (!(await pwKitSignatureOk(o.kit, o.signer.signPub))) return { ok: false, reason: "The recovery kit's signature doesn't check out. No recovery copies were made." };
  const fp = await userFingerprint(o.signer);
  if (o.signer.userId === o.me.userId) {
    // My own kit: it must be signed with a key of mine. The current one is the one I just unlocked; an older one is accepted (I replaced my keys after making the kit).
    if (o.signer.signPub !== o.me.signPub && !o.signerKnown(fp)) return { ok: false, reason: "The recovery kit is signed with a key of yours this device doesn't know." };
  } else if (!o.signerKnown(fp)) {
    return { ok: false, reason: "The recovery kit is signed by an owner whose key changed since this device last saw it. Compare fingerprints with them (Passwords → Settings) before relying on it." };
  }
  if (o.pinned && (s.epoch < o.pinned.epoch || (s.epoch === o.pinned.epoch && s.holderId !== o.pinned.holderId))) {
    return { ok: false, reason: "Keysquid offered an older recovery kit than this device already uses. No recovery copies were made. Tell a workspace owner." };
  }
  return { ok: true, holder: { id: s.holderId, pub: s.pub }, epoch: s.epoch, signerFingerprint: fp };
}

// ── Per-device memory of the newest kit used (rollback protection) ───────────

const pinKey = (ws: string) => `keysquid/pw/kit-pin/v1:${ws}`;
export function readKitPin(ws: string): { epoch: number; holderId: string } | null {
  try {
    const p = JSON.parse(localStorage.getItem(pinKey(ws)) ?? "null") as { epoch: number; holderId: string } | null;
    return p && Number.isSafeInteger(p.epoch) && /^[0-9a-f]{16}$/.test(p.holderId) ? p : null;
  } catch {
    return null;
  }
}
export function writeKitPin(ws: string, p: { epoch: number; holderId: string }) {
  try {
    localStorage.setItem(pinKey(ws), JSON.stringify(p));
  } catch {
    /* storage blocked: no rollback protection on this device */
  }
}
