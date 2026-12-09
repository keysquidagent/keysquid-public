import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonical, type Approval, type ApprovalEnvelope, type Approver } from "./core";

/**
 * Verify a WebAuthn assertion over an approval, without any WebAuthn library:
 * the signature covers authenticatorData || sha256(clientDataJSON), and
 * clientDataJSON's challenge is sha256(canonical(approval)). Used by the
 * agent (against passkeys pinned in its own environment) and by the server
 * (to fail early in the dashboard).
 */

export const sha256hex = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");
export const digestOf = (subject: unknown) => sha256hex(canonical(subject));
export const challengeFor = (a: Approval) => createHash("sha256").update(canonical(a), "utf8").digest("base64url");

export type VerifyOptions = {
  approvers: Approver[];
  /** e.g. https://keysquid.com */
  origin: string;
  workspaceId: string;
};

export function verifyEnvelope(env: unknown, o: VerifyOptions): Approval {
  const e = env as ApprovalEnvelope;
  if (!e || typeof e !== "object" || !e.approval || !e.assertion) throw new Error("no passkey approval");
  const a = e.approval;
  if (a.v !== 1 || !Array.isArray(a.items) || typeof a.iat !== "number") throw new Error("malformed approval");
  if (a.ws !== o.workspaceId) throw new Error("approval is for another workspace");
  const approver = o.approvers.find((x) => x.credentialId === e.assertion.credentialId);
  if (!approver) throw new Error("signed by a passkey this agent doesn't trust");

  const clientDataRaw = Buffer.from(e.assertion.clientDataJSON, "base64url");
  let cd: { type?: string; challenge?: string; origin?: string };
  try {
    cd = JSON.parse(clientDataRaw.toString("utf8"));
  } catch {
    throw new Error("malformed passkey response");
  }
  if (cd.type !== "webauthn.get") throw new Error("not a passkey signature");
  if (cd.challenge !== challengeFor(a)) throw new Error("passkey signature doesn't match what was approved");
  const origin = new URL(o.origin).origin;
  if (cd.origin !== origin) throw new Error(`passkey was used on ${cd.origin}, not ${origin}`);

  const authData = Buffer.from(e.assertion.authenticatorData, "base64url");
  if (authData.length < 37) throw new Error("malformed authenticator data");
  const rpIdHash = createHash("sha256").update(new URL(o.origin).hostname).digest();
  if (!authData.subarray(0, 32).equals(rpIdHash)) throw new Error("passkey belongs to another site");
  const flags = authData[32]!;
  if (!(flags & 0x01)) throw new Error("passkey approval without user presence");
  if (!(flags & 0x04)) throw new Error("passkey approval without user verification (PIN or biometric)");

  const signed = Buffer.concat([authData, createHash("sha256").update(clientDataRaw).digest()]);
  const key = createPublicKey({ key: Buffer.from(approver.spki, "base64url"), format: "der", type: "spki" });
  const sig = Buffer.from(e.assertion.signature, "base64url");
  const algo = approver.alg === -8 ? null : "sha256"; // -7 ES256, -257 RS256, -8 EdDSA
  if (![-7, -8, -257].includes(approver.alg)) throw new Error(`unsupported passkey algorithm ${approver.alg}`);
  if (!cryptoVerify(algo, signed, key, sig)) throw new Error("passkey signature is invalid");
  return a;
}

/** Does this verified approval cover exactly this item? */
export function covers(a: Approval, k: string, id: string, d: string): boolean {
  return a.items.some((i) => i.k === k && i.id === id && i.d === d);
}
