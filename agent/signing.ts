import { createPrivateKey, createPublicKey, hkdfSync, randomBytes, sign } from "node:crypto";
import { formatPopHeader, popMessage, POP_HEADER } from "../src/lib/agent-pop";

/**
 * The agent's request-signing key (proof of possession, agent 0.4+).
 *
 * deriveAgentSigningKey() derives an Ed25519 key from the agent's X25519
 * private key with HKDF-SHA256 (salt "keywheel-signing", info
 * "keywheel/agent-request-signing/v1"). Deterministic, so nothing new is stored
 * on the agent's volume and the key survives restarts; it changes only when the
 * agent key changes.
 *
 * NOTE for key wrapping / workspace keys: this is the ONLY place
 * the signing key is derived. If the agent's key material moves (workspace key,
 * WRS), keep deriving the signing key from the agent's OWN identity key, not
 * from a key that travels between agents: the server pins one signing key per
 * agent row.
 */
export type AgentSigner = {
  /** Raw 32-byte Ed25519 public key, base64url (what the server pins). */
  publicKey: string;
  sign(message: string): string;
  /** Headers for one agent API request. */
  headers(o: { method: string; url: string; body: string; token: string }): Record<string, string>;
};

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

export function deriveAgentSigningKey(agentPrivateKeyB64u: string): AgentSigner {
  const seed = Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-signing"), Buffer.from("keywheel/agent-request-signing/v1"), 32));
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
  seed.fill(0);
  const spki = createPublicKey(priv).export({ format: "der", type: "spki" }) as Buffer;
  const publicKey = spki.subarray(spki.length - 32).toString("base64url");
  const signMsg = (m: string) => sign(null, Buffer.from(m, "utf8"), priv).toString("base64url");
  return {
    publicKey,
    sign: signMsg,
    headers({ method, url, body, token }) {
      const ts = Date.now();
      const nonce = randomBytes(18).toString("base64url");
      const path = new URL(url).pathname;
      return { [POP_HEADER]: formatPopHeader(ts, nonce, signMsg(popMessage({ method, path, ts, nonce, body, token }))) };
    },
  };
}
