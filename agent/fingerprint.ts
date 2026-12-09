import { createHash } from "node:crypto";

/** Same format as the dashboard: 6 groups of 4 hex characters. */
export function fingerprint(publicKeyB64u: string): string {
  const h = createHash("sha256").update(Buffer.from(publicKeyB64u, "base64url")).digest("hex").slice(0, 24).toUpperCase();
  return h.match(/.{4}/g)!.join("-");
}
