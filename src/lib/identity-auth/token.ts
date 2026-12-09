import type { TokenAuthConfig, TokenLoginPayload, Verified, VerifyDeps } from "./types";
import { checkTrustedIps } from "./universal";
import { fail, findSecretMatch, requireString, sha256Hex, toList } from "./util";

export async function verifyToken(config: TokenAuthConfig, payload: TokenLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const token = requireString(payload?.token, "token", 4096);
  if (!Array.isArray(config?.tokens)) fail("bad_config", "token auth not configured");
  const match = findSecretMatch(token, config.tokens, (deps.now ?? Date.now)());
  if (!match) fail("invalid_credentials", "invalid token");
  checkTrustedIps(toList(config.trustedIps), payload.clientIp);
  // Subject is the stored id, or a short, non-reversible fingerprint of the stored hash (never the token).
  const subject = match!.id ?? `token:${sha256Hex(match!.sha256.toLowerCase()).slice(0, 16)}`;
  return { method: "token", subject, claims: { tokenId: subject } };
}
