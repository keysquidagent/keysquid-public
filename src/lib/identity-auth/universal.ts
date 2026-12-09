import { ipInAnyCidr } from "./cidr";
import type { UniversalAuthConfig, UniversalLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, findSecretMatch, requireString, toList } from "./util";

export function checkTrustedIps(trusted: string[], clientIp: string | undefined): void {
  if (trusted.length === 0) return;
  // "Everything" policy (Infisical's default) does not need a client IP.
  if (trusted.includes("0.0.0.0/0") && trusted.includes("::/0")) return;
  if (!clientIp) fail("ip_not_allowed", "client IP required by trusted IP policy");
  if (!ipInAnyCidr(clientIp as string, trusted)) fail("ip_not_allowed", "client IP not in trusted ranges");
}

export async function verifyUniversal(
  config: UniversalAuthConfig,
  payload: UniversalLoginPayload,
  deps: VerifyDeps = {}
): Promise<Verified> {
  const clientId = requireString(payload?.clientId, "clientId", 256);
  const clientSecret = requireString(payload?.clientSecret, "clientSecret", 1024);
  if (!config?.clientId || !Array.isArray(config.clientSecrets)) fail("bad_config", "universal auth not configured");
  // Always hash and compare, even on a clientId mismatch, so timing does not reveal which part was wrong.
  const match = findSecretMatch(clientSecret, config.clientSecrets, (deps.now ?? Date.now)());
  if (clientId !== config.clientId || !match) fail("invalid_credentials", "invalid client credentials");
  checkTrustedIps(toList(config.trustedIps), payload.clientIp);
  return {
    method: "universal",
    subject: config.clientId,
    claims: { clientId: config.clientId, ...(match!.id ? { clientSecretId: match!.id } : {}) },
  };
}
