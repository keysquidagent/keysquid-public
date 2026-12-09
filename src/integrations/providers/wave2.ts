import type { ProviderDefinition } from "../types";
import { auth0ClientSecret, azureClientSecret, oktaClientSecret, salesforceOauth } from "./wave2/identity";
import { cloudflareR2, convexDeployKey, databricksSpSecret, dbtServiceToken, gcpServiceAccountKey } from "./wave2/platform";
import { datadogAppKey, fireworks, litellm } from "./wave2/apis";
import { redisCredentials, snowflakeKeyPair } from "./wave2/data";

/** Additional rotation providers (parity wave 2). */
export const wave2Providers: ProviderDefinition[] = [
  auth0ClientSecret,
  azureClientSecret,
  oktaClientSecret,
  salesforceOauth,
  gcpServiceAccountKey,
  cloudflareR2,
  datadogAppKey,
  dbtServiceToken,
  databricksSpSecret,
  fireworks,
  litellm,
  convexDeployKey,
  redisCredentials,
  snowflakeKeyPair,
];

/**
 * Rotations considered for wave 2 but not shipped, and why. Keysquid doesn't add
 * database drivers just for these; each can be added once its driver is a
 * dependency (use the Redis/Postgres providers as the pattern).
 */
export const wave2Skipped: { id: string; name: string; reason: string }[] = [
];
