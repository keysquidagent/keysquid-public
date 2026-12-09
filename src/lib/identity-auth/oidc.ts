// OIDC auth (GitHub Actions, GitLab CI, CircleCI, ...): discovery + JWKS, then standard and bound-claim checks.

import { checkBoundClaims, checkStandardClaims, decodeJwt, defaultJwksCache, scalarClaims, verifyWithKeySource, type JwtPayload } from "./jwt-core";
import type { JwtBindings, OidcAuthConfig, OidcLoginPayload, Verified, VerifyDeps, AuthMethod } from "./types";
import { fail, globMatch, toList } from "./util";

const WELL_KNOWN = "/.well-known/openid-configuration";

/** Bindings shared by oidc and jwt. Returns the Verified result. */
export function applyJwtBindings(
  method: AuthMethod,
  payload: JwtPayload,
  config: JwtBindings,
  issuers: string[] | undefined,
  deps: VerifyDeps,
  opts: { requireAudience: boolean }
): Verified {
  const audiences = toList(config.boundAudiences);
  if (opts.requireAudience && audiences.length === 0) fail("bad_config", "boundAudiences required");
  const hasClaims = Object.keys(config.boundClaims ?? {}).length > 0;
  if (!config.boundSubject && !hasClaims && config.allowUnboundSubject !== true) {
    fail("bad_config", "configure boundSubject or boundClaims (or set allowUnboundSubject)");
  }
  checkStandardClaims(payload, { issuers, audiences, leewaySeconds: config.leewaySeconds }, deps);
  const sub = typeof payload.sub === "string" ? payload.sub : "";
  if (!sub) fail("invalid_token", "JWT has no sub");
  if (config.boundSubject && !globMatch(config.boundSubject, sub)) fail("subject_mismatch", "JWT subject not allowed");
  const bound = checkBoundClaims(payload, config.boundClaims);
  const claims = { ...scalarClaims(payload, config.claimMetadataMapping), ...bound, sub };
  return { method, subject: sub, claims };
}

export function discoveryUrlOf(input: string): string {
  let u: URL;
  try {
    u = new URL(input);
  } catch {
    return fail("bad_config", "invalid oidcDiscoveryUrl");
  }
  if (u.protocol !== "https:") fail("bad_config", "oidcDiscoveryUrl must use https");
  if (!u.pathname.endsWith(WELL_KNOWN)) u.pathname = u.pathname.replace(/\/+$/, "") + WELL_KNOWN;
  return u.toString();
}

export async function verifyOidc(config: OidcAuthConfig, payload: OidcLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  if (!config?.oidcDiscoveryUrl) fail("bad_config", "oidcDiscoveryUrl required");
  const decoded = decodeJwt(payload?.jwt);
  const ca = config.caCert || undefined;
  const cache = deps.jwksCache ?? defaultJwksCache;
  const doc = (await cache.getDocument(discoveryUrlOf(config.oidcDiscoveryUrl), ca, deps)) as Record<string, unknown> | null;
  const issuer = doc && typeof doc.issuer === "string" ? doc.issuer : "";
  const jwksUri = doc && typeof doc.jwks_uri === "string" ? doc.jwks_uri : "";
  if (!issuer || !jwksUri.startsWith("https://")) fail("bad_discovery", "discovery document missing issuer or https jwks_uri");

  // Check claims that are cheap and need no keys before fetching JWKS for an unknown issuer.
  const expectedIssuer = config.boundIssuer || issuer;
  if (decoded.payload.iss !== expectedIssuer) fail("bad_issuer", "JWT issuer not allowed");

  await verifyWithKeySource(decoded, { kind: "jwks-url", url: jwksUri, ca }, deps);
  return applyJwtBindings("oidc", decoded.payload, config, [expectedIssuer], deps, { requireAudience: true });
}
