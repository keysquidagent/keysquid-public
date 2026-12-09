// SPIFFE auth: verify a JWT-SVID against the trust domain's JWT bundle (static JWKS or https_web bundle endpoint).

import { audList, checkStandardClaims, decodeJwt, type KeySource, verifyWithKeySource } from "./jwt-core";
import { staticJwks } from "./jwt";
import type { SpiffeAuthConfig, SpiffeLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, matchesAny, toList } from "./util";

const TRUST_DOMAIN_RE = /^[a-z0-9._-]{1,255}$/;
const PATH_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

/** Parse a SPIFFE ID per the SPIFFE-ID spec. Returns trust domain and path, or throws. */
export function parseSpiffeId(id: string): { trustDomain: string; path: string } {
  if (id.length > 2048 || !id.startsWith("spiffe://")) fail("invalid_token", "sub is not a SPIFFE ID");
  const rest = id.slice("spiffe://".length);
  const slash = rest.indexOf("/");
  const td = slash === -1 ? rest : rest.slice(0, slash);
  const path = slash === -1 ? "" : rest.slice(slash);
  if (!TRUST_DOMAIN_RE.test(td)) fail("invalid_token", "invalid SPIFFE trust domain");
  if (path) {
    const segs = path.slice(1).split("/");
    if (segs.some((s) => !PATH_SEGMENT_RE.test(s) || s === "." || s === "..")) fail("invalid_token", "invalid SPIFFE ID path");
  }
  return { trustDomain: td, path };
}

export async function verifySpiffe(config: SpiffeAuthConfig, payload: SpiffeLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const trustDomain = (config?.trustDomain ?? "").toLowerCase();
  if (!TRUST_DOMAIN_RE.test(trustDomain)) fail("bad_config", "invalid trustDomain");
  const allowedIds = toList(config.allowedSpiffeIds);
  const audiences = toList(config.allowedAudiences);
  if (allowedIds.length === 0) fail("bad_config", "allowedSpiffeIds required");
  if (audiences.length === 0) fail("bad_config", "allowedAudiences required");
  let source: KeySource;
  if (config.bundleJwks && !config.bundleEndpointUrl) {
    source = { kind: "static", keys: staticJwks(config.bundleJwks) };
  } else if (config.bundleEndpointUrl && !config.bundleJwks) {
    if (!config.bundleEndpointUrl.startsWith("https://")) fail("bad_config", "bundleEndpointUrl must use https");
    source = { kind: "jwks-url", url: config.bundleEndpointUrl, ca: config.bundleEndpointCaCert || undefined };
  } else {
    return fail("bad_config", "configure exactly one of bundleJwks, bundleEndpointUrl");
  }

  const decoded = decodeJwt(payload?.jwt);
  // SPIFFE bundles mark JWT authorities with use=jwt-svid; x509-svid keys must not verify JWTs.
  await verifyWithKeySource(decoded, source, deps, { allowedUses: [undefined, "jwt-svid"] });
  const p = decoded.payload;
  // JWT-SVID: exp and aud are mandatory.
  if (audList(p).length === 0) fail("bad_audience", "JWT-SVID has no aud");
  checkStandardClaims(p, { audiences, leewaySeconds: config.leewaySeconds, requireExp: true }, deps);
  const sub = typeof p.sub === "string" ? p.sub : "";
  const parsed = parseSpiffeId(sub);
  if (parsed.trustDomain !== trustDomain) fail("bad_trust_domain", "SPIFFE ID is not in the configured trust domain");
  if (!matchesAny(allowedIds, sub)) fail("subject_mismatch", "SPIFFE ID not allowed");
  return { method: "spiffe", subject: sub, claims: { spiffeId: sub, trustDomain, path: parsed.path } };
}
