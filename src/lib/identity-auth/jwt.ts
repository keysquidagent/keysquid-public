// JWT auth: like OIDC but keys come from a JWKS URL, a static JWKS, or PEM public keys (no discovery).

import { decodeJwt, jwkToCandidate, parseJwksDocument, pemToCandidate, verifyWithKeySource, type CandidateKey, type KeySource } from "./jwt-core";
import { applyJwtBindings } from "./oidc";
import type { JwtAuthConfig, JwtLoginPayload, Verified, VerifyDeps } from "./types";
import { fail } from "./util";

export function staticJwks(input: string | { keys: JsonWebKey[] }): CandidateKey[] {
  let doc: unknown = input;
  if (typeof input === "string") {
    try {
      doc = JSON.parse(input);
    } catch {
      return fail("bad_config", "jwksJson is not valid JSON");
    }
  }
  // Accept a single JWK too.
  if (doc && typeof doc === "object" && !("keys" in (doc as object))) {
    const one = jwkToCandidate(doc as Record<string, unknown>);
    return one ? [one] : [];
  }
  return parseJwksDocument(doc);
}

export function keySourceOf(config: JwtAuthConfig): KeySource {
  const n = Number(!!config.jwksUrl) + Number(!!config.jwksJson) + Number(!!config.publicKeys?.length);
  if (n !== 1) fail("bad_config", "configure exactly one of jwksUrl, jwksJson, publicKeys");
  if (config.jwksUrl) {
    if (!config.jwksUrl.startsWith("https://")) fail("bad_config", "jwksUrl must use https");
    return { kind: "jwks-url", url: config.jwksUrl, ca: config.jwksCaCert || undefined };
  }
  const keys = config.jwksJson
    ? staticJwks(config.jwksJson)
    : config.publicKeys!.map(pemToCandidate).filter((k): k is CandidateKey => k !== null);
  if (keys.length === 0) fail("bad_config", "no usable public keys configured");
  return { kind: "static", keys };
}

export async function verifyJwt(config: JwtAuthConfig, payload: JwtLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  if (!config) fail("bad_config", "jwt auth not configured");
  const source = keySourceOf(config);
  const decoded = decodeJwt(payload?.jwt);
  await verifyWithKeySource(decoded, source, deps);
  return applyJwtBindings("jwt", decoded.payload, config, config.boundIssuer ? [config.boundIssuer] : undefined, deps, {
    requireAudience: false,
  });
}
