import { verifyAliCloud } from "./alicloud";
import { verifyAws } from "./aws";
import { verifyAzure } from "./azure";
import { verifyGcp } from "./gcp";
import { verifyJwt } from "./jwt";
import { verifyKubernetes } from "./kubernetes";
import { verifyLdap } from "./ldap";
import { verifyOci } from "./oci";
import { verifyOidc } from "./oidc";
import { verifySpiffe } from "./spiffe";
import { verifyTlsCert } from "./tls-cert";
import { verifyToken } from "./token";
import type { AuthConfigMap, AuthMethod, LoginPayloadMap, Verified, VerifyDeps } from "./types";
import { verifyUniversal } from "./universal";
import { fail } from "./util";

export * from "./types";
export { IdentityAuthError } from "./util";
export { ipInAnyCidr } from "./cidr";
export { JwksCache } from "./jwt-core";
export {
  verifyAliCloud, verifyAws, verifyAzure, verifyGcp, verifyJwt, verifyKubernetes, verifyLdap, verifyOci, verifyOidc,
  verifySpiffe, verifyTlsCert, verifyToken, verifyUniversal,
};

type Verifier<M extends AuthMethod> = (c: AuthConfigMap[M], p: LoginPayloadMap[M], d: VerifyDeps) => Promise<Verified>;

const VERIFIERS: { [M in AuthMethod]: Verifier<M> } = {
  universal: verifyUniversal,
  token: verifyToken,
  kubernetes: verifyKubernetes,
  aws: verifyAws,
  gcp: verifyGcp,
  azure: verifyAzure,
  oidc: verifyOidc,
  jwt: verifyJwt,
  ldap: verifyLdap,
  "tls-cert": verifyTlsCert,
  oci: verifyOci,
  alicloud: verifyAliCloud,
  spiffe: verifySpiffe,
};

/** Verify a machine-identity login. Throws IdentityAuthError on any failure. */
export async function verifyLogin<M extends AuthMethod>(
  method: M,
  config: AuthConfigMap[M],
  payload: LoginPayloadMap[M],
  deps: VerifyDeps = {}
): Promise<Verified> {
  if (!Object.prototype.hasOwnProperty.call(VERIFIERS, method)) fail("bad_method", "unknown auth method");
  const verified = await (VERIFIERS[method] as Verifier<M>)(config, payload, deps);
  if (verified.method !== method) fail("internal", "verifier returned wrong method");
  return verified;
}
