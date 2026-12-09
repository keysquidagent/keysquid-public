// Machine-identity auth: config (admin-configured), login payloads (client-presented), and the verified result.
// List-valued fields accept either string[] or a comma-separated string (Infisical-compatible storage format).

import type { JwksCache } from "./jwt-core";

export type AuthMethod =
  | "universal"
  | "token"
  | "kubernetes"
  | "aws"
  | "gcp"
  | "azure"
  | "oidc"
  | "jwt"
  | "ldap"
  | "tls-cert"
  | "oci"
  | "alicloud"
  | "spiffe";

export type Verified = { method: AuthMethod; subject: string; claims: Record<string, string> };

/** A list in config: array, or comma-separated string. Empty/whitespace entries are ignored. */
export type ListInput = string[] | string | null | undefined;

/** Fetch-compatible function. The default transport additionally honours a non-standard `ca` init field. */
export type FetchLike = (url: string, init: RequestInit & { ca?: string }) => Promise<Response>;

export type VerifyDeps = {
  /** Injected fetch (tests). Defaults to a node:https transport supporting custom CAs. */
  fetch?: FetchLike;
  /** Clock in milliseconds since epoch. Defaults to Date.now. */
  now?: () => number;
  /** JWKS cache (tests should pass a fresh one). Defaults to a process-wide cache. */
  jwksCache?: JwksCache;
  /** Network timeout (ms). Default 10000. */
  timeoutMs?: number;
};

// ---------------------------------------------------------------------------------------------------------------
// Stored secret hashes (universal / token)

export type StoredSecretHash = {
  /** hex-encoded sha256 of the secret */
  sha256: string;
  /** optional expiry (ms epoch, or ISO string) */
  expiresAt?: number | string | null;
  revoked?: boolean;
  /** optional non-secret label surfaced in claims */
  id?: string;
};

// ---------------------------------------------------------------------------------------------------------------
// Configs

export type UniversalAuthConfig = {
  clientId: string;
  clientSecrets: StoredSecretHash[];
  /** CIDRs/IPs the login must come from. Empty = any. */
  trustedIps?: ListInput;
};

export type TokenAuthConfig = {
  tokens: StoredSecretHash[];
  trustedIps?: ListInput;
};

export type KubernetesAuthConfig = {
  /** https://host[:port] of the API server */
  kubernetesHost: string;
  /** JWT used to call TokenReview. If absent the presented JWT is used (needs system:auth-delegator). */
  tokenReviewerJwt?: string | null;
  /** PEM CA for the API server. If absent the system roots are used. */
  caCert?: string | null;
  /** Namespaces (glob allowed). Empty = any. */
  allowedNamespaces?: ListInput;
  /** Service account names (glob allowed). Empty = any. */
  allowedNames?: ListInput;
  /** Audience the token must be bound to (sent in TokenReview spec.audiences and checked on the response). */
  allowedAudience?: string | null;
};

export type AwsAuthConfig = {
  /** Principal ARNs; `*` wildcards allowed. At least one of the two lists is required. */
  allowedPrincipalArns?: ListInput;
  allowedAccountIds?: ListInput;
  /**
   * Optional pinned STS endpoint (https://sts.amazonaws.com or https://sts.<region>.amazonaws.com). When set, the
   * signed request's host must equal this host.
   */
  stsEndpoint?: string | null;
};

export type GcpAuthConfig = {
  /** "id-token": any workload's Google ID token. "gce": ID token from GCE metadata with format=full. */
  type: "id-token" | "gce";
  /** Audience the ID token must be minted for (unique per identity, e.g. "keysquid://identity/<id>"). */
  audience: string;
  allowedServiceAccounts?: ListInput;
  allowedProjects?: ListInput;
  /** gce only */
  allowedZones?: ListInput;
};

export type AzureAuthConfig = {
  tenantId: string;
  /** Resource/audience the token was requested for, e.g. https://management.azure.com/ */
  resource: string;
  /** Allowed service principal object IDs (oid). Empty = any principal in tenant. */
  allowedServicePrincipalIds?: ListInput;
};

/** Bound claims: claim name (dot path allowed) -> allowed values (glob `*` / `?`). */
export type BoundClaims = Record<string, ListInput>;

export type JwtBindings = {
  boundIssuer?: string | null;
  boundAudiences?: ListInput;
  boundClaims?: BoundClaims;
  /** Exact or glob */
  boundSubject?: string | null;
  /** Claim names copied into Verified.claims (strings/numbers/booleans only). */
  claimMetadataMapping?: Record<string, string>;
  /** Clock skew leeway in seconds (default 30, max 300). */
  leewaySeconds?: number;
  /**
   * Must be true to allow a config with no boundSubject and no boundClaims. Without bindings, any token from a
   * shared issuer (e.g. GitHub Actions) would be accepted.
   */
  allowUnboundSubject?: boolean;
};

export type OidcAuthConfig = JwtBindings & {
  /** Either the issuer (discovery path appended) or full .well-known URL. */
  oidcDiscoveryUrl: string;
  caCert?: string | null;
};

export type JwtAuthConfig = JwtBindings & {
  /** Exactly one of jwksUrl / jwksJson / publicKeys. */
  jwksUrl?: string | null;
  jwksCaCert?: string | null;
  jwksJson?: string | { keys: JsonWebKey[] } | null;
  /** PEM SPKI public keys */
  publicKeys?: string[] | null;
};

export type LdapAuthConfig = {
  url: string;
  bindDN: string;
  bindPass: string;
  searchBase: string;
  /** e.g. (uid={{username}}) */
  searchFilter: string;
  caCert?: string | null;
  /** attribute -> allowed values */
  allowedFields?: Record<string, ListInput>;
};

export type TlsCertAuthConfig = {
  /** One or more PEM CA certificates (concatenated) */
  caCertificate: string;
  /** Allowed subject CNs (glob). At least one of allowedCommonNames / allowedSans recommended. */
  allowedCommonNames?: ListInput;
  /** Allowed SAN entries, e.g. "DNS:svc.internal", "URI:spiffe://x/y" (glob). */
  allowedSans?: ListInput;
};

export type OciAuthConfig = {
  tenancyOcid: string;
  allowedUsernames?: ListInput;
};

export type AliCloudAuthConfig = {
  /** acs:ram::<16 digits>:user/... or role/... (exact match). Required. */
  allowedArns: ListInput;
};

export type SpiffeAuthConfig = {
  trustDomain: string;
  /** SPIFFE IDs (glob allowed), e.g. spiffe://prod.example/ns/*\/sa/api */
  allowedSpiffeIds: ListInput;
  /** Audiences the JWT-SVID must carry (at least one must match). */
  allowedAudiences: ListInput;
  /** Static trust bundle as JWKS JSON, or a bundle endpoint (https_web profile). */
  bundleJwks?: string | { keys: JsonWebKey[] } | null;
  bundleEndpointUrl?: string | null;
  bundleEndpointCaCert?: string | null;
  leewaySeconds?: number;
};

export type AuthConfigMap = {
  universal: UniversalAuthConfig;
  token: TokenAuthConfig;
  kubernetes: KubernetesAuthConfig;
  aws: AwsAuthConfig;
  gcp: GcpAuthConfig;
  azure: AzureAuthConfig;
  oidc: OidcAuthConfig;
  jwt: JwtAuthConfig;
  ldap: LdapAuthConfig;
  "tls-cert": TlsCertAuthConfig;
  oci: OciAuthConfig;
  alicloud: AliCloudAuthConfig;
  spiffe: SpiffeAuthConfig;
};

// ---------------------------------------------------------------------------------------------------------------
// Login payloads

export type UniversalLoginPayload = { clientId: string; clientSecret: string; clientIp?: string };
export type TokenLoginPayload = { token: string; clientIp?: string };
export type KubernetesLoginPayload = { jwt: string };
export type AwsLoginPayload = {
  iamHttpRequestMethod: string;
  /** base64(JSON object of signed headers) */
  iamRequestHeaders: string;
  /** base64(form body "Action=GetCallerIdentity&Version=2011-06-15") */
  iamRequestBody: string;
  /** optional; if present must match the signed host */
  iamRequestUrl?: string;
};
export type GcpLoginPayload = { jwt: string };
export type AzureLoginPayload = { jwt: string };
export type OidcLoginPayload = { jwt: string };
export type JwtLoginPayload = { jwt: string };
export type LdapLoginPayload = { username: string; password: string };
export type TlsCertLoginPayload = {
  /** PEM leaf certificate (may be URL-encoded, as nginx $ssl_client_escaped_cert) */
  clientCertificate: string;
  /** Optional PEM intermediates presented by the client */
  intermediates?: string;
};
export type OciLoginPayload = {
  userOcid: string;
  headers: { authorization: string; host: string; "x-date"?: string; date?: string };
};
export type AliCloudLoginPayload = {
  Action: string;
  Format: string;
  Version: string;
  AccessKeyId: string;
  SignatureMethod: string;
  Timestamp: string;
  SignatureVersion: string;
  SignatureNonce: string;
  Signature: string;
  SecurityToken?: string;
};
export type SpiffeLoginPayload = { jwt: string };

export type LoginPayloadMap = {
  universal: UniversalLoginPayload;
  token: TokenLoginPayload;
  kubernetes: KubernetesLoginPayload;
  aws: AwsLoginPayload;
  gcp: GcpLoginPayload;
  azure: AzureLoginPayload;
  oidc: OidcLoginPayload;
  jwt: JwtLoginPayload;
  ldap: LdapLoginPayload;
  "tls-cert": TlsCertLoginPayload;
  oci: OciLoginPayload;
  alicloud: AliCloudLoginPayload;
  spiffe: SpiffeLoginPayload;
};
