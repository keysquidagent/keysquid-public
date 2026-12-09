/** ACME (RFC 8555) resource and dependency-injection types. */

export interface AcmeProblem {
  type: string;
  detail: string;
  status: number;
  subproblems?: AcmeProblem[];
  algorithms?: string[];
}

export interface AcmeIdentifier {
  type: "dns" | "ip";
  value: string;
}

export interface AcmeAccount {
  id: string;
  status: "valid" | "deactivated" | "revoked";
  jwk: JsonWebKey;
  thumbprint: string;
  contact: string[];
  termsOfServiceAgreed: boolean;
  /** EAB key id the account was bound with, if any. */
  eabKid?: string;
  createdAt: Date;
}

export type OrderStatus = "pending" | "ready" | "processing" | "valid" | "invalid";
export interface AcmeOrder {
  id: string;
  accountId: string;
  status: OrderStatus;
  identifiers: AcmeIdentifier[];
  authorizationIds: string[];
  notBefore?: string;
  notAfter?: string;
  expires: Date;
  certificateId?: string;
  error?: AcmeProblem;
}

export type AuthzStatus = "pending" | "valid" | "invalid" | "deactivated" | "expired" | "revoked";
export interface AcmeAuthorization {
  id: string;
  accountId: string;
  /** For wildcard orders the identifier value has the "*." prefix removed. */
  identifier: AcmeIdentifier;
  wildcard: boolean;
  status: AuthzStatus;
  expires: Date;
  challengeIds: string[];
}

export type ChallengeType = "http-01" | "dns-01";
export type ChallengeStatus = "pending" | "processing" | "valid" | "invalid";
export interface AcmeChallenge {
  id: string;
  authorizationId: string;
  type: ChallengeType;
  token: string;
  status: ChallengeStatus;
  validated?: Date;
  error?: AcmeProblem;
}

export interface AcmeCertificate {
  id: string;
  accountId: string;
  orderId: string;
  serialHex: string;
  certPem: string;
  chainPem: string;
  revoked: boolean;
  revocationReason?: number;
}

/**
 * Persistence used by the ACME server. All methods are async so they can map
 * onto a database. `consumeNonce` MUST be atomic (delete-if-exists).
 */
export interface AcmeStorage {
  saveNonce(nonce: string, expiresAt: Date): Promise<void>;
  /** Atomically remove the nonce; true only if it existed and had not expired. */
  consumeNonce(nonce: string, now: Date): Promise<boolean>;

  createAccount(a: AcmeAccount): Promise<void>;
  getAccount(id: string): Promise<AcmeAccount | null>;
  findAccountByThumbprint(thumbprint: string): Promise<AcmeAccount | null>;
  updateAccount(a: AcmeAccount): Promise<void>;

  createOrder(o: AcmeOrder): Promise<void>;
  getOrder(id: string): Promise<AcmeOrder | null>;
  updateOrder(o: AcmeOrder): Promise<void>;
  listOrderIds(accountId: string): Promise<string[]>;

  createAuthorization(a: AcmeAuthorization): Promise<void>;
  getAuthorization(id: string): Promise<AcmeAuthorization | null>;
  updateAuthorization(a: AcmeAuthorization): Promise<void>;

  createChallenge(c: AcmeChallenge): Promise<void>;
  getChallenge(id: string): Promise<AcmeChallenge | null>;
  updateChallenge(c: AcmeChallenge): Promise<void>;

  createCertificate(c: AcmeCertificate): Promise<void>;
  getCertificate(id: string): Promise<AcmeCertificate | null>;
  findCertificateBySerial(serialHex: string): Promise<AcmeCertificate | null>;
  updateCertificate(c: AcmeCertificate): Promise<void>;
}

/**
 * Network validation is injected so this library stays pure. Implementations
 * MUST apply SSRF protections (e.g. refuse private IPs unless intended) and
 * timeouts.
 */
export interface AcmeValidators {
  /** Fetch http://{identifier}/.well-known/acme-challenge/{token}; return the body. Throw on network error. */
  http01(identifier: string, token: string): Promise<string>;
  /** Resolve TXT records for `name` (e.g. "_acme-challenge.example.com"). */
  dns01(name: string): Promise<string[]>;
}

export interface AcmeRequest {
  method: string;
  /** Path relative to baseUrl, e.g. "/new-order" (query string ignored). */
  path: string;
  headers?: Record<string, string | undefined>;
  body?: string | Uint8Array;
}

export interface AcmeResponse {
  status: number;
  headers: Record<string, string>;
  /** JSON object, PEM text, or empty string. */
  body: Record<string, unknown> | string;
}
