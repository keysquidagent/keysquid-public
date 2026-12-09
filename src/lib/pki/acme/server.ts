/**
 * Framework-agnostic ACME server core (RFC 8555).
 *
 * Usage: const acme = new AcmeServer(config); const res = await acme.handle({ method, path, headers, body });
 * Mount it under `config.baseUrl` (e.g. https://pki.example.com/acme/<ca-id>).
 *
 * Implemented: directory, newNonce, newAccount (+ onlyReturnExisting, EAB),
 * account update/deactivate, account orders list, keyChange, newOrder,
 * order fetch, authorization fetch/deactivate, challenge respond + validate
 * (http-01, dns-01), finalize, certificate download, revokeCert.
 * Not implemented: pre-authorization (newAuthz), ARI, tls-alpn-01.
 */
import crypto from "node:crypto";
import net from "node:net";
import * as x509 from "../x509";
import { pemEncode } from "../der";
import { normalizeSerialHex } from "../keys";
import { PolicyError, validateDnsName } from "../template";
import {
  JwsError,
  type FlattenedJws,
  type ProtectedHeader,
  ACCOUNT_ALGS,
  b64url,
  importAccountJwk,
  jwkThumbprint,
  parseFlattenedJws,
  publicJwk,
  verifyHmacJws,
  verifyJwsSignature,
} from "./jws";
import type {
  AcmeAccount,
  AcmeAuthorization,
  AcmeCertificate,
  AcmeChallenge,
  AcmeIdentifier,
  AcmeOrder,
  AcmeProblem,
  AcmeRequest,
  AcmeResponse,
  AcmeStorage,
  AcmeValidators,
} from "./types";

export interface AcmeServerConfig {
  /** Absolute base URL, no trailing slash. Directory lives at `${baseUrl}/directory`. */
  baseUrl: string;
  storage: AcmeStorage;
  validators: AcmeValidators;
  /** Issue a certificate for a finalized order. Throw PolicyError to reject (→ badCSR). */
  issue(input: { csrPem: string; order: AcmeOrder; account: AcmeAccount }): Promise<{ certPem: string; chainPem: string; serialHex: string }>;
  /** Called after a certificate is marked revoked (update CRL/OCSP source). */
  onRevoke?(cert: AcmeCertificate, reason: number): Promise<void>;
  /** Policy hook for newOrder; throw PolicyError (or return a string) to reject identifiers. */
  authorizeIdentifiers?(account: AcmeAccount, identifiers: AcmeIdentifier[]): Promise<void | string>;
  externalAccountBinding?: {
    required: boolean;
    /** Return the HMAC key for an EAB key id, or null if unknown/disabled. */
    getHmacKey(kid: string): Promise<Uint8Array | null>;
  };
  termsOfService?: string;
  website?: string;
  caaIdentities?: string[];
  allowIpIdentifiers?: boolean;
  nonceTtlSeconds?: number;
  orderTtlSeconds?: number;
  authzTtlSeconds?: number;
  maxIdentifiers?: number;
  now?: () => Date;
  randomId?: () => string;
}

const ERR = "urn:ietf:params:acme:error:";
const ALLOWED_REVOCATION_REASONS = new Set([0, 1, 3, 4, 5, 9]);

class AcmeError extends Error {
  constructor(
    public readonly type: string,
    message: string,
    public readonly status = 400,
    public readonly extra: Record<string, unknown> = {},
    public readonly headers: Record<string, string> = {},
  ) {
    super(message);
  }
  toProblem(): AcmeProblem & Record<string, unknown> {
    return { type: `${ERR}${this.type}`, detail: this.message, status: this.status, ...this.extra };
  }
}

interface Verified {
  header: ProtectedHeader;
  payload: unknown; // "" for POST-as-GET
  account?: AcmeAccount;
  jwk?: JsonWebKey;
  key: crypto.KeyObject;
}

export class AcmeServer {
  private readonly c: Required<Pick<AcmeServerConfig, "nonceTtlSeconds" | "orderTtlSeconds" | "authzTtlSeconds" | "maxIdentifiers">> & AcmeServerConfig;

  constructor(config: AcmeServerConfig) {
    if (!/^https?:\/\/[^/]+/.test(config.baseUrl) || config.baseUrl.endsWith("/")) throw new Error("baseUrl must be absolute without trailing slash");
    this.c = { nonceTtlSeconds: 3600, orderTtlSeconds: 86400, authzTtlSeconds: 86400 * 7, maxIdentifiers: 100, ...config };
  }

  private now() {
    return this.c.now?.() ?? new Date();
  }
  private id() {
    return this.c.randomId?.() ?? b64url.encode(crypto.randomBytes(16));
  }
  url(path: string) {
    return `${this.c.baseUrl}${path}`;
  }

  // ------------------------------------------------------------- routing

  async handle(req: AcmeRequest): Promise<AcmeResponse> {
    const method = req.method.toUpperCase();
    const path = req.path.split("?")[0]!.replace(/\/+$/, "") || "/";
    try {
      if (path === "/directory") {
        if (method !== "GET") throw new AcmeError("malformed", "method not allowed", 405);
        return this.respond(200, this.directory(), {}, false);
      }
      if (path === "/new-nonce") {
        if (method !== "GET" && method !== "HEAD") throw new AcmeError("malformed", "method not allowed", 405);
        return { status: method === "HEAD" ? 200 : 204, headers: { ...(await this.baseHeaders()), "Cache-Control": "no-store" }, body: "" };
      }
      if (method !== "POST") throw new AcmeError("malformed", "ACME resources require POST (or POST-as-GET)", 405);
      const ct = req.headers && Object.entries(req.headers).find(([k]) => k.toLowerCase() === "content-type")?.[1];
      if (ct !== undefined && ct.split(";")[0]!.trim().toLowerCase() !== "application/jose+json")
        throw new AcmeError("malformed", "Content-Type must be application/jose+json", 415);

      const url = this.url(path);
      let m: RegExpExecArray | null;
      if (path === "/new-account") return await this.newAccount(req, url);
      if (path === "/new-order") return await this.newOrder(await this.verify(req, url, "kid"));
      if (path === "/revoke-cert") return await this.revokeCert(await this.verify(req, url, "either"));
      if (path === "/key-change") return await this.keyChange(await this.verify(req, url, "kid"), url);
      if ((m = /^\/account\/([\w-]+)$/.exec(path))) return await this.account(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/account\/([\w-]+)\/orders$/.exec(path))) return await this.accountOrders(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/order\/([\w-]+)$/.exec(path))) return await this.getOrder(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/order\/([\w-]+)\/finalize$/.exec(path))) return await this.finalize(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/authz\/([\w-]+)$/.exec(path))) return await this.authz(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/chall\/([\w-]+)$/.exec(path))) return await this.challenge(await this.verify(req, url, "kid"), m[1]!);
      if ((m = /^\/cert\/([\w-]+)$/.exec(path))) return await this.certificate(await this.verify(req, url, "kid"), m[1]!);
      throw new AcmeError("malformed", "not found", 404);
    } catch (e) {
      return this.problem(e);
    }
  }

  // ------------------------------------------------------------- helpers

  private async newNonce(): Promise<string> {
    const n = b64url.encode(crypto.randomBytes(24));
    await this.c.storage.saveNonce(n, new Date(this.now().getTime() + this.c.nonceTtlSeconds * 1000));
    return n;
  }

  private async baseHeaders(): Promise<Record<string, string>> {
    return { "Replay-Nonce": await this.newNonce(), Link: `<${this.url("/directory")}>;rel="index"` };
  }

  private async respond(status: number, body: Record<string, unknown> | string, headers: Record<string, string> = {}, nonce = true): Promise<AcmeResponse> {
    const base = nonce ? await this.baseHeaders() : { Link: `<${this.url("/directory")}>;rel="index"` };
    const ct: Record<string, string> = typeof body === "string" ? {} : { "Content-Type": "application/json" };
    return { status, headers: { ...base, ...ct, ...headers }, body };
  }

  private async problem(e: unknown): Promise<AcmeResponse> {
    let err: AcmeError;
    if (e instanceof AcmeError) err = e;
    else if (e instanceof JwsError) err = new AcmeError(e.acmeType, e.message, e.acmeType === "unauthorized" ? 403 : 400, e.acmeType === "badSignatureAlgorithm" ? { algorithms: [...ACCOUNT_ALGS] } : {});
    else err = new AcmeError("serverInternal", "internal server error", 500);
    let headers: Record<string, string>;
    try {
      headers = await this.baseHeaders();
    } catch {
      headers = {};
    }
    return { status: err.status, headers: { ...headers, "Content-Type": "application/problem+json", ...err.headers }, body: err.toProblem() };
  }

  directory(): Record<string, unknown> {
    const meta: Record<string, unknown> = {};
    if (this.c.termsOfService) meta.termsOfService = this.c.termsOfService;
    if (this.c.website) meta.website = this.c.website;
    if (this.c.caaIdentities) meta.caaIdentities = this.c.caaIdentities;
    if (this.c.externalAccountBinding?.required) meta.externalAccountRequired = true;
    return {
      newNonce: this.url("/new-nonce"),
      newAccount: this.url("/new-account"),
      newOrder: this.url("/new-order"),
      revokeCert: this.url("/revoke-cert"),
      keyChange: this.url("/key-change"),
      meta,
    };
  }

  private accountUrl(id: string) {
    return this.url(`/account/${id}`);
  }

  /**
   * RFC 8555 §6.2-6.5: JWS validation, kid/jwk rules, url check, nonce.
   * mode: "jwk" (newAccount), "kid" (everything else), "either" (revokeCert).
   */
  private async verify(req: AcmeRequest, url: string, mode: "jwk" | "kid" | "either"): Promise<Verified> {
    const { jws, header } = parseFlattenedJws(req.body ?? "");
    if (!(ACCOUNT_ALGS as readonly string[]).includes(header.alg))
      throw new AcmeError("badSignatureAlgorithm", `unsupported alg ${header.alg}`, 400, { algorithms: [...ACCOUNT_ALGS] });
    const hasJwk = header.jwk !== undefined;
    const hasKid = header.kid !== undefined;
    if (hasJwk === hasKid) throw new AcmeError("malformed", "exactly one of jwk or kid is required");
    if (mode === "jwk" && !hasJwk) throw new AcmeError("malformed", "this request must use jwk");
    if (mode === "kid" && !hasKid) throw new AcmeError("malformed", "this request must use kid");

    let key: crypto.KeyObject;
    let account: AcmeAccount | undefined;
    let jwk: JsonWebKey | undefined;
    if (hasKid) {
      if (typeof header.kid !== "string") throw new AcmeError("malformed", "kid must be a string");
      const prefix = this.url("/account/");
      if (!header.kid.startsWith(prefix)) throw new AcmeError("accountDoesNotExist", "unknown account", 400);
      const acct = await this.c.storage.getAccount(header.kid.slice(prefix.length));
      if (!acct) throw new AcmeError("accountDoesNotExist", "unknown account", 400);
      account = acct;
      key = importAccountJwk(acct.jwk, header.alg);
    } else {
      jwk = header.jwk!;
      key = importAccountJwk(jwk, header.alg);
    }
    if (!verifyJwsSignature(jws, header.alg, key)) throw new AcmeError("malformed", "JWS signature is invalid");
    if (header.url !== url) throw new AcmeError("unauthorized", "JWS url header does not match request URL", 401);
    if (typeof header.nonce !== "string" || !header.nonce || !(await this.c.storage.consumeNonce(header.nonce, this.now())))
      throw new AcmeError("badNonce", "invalid or reused anti-replay nonce");
    if (account && account.status !== "valid") throw new AcmeError("unauthorized", `account is ${account.status}`, 403);

    let payload: unknown = "";
    if (jws.payload !== "") {
      try {
        payload = JSON.parse(b64url.decode(jws.payload).toString("utf8"));
      } catch {
        throw new AcmeError("malformed", "payload is not valid JSON");
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new AcmeError("malformed", "payload must be a JSON object");
    }
    return { header, payload, account, jwk, key };
  }

  private requireAccount(v: Verified): AcmeAccount {
    if (!v.account) throw new AcmeError("malformed", "kid required");
    return v.account;
  }

  private accountJson(a: AcmeAccount): Record<string, unknown> {
    const o: Record<string, unknown> = { status: a.status, contact: a.contact, termsOfServiceAgreed: a.termsOfServiceAgreed, orders: this.url(`/account/${a.id}/orders`) };
    return o;
  }

  private validateContacts(contact: unknown): string[] {
    if (contact === undefined) return [];
    if (!Array.isArray(contact) || contact.length > 10) throw new AcmeError("malformed", "contact must be an array (max 10)");
    return contact.map((c) => {
      if (typeof c !== "string" || !/^mailto:[^@\s,?]+@[^@\s,?]+\.[^@\s,?]+$/.test(c)) throw new AcmeError("invalidContact", `unsupported contact ${String(c)}`);
      return c;
    });
  }

  // ------------------------------------------------------------- accounts

  private async newAccount(req: AcmeRequest, url: string): Promise<AcmeResponse> {
    const v = await this.verify(req, url, "jwk");
    const p = (v.payload || {}) as Record<string, unknown>;
    const jwk = publicJwk(v.jwk!);
    const thumbprint = jwkThumbprint(jwk);
    const existing = await this.c.storage.findAccountByThumbprint(thumbprint);
    if (existing) {
      if (existing.status !== "valid") throw new AcmeError("unauthorized", `account is ${existing.status}`, 403);
      return this.respond(200, this.accountJson(existing), { Location: this.accountUrl(existing.id) });
    }
    if (p.onlyReturnExisting === true) throw new AcmeError("accountDoesNotExist", "no account exists for this key");
    if (this.c.termsOfService && p.termsOfServiceAgreed !== true) throw new AcmeError("malformed", "must agree to the terms of service");
    const contact = this.validateContacts(p.contact);

    let eabKid: string | undefined;
    const eab = this.c.externalAccountBinding;
    if (p.externalAccountBinding !== undefined) {
      if (!eab) throw new AcmeError("malformed", "external account binding is not supported");
      eabKid = await this.verifyEab(p.externalAccountBinding, jwk, url);
    } else if (eab?.required) throw new AcmeError("externalAccountRequired", "external account binding is required");

    const acct: AcmeAccount = { id: this.id(), status: "valid", jwk, thumbprint, contact, termsOfServiceAgreed: p.termsOfServiceAgreed === true, eabKid, createdAt: this.now() };
    await this.c.storage.createAccount(acct);
    return this.respond(201, this.accountJson(acct), { Location: this.accountUrl(acct.id) });
  }

  private async verifyEab(raw: unknown, accountJwk: JsonWebKey, url: string): Promise<string> {
    const { jws, header } = parseFlattenedJws(raw);
    if (!["HS256", "HS384", "HS512"].includes(header.alg)) throw new AcmeError("badSignatureAlgorithm", "EAB must use HS256/HS384/HS512", 400, { algorithms: ["HS256", "HS384", "HS512"] });
    if (typeof header.kid !== "string" || !header.kid) throw new AcmeError("malformed", "EAB kid missing");
    if (header.nonce !== undefined) throw new AcmeError("malformed", "EAB must not contain a nonce");
    if (header.url !== url) throw new AcmeError("unauthorized", "EAB url mismatch", 401);
    const key = await this.c.externalAccountBinding!.getHmacKey(header.kid);
    if (!key) throw new AcmeError("unauthorized", "unknown EAB key", 401);
    if (!verifyHmacJws(jws, header.alg, key)) throw new AcmeError("unauthorized", "EAB signature invalid", 401);
    let inner: JsonWebKey;
    try {
      inner = JSON.parse(b64url.decode(jws.payload).toString("utf8"));
    } catch {
      throw new AcmeError("malformed", "EAB payload must be the account JWK");
    }
    if (jwkThumbprint(publicJwk(inner)) !== jwkThumbprint(accountJwk)) throw new AcmeError("malformed", "EAB payload does not match account key");
    return header.kid;
  }

  private async account(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    if (acct.id !== id) throw new AcmeError("unauthorized", "kid does not match account URL", 403);
    if (v.payload !== "") {
      const p = v.payload as Record<string, unknown>;
      if (p.contact !== undefined) acct.contact = this.validateContacts(p.contact);
      if (p.status !== undefined) {
        if (p.status !== "deactivated") throw new AcmeError("malformed", "only status=deactivated may be requested");
        acct.status = "deactivated";
      }
      await this.c.storage.updateAccount(acct);
    }
    return this.respond(200, this.accountJson(acct), { Location: this.accountUrl(acct.id) });
  }

  private async accountOrders(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    if (acct.id !== id) throw new AcmeError("unauthorized", "not your account", 403);
    const ids = await this.c.storage.listOrderIds(acct.id);
    return this.respond(200, { orders: ids.map((o) => this.url(`/order/${o}`)) });
  }

  private async keyChange(v: Verified, url: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const { jws: inner, header } = parseFlattenedJws(v.payload);
    if (header.jwk === undefined || header.kid !== undefined) throw new AcmeError("malformed", "inner JWS must use jwk");
    if (header.nonce !== undefined) throw new AcmeError("malformed", "inner JWS must not have a nonce");
    if (header.url !== url) throw new AcmeError("malformed", "inner JWS url mismatch");
    const newKey = importAccountJwk(header.jwk, header.alg);
    if (!verifyJwsSignature(inner, header.alg, newKey)) throw new AcmeError("malformed", "inner JWS signature invalid");
    let p: { account?: unknown; oldKey?: JsonWebKey };
    try {
      p = JSON.parse(b64url.decode(inner.payload).toString("utf8"));
    } catch {
      throw new AcmeError("malformed", "inner payload invalid");
    }
    if (p.account !== this.accountUrl(acct.id)) throw new AcmeError("malformed", "inner payload account mismatch");
    if (!p.oldKey || jwkThumbprint(publicJwk(p.oldKey)) !== acct.thumbprint) throw new AcmeError("malformed", "oldKey does not match account key");
    const jwk = publicJwk(header.jwk);
    const tp = jwkThumbprint(jwk);
    const clash = await this.c.storage.findAccountByThumbprint(tp);
    if (clash) throw new AcmeError("malformed", "new key is already in use", 409, {}, { Location: this.accountUrl(clash.id) });
    acct.jwk = jwk;
    acct.thumbprint = tp;
    await this.c.storage.updateAccount(acct);
    return this.respond(200, this.accountJson(acct), { Location: this.accountUrl(acct.id) });
  }

  // ------------------------------------------------------------- orders

  private normalizeIdentifier(raw: unknown): AcmeIdentifier {
    if (!raw || typeof raw !== "object") throw new AcmeError("malformed", "identifier must be an object");
    const { type, value } = raw as Record<string, unknown>;
    if (typeof value !== "string") throw new AcmeError("malformed", "identifier value must be a string");
    if (type === "dns") {
      try {
        return { type: "dns", value: validateDnsName(value, true) };
      } catch (e) {
        throw new AcmeError("rejectedIdentifier", (e as Error).message);
      }
    }
    if (type === "ip") {
      if (!this.c.allowIpIdentifiers) throw new AcmeError("unsupportedIdentifier", "IP identifiers are not supported");
      if (!net.isIP(value)) throw new AcmeError("malformed", `invalid IP ${value}`);
      return { type: "ip", value: canonicalIp(value) };
    }
    throw new AcmeError("unsupportedIdentifier", `identifier type ${String(type)} not supported`);
  }

  private async newOrder(v: Verified): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const p = (v.payload || {}) as Record<string, unknown>;
    if (!Array.isArray(p.identifiers) || p.identifiers.length === 0) throw new AcmeError("malformed", "identifiers required");
    if (p.identifiers.length > this.c.maxIdentifiers) throw new AcmeError("rejectedIdentifier", `too many identifiers (max ${this.c.maxIdentifiers})`);
    const ids: AcmeIdentifier[] = [];
    const seen = new Set<string>();
    for (const r of p.identifiers) {
      const id = this.normalizeIdentifier(r);
      const k = `${id.type}:${id.value}`;
      if (!seen.has(k)) {
        seen.add(k);
        ids.push(id);
      }
    }
    for (const f of ["notBefore", "notAfter"] as const) if (p[f] !== undefined && (typeof p[f] !== "string" || Number.isNaN(Date.parse(p[f] as string)))) throw new AcmeError("malformed", `${f} must be an RFC 3339 date`);
    if (this.c.authorizeIdentifiers) {
      try {
        const r = await this.c.authorizeIdentifiers(acct, ids);
        if (typeof r === "string") throw new AcmeError("rejectedIdentifier", r);
      } catch (e) {
        if (e instanceof AcmeError) throw e;
        if (e instanceof PolicyError) throw new AcmeError("rejectedIdentifier", e.message);
        throw e;
      }
    }
    const now = this.now();
    const authzIds: string[] = [];
    for (const ident of ids) {
      const wildcard = ident.type === "dns" && ident.value.startsWith("*.");
      const authz: AcmeAuthorization = {
        id: this.id(),
        accountId: acct.id,
        identifier: { type: ident.type, value: wildcard ? ident.value.slice(2) : ident.value },
        wildcard,
        status: "pending",
        expires: new Date(now.getTime() + this.c.authzTtlSeconds * 1000),
        challengeIds: [],
      };
      const types: AcmeChallenge["type"][] = ident.type === "ip" ? ["http-01"] : wildcard ? ["dns-01"] : ["http-01", "dns-01"];
      for (const type of types) {
        const ch: AcmeChallenge = { id: this.id(), authorizationId: authz.id, type, token: b64url.encode(crypto.randomBytes(32)), status: "pending" };
        await this.c.storage.createChallenge(ch);
        authz.challengeIds.push(ch.id);
      }
      await this.c.storage.createAuthorization(authz);
      authzIds.push(authz.id);
    }
    const order: AcmeOrder = {
      id: this.id(),
      accountId: acct.id,
      status: "pending",
      identifiers: ids,
      authorizationIds: authzIds,
      notBefore: p.notBefore as string | undefined,
      notAfter: p.notAfter as string | undefined,
      expires: new Date(now.getTime() + this.c.orderTtlSeconds * 1000),
    };
    await this.c.storage.createOrder(order);
    return this.respond(201, this.orderJson(order), { Location: this.url(`/order/${order.id}`) });
  }

  private orderJson(o: AcmeOrder): Record<string, unknown> {
    const j: Record<string, unknown> = {
      status: o.status,
      expires: o.expires.toISOString(),
      identifiers: o.identifiers,
      authorizations: o.authorizationIds.map((a) => this.url(`/authz/${a}`)),
      finalize: this.url(`/order/${o.id}/finalize`),
    };
    if (o.notBefore) j.notBefore = o.notBefore;
    if (o.notAfter) j.notAfter = o.notAfter;
    if (o.error) j.error = o.error;
    if (o.certificateId) j.certificate = this.url(`/cert/${o.certificateId}`);
    return j;
  }

  private async loadOrder(acct: AcmeAccount, id: string): Promise<AcmeOrder> {
    const o = await this.c.storage.getOrder(id);
    if (!o) throw new AcmeError("malformed", "order not found", 404);
    if (o.accountId !== acct.id) throw new AcmeError("unauthorized", "order belongs to another account", 403);
    return this.refreshOrder(o);
  }

  /** Recompute order status from its authorizations (RFC 8555 §7.1.6). */
  private async refreshOrder(o: AcmeOrder): Promise<AcmeOrder> {
    const now = this.now();
    let changed = false;
    if ((o.status === "pending" || o.status === "ready") && now > o.expires) {
      o.status = "invalid";
      o.error = { type: `${ERR}malformed`, detail: "order expired", status: 400 };
      changed = true;
    } else if (o.status === "pending") {
      const authzs = await Promise.all(o.authorizationIds.map((a) => this.loadAuthzRaw(a)));
      if (authzs.some((a) => a.status !== "pending" && a.status !== "valid")) {
        o.status = "invalid";
        o.error = { type: `${ERR}unauthorized`, detail: "an authorization failed", status: 403 };
        changed = true;
      } else if (authzs.every((a) => a.status === "valid")) {
        o.status = "ready";
        changed = true;
      }
    }
    if (changed) await this.c.storage.updateOrder(o);
    return o;
  }

  private async getOrder(v: Verified, id: string): Promise<AcmeResponse> {
    const o = await this.loadOrder(this.requireAccount(v), id);
    return this.respond(200, this.orderJson(o));
  }

  private async finalize(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const order = await this.loadOrder(acct, id);
    if (order.status !== "ready") throw new AcmeError("orderNotReady", `order is ${order.status}`, 403);
    const p = (v.payload || {}) as Record<string, unknown>;
    if (typeof p.csr !== "string") throw new AcmeError("malformed", "csr required");
    let csr: x509.Pkcs10CertificateRequest;
    try {
      csr = new x509.Pkcs10CertificateRequest(new Uint8Array(b64url.decode(p.csr)));
    } catch {
      throw new AcmeError("badCSR", "CSR could not be parsed");
    }
    let sigOk = false;
    try {
      sigOk = await csr.verify();
    } catch {
      sigOk = false;
    }
    if (!sigOk) throw new AcmeError("badCSR", "CSR signature invalid");
    // CSR key must not be the account key
    const csrSpki = Buffer.from(csr.publicKey.rawData);
    if (csrSpki.equals(Buffer.from(crypto.createPublicKey({ key: acct.jwk, format: "jwk" }).export({ type: "spki", format: "der" }))))
      throw new AcmeError("badCSR", "certificate key must differ from account key");

    // Identifiers in the CSR must exactly match the order.
    const want = new Set(order.identifiers.map((i) => `${i.type}:${i.value}`));
    const got = new Set<string>();
    const sanExt = csr.extensions.find((e) => e.type === "2.5.29.17");
    if (sanExt) {
      for (const n of new x509.SubjectAlternativeNameExtension(sanExt.rawData).names.items) {
        if (n.type === "dns") got.add(`dns:${n.value.toLowerCase()}`);
        else if (n.type === "ip") got.add(`ip:${canonicalIp(n.value)}`);
        else throw new AcmeError("badCSR", `unsupported SAN type ${n.type}`);
      }
    }
    const cns = csr.subjectName.getField("CN");
    if (cns.length > 1) throw new AcmeError("badCSR", "multiple common names");
    if (cns[0] !== undefined) {
      const cn = cns[0].toLowerCase();
      const cnKey = net.isIP(cn) ? `ip:${canonicalIp(cn)}` : `dns:${cn}`;
      if (!want.has(cnKey)) throw new AcmeError("badCSR", "CSR common name is not an order identifier");
      got.add(cnKey);
    }
    const missing = [...want].filter((x) => !got.has(x));
    const extra = [...got].filter((x) => !want.has(x));
    if (missing.length || extra.length)
      throw new AcmeError("badCSR", `CSR identifiers do not match order${missing.length ? `; missing ${missing.join(",")}` : ""}${extra.length ? `; unexpected ${extra.join(",")}` : ""}`);

    order.status = "processing";
    await this.c.storage.updateOrder(order);
    try {
      const issued = await this.c.issue({ csrPem: pemEncode("CERTIFICATE REQUEST", new Uint8Array(csr.rawData)), order, account: acct });
      const cert: AcmeCertificate = { id: this.id(), accountId: acct.id, orderId: order.id, serialHex: normalizeSerialHex(issued.serialHex), certPem: issued.certPem, chainPem: issued.chainPem, revoked: false };
      await this.c.storage.createCertificate(cert);
      order.status = "valid";
      order.certificateId = cert.id;
      await this.c.storage.updateOrder(order);
    } catch (e) {
      order.status = "invalid";
      const detail = e instanceof PolicyError ? e.message : "certificate issuance failed";
      order.error = { type: `${ERR}badCSR`, detail, status: 400 };
      await this.c.storage.updateOrder(order);
      if (e instanceof PolicyError) throw new AcmeError("badCSR", e.message);
      throw e;
    }
    return this.respond(200, this.orderJson(order), { Location: this.url(`/order/${order.id}`) });
  }

  // ------------------------------------------------------------- authorizations & challenges

  private async loadAuthzRaw(id: string): Promise<AcmeAuthorization> {
    const a = await this.c.storage.getAuthorization(id);
    if (!a) throw new AcmeError("malformed", "authorization not found", 404);
    if ((a.status === "pending" || a.status === "valid") && this.now() > a.expires) {
      a.status = "expired";
      await this.c.storage.updateAuthorization(a);
    }
    return a;
  }

  private async loadAuthz(acct: AcmeAccount, id: string): Promise<AcmeAuthorization> {
    const a = await this.loadAuthzRaw(id);
    if (a.accountId !== acct.id) throw new AcmeError("unauthorized", "authorization belongs to another account", 403);
    return a;
  }

  private challengeJson(c: AcmeChallenge): Record<string, unknown> {
    const j: Record<string, unknown> = { type: c.type, url: this.url(`/chall/${c.id}`), status: c.status, token: c.token };
    if (c.validated) j.validated = c.validated.toISOString();
    if (c.error) j.error = c.error;
    return j;
  }

  private async authzJson(a: AcmeAuthorization): Promise<Record<string, unknown>> {
    const challenges = await Promise.all(a.challengeIds.map((c) => this.c.storage.getChallenge(c)));
    const j: Record<string, unknown> = {
      identifier: a.identifier,
      status: a.status,
      expires: a.expires.toISOString(),
      challenges: challenges.filter((c): c is AcmeChallenge => !!c).map((c) => this.challengeJson(c)),
    };
    if (a.wildcard) j.wildcard = true;
    return j;
  }

  private async authz(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const a = await this.loadAuthz(acct, id);
    if (v.payload !== "") {
      const p = v.payload as Record<string, unknown>;
      if (p.status !== "deactivated") throw new AcmeError("malformed", "only status=deactivated may be requested");
      if (a.status !== "pending" && a.status !== "valid") throw new AcmeError("malformed", `cannot deactivate a ${a.status} authorization`);
      a.status = "deactivated";
      await this.c.storage.updateAuthorization(a);
    }
    return this.respond(200, await this.authzJson(a));
  }

  /** key authorization = token || '.' || base64url(JWK thumbprint) (RFC 8555 §8.1). */
  static keyAuthorization(token: string, accountJwk: JsonWebKey): string {
    return `${token}.${jwkThumbprint(accountJwk)}`;
  }

  private async challenge(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const ch = await this.c.storage.getChallenge(id);
    if (!ch) throw new AcmeError("malformed", "challenge not found", 404);
    const a = await this.loadAuthz(acct, ch.authorizationId);
    const up = { Link: `<${this.url(`/authz/${a.id}`)}>;rel="up"` };
    // POST-as-GET just returns the challenge; any JSON object payload ({}) triggers validation.
    if (v.payload === "" || ch.status !== "pending" || a.status !== "pending") {
      const res = await this.respond(200, this.challengeJson(ch));
      res.headers.Link = `${res.headers.Link}, ${up.Link}`;
      return res;
    }
    ch.status = "processing";
    await this.c.storage.updateChallenge(ch);

    const keyAuth = AcmeServer.keyAuthorization(ch.token, acct.jwk);
    let ok = false;
    let error: AcmeProblem | undefined;
    try {
      if (ch.type === "http-01") {
        const body = await this.c.validators.http01(a.identifier.value, ch.token);
        ok = typeof body === "string" && constantTimeEq(body.replace(/\s+$/, ""), keyAuth);
        if (!ok) error = { type: `${ERR}incorrectResponse`, detail: "key authorization mismatch in http-01 response", status: 403 };
      } else {
        const expected = b64url.encode(crypto.createHash("sha256").update(keyAuth).digest());
        const records = await this.c.validators.dns01(`_acme-challenge.${a.identifier.value}`);
        ok = Array.isArray(records) && records.some((r) => typeof r === "string" && constantTimeEq(r.trim(), expected));
        if (!ok) error = { type: `${ERR}incorrectResponse`, detail: "no matching TXT record for dns-01", status: 403 };
      }
    } catch (e) {
      ok = false;
      error = { type: `${ERR}${ch.type === "dns-01" ? "dns" : "connection"}`, detail: `validation failed: ${(e as Error).message}`.slice(0, 300), status: 400 };
    }
    if (ok) {
      ch.status = "valid";
      ch.validated = this.now();
      a.status = "valid";
    } else {
      ch.status = "invalid";
      ch.error = error;
      a.status = "invalid";
    }
    await this.c.storage.updateChallenge(ch);
    await this.c.storage.updateAuthorization(a);
    const res = await this.respond(200, this.challengeJson(ch));
    res.headers.Link = `${res.headers.Link}, ${up.Link}`;
    return res;
  }

  // ------------------------------------------------------------- certificates

  private async certificate(v: Verified, id: string): Promise<AcmeResponse> {
    const acct = this.requireAccount(v);
    const cert = await this.c.storage.getCertificate(id);
    if (!cert) throw new AcmeError("malformed", "certificate not found", 404);
    if (cert.accountId !== acct.id) throw new AcmeError("unauthorized", "certificate belongs to another account", 403);
    const body = `${cert.certPem.trim()}\n${cert.chainPem.trim()}\n`;
    return this.respond(200, body, { "Content-Type": "application/pem-certificate-chain" });
  }

  private async revokeCert(v: Verified): Promise<AcmeResponse> {
    const p = (v.payload || {}) as Record<string, unknown>;
    if (typeof p.certificate !== "string") throw new AcmeError("malformed", "certificate required");
    const reason = p.reason === undefined ? 0 : p.reason;
    if (typeof reason !== "number" || !ALLOWED_REVOCATION_REASONS.has(reason)) throw new AcmeError("badRevocationReason", "unsupported revocation reason");
    let cert: x509.X509Certificate;
    const der = new Uint8Array(b64url.decode(p.certificate));
    try {
      cert = new x509.X509Certificate(der);
    } catch {
      throw new AcmeError("malformed", "certificate could not be parsed");
    }
    const stored = await this.c.storage.findCertificateBySerial(normalizeSerialHex(cert.serialNumber));
    if (!stored || !Buffer.from(new x509.X509Certificate(stored.certPem).rawData).equals(Buffer.from(der)))
      throw new AcmeError("unauthorized", "certificate was not issued by this server", 403);
    if (v.account) {
      if (stored.accountId !== v.account.id) throw new AcmeError("unauthorized", "account did not issue this certificate", 403);
    } else {
      // jwk mode: must be signed by the certificate's own key
      const certKey = crypto.createPublicKey({ key: Buffer.from(cert.publicKey.rawData), format: "der", type: "spki" });
      const a = certKey.export({ type: "spki", format: "der" });
      const b = v.key.export({ type: "spki", format: "der" });
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new AcmeError("unauthorized", "JWS key does not match the certificate key", 403);
    }
    if (stored.revoked) throw new AcmeError("alreadyRevoked", "certificate already revoked");
    stored.revoked = true;
    stored.revocationReason = reason;
    await this.c.storage.updateCertificate(stored);
    await this.c.onRevoke?.(stored, reason);
    return this.respond(200, "");
  }
}

function canonicalIp(ip: string): string {
  if (net.isIPv4(ip)) return ip;
  // canonical IPv6 via URL parser
  return new URL(`http://[${ip}]/`).hostname.replace(/^\[|\]$/g, "");
}

function constantTimeEq(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a).digest();
  const hb = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(ha, hb) && a.length === b.length;
}

export type { FlattenedJws };
