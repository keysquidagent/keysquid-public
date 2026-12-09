import { beforeAll, describe, expect, it } from "vitest";
import { createHash, createHmac, generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  JwksCache, verifyAliCloud, verifyAws, verifyAzure, verifyGcp, verifyJwt, verifyKubernetes, verifyLdap, verifyLogin, verifyOci,
  verifyOidc, verifySpiffe, verifyTlsCert, verifyToken, verifyUniversal, type FetchLike, type VerifyDeps,
} from "@/lib/identity-auth";
import { ipInAnyCidr } from "@/lib/identity-auth/cidr";
import { globMatch } from "@/lib/identity-auth/util";
import { httpRequest } from "@/lib/identity-auth/http";

// ---------------------------------------------------------------------------------------------------------------
// helpers

const NOW = Date.UTC(2026, 9, 30, 12, 0, 0);
const nowS = Math.floor(NOW / 1000);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const b64u = (o: unknown) => Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url");

type Alg = "RS256" | "ES256" | "EdDSA";
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ed = generateKeyPairSync("ed25519");
const rsa2 = generateKeyPairSync("rsa", { modulusLength: 2048 });

function signJwt(alg: Alg | "none" | "HS256", payload: Record<string, unknown>, key: KeyObject | Buffer | null, header: Record<string, unknown> = {}) {
  const input = `${b64u({ alg, typ: "JWT", ...header })}.${b64u(payload)}`;
  let sig: Buffer;
  if (alg === "none") sig = Buffer.alloc(0);
  else if (alg === "HS256") sig = createHmac("sha256", key as Buffer).update(input).digest();
  else if (alg === "RS256") sig = cryptoSign("sha256", Buffer.from(input), key as KeyObject);
  else if (alg === "ES256") sig = cryptoSign("sha256", Buffer.from(input), { key: key as KeyObject, dsaEncoding: "ieee-p1363" });
  else sig = cryptoSign(null, Buffer.from(input), key as KeyObject);
  return `${input}.${sig.toString("base64url")}`;
}
const jwk = (k: KeyObject, kid: string, extra: Record<string, unknown> = {}) => ({ ...k.export({ format: "jwk" }), kid, ...extra });

type Handler = (url: URL, init: RequestInit & { ca?: string }) => Response | Promise<Response>;
function mockFetch(routes: Record<string, Handler>) {
  const calls: { url: string; init: RequestInit & { ca?: string } }[] = [];
  const fetch: FetchLike = async (url, init) => {
    calls.push({ url, init });
    const u = new URL(url);
    const key = Object.keys(routes).find((k) => url.startsWith(k));
    if (!key) throw new Error(`unexpected fetch ${u.host}`);
    return routes[key]!(u, init);
  };
  return { fetch, calls };
}
const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
const deps = (fetch?: FetchLike): VerifyDeps => ({ fetch, now: () => NOW, jwksCache: new JwksCache() });

async function rejects(p: Promise<unknown>, code: string) {
  await expect(p).rejects.toMatchObject({ name: "IdentityAuthError", code });
}

// ---------------------------------------------------------------------------------------------------------------

describe("cidr + glob", () => {
  it("matches IPv4, IPv6, IPv4-mapped and single IPs", () => {
    expect(ipInAnyCidr("10.1.2.3", ["10.0.0.0/8"])).toBe(true);
    expect(ipInAnyCidr("11.1.2.3", ["10.0.0.0/8"])).toBe(false);
    expect(ipInAnyCidr("192.168.1.5", ["192.168.1.5"])).toBe(true);
    expect(ipInAnyCidr("192.168.1.6", ["192.168.1.5/32"])).toBe(false);
    expect(ipInAnyCidr("2001:db8::1", ["2001:db8::/32"])).toBe(true);
    expect(ipInAnyCidr("2001:db9::1", ["2001:db8::/32"])).toBe(false);
    expect(ipInAnyCidr("::ffff:10.0.0.7", ["10.0.0.0/24"])).toBe(true);
    expect(ipInAnyCidr("10.0.0.7", ["::ffff:10.0.0.0/120"])).toBe(true);
    expect(ipInAnyCidr("10.0.0.7", ["::/0"])).toBe(false);
    expect(ipInAnyCidr("::1", ["0.0.0.0/0"])).toBe(false);
    expect(ipInAnyCidr("not-an-ip", ["0.0.0.0/0"])).toBe(false);
    expect(ipInAnyCidr("10.0.0.1", ["10.0.0.0/33", "garbage"])).toBe(false);
    expect(ipInAnyCidr("fe80::1:2", ["fe80::/64"])).toBe(true);
  });
  it("glob", () => {
    expect(globMatch("repo:acme/*:ref:refs/heads/main", "repo:acme/api:ref:refs/heads/main")).toBe(true);
    expect(globMatch("repo:acme/*:ref:refs/heads/main", "repo:evil/api:ref:refs/heads/main")).toBe(false);
    expect(globMatch("a?c", "abc")).toBe(true);
    expect(globMatch("exact", "exact2")).toBe(false);
    expect(globMatch("*a*a*a*a*a*b", "a".repeat(5000))).toBe(false); // no catastrophic backtracking
  });
});

describe("universal", () => {
  const cfg = {
    clientId: "cid-1",
    clientSecrets: [{ sha256: sha("old"), revoked: true }, { sha256: sha("s3cret"), id: "sec-2" }, { sha256: sha("exp"), expiresAt: NOW - 1 }],
    trustedIps: "10.0.0.0/8, 2001:db8::/32",
  };
  it("accepts valid credentials from a trusted IP", async () => {
    const v = await verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "s3cret", clientIp: "10.2.3.4" }, deps());
    expect(v).toEqual({ method: "universal", subject: "cid-1", claims: { clientId: "cid-1", clientSecretId: "sec-2" } });
    await expect(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "s3cret", clientIp: "2001:db8::5" }, deps())).resolves.toBeTruthy();
  });
  it("rejects wrong secret, wrong id, revoked and expired secrets", async () => {
    await rejects(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "nope", clientIp: "10.0.0.1" }, deps()), "invalid_credentials");
    await rejects(verifyUniversal(cfg, { clientId: "cid-2", clientSecret: "s3cret", clientIp: "10.0.0.1" }, deps()), "invalid_credentials");
    await rejects(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "old", clientIp: "10.0.0.1" }, deps()), "invalid_credentials");
    await rejects(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "exp", clientIp: "10.0.0.1" }, deps()), "invalid_credentials");
  });
  it("rejects CIDR mismatch and missing client IP", async () => {
    await rejects(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "s3cret", clientIp: "192.168.0.1" }, deps()), "ip_not_allowed");
    await rejects(verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "s3cret" }, deps()), "ip_not_allowed");
  });
  it("error messages never contain the secret", async () => {
    const err = await verifyUniversal(cfg, { clientId: "cid-1", clientSecret: "SUPERSECRETVALUE" }, deps()).catch((e: Error) => e);
    expect(String((err as Error).message)).not.toContain("SUPERSECRETVALUE");
  });
});

describe("token", () => {
  it("accepts a known token, rejects unknown/revoked", async () => {
    const cfg = { tokens: [{ sha256: sha("tok-a"), id: "t1" }, { sha256: sha("tok-b"), revoked: true }] };
    expect((await verifyToken(cfg, { token: "tok-a" }, deps())).subject).toBe("t1");
    await rejects(verifyToken(cfg, { token: "tok-x" }, deps()), "invalid_credentials");
    await rejects(verifyToken(cfg, { token: "tok-b" }, deps()), "invalid_credentials");
    await rejects(verifyToken({ ...cfg, trustedIps: ["10.0.0.0/8"] }, { token: "tok-a", clientIp: "8.8.8.8" }, deps()), "ip_not_allowed");
  });
});

describe("kubernetes", () => {
  const saJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln";
  const review = (status: Record<string, unknown>) => mockFetch({ "https://k8s.internal:6443/": () => json({ status }, 201) });
  const ok = { authenticated: true, audiences: ["keysquid"], user: { username: "system:serviceaccount:payments:api", uid: "u-1" } };
  const cfg = { kubernetesHost: "https://k8s.internal:6443", tokenReviewerJwt: "REVIEWER", caCert: "PEM", allowedNamespaces: "payments, stag-*", allowedNames: ["api"], allowedAudience: "keysquid" };

  it("accepts an authenticated SA in an allowed namespace", async () => {
    const m = review(ok);
    const v = await verifyKubernetes(cfg, { jwt: saJwt }, deps(m.fetch));
    expect(v.subject).toBe("system:serviceaccount:payments:api");
    expect(v.claims).toMatchObject({ namespace: "payments", serviceAccountName: "api" });
    expect(m.calls[0]!.url).toBe("https://k8s.internal:6443/apis/authentication.k8s.io/v1/tokenreviews");
    expect(new Headers(m.calls[0]!.init.headers).get("authorization")).toBe("Bearer REVIEWER");
    expect(m.calls[0]!.init.ca).toBe("PEM");
    expect(JSON.parse(m.calls[0]!.init.body as string).spec).toEqual({ token: saJwt, audiences: ["keysquid"] });
  });
  it("uses the presented JWT as reviewer when none configured", async () => {
    const m = review(ok);
    await verifyKubernetes({ ...cfg, tokenReviewerJwt: null }, { jwt: saJwt }, deps(m.fetch));
    expect(new Headers(m.calls[0]!.init.headers).get("authorization")).toBe(`Bearer ${saJwt}`);
  });
  it("rejects unauthenticated, wrong namespace, wrong name, wrong audience", async () => {
    await rejects(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ authenticated: false }).fetch)), "invalid_token");
    await rejects(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ ...ok, user: { username: "system:serviceaccount:default:api" } }).fetch)), "namespace_not_allowed");
    await rejects(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ ...ok, user: { username: "system:serviceaccount:payments:worker" } }).fetch)), "name_not_allowed");
    await rejects(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ ...ok, audiences: ["other"] }).fetch)), "bad_audience");
    await rejects(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ ...ok, user: { username: "jane@corp" } }).fetch)), "invalid_token");
  });
  it("glob namespaces and http host rejected", async () => {
    await expect(verifyKubernetes(cfg, { jwt: saJwt }, deps(review({ ...ok, user: { username: "system:serviceaccount:stag-eu:api" } }).fetch))).resolves.toBeTruthy();
    await rejects(verifyKubernetes({ ...cfg, kubernetesHost: "http://k8s.internal" }, { jwt: saJwt }, deps(review(ok).fetch)), "bad_config");
  });
});

describe("aws", () => {
  const body = Buffer.from("Action=GetCallerIdentity&Version=2011-06-15").toString("base64");
  const hdrs = (extra: Record<string, unknown> = {}, region = "us-east-1") =>
    Buffer.from(JSON.stringify({
      Authorization: `AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261030/${region}/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc`,
      "X-Amz-Date": "20261030T120000Z",
      "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
      ...extra,
    })).toString("base64");
  const stsOk = (arn = "arn:aws:sts::123456789012:assumed-role/app-role/i-0abc") =>
    json({ GetCallerIdentityResponse: { GetCallerIdentityResult: { Arn: arn, Account: "123456789012", UserId: "AROA:i-0abc" } } });
  const routes = () => mockFetch({ "https://sts.amazonaws.com/": () => stsOk(), "https://sts.us-east-1.amazonaws.com/": () => stsOk(), "https://sts.eu-west-1.amazonaws.com/": () => stsOk() });
  const cfg = { allowedPrincipalArns: "arn:aws:iam::123456789012:role/app-*", allowedAccountIds: "123456789012" };

  it("forwards to STS and accepts an allowed principal (wildcard, assumed-role)", async () => {
    const m = routes();
    const v = await verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs({ Host: "sts.amazonaws.com" }) }, deps(m.fetch));
    expect(v.subject).toBe("arn:aws:sts::123456789012:assumed-role/app-role/i-0abc");
    expect(v.claims.accountId).toBe("123456789012");
    expect(m.calls[0]!.url).toBe("https://sts.amazonaws.com/");
    expect(m.calls[0]!.init.body).toBe("Action=GetCallerIdentity&Version=2011-06-15");
  });
  it("defaults to the regional endpoint and parses XML", async () => {
    const xml = `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:role/app-x</Arn><UserId>X</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`;
    const m = mockFetch({ "https://sts.eu-west-1.amazonaws.com/": () => new Response(xml, { status: 200 }) });
    const v = await verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs({}, "eu-west-1") }, deps(m.fetch));
    expect(v.subject).toBe("arn:aws:iam::123456789012:role/app-x");
    expect(m.calls[0]!.url).toBe("https://sts.eu-west-1.amazonaws.com/");
  });
  it("blocks SSRF to non-STS hosts without making any request", async () => {
    for (const host of ["evil.com", "sts.amazonaws.com.evil.com", "169.254.169.254", "sts.eu-west-1.amazonaws.com"]) {
      const m = routes();
      await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs({ Host: host }) }, deps(m.fetch)), "ssrf_blocked");
      expect(m.calls).toHaveLength(0);
    }
    const m = routes();
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs(), iamRequestUrl: "https://attacker.example/" }, deps(m.fetch)), "ssrf_blocked");
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs({}, "x/../evil") }, deps(m.fetch)), "bad_request");
    await rejects(verifyAws({ ...cfg, stsEndpoint: "https://sts.eu-west-1.amazonaws.com" }, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(m.fetch)), "ssrf_blocked");
    expect(m.calls).toHaveLength(0);
  });
  it("rejects non-GetCallerIdentity actions and non-POST", async () => {
    const m = routes();
    const bad = Buffer.from("Action=AssumeRole&RoleArn=x").toString("base64");
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: bad, iamRequestHeaders: hdrs() }, deps(m.fetch)), "bad_request");
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "GET", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(m.fetch)), "bad_request");
  });
  it("enforces allowlists and fails closed without any", async () => {
    const other = mockFetch({ "https://sts.us-east-1.amazonaws.com/": () => stsOk("arn:aws:sts::123456789012:assumed-role/admin/x") });
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(other.fetch)), "principal_not_allowed");
    await rejects(verifyAws({ allowedAccountIds: "999999999999" }, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(routes().fetch)), "account_not_allowed");
    await rejects(verifyAws({}, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(routes().fetch)), "bad_config");
    await rejects(verifyAws({ allowedPrincipalArns: "*" }, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(routes().fetch)), "bad_config");
  });
  it("rejects when STS rejects the signature", async () => {
    const m = mockFetch({ "https://sts.us-east-1.amazonaws.com/": () => new Response("<Error/>", { status: 403 }) });
    await rejects(verifyAws(cfg, { iamHttpRequestMethod: "POST", iamRequestBody: body, iamRequestHeaders: hdrs() }, deps(m.fetch)), "invalid_credentials");
  });
});

// ---------------------------------------------------------------------------------------------------------------
// JWT based

describe("oidc / jwt core", () => {
  const ISS = "https://token.actions.githubusercontent.com";
  const jwks = { keys: [jwk(rsa.publicKey, "rsa-1", { alg: "RS256", use: "sig" }), jwk(ec.publicKey, "ec-1"), jwk(ed.publicKey, "ed-1")] };
  const gh = (o: Record<string, unknown> = {}) => ({
    iss: ISS, aud: "keysquid", sub: "repo:acme/api:ref:refs/heads/main", repository: "acme/api", ref: "refs/heads/main",
    iat: nowS - 10, nbf: nowS - 10, exp: nowS + 300, ...o,
  });
  const cfg = { oidcDiscoveryUrl: ISS, boundAudiences: "keysquid", boundClaims: { repository: "acme/*" }, boundSubject: "repo:acme/*:ref:refs/heads/main" };
  const routes = (keys = jwks) => {
    let jwksHits = 0;
    const m = mockFetch({
      [`${ISS}/.well-known/openid-configuration`]: () => json({ issuer: ISS, jwks_uri: `${ISS}/.well-known/jwks` }),
      [`${ISS}/.well-known/jwks`]: () => {
        jwksHits++;
        return json(keys);
      },
    });
    return { ...m, jwksHits: () => jwksHits };
  };

  it("accepts RS256, ES256 and EdDSA tokens with matching bindings", async () => {
    const m = routes();
    const d = deps(m.fetch);
    for (const [alg, key, kid] of [["RS256", rsa.privateKey, "rsa-1"], ["ES256", ec.privateKey, "ec-1"], ["EdDSA", ed.privateKey, "ed-1"]] as const) {
      const v = await verifyOidc(cfg, { jwt: signJwt(alg, gh(), key, { kid }) }, d);
      expect(v).toMatchObject({ method: "oidc", subject: "repo:acme/api:ref:refs/heads/main" });
      expect(v.claims.repository).toBe("acme/api");
    }
    expect(m.jwksHits()).toBe(1); // cached
  });
  it("rejects wrong audience, issuer, bound claim and subject", async () => {
    const d = deps(routes().fetch);
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ aud: "other" }), rsa.privateKey, { kid: "rsa-1" }) }, d), "bad_audience");
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ iss: "https://evil" }), rsa.privateKey, { kid: "rsa-1" }) }, d), "bad_issuer");
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ repository: "evil/api" }), rsa.privateKey, { kid: "rsa-1" }) }, d), "claim_mismatch");
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ sub: "repo:acme/api:ref:refs/heads/dev" }), rsa.privateKey, { kid: "rsa-1" }) }, d), "subject_mismatch");
  });
  it("rejects expired / not-yet-valid tokens, honours small leeway", async () => {
    const d = deps(routes().fetch);
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ exp: nowS - 120 }), rsa.privateKey, { kid: "rsa-1" }) }, d), "token_expired");
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ nbf: nowS + 120 }), rsa.privateKey, { kid: "rsa-1" }) }, d), "token_not_yet_valid");
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ exp: undefined }), rsa.privateKey, { kid: "rsa-1" }) }, d), "invalid_token");
    await expect(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ exp: nowS - 10 }), rsa.privateKey, { kid: "rsa-1" }) }, d)).resolves.toBeTruthy();
  });
  it("rejects alg=none and HS256 signed with the public key (alg confusion)", async () => {
    const d = deps(routes().fetch);
    await rejects(verifyOidc(cfg, { jwt: signJwt("none", gh(), null, { kid: "rsa-1" }) }, d), "unsupported_alg");
    const pubPem = Buffer.from(rsa.publicKey.export({ type: "spki", format: "pem" }) as string);
    await rejects(verifyOidc(cfg, { jwt: signJwt("HS256", gh(), pubPem, { kid: "rsa-1" }) }, d), "unsupported_alg");
    // header says RS256 but kid points at the EC key: key type must match alg
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh(), rsa.privateKey, { kid: "ec-1" }) }, d), "bad_signature");
    // signed by a different RSA key with a known kid
    await rejects(verifyOidc(cfg, { jwt: signJwt("RS256", gh(), rsa2.privateKey, { kid: "rsa-1" }) }, d), "bad_signature");
    // tampered payload
    const t = signJwt("RS256", gh(), rsa.privateKey, { kid: "rsa-1" }).split(".");
    await rejects(verifyOidc(cfg, { jwt: [t[0], b64u(gh({ repository: "acme/x", sub: "repo:acme/x:ref:refs/heads/main" })), t[2]].join(".") }, d), "bad_signature");
  });
  it("unknown kid refetches JWKS once, then respects the cooldown", async () => {
    const m = routes();
    let t = NOW;
    const d: VerifyDeps = { fetch: m.fetch, now: () => t, jwksCache: new JwksCache(600_000, 30_000) };
    await verifyOidc(cfg, { jwt: signJwt("RS256", gh(), rsa.privateKey, { kid: "rsa-1" }) }, d);
    expect(m.jwksHits()).toBe(1);
    t += 31_000;
    const unknown = signJwt("RS256", gh({ exp: nowS + 3600 }), rsa2.privateKey, { kid: "rotated" });
    await rejects(verifyOidc(cfg, { jwt: unknown }, d), "unknown_kid");
    expect(m.jwksHits()).toBe(2);
    await rejects(verifyOidc(cfg, { jwt: unknown }, d), "unknown_kid");
    expect(m.jwksHits()).toBe(2); // within cooldown: no refetch
  });
  it("picks up a rotated key via unknown-kid refetch", async () => {
    let keys = jwks;
    const m = mockFetch({
      [`${ISS}/.well-known/openid-configuration`]: () => json({ issuer: ISS, jwks_uri: `${ISS}/.well-known/jwks` }),
      [`${ISS}/.well-known/jwks`]: () => json(keys),
    });
    let t = NOW;
    const d: VerifyDeps = { fetch: m.fetch, now: () => t, jwksCache: new JwksCache() };
    await verifyOidc(cfg, { jwt: signJwt("RS256", gh(), rsa.privateKey, { kid: "rsa-1" }) }, d);
    keys = { keys: [...jwks.keys, jwk(rsa2.publicKey, "rsa-2")] };
    t += 60_000;
    await expect(verifyOidc(cfg, { jwt: signJwt("RS256", gh({ exp: nowS + 600 }), rsa2.privateKey, { kid: "rsa-2" }) }, d)).resolves.toBeTruthy();
  });
  it("refuses configs without subject/claim bindings or audiences", async () => {
    const d = deps(routes().fetch);
    const jwt = signJwt("RS256", gh(), rsa.privateKey, { kid: "rsa-1" });
    await rejects(verifyOidc({ oidcDiscoveryUrl: ISS, boundAudiences: "keysquid" }, { jwt }, d), "bad_config");
    await rejects(verifyOidc({ oidcDiscoveryUrl: ISS, boundSubject: "*" }, { jwt }, d), "bad_config");
    await rejects(verifyOidc({ ...cfg, oidcDiscoveryUrl: "http://insecure" }, { jwt }, d), "bad_config");
  });
  it("jwt method: static PEM / JWKS keys", async () => {
    const pem = rsa.publicKey.export({ type: "spki", format: "pem" }) as string;
    const jcfg = { publicKeys: [pem], boundIssuer: "https://ci.internal", boundAudiences: ["keysquid"], boundSubject: "deploy-*" };
    const p = { iss: "https://ci.internal", aud: ["x", "keysquid"], sub: "deploy-prod", exp: nowS + 60 };
    expect((await verifyJwt(jcfg, { jwt: signJwt("RS256", p, rsa.privateKey) }, deps())).subject).toBe("deploy-prod");
    await rejects(verifyJwt(jcfg, { jwt: signJwt("RS256", { ...p, aud: "y" }, rsa.privateKey) }, deps()), "bad_audience");
    await rejects(verifyJwt(jcfg, { jwt: signJwt("RS256", p, rsa2.privateKey) }, deps()), "bad_signature");
    await rejects(verifyJwt(jcfg, { jwt: signJwt("HS256", p, Buffer.from(pem)) }, deps()), "unsupported_alg");
    const jj = { jwksJson: JSON.stringify({ keys: [jwk(ec.publicKey, "k1")] }), boundSubject: "deploy-*" };
    expect((await verifyJwt(jj, { jwt: signJwt("ES256", p, ec.privateKey, { kid: "k1" }) }, deps())).subject).toBe("deploy-prod");
    await rejects(verifyJwt(jj, { jwt: signJwt("ES256", p, ec.privateKey, { kid: "k2" }) }, deps()), "unknown_kid");
    await rejects(verifyJwt({ ...jj, publicKeys: [pem] }, { jwt: "a.b.c" }, deps()), "bad_config");
  });
  it("rejects malformed tokens", async () => {
    const jcfg = { publicKeys: [rsa.publicKey.export({ type: "spki", format: "pem" }) as string], allowUnboundSubject: true };
    await rejects(verifyJwt(jcfg, { jwt: "not-a-jwt" }, deps()), "invalid_token");
    await rejects(verifyJwt(jcfg, { jwt: "a.b.c.d.e" }, deps()), "invalid_token");
    await rejects(verifyJwt(jcfg, { jwt: "x".repeat(20000) }, deps()), "invalid_token");
  });
});

describe("gcp", () => {
  const G = "https://www.googleapis.com/oauth2/v3/certs";
  const m = () => mockFetch({ [G]: () => json({ keys: [jwk(rsa.publicKey, "g1", { alg: "RS256", use: "sig" })] }) });
  const tok = (o: Record<string, unknown> = {}) => signJwt("RS256", {
    iss: "https://accounts.google.com", aud: "keysquid://identity/1", sub: "1234", email: "app@my-project-1.iam.gserviceaccount.com",
    email_verified: true, iat: nowS, exp: nowS + 3600, ...o,
  }, rsa.privateKey, { kid: "g1" });

  it("id-token: accepts allowed SA / project", async () => {
    const v = await verifyGcp({ type: "id-token", audience: "keysquid://identity/1", allowedProjects: "my-project-1" }, { jwt: tok() }, deps(m().fetch));
    expect(v).toMatchObject({ subject: "app@my-project-1.iam.gserviceaccount.com", claims: { projectId: "my-project-1" } });
    await expect(verifyGcp({ type: "id-token", audience: "keysquid://identity/1", allowedServiceAccounts: "app@my-project-1.iam.gserviceaccount.com" }, { jwt: tok() }, deps(m().fetch))).resolves.toBeTruthy();
  });
  it("id-token: rejects wrong audience, SA, project, unverified, unbound config", async () => {
    const c = { type: "id-token" as const, audience: "keysquid://identity/1", allowedServiceAccounts: "app@my-project-1.iam.gserviceaccount.com" };
    await rejects(verifyGcp(c, { jwt: tok({ aud: "keysquid://identity/2" }) }, deps(m().fetch)), "bad_audience");
    await rejects(verifyGcp(c, { jwt: tok({ email: "other@my-project-1.iam.gserviceaccount.com" }) }, deps(m().fetch)), "service_account_not_allowed");
    await rejects(verifyGcp(c, { jwt: tok({ email_verified: false }) }, deps(m().fetch)), "invalid_token");
    await rejects(verifyGcp(c, { jwt: tok({ iss: "https://evil" }) }, deps(m().fetch)), "bad_issuer");
    await rejects(verifyGcp({ ...c, allowedServiceAccounts: undefined, allowedProjects: "other-proj" }, { jwt: tok() }, deps(m().fetch)), "project_not_allowed");
    await rejects(verifyGcp({ type: "id-token", audience: "x" }, { jwt: tok() }, deps(m().fetch)), "bad_config");
  });
  it("gce: checks compute_engine claims", async () => {
    const ce = { google: { compute_engine: { project_id: "prod-123", zone: "us-central1-a", instance_id: "99", instance_name: "vm-1" } } };
    const c = { type: "gce" as const, audience: "keysquid://identity/1", allowedProjects: "prod-123", allowedZones: "us-central1-a" };
    expect((await verifyGcp(c, { jwt: tok(ce) }, deps(m().fetch))).claims).toMatchObject({ projectId: "prod-123", instanceName: "vm-1" });
    await rejects(verifyGcp({ ...c, allowedZones: "europe-west1-b" }, { jwt: tok(ce) }, deps(m().fetch)), "zone_not_allowed");
    await rejects(verifyGcp({ ...c, allowedProjects: "x-proj" }, { jwt: tok(ce) }, deps(m().fetch)), "project_not_allowed");
    await rejects(verifyGcp(c, { jwt: tok() }, deps(m().fetch)), "invalid_token");
  });
});

describe("azure", () => {
  const TID = "72f988bf-86f1-41af-91ab-2d7cd011db47";
  const m = () => mockFetch({ [`https://login.microsoftonline.com/${TID}/discovery/v2.0/keys`]: () => json({ keys: [jwk(rsa.publicKey, "az1")] }) });
  const tok = (o: Record<string, unknown> = {}) => signJwt("RS256", {
    iss: `https://sts.windows.net/${TID}/`, aud: "https://management.azure.com/", tid: TID, oid: "11111111-2222-3333-4444-555555555555",
    iat: nowS, nbf: nowS, exp: nowS + 3600, ...o,
  }, rsa.privateKey, { kid: "az1" });
  const cfg = { tenantId: TID, resource: "https://management.azure.com/", allowedServicePrincipalIds: "11111111-2222-3333-4444-555555555555" };

  it("accepts a managed identity token (v1 and v2 issuers, trailing-slash aud)", async () => {
    expect((await verifyAzure(cfg, { jwt: tok() }, deps(m().fetch))).subject).toBe("11111111-2222-3333-4444-555555555555");
    await expect(verifyAzure(cfg, { jwt: tok({ iss: `https://login.microsoftonline.com/${TID}/v2.0`, aud: "https://management.azure.com" }) }, deps(m().fetch))).resolves.toBeTruthy();
  });
  it("rejects wrong tenant, audience, principal, non-GUID tenant", async () => {
    const other = "00000000-0000-0000-0000-000000000000";
    await rejects(verifyAzure(cfg, { jwt: tok({ tid: other }) }, deps(m().fetch)), "bad_issuer");
    await rejects(verifyAzure(cfg, { jwt: tok({ aud: "https://graph.microsoft.com" }) }, deps(m().fetch)), "bad_audience");
    await rejects(verifyAzure(cfg, { jwt: tok({ oid: other }) }, deps(m().fetch)), "principal_not_allowed");
    await rejects(verifyAzure({ ...cfg, tenantId: "evil.com/../x" }, { jwt: tok() }, deps(m().fetch)), "bad_config");
  });
});

describe("spiffe", () => {
  const bundle = { keys: [jwk(ec.publicKey, "spire-1", { use: "jwt-svid" }), jwk(rsa.publicKey, "x509", { use: "x509-svid" })] };
  const cfg = { trustDomain: "prod.example", allowedSpiffeIds: "spiffe://prod.example/ns/*/sa/api", allowedAudiences: "keysquid", bundleJwks: bundle };
  const svid = (o: Record<string, unknown> = {}, kid = "spire-1", key: KeyObject = ec.privateKey, alg: Alg = "ES256") =>
    signJwt(alg, { sub: "spiffe://prod.example/ns/payments/sa/api", aud: ["keysquid"], exp: nowS + 300, iat: nowS, ...o }, key, { kid });

  it("accepts a valid JWT-SVID", async () => {
    const v = await verifySpiffe(cfg, { jwt: svid() }, deps());
    expect(v).toMatchObject({ subject: "spiffe://prod.example/ns/payments/sa/api", claims: { trustDomain: "prod.example" } });
  });
  it("rejects other trust domains, disallowed IDs, missing/wrong aud, x509-svid keys", async () => {
    await rejects(verifySpiffe({ ...cfg, allowedSpiffeIds: "spiffe://*" }, { jwt: svid({ sub: "spiffe://evil.example/ns/a/sa/api" }) }, deps()), "bad_trust_domain");
    await rejects(verifySpiffe(cfg, { jwt: svid({ sub: "spiffe://prod.example/ns/payments/sa/worker" }) }, deps()), "subject_mismatch");
    await rejects(verifySpiffe(cfg, { jwt: svid({ aud: undefined }) }, deps()), "bad_audience");
    await rejects(verifySpiffe(cfg, { jwt: svid({ aud: "other" }) }, deps()), "bad_audience");
    await rejects(verifySpiffe(cfg, { jwt: svid({ exp: nowS - 600 }) }, deps()), "token_expired");
    await rejects(verifySpiffe(cfg, { jwt: svid({}, "x509", rsa.privateKey, "RS256") }, deps()), "bad_signature");
  });
  it("fetches a bundle endpoint", async () => {
    const m = mockFetch({ "https://spire.prod.example/bundle": () => json(bundle) });
    const c = { ...cfg, bundleJwks: undefined, bundleEndpointUrl: "https://spire.prod.example/bundle" };
    await expect(verifySpiffe(c, { jwt: svid() }, deps(m.fetch))).resolves.toBeTruthy();
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("oci", () => {
  const TEN = "ocid1.tenancy.oc1..aaaatenancy";
  const USER = "ocid1.user.oc1..aaaauser";
  const auth = (tenancy = TEN, user = USER) =>
    `Signature version="1",keyId="${tenancy}/${user}/aa:bb",algorithm="rsa-sha256",headers="date (request-target) host",signature="c2ln"`;
  const routes = (data: Record<string, unknown> = { id: USER, name: "ci-bot", compartmentId: TEN }) =>
    mockFetch({ "https://identity.us-ashburn-1.oraclecloud.com/": () => json(data) });
  const payload = (o: Partial<{ host: string; authorization: string }> = {}) => ({
    userOcid: USER, headers: { host: "identity.us-ashburn-1.oraclecloud.com", authorization: auth(), date: "Fri, 30 Oct 2026 12:00:00 GMT", ...o },
  });

  it("replays the signed request and checks tenancy/username", async () => {
    const m = routes();
    const v = await verifyOci({ tenancyOcid: TEN, allowedUsernames: "ci-bot" }, payload(), deps(m.fetch));
    expect(v.claims.username).toBe("ci-bot");
    expect(m.calls[0]!.url).toBe(`https://identity.us-ashburn-1.oraclecloud.com/20160918/users/${USER}`);
    await rejects(verifyOci({ tenancyOcid: TEN, allowedUsernames: "other" }, payload(), deps(routes().fetch)), "username_not_allowed");
    await rejects(verifyOci({ tenancyOcid: TEN }, payload(), deps(routes({ id: USER, name: "x", compartmentId: "ocid1.tenancy.oc1..other" }).fetch)), "tenancy_not_allowed");
  });
  it("blocks non-OCI hosts and signer mismatches before any request", async () => {
    const m = routes();
    await rejects(verifyOci({ tenancyOcid: TEN }, payload({ host: "evil.com" }), deps(m.fetch)), "ssrf_blocked");
    await rejects(verifyOci({ tenancyOcid: TEN }, payload({ host: "identity.us-ashburn-1.oraclecloud.com.evil.com" }), deps(m.fetch)), "ssrf_blocked");
    await rejects(verifyOci({ tenancyOcid: TEN }, payload({ authorization: auth(TEN, "ocid1.user.oc1..other") }), deps(m.fetch)), "signer_mismatch");
    await rejects(verifyOci({ tenancyOcid: TEN }, payload({ authorization: auth("ocid1.tenancy.oc1..x") }), deps(m.fetch)), "tenancy_not_allowed");
    await rejects(verifyOci({ tenancyOcid: TEN }, { ...payload(), userOcid: "../../evil" }, deps(m.fetch)), "bad_request");
    expect(m.calls).toHaveLength(0);
  });
});

describe("alicloud", () => {
  const p = {
    Action: "GetCallerIdentity", Format: "JSON", Version: "2015-04-01", AccessKeyId: "LTAI", SignatureMethod: "HMAC-SHA1",
    Timestamp: "2026-10-30T12:00:00Z", SignatureVersion: "1.0", SignatureNonce: "n1", Signature: "sig=",
  };
  const ARN = "acs:ram::1234567890123456:role/app";
  const m = () => mockFetch({ "https://sts.aliyuncs.com/": () => json({ Arn: ARN, AccountId: "1234567890123456", UserId: "u" }) });
  it("forwards to the pinned STS host and checks ARN", async () => {
    const mm = m();
    expect((await verifyAliCloud({ allowedArns: ARN }, p, deps(mm.fetch))).subject).toBe(ARN);
    const u = new URL(mm.calls[0]!.url);
    expect(u.host).toBe("sts.aliyuncs.com");
    expect(u.searchParams.get("Signature")).toBe("sig=");
    await rejects(verifyAliCloud({ allowedArns: "acs:ram::1234567890123456:role/other" }, p, deps(m().fetch)), "arn_not_allowed");
  });
  it("rejects unexpected params / actions", async () => {
    await rejects(verifyAliCloud({ allowedArns: ARN }, { ...p, Action: "AssumeRole" }, deps(m().fetch)), "bad_request");
    await rejects(verifyAliCloud({ allowedArns: ARN }, { ...p, Endpoint: "evil" } as typeof p, deps(m().fetch)), "bad_request");
    await rejects(verifyAliCloud({ allowedArns: "" }, p, deps(m().fetch)), "bad_config");
  });
});

describe("ldap", () => {
  it("rejects incomplete config", async () => {
    await rejects(verifyLdap({ url: "ldaps://x", bindDN: "", bindPass: "", searchBase: "", searchFilter: "" }, { username: "a", password: "b" }), "bad_config");
  });
});

// ---------------------------------------------------------------------------------------------------------------

let hasOpenssl = true;
try {
  execFileSync("openssl", ["version"], { stdio: "ignore" });
} catch {
  hasOpenssl = false;
}

describe.skipIf(!hasOpenssl)("tls-cert", () => {
  const pki: Record<string, string> = {};
  beforeAll(() => {
    const dir = mkdtempSync(path.join(tmpdir(), "keysquid-pki-"));
    const o = (...args: string[]) => execFileSync("openssl", args, { cwd: dir, stdio: "pipe" });
    const ext = (name: string, body: string) => {
      writeFileSync(path.join(dir, name), body);
    };
    ext("ca.ext", "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n");
    ext("leaf.ext", "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:api.internal,URI:spiffe://prod/api\n");
    ext("server.ext", "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n");
    const mkCa = (name: string) => o("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.pem`, "-subj", `/CN=${name}`, "-days", "30", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign");
    const mkSigned = (name: string, cn: string, issuer: string, extFile: string) => {
      o("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${cn}`);
      o("x509", "-req", "-in", `${name}.csr`, "-CA", `${issuer}.pem`, "-CAkey", `${issuer}.key`, "-CAcreateserial", "-out", `${name}.pem`, "-days", "10", "-extfile", extFile);
    };
    mkCa("root");
    mkCa("other");
    mkSigned("inter", "inter", "root", "ca.ext");
    mkSigned("leaf", "api-client", "root", "leaf.ext");
    mkSigned("leaf2", "deep-client", "inter", "leaf.ext");
    mkSigned("srv", "server-only", "root", "server.ext");
    for (const n of ["root", "other", "inter", "leaf", "leaf2", "srv"]) pki[n] = readFileSync(path.join(dir, `${n}.pem`), "utf8");
    rmSync(dir, { recursive: true, force: true });
  });
  const d = (): VerifyDeps => ({ now: () => Date.now() });

  it("accepts a cert issued by the CA, with CN/SAN allowlists", async () => {
    const v = await verifyTlsCert({ caCertificate: pki.root!, allowedCommonNames: "api-*", allowedSans: "URI:spiffe://prod/*" }, { clientCertificate: pki.leaf! }, d());
    expect(v.subject).toBe("api-client");
    expect(v.claims.sans).toContain("DNS:api.internal");
  });
  it("accepts URL-encoded PEM (nginx $ssl_client_escaped_cert) and chains via intermediates", async () => {
    await expect(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: encodeURIComponent(pki.leaf!) }, d())).resolves.toBeTruthy();
    await expect(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: pki.leaf2!, intermediates: pki.inter! }, d())).resolves.toBeTruthy();
    await rejects(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: pki.leaf2! }, d()), "untrusted_certificate");
  });
  it("rejects other CA, expired, CN mismatch, CA-as-leaf, serverAuth-only", async () => {
    await rejects(verifyTlsCert({ caCertificate: pki.other! }, { clientCertificate: pki.leaf! }, d()), "untrusted_certificate");
    await rejects(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: pki.leaf! }, { now: () => Date.now() + 60 * 86400_000 }), "cert_expired");
    await rejects(verifyTlsCert({ caCertificate: pki.root!, allowedCommonNames: "admin" }, { clientCertificate: pki.leaf! }, d()), "cn_not_allowed");
    await rejects(verifyTlsCert({ caCertificate: pki.root!, allowedSans: "DNS:other" }, { clientCertificate: pki.leaf! }, d()), "san_not_allowed");
    await rejects(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: pki.root! }, d()), "bad_certificate");
    await rejects(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: pki.srv! }, d()), "bad_certificate");
    await rejects(verifyTlsCert({ caCertificate: pki.root! }, { clientCertificate: "garbage!!" }, d()), "bad_request");
  });
});

// ---------------------------------------------------------------------------------------------------------------

describe("http transport + dispatch", () => {
  it("refuses redirects, oversize bodies, non-https", async () => {
    const redir: FetchLike = async () => new Response(null, { status: 302, headers: { location: "https://evil/" } });
    await rejects(httpRequest("https://a.example/", {}, { fetch: redir }), "upstream_redirect");
    const big: FetchLike = async () => new Response("x".repeat(2000));
    await rejects(httpRequest("https://a.example/", { maxBytes: 1000 }, { fetch: big }), "upstream_too_large");
    await rejects(httpRequest("http://a.example/", {}, { fetch: big }), "bad_url");
    const hang: FetchLike = (_u, init) => new Promise((_, rej) => init.signal?.addEventListener("abort", () => rej(new Error("abort"))));
    await rejects(httpRequest("https://a.example/", {}, { fetch: hang, timeoutMs: 50 }), "upstream_unreachable");
  });
  it("verifyLogin dispatches and rejects unknown methods", async () => {
    const v = await verifyLogin("token", { tokens: [{ sha256: sha("t"), id: "x" }] }, { token: "t" }, deps());
    expect(v.method).toBe("token");
    await rejects(verifyLogin("bogus" as "token", { tokens: [] }, { token: "t" }), "bad_method");
    await rejects(verifyLogin("__proto__" as "token", { tokens: [] }, { token: "t" }), "bad_method");
  });
});
