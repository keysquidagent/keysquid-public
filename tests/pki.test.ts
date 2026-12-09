import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  PolicyError,
  buildCrl,
  buildOcspErrorResponse,
  buildOcspRequest,
  buildOcspResponse,
  buildScepRequest,
  createCa,
  estCaCerts,
  estSimpleEnroll,
  estSimpleReenroll,
  importSignedIntermediate,
  issueCertificate,
  parseCertificate,
  parseCertsOnly,
  parseOcspRequest,
  parseOcspResponse,
  parseScepResponse,
  scepGetCaCaps,
  scepGetCaCert,
  scepPkiOperation,
  staticChallenge,
  verifyChain,
  x509,
  type CaMaterial,
} from "@/lib/pki";
import { generateKeyPairPem, loadPrivateKey } from "@/lib/pki/keys";
import { dnsNameAllowed } from "@/lib/pki/template";
import * as der from "@/lib/pki/der";

const hasOpenssl = (() => {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "keysquid-pki-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));
const w = (name: string, data: string | Uint8Array) => {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, data);
  return p;
};
const ossl = (...args: string[]) => execFileSync("openssl", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

async function makeCsr(cn: string, dns: string[], alg: "EC-P256" | "RSA-2048" = "EC-P256", challenge?: string) {
  const { privateKeyPem } = generateKeyPairPem(alg);
  const k = await loadPrivateKey(privateKeyPem);
  const csr = await x509.Pkcs10CertificateRequestGenerator.create({
    name: `CN=${cn}`,
    keys: { privateKey: k.cryptoKey, publicKey: k.publicCryptoKey },
    signingAlgorithm: k.info.signingAlgorithm,
    extensions: dns.length ? [new x509.SubjectAlternativeNameExtension(dns.map((d) => ({ type: "dns" as const, value: d })))] : [],
    attributes: challenge ? [new x509.ChallengePasswordAttribute(challenge)] : [],
  });
  return { csrPem: csr.toString("pem"), keyPem: privateKeyPem };
}

let root: CaMaterial;
let inter: CaMaterial;

beforeAll(async () => {
  const r = await createCa({ type: "root", subject: { commonName: "Keysquid Test Root", organization: "Keysquid", country: "US" }, keyAlgorithm: "EC-P384", ttlDays: 3650, pathLength: 1 });
  root = { certPem: r.certPem!, keyPem: r.keyPem };
  const i = await createCa({ type: "intermediate", subject: "CN=Keysquid Test Issuing CA, O=Keysquid", keyAlgorithm: "RSA-2048", ttlDays: 1825, parent: root });
  inter = {
    certPem: i.certPem!,
    keyPem: i.keyPem,
    chainPem: i.chainPem,
    crlDistributionPoints: ["http://pki.example.test/crl/issuing.crl"],
    ocspUrls: ["http://pki.example.test/ocsp"],
    caIssuerUrls: ["http://pki.example.test/ca.crt"],
  };
});

describe("CA creation", () => {
  it("creates a self-signed root with CA constraints", () => {
    const info = parseCertificate(root.certPem);
    expect(info.isCa).toBe(true);
    expect(info.pathLength).toBe(1);
    expect(info.selfSigned).toBe(true);
    expect(info.keyUsages).toEqual(expect.arrayContaining(["keyCertSign", "cRLSign"]));
    expect(info.keyAlgorithm).toBe("EC-P384");
    expect(info.subjectKeyId).toBeTruthy();
    expect(info.serialHex).toMatch(/^[0-7][0-9a-f]{31}$/);
  });

  it("creates parent-signed intermediates with derived pathLength", async () => {
    const info = parseCertificate(inter.certPem);
    expect(info.isCa).toBe(true);
    expect(info.pathLength).toBe(0);
    expect(info.issuer).toContain("Keysquid Test Root");
    const v = await verifyChain({ leafPem: inter.certPem, chainPem: inter.chainPem });
    expect(v).toMatchObject({ valid: true });
  });

  it("refuses intermediates beyond the parent's pathLength and validity", async () => {
    await expect(createCa({ type: "intermediate", subject: "CN=Too deep", keyAlgorithm: "EC-P256", ttlDays: 30, parent: inter })).rejects.toThrow(/pathLength/);
    await expect(createCa({ type: "intermediate", subject: "CN=Too long", keyAlgorithm: "EC-P256", ttlDays: 9000, parent: root })).rejects.toThrow(/notAfter/);
  });

  it("supports external signing: CSR → sign elsewhere → importSignedIntermediate", async () => {
    const ext = await createCa({ type: "intermediate", subject: { commonName: "External Int" }, keyAlgorithm: "EC-P256", ttlDays: 365 });
    expect(ext.csrPem).toContain("CERTIFICATE REQUEST");
    expect(ext.certPem).toBeUndefined();
    // "external" parent: sign the CSR with root via raw x509 to simulate another CA
    const csr = new x509.Pkcs10CertificateRequest(ext.csrPem!);
    expect(await csr.verify()).toBe(true);
    const rk = await loadPrivateKey(root.keyPem);
    const rc = new x509.X509Certificate(root.certPem);
    const signed = await x509.X509CertificateGenerator.create({
      subject: csr.subjectName,
      issuer: rc.subjectName,
      publicKey: csr.publicKey,
      signingKey: rk.cryptoKey,
      signingAlgorithm: rk.info.signingAlgorithm,
      notAfter: new Date(Date.now() + 86400e3 * 300),
      extensions: [new x509.BasicConstraintsExtension(true, 0, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true)],
    });
    const imported = await importSignedIntermediate({ keyPem: ext.keyPem, certPem: signed.toString("pem"), chainPem: root.certPem });
    expect(imported.serialHex).toBeTruthy();
    // wrong key is rejected
    const other = generateKeyPairPem("EC-P256");
    await expect(importSignedIntermediate({ keyPem: other.privateKeyPem, certPem: signed.toString("pem"), chainPem: root.certPem })).rejects.toThrow(/does not match/);
    // wrong chain is rejected
    const otherRoot = await createCa({ type: "root", subject: "CN=Other", keyAlgorithm: "EC-P256", ttlDays: 10 });
    await expect(importSignedIntermediate({ keyPem: ext.keyPem, certPem: signed.toString("pem"), chainPem: otherRoot.certPem! })).rejects.toThrow(/chain validation/);
  });

  it.skipIf(!hasOpenssl)("openssl accepts root and intermediate", () => {
    const rp = w("root.pem", root.certPem);
    const ip = w("int.pem", inter.certPem);
    expect(ossl("verify", "-CAfile", rp, ip)).toContain("OK");
    expect(ossl("x509", "-in", ip, "-noout", "-text")).toMatch(/CA:TRUE, pathlen:0/);
  });
});

describe("certificate issuance", () => {
  it("issues with a generated key and all extensions", async () => {
    const res = await issueCertificate({
      ca: inter,
      generateKey: "EC-P256",
      commonName: "api.example.com",
      sans: { dns: ["api.example.com", "www.example.com"], ip: ["10.1.2.3"], email: ["ops@example.com"], uri: ["spiffe://example.com/api"] },
      keyUsages: ["digitalSignature"],
      extendedKeyUsages: ["serverAuth", "clientAuth"],
      ttlDays: 30,
    });
    expect(res.keyPem).toContain("PRIVATE KEY");
    const info = parseCertificate(res.certPem);
    expect(info.sans).toEqual({ dns: ["api.example.com", "www.example.com"], ip: ["10.1.2.3"], email: ["ops@example.com"], uri: ["spiffe://example.com/api"] });
    expect(info.isCa).toBe(false);
    expect(info.extendedKeyUsages).toEqual(["serverAuth", "clientAuth"]);
    expect(info.crlDistributionPoints).toEqual(["http://pki.example.test/crl/issuing.crl"]);
    expect(info.ocspUrls).toEqual(["http://pki.example.test/ocsp"]);
    expect(info.caIssuerUrls).toEqual(["http://pki.example.test/ca.crt"]);
    expect(info.authorityKeyId).toBe(parseCertificate(inter.certPem).subjectKeyId);
    expect(res.serialHex).toBe(info.serialHex);
    expect(res.notAfter.getTime() - res.notBefore.getTime()).toBe(30 * 86400e3);
    const v = await verifyChain({ leafPem: res.certPem, chainPem: res.chainPem });
    expect(v.valid).toBe(true);
    expect(v.path).toHaveLength(3);
    if (hasOpenssl) {
      const out = ossl("verify", "-CAfile", w("r.pem", root.certPem), "-untrusted", w("i.pem", inter.certPem), "-purpose", "sslserver", w("leaf.pem", res.certPem));
      expect(out).toContain("OK");
    }
  });

  it("issues from a CSR, verifying its signature and using its SANs", async () => {
    const { csrPem } = await makeCsr("svc.internal.example.com", ["svc.internal.example.com"]);
    const res = await issueCertificate({ ca: inter, csrPem, ttlDays: 7 });
    const info = parseCertificate(res.certPem);
    expect(info.commonName).toBe("svc.internal.example.com");
    expect(info.sans.dns).toEqual(["svc.internal.example.com"]);
    expect(res.keyPem).toBeUndefined();
  });

  it("rejects CSRs with a bad signature", async () => {
    const { csrPem } = await makeCsr("a.example.com", []);
    const bytes = der.pemDecode(csrPem);
    bytes[bytes.length - 5]! ^= 0xff;
    await expect(issueCertificate({ ca: inter, csrPem: der.pemEncode("CERTIFICATE REQUEST", bytes), ttlDays: 1 })).rejects.toThrow(PolicyError);
  });

  it("rejects TTL beyond CA notAfter and invalid names", async () => {
    await expect(issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "a.example.com", ttlDays: 5000 })).rejects.toThrow(/exceeds CA notAfter/);
    await expect(issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "a.example.com", sans: { dns: ["bad_name.example.com"] }, ttlDays: 1 })).rejects.toThrow(/invalid DNS/);
    await expect(issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "x", keyUsages: ["keyCertSign"], ttlDays: 1 })).rejects.toThrow(/keyCertSign/);
    await expect(issueCertificate({ ca: { ...inter, keyPem: root.keyPem }, generateKey: "EC-P256", commonName: "x", ttlDays: 1 })).rejects.toThrow(/does not match/);
  });

  describe("template enforcement", () => {
    const template = {
      allowedDomains: ["example.com", "*.apps.example.com"],
      allowSubdomains: false,
      allowWildcards: false,
      maxTtlDays: 90,
      allowedKeyUsages: ["digitalSignature", "keyEncipherment"] as const,
      allowedExtendedKeyUsages: ["serverAuth"] as const,
      allowedKeyAlgorithms: ["EC-P256", "RSA-2048"],
    };
    const t = { ...template, allowedKeyUsages: [...template.allowedKeyUsages], allowedExtendedKeyUsages: [...template.allowedExtendedKeyUsages] };
    const base = { generateKey: "EC-P256" as const, ttlDays: 30, extendedKeyUsages: ["serverAuth" as const], template: t };

    it("allows matching names", async () => {
      await expect(issueCertificate({ ca: inter, ...base, commonName: "example.com" })).resolves.toBeTruthy();
      await expect(issueCertificate({ ca: inter, ...base, commonName: "web.apps.example.com", sans: { dns: ["web.apps.example.com"] } })).resolves.toBeTruthy();
    });
    it.each([
      ["sub.example.com (no allowSubdomains)", { commonName: "sub.example.com" }],
      ["deep glob a.b.apps.example.com", { commonName: "a.b.apps.example.com" }],
      ["wildcard when disallowed", { commonName: "*.apps.example.com" }],
      ["foreign SAN", { commonName: "example.com", sans: { dns: ["evil.com"] } }],
      ["suffix trick", { commonName: "notexample.com" }],
      ["IP SAN not allowed", { commonName: "example.com", sans: { ip: ["1.2.3.4"] } }],
      ["email not allowed", { commonName: "example.com", sans: { email: ["a@example.com"] } }],
      ["URI not allowed", { commonName: "example.com", sans: { uri: ["https://example.com"] } }],
      ["TTL above max", { commonName: "example.com", ttlDays: 91 }],
      ["EKU not allowed", { commonName: "example.com", extendedKeyUsages: ["codeSigning" as const] }],
      ["KU not allowed", { commonName: "example.com", keyUsages: ["nonRepudiation" as const] }],
      ["key algorithm", { commonName: "example.com", generateKey: "EC-P384" as const }],
      ["non-DNS CN", { commonName: "Jane Doe" }],
    ])("rejects %s", async (_n, over) => {
      await expect(issueCertificate({ ca: inter, ...base, ...over })).rejects.toThrow(PolicyError);
    });
    it("supports subdomains and wildcards when enabled", async () => {
      const t2 = { ...t, allowSubdomains: true, allowWildcards: true };
      await expect(issueCertificate({ ca: inter, ...base, template: t2, commonName: "a.b.example.com" })).resolves.toBeTruthy();
      await expect(issueCertificate({ ca: inter, ...base, template: t2, commonName: "*.example.com" })).resolves.toBeTruthy();
      await expect(issueCertificate({ ca: inter, ...base, template: t2, commonName: "*.evil.com" })).rejects.toThrow(PolicyError);
    });
    it("matches globs per label", () => {
      expect(dnsNameAllowed("web-1.example.com", { allowedDomains: ["web-*.example.com"] })).toBe(true);
      expect(dnsNameAllowed("web-1.x.example.com", { allowedDomains: ["web-*.example.com"] })).toBe(false);
      expect(dnsNameAllowed("*.example.com", { allowedDomains: ["web-*.example.com"], allowWildcards: true })).toBe(false);
      expect(dnsNameAllowed("API.Example.COM", { allowedDomains: ["api.example.com"] })).toBe(true);
    });
    it("supports IP ranges, email and URI patterns", async () => {
      const t3 = { ...t, allowIpSans: true, allowedIpRanges: ["10.0.0.0/8"], allowedEmails: ["*@example.com"], allowedUriSans: ["spiffe://example.com/*"] };
      await expect(
        issueCertificate({ ca: inter, ...base, template: t3, commonName: "example.com", sans: { dns: ["example.com"], ip: ["10.9.9.9"], email: ["x@example.com"], uri: ["spiffe://example.com/a"] } }),
      ).resolves.toBeTruthy();
      await expect(issueCertificate({ ca: inter, ...base, template: t3, commonName: "example.com", sans: { ip: ["11.0.0.1"] } })).rejects.toThrow(/allowed ranges/);
      await expect(issueCertificate({ ca: inter, ...base, template: t3, commonName: "example.com", sans: { email: ["x@evil.com"] } })).rejects.toThrow(PolicyError);
    });
  });
});

describe("CRL", () => {
  it("builds a signed CRL with reasons", async () => {
    const leaf = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "revoked.example.com", ttlDays: 5 });
    const now = new Date();
    const crl = await buildCrl({
      ca: inter,
      revoked: [
        { serialHex: leaf.serialHex, revokedAt: now, reason: "keyCompromise" },
        { serialHex: "0abc", revokedAt: now },
      ],
      thisUpdate: now,
      nextUpdate: new Date(now.getTime() + 86400e3),
      crlNumber: 42,
    });
    expect(crl.pem).toContain("BEGIN X509 CRL");
    const parsed = new x509.X509Crl(crl.pem);
    expect(await parsed.verify({ publicKey: new x509.X509Certificate(inter.certPem).publicKey })).toBe(true);
    expect(parsed.findRevoked(leaf.serialHex)?.reason).toBe(x509.X509CrlReason.keyCompromise);
    expect(parsed.entries).toHaveLength(2);
    if (hasOpenssl) {
      const out = ossl("crl", "-in", w("c.crl", crl.pem), "-noout", "-text", "-CAfile", w("ci.pem", inter.certPem));
      expect(out).toContain("Key Compromise");
      expect(out).toMatch(/CRL Number:\s*\n\s*42/);
      // openssl verify with CRL check: revoked leaf must fail
      const all = w("crlchain.pem", root.certPem + inter.certPem);
      let failed = false;
      try {
        ossl("verify", "-crl_check", "-CAfile", all, "-CRLfile", w("c2.crl", crl.pem), w("rl.pem", leaf.certPem));
      } catch (e) {
        failed = true;
        expect(String((e as { stdout?: string }).stdout) + String((e as { stderr?: string }).stderr)).toMatch(/revoked/);
      }
      expect(failed).toBe(true);
    }
  });
  it("rejects nextUpdate before thisUpdate", async () => {
    await expect(buildCrl({ ca: inter, revoked: [], thisUpdate: new Date(), nextUpdate: new Date(Date.now() - 1) })).rejects.toThrow();
  });
});

describe("OCSP", () => {
  it("round-trips request → response (good/revoked/unknown, nonce)", async () => {
    const a = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "a.example.com", ttlDays: 5 });
    const b = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "b.example.com", ttlDays: 5 });
    const nonce = crypto.randomBytes(16);
    const reqDer = buildOcspRequest({ issuerCertPem: inter.certPem, serialHexes: [a.serialHex, b.serialHex, "01"], nonce });
    const req = parseOcspRequest(reqDer);
    expect(req.certIds.map((c) => c.serialHex)).toEqual([a.serialHex, b.serialHex, "01"]);
    const revokedAt = new Date(Math.floor(Date.now() / 1000) * 1000 - 5000);
    const resp = await buildOcspResponse({
      ca: inter,
      request: req,
      statuses: (s) => (s === a.serialHex ? "good" : s === b.serialHex ? { status: "revoked", revokedAt, reason: "superseded" } : "unknown"),
      producedAt: new Date(),
      nextUpdate: new Date(Date.now() + 3600e3),
    });
    const parsed = await parseOcspResponse(resp, inter.certPem);
    expect(parsed.signatureValid).toBe(true);
    expect(parsed.responses.map((r) => r.status)).toEqual(["good", "revoked", "unknown"]);
    expect(parsed.responses[1]).toMatchObject({ revokedAt, reasonCode: 4 });
    expect(Buffer.from(parsed.nonce!).equals(Buffer.from(der.octet(nonce)))).toBe(true);
  });

  it("answers unknown for CertIDs of another issuer (sha256 CertID)", async () => {
    const reqDer = buildOcspRequest({ issuerCertPem: root.certPem, serialHexes: ["1234"], hashAlgorithm: "sha256" });
    let called = false;
    const resp = await buildOcspResponse({ ca: inter, request: parseOcspRequest(reqDer), statuses: () => ((called = true), "good"), producedAt: new Date() });
    expect(called).toBe(false);
    expect((await parseOcspResponse(resp)).responses[0]!.status).toBe("unknown");
  });

  it("supports delegated responders and error responses", async () => {
    const responder = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "OCSP Responder", sans: {}, ttlDays: 5, extendedKeyUsages: ["ocspSigning"], keyUsages: ["digitalSignature"], });
    const leaf = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "c.example.com", ttlDays: 5 });
    const req = parseOcspRequest(buildOcspRequest({ issuerCertPem: inter.certPem, serialHexes: [leaf.serialHex] }));
    const resp = await buildOcspResponse({ ca: { certPem: inter.certPem }, responder: { certPem: responder.certPem, keyPem: responder.keyPem! }, request: req, statuses: () => "good", producedAt: new Date() });
    expect((await parseOcspResponse(resp, responder.certPem)).signatureValid).toBe(true);
    await expect(buildOcspResponse({ ca: { certPem: inter.certPem }, responder: { certPem: leaf.certPem, keyPem: leaf.keyPem! }, request: req, statuses: () => "good", producedAt: new Date() })).rejects.toThrow(/OCSPSigning/);
    expect(Buffer.from(buildOcspErrorResponse("malformedRequest")).toString("hex")).toBe("30030a0101");
    expect(() => parseOcspRequest(new Uint8Array([0x30, 0x03, 0x02, 0x01]))).toThrow(/malformed/);
  });

  it.skipIf(!hasOpenssl)("openssl ocsp accepts the response for an openssl-generated request", async () => {
    const leaf = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "d.example.com", ttlDays: 5 });
    const ip = w("oi.pem", inter.certPem);
    const lp = w("ol.pem", leaf.certPem);
    const reqPath = path.join(tmp, "oreq.der");
    ossl("ocsp", "-issuer", ip, "-sha256", "-cert", lp, "-reqout", reqPath);
    const req = parseOcspRequest(new Uint8Array(fs.readFileSync(reqPath)));
    expect(req.nonce).toBeDefined();
    expect(req.certIds[0]!.hashAlgorithm).toBe("sha256");
    const resp = await buildOcspResponse({ ca: inter, request: req, statuses: () => ({ status: "revoked", revokedAt: new Date(Date.now() - 10_000), reason: "keyCompromise" }), producedAt: new Date(), nextUpdate: new Date(Date.now() + 600e3) });
    const rp = w("oresp.der", resp);
    const chain = w("ochain.pem", root.certPem + inter.certPem);
    // -reqin checks the nonce echo; -VAfile trusts the CA as signer
    const out = ossl("ocsp", "-respin", rp, "-reqin", reqPath, "-VAfile", ip, "-CAfile", chain, "-resp_text");
    expect(out).toContain("Cert Status: revoked");
    expect(out).toContain("keyCompromise");
    const out2 = execFileSync("openssl", ["ocsp", "-respin", rp, "-reqin", reqPath, "-VAfile", ip, "-CAfile", chain], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    expect(out2).not.toMatch(/Nonce Verify error/);
    const status = execFileSync("openssl", ["ocsp", "-respin", rp, "-issuer", ip, "-sha256", "-cert", lp, "-CAfile", chain, "-no_nonce"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    expect(status).toMatch(/ol\.pem: revoked/);
  });
});

describe("EST", () => {
  it("serves /cacerts as PKCS#7 certs-only", async () => {
    const res = estCaCerts({ caCertPem: inter.certPem, chainPem: inter.chainPem });
    expect(res.headers["Content-Type"]).toBe("application/pkcs7-mime");
    const certs = parseCertsOnly(new Uint8Array(Buffer.from(res.body, "base64")));
    expect(certs).toHaveLength(2);
    if (hasOpenssl) {
      const out = ossl("pkcs7", "-inform", "DER", "-in", w("cacerts.p7", Buffer.from(res.body, "base64")), "-print_certs", "-noout");
      expect(out).toContain("Keysquid Test Issuing CA");
      expect(out).toContain("Keysquid Test Root");
    }
  });

  it("simpleenroll issues from a base64 PKCS#10 and enforces the template", async () => {
    const { csrPem } = await makeCsr("device1.iot.example.com", ["device1.iot.example.com"]);
    const body = Buffer.from(der.pemDecode(csrPem)).toString("base64").replace(/(.{64})/g, "$1\n");
    const res = await estSimpleEnroll({ body, ca: inter, issue: { ttlDays: 30, template: { allowedDomains: ["*.iot.example.com"] } } });
    expect(res.status).toBe(200);
    expect(res.headers["Content-Type"]).toBe("application/pkcs7-mime; smime-type=certs-only");
    const [cert] = parseCertsOnly(new Uint8Array(Buffer.from(res.body, "base64")));
    expect(parseCertificate(cert!).commonName).toBe("device1.iot.example.com");
    const bad = await makeCsr("evil.example.com", []);
    const r2 = await estSimpleEnroll({ body: Buffer.from(der.pemDecode(bad.csrPem)).toString("base64"), ca: inter, issue: { ttlDays: 30, template: { allowedDomains: ["*.iot.example.com"] } } });
    expect(r2.status).toBe(400);
    expect((await estSimpleEnroll({ body: "not base64!!", ca: inter, issue: { ttlDays: 1 } })).status).toBe(400);
  });

  it("simplereenroll requires identical subject/SAN and a cert from this CA", async () => {
    const first = await makeCsr("device2.iot.example.com", ["device2.iot.example.com"]);
    const issued = await issueCertificate({ ca: inter, csrPem: first.csrPem, useCsrSubject: true, ttlDays: 10 });
    const renew = await makeCsr("device2.iot.example.com", ["device2.iot.example.com"]);
    const body = Buffer.from(der.pemDecode(renew.csrPem)).toString("base64");
    const ok = await estSimpleReenroll({ body, ca: inter, currentCertPem: issued.certPem, issue: { ttlDays: 10 } });
    expect(ok.status).toBe(200);
    const other = await makeCsr("device3.iot.example.com", ["device3.iot.example.com"]);
    const mismatch = await estSimpleReenroll({ body: Buffer.from(der.pemDecode(other.csrPem)).toString("base64"), ca: inter, currentCertPem: issued.certPem, issue: { ttlDays: 10 } });
    expect(mismatch.status).toBe(400);
    const foreign = await createCa({ type: "root", subject: "CN=Foreign", keyAlgorithm: "EC-P256", ttlDays: 10 });
    const foreignCert = await issueCertificate({ ca: { certPem: foreign.certPem!, keyPem: foreign.keyPem }, csrPem: first.csrPem, useCsrSubject: true, ttlDays: 5 });
    expect((await estSimpleReenroll({ body, ca: inter, currentCertPem: foreignCert.certPem, issue: { ttlDays: 10 } })).status).toBe(403);
  });
});

describe("SCEP", () => {
  const cfg = () => ({ ca: inter, verifyChallenge: staticChallenge("s3cret"), issue: { ttlDays: 30, template: { allowedDomains: ["*.scep.example.com"] } } });

  it("GetCACaps / GetCACert", () => {
    expect(scepGetCaCaps().body).toContain("SCEPStandard");
    const single = scepGetCaCert({ caCertPem: inter.certPem });
    expect(single.headers["Content-Type"]).toBe("application/x-x509-ca-cert");
    expect(Buffer.from(single.body).equals(Buffer.from(der.pemDecode(inter.certPem)))).toBe(true);
    const multi = scepGetCaCert({ caCertPem: inter.certPem, chainPem: inter.chainPem });
    expect(multi.headers["Content-Type"]).toBe("application/x-x509-ca-ra-cert");
    expect(parseCertsOnly(multi.body)).toHaveLength(2);
  });

  it("PKCSReq with challenge password issues an encrypted certificate", async () => {
    const { csrPem, keyPem } = await makeCsr("router1.scep.example.com", ["router1.scep.example.com"], "RSA-2048", "s3cret");
    const req = await buildScepRequest({ csrPem, keyPem, recipientCertPem: inter.certPem });
    const res = await scepPkiOperation(cfg(), req.message);
    expect(res.status).toBe(200);
    expect(res.headers["Content-Type"]).toBe("application/x-pki-message");
    expect(res.outcome.status).toBe("success");
    const parsed = await parseScepResponse(res.body, { responderCertPem: inter.certPem, requesterCertPem: req.signerCertPem, requesterKeyPem: keyPem });
    expect(parsed.signatureValid).toBe(true);
    expect(parsed.pkiStatus).toBe(0);
    expect(parsed.transactionId).toBe(req.transactionId);
    expect(Buffer.from(parsed.recipientNonce!).equals(Buffer.from(req.senderNonce))).toBe(true);
    expect(parseCertificate(parsed.certificatesPem[0]!).commonName).toBe("router1.scep.example.com");

    if (hasOpenssl) {
      // Cross-check the CMS encodings with openssl: request
      const env = path.join(tmp, "scep-env.der");
      ossl("cms", "-verify", "-inform", "DER", "-in", w("scep-req.der", req.message), "-noverify", "-out", env);
      const csrOut = path.join(tmp, "scep-csr.der");
      ossl("cms", "-decrypt", "-inform", "DER", "-in", env, "-recip", w("scep-ca.pem", inter.certPem), "-inkey", w("scep-ca.key", inter.keyPem), "-out", csrOut);
      expect(ossl("req", "-inform", "DER", "-in", csrOut, "-noout", "-verify", "-subject")).toContain("router1.scep.example.com");
      // response
      const renv = path.join(tmp, "scep-renv.der");
      ossl("cms", "-verify", "-inform", "DER", "-in", w("scep-resp.der", res.body), "-CAfile", w("scep-chain.pem", root.certPem), "-certfile", w("scep-int.pem", inter.certPem), "-purpose", "any", "-out", renv);
      const p7 = path.join(tmp, "scep-p7.der");
      ossl("cms", "-decrypt", "-inform", "DER", "-in", renv, "-recip", w("scep-rq.pem", req.signerCertPem), "-inkey", w("scep-rq.key", keyPem), "-out", p7);
      expect(ossl("pkcs7", "-inform", "DER", "-in", p7, "-print_certs", "-noout")).toContain("router1.scep.example.com");
    }
  });

  it("rejects a wrong challenge password and policy violations with FAILURE CertReps", async () => {
    const wrong = await makeCsr("router2.scep.example.com", [], "RSA-2048", "guess");
    const req = await buildScepRequest({ csrPem: wrong.csrPem, keyPem: wrong.keyPem, recipientCertPem: inter.certPem, cipher: "des-ede3-cbc" });
    const res = await scepPkiOperation(cfg(), req.message);
    expect(res.outcome).toMatchObject({ status: "failure", reason: expect.stringMatching(/challenge/) });
    const parsed = await parseScepResponse(res.body, { responderCertPem: inter.certPem, requesterCertPem: req.signerCertPem, requesterKeyPem: wrong.keyPem });
    expect(parsed).toMatchObject({ pkiStatus: 2, failInfo: 2, signatureValid: true, certificatesPem: [] });

    const evil = await makeCsr("evil.example.com", [], "RSA-2048", "s3cret");
    const r2 = await scepPkiOperation(cfg(), (await buildScepRequest({ csrPem: evil.csrPem, keyPem: evil.keyPem, recipientCertPem: inter.certPem })).message);
    expect(r2.outcome.status).toBe("failure");
  });

  it("rejects tampered messages", async () => {
    const { csrPem, keyPem } = await makeCsr("router3.scep.example.com", [], "RSA-2048", "s3cret");
    const req = await buildScepRequest({ csrPem, keyPem, recipientCertPem: inter.certPem });
    const tampered = req.message.slice();
    tampered[tampered.length - 3]! ^= 0x01; // signature byte
    const res = await scepPkiOperation(cfg(), tampered);
    expect(res.outcome).toMatchObject({ status: "failure", reason: /signature/ });
    expect((await scepPkiOperation(cfg(), new Uint8Array([1, 2, 3]))).status).toBe(400);
  });

  it("RenewalReq is authenticated by an existing certificate AND the challenge, and refused once revoked", async () => {
    const first = await makeCsr("router4.scep.example.com", [], "RSA-2048");
    const issued = await issueCertificate({ ca: inter, csrPem: first.csrPem, useCsrSubject: true, ttlDays: 5 });
    const next = await makeCsr("router4.scep.example.com", [], "RSA-2048", "s3cret");
    const req = await buildScepRequest({ csrPem: next.csrPem, keyPem: first.keyPem, recipientCertPem: inter.certPem, messageType: 17, signerCertPem: issued.certPem });
    expect((await scepPkiOperation(cfg(), req.message)).outcome.status).toBe("success");
    expect((await scepPkiOperation({ ...cfg(), verifyChallenge: () => false }, req.message)).outcome.status).toBe("failure");
    expect((await scepPkiOperation({ ...cfg(), isRevoked: async () => true }, req.message)).outcome.status).toBe("failure");
  });

  it("never copies extra RDNs from a CSR into the subject", async () => {
    const { csrPem } = await makeCsr("router5.scep.example.com", [], "RSA-2048");
    const r = await issueCertificate({ ca: inter, csrPem, useCsrSubject: true, ttlDays: 5 });
    expect(new x509.X509Certificate(r.certPem).subject).toBe("CN=router5.scep.example.com");
  });
});

describe("chain validation", () => {
  it("detects expired, untrusted and wrong-issuer chains", async () => {
    const leaf = await issueCertificate({ ca: inter, generateKey: "EC-P256", commonName: "v.example.com", ttlDays: 2 });
    expect((await verifyChain({ leafPem: leaf.certPem, chainPem: leaf.chainPem, now: new Date(Date.now() + 5 * 86400e3) })).errors.join()).toMatch(/expired/);
    const other = await createCa({ type: "root", subject: "CN=Other Root", keyAlgorithm: "EC-P256", ttlDays: 10 });
    const r = await verifyChain({ leafPem: leaf.certPem, chainPem: leaf.chainPem, trustedRootsPem: other.certPem });
    expect(r.valid).toBe(false);
    const r2 = await verifyChain({ leafPem: leaf.certPem, chainPem: inter.certPem });
    expect(r2.valid).toBe(false);
    const r3 = await verifyChain({ leafPem: leaf.certPem, chainPem: inter.certPem, trustedRootsPem: root.certPem });
    expect(r3.valid).toBe(true);
  });
});

// ------------------------------------------------------------------ ACME
import { AcmeServer, MemoryAcmeStorage, type AcmeResponse } from "@/lib/pki";
import { b64url, jwkThumbprint, signHmacJws, signJws } from "@/lib/pki/acme";

describe("ACME (RFC 8555)", () => {
  const base = "https://pki.example.test/acme/ca1";
  type Alg = "ES256" | "RS256";
  type PostOpts = { useJwk?: boolean; nonce?: string; url?: string; key?: crypto.KeyObject; header?: Record<string, unknown> };

  function setup(opts: { eab?: Uint8Array; tos?: string } = {}) {
    const storage = new MemoryAcmeStorage();
    const http = new Map<string, string>(); // `${domain}/${token}` -> body
    const dns = new Map<string, string[]>();
    const revoked: string[] = [];
    const server = new AcmeServer({
      baseUrl: base,
      storage,
      validators: {
        http01: async (d, t) => {
          const v = http.get(`${d}/${t}`);
          if (v === undefined) throw new Error("404");
          return v;
        },
        dns01: async (n) => dns.get(n) ?? [],
      },
      issue: async ({ csrPem }) => issueCertificate({ ca: inter, csrPem, ttlDays: 30, extendedKeyUsages: ["serverAuth"] }),
      onRevoke: async (c) => void revoked.push(c.serialHex),
      authorizeIdentifiers: async (_a, ids) => (ids.some((i) => i.value.endsWith("forbidden.test")) ? "forbidden domain" : undefined),
      externalAccountBinding: opts.eab ? { required: true, getHmacKey: async (kid) => (kid === "kid-1" ? opts.eab! : null) } : undefined,
      termsOfService: opts.tos,
    });
    return { server, storage, http, dns, revoked };
  }

  function client(server: AcmeServer, alg: Alg = "ES256") {
    const kp = alg === "ES256" ? crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }) : crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = kp.publicKey.export({ format: "jwk" }) as JsonWebKey;
    const c = {
      kid: undefined as string | undefined,
      jwk,
      privateKey: kp.privateKey,
      async nonce() {
        const r = await server.handle({ method: "HEAD", path: "/new-nonce" });
        return r.headers["Replay-Nonce"]!;
      },
      body(path: string, payload: unknown, o: PostOpts = {}): Promise<string> {
        return (async () => {
          const header: Record<string, unknown> = { nonce: o.nonce ?? (await c.nonce()), url: o.url ?? `${base}${path}` };
          if (o.useJwk || !c.kid) header.jwk = jwk;
          else header.kid = c.kid;
          Object.assign(header, o.header);
          return JSON.stringify(signJws({ header, payload, privateKey: o.key ?? kp.privateKey, alg }));
        })();
      },
      async post(path: string, payload: unknown, o: PostOpts = {}): Promise<AcmeResponse> {
        return server.handle({ method: "POST", path, headers: { "content-type": "application/jose+json" }, body: await c.body(path, payload, o) });
      },
    };
    return c;
  }
  const rel = (url: string) => url.slice(base.length);

  async function account(server: AcmeServer, alg: Alg = "ES256", extra: Record<string, unknown> = {}) {
    const c = client(server, alg);
    const r = await c.post("/new-account", { termsOfServiceAgreed: true, contact: ["mailto:ops@example.com"], ...extra }, { useJwk: true });
    expect(r.status).toBe(201);
    c.kid = r.headers.Location;
    return c;
  }

  it("serves the directory and nonces", async () => {
    const { server } = setup();
    const d = await server.handle({ method: "GET", path: "/directory" });
    expect(d.body).toMatchObject({ newNonce: `${base}/new-nonce`, newAccount: `${base}/new-account`, newOrder: `${base}/new-order`, revokeCert: `${base}/revoke-cert`, keyChange: `${base}/key-change` });
    const n = await server.handle({ method: "GET", path: "/new-nonce" });
    expect(n.status).toBe(204);
    expect(n.headers["Replay-Nonce"]).toMatch(/^[A-Za-z0-9_-]{20,}$/);
    expect(n.headers["Cache-Control"]).toBe("no-store");
  });

  it.each(["ES256", "RS256"] as const)("full http-01 issuance flow with %s account key", async (alg) => {
    const { server, http, revoked } = setup();
    const c = await account(server, alg);

    const o = await c.post("/new-order", { identifiers: [{ type: "dns", value: "www.example.org" }, { type: "dns", value: "example.org" }] });
    expect(o.status).toBe(201);
    const order = o.body as { status: string; authorizations: string[]; finalize: string };
    expect(order.status).toBe("pending");
    expect(order.authorizations).toHaveLength(2);

    for (const authzUrl of order.authorizations) {
      const a = await c.post(rel(authzUrl), "");
      const authz = a.body as { identifier: { value: string }; challenges: { type: string; url: string; token: string }[] };
      const ch = authz.challenges.find((x) => x.type === "http-01")!;
      const keyAuth = `${ch.token}.${jwkThumbprint(c.jwk)}`;
      http.set(`${authz.identifier.value}/${ch.token}`, `${keyAuth}\n`);
      const r = await c.post(rel(ch.url), {});
      expect(r.status).toBe(200);
      expect(r.body).toMatchObject({ status: "valid" });
      expect(r.headers.Link).toContain('rel="up"');
    }
    const ready = await c.post(rel(o.headers.Location!), "");
    expect(ready.body).toMatchObject({ status: "ready" });

    // finalize with a CSR whose identifiers differ → badCSR
    const wrong = await makeCsr("example.org", ["example.org"]);
    const bad = await c.post(rel(order.finalize), { csr: b64url.encode(der.pemDecode(wrong.csrPem)) });
    expect(bad.status).toBe(400);
    expect((bad.body as { type: string }).type).toBe("urn:ietf:params:acme:error:badCSR");

    const good = await makeCsr("example.org", ["example.org", "www.example.org"]);
    const fin = await c.post(rel(order.finalize), { csr: b64url.encode(der.pemDecode(good.csrPem)) });
    expect(fin.status).toBe(200);
    const done = fin.body as { status: string; certificate: string };
    expect(done.status).toBe("valid");
    const cert = await c.post(rel(done.certificate), "");
    expect(cert.headers["Content-Type"]).toBe("application/pem-certificate-chain");
    const pems = splitPem(cert.body as string);
    expect(pems).toHaveLength(3);
    expect((await verifyChain({ leafPem: pems[0]!, chainPem: pems.slice(1).join("") })).valid).toBe(true);
    expect(parseCertificate(pems[0]!).sans.dns.sort()).toEqual(["example.org", "www.example.org"]);

    // orders list
    const list = await c.post(rel(`${c.kid}/orders`), "");
    expect((list.body as { orders: string[] }).orders).toHaveLength(1);

    // revoke by account, then again → alreadyRevoked
    const certDer = b64url.encode(der.pemDecode(pems[0]!));
    const rv = await c.post("/revoke-cert", { certificate: certDer, reason: 1 });
    expect(rv.status).toBe(200);
    expect(revoked).toEqual([parseCertificate(pems[0]!).serialHex]);
    const rv2 = await c.post("/revoke-cert", { certificate: certDer });
    expect((rv2.body as { type: string }).type).toContain("alreadyRevoked");
  });

  it("dns-01 for wildcard identifiers; revocation with the certificate key", async () => {
    const { server, dns } = setup();
    const c = await account(server);
    const o = await c.post("/new-order", { identifiers: [{ type: "dns", value: "*.wild.example.org" }] });
    const order = o.body as { authorizations: string[]; finalize: string };
    const a = await c.post(rel(order.authorizations[0]!), "");
    const authz = a.body as { wildcard: boolean; identifier: { value: string }; challenges: { type: string; url: string; token: string }[] };
    expect(authz.wildcard).toBe(true);
    expect(authz.identifier.value).toBe("wild.example.org");
    expect(authz.challenges.map((x) => x.type)).toEqual(["dns-01"]);
    const ch = authz.challenges[0]!;
    const txt = b64url.encode(crypto.createHash("sha256").update(`${ch.token}.${jwkThumbprint(c.jwk)}`).digest());
    dns.set("_acme-challenge.wild.example.org", ["unrelated", txt]);
    expect((await c.post(rel(ch.url), {})).body).toMatchObject({ status: "valid" });
    const csr = await makeCsr("*.wild.example.org", ["*.wild.example.org"]);
    const fin = await c.post(rel(order.finalize), { csr: b64url.encode(der.pemDecode(csr.csrPem)) });
    expect(fin.body).toMatchObject({ status: "valid" });
    const pem = splitPem((await c.post(rel((fin.body as { certificate: string }).certificate), "")).body as string)[0]!;

    // revoke using the certificate key (jwk mode)
    const certKey = crypto.createPrivateKey(csr.keyPem);
    const certJwk = crypto.createPublicKey(certKey).export({ format: "jwk" }) as JsonWebKey;
    const nonce = (await server.handle({ method: "HEAD", path: "/new-nonce" })).headers["Replay-Nonce"]!;
    const body = JSON.stringify(signJws({ header: { nonce, url: `${base}/revoke-cert`, jwk: certJwk }, payload: { certificate: b64url.encode(der.pemDecode(pem)) }, privateKey: certKey, alg: "ES256" }));
    const r = await server.handle({ method: "POST", path: "/revoke-cert", body });
    expect(r.status).toBe(200);
  });

  it("fails challenges with a wrong key authorization and invalidates the order", async () => {
    const { server, http } = setup();
    const c = await account(server);
    const o = await c.post("/new-order", { identifiers: [{ type: "dns", value: "fail.example.org" }] });
    const order = o.body as { authorizations: string[]; finalize: string };
    const authz = (await c.post(rel(order.authorizations[0]!), "")).body as { challenges: { type: string; url: string; token: string }[] };
    const ch = authz.challenges.find((x) => x.type === "http-01")!;
    http.set(`fail.example.org/${ch.token}`, `${ch.token}.wrongthumbprint`);
    const r = await c.post(rel(ch.url), {});
    expect(r.body).toMatchObject({ status: "invalid", error: { type: "urn:ietf:params:acme:error:incorrectResponse" } });
    expect((await c.post(rel(o.headers.Location!), "")).body).toMatchObject({ status: "invalid" });
    const csr = await makeCsr("fail.example.org", ["fail.example.org"]);
    const fin = await c.post(rel(order.finalize), { csr: b64url.encode(der.pemDecode(csr.csrPem)) });
    expect(fin.status).toBe(403);
    expect((fin.body as { type: string }).type).toContain("orderNotReady");
  });

  describe("JWS validation", () => {
    it("rejects nonce replay and unknown nonces", async () => {
      const { server } = setup();
      const c = await account(server);
      const nonce = await c.nonce();
      const first = await c.post("/new-order", { identifiers: [{ type: "dns", value: "a.example.org" }] }, { nonce });
      expect(first.status).toBe(201);
      const replay = await c.post("/new-order", { identifiers: [{ type: "dns", value: "a.example.org" }] }, { nonce });
      expect(replay.status).toBe(400);
      expect((replay.body as { type: string }).type).toBe("urn:ietf:params:acme:error:badNonce");
      expect(replay.headers["Replay-Nonce"]).toBeTruthy();
      const bogus = await c.post("/new-order", { identifiers: [{ type: "dns", value: "a.example.org" }] }, { nonce: "bogus" });
      expect((bogus.body as { type: string }).type).toContain("badNonce");
    });

    it("rejects url mismatch, bad signatures, wrong algs, and kid/jwk misuse", async () => {
      const { server } = setup();
      const c = await account(server);
      const url = await c.post("/new-order", { identifiers: [] }, { url: `${base}/new-account` });
      expect((url.body as { type: string }).type).toContain("unauthorized");

      const other = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
      const sig = await c.post("/new-order", { identifiers: [{ type: "dns", value: "a.example.org" }] }, { key: other });
      expect((sig.body as { detail: string }).detail).toMatch(/signature/);

      // jwk on a kid-only endpoint
      const jwkOnOrder = await c.post("/new-order", { identifiers: [{ type: "dns", value: "a.example.org" }] }, { useJwk: true });
      expect((jwkOnOrder.body as { detail: string }).detail).toMatch(/kid/);
      // kid on newAccount
      const kidOnNew = await c.post("/new-account", {});
      expect(kidOnNew.status).toBe(400);
      // both jwk and kid
      const both = await c.post("/new-order", {}, { header: { jwk: c.jwk } });
      expect((both.body as { detail: string }).detail).toMatch(/exactly one/);

      // alg none / HS256
      for (const alg of ["none", "HS256", "ES384"]) {
        const nonce = await c.nonce();
        const prot = b64url.encode(JSON.stringify({ alg, kid: c.kid, nonce, url: `${base}/new-order` }));
        const r = await server.handle({ method: "POST", path: "/new-order", body: JSON.stringify({ protected: prot, payload: b64url.encode("{}"), signature: "" }) });
        expect((r.body as { type: string }).type).toContain("badSignatureAlgorithm");
        expect((r.body as { algorithms: string[] }).algorithms).toEqual(["ES256", "RS256"]);
      }
      // unprotected header
      const raw = JSON.parse(await c.body("/new-order", {}));
      const unprot = await server.handle({ method: "POST", path: "/new-order", body: JSON.stringify({ ...raw, header: { kid: "x" } }) });
      expect((unprot.body as { detail: string }).detail).toMatch(/unprotected/);
      // wrong content type
      const ct = await server.handle({ method: "POST", path: "/new-order", headers: { "Content-Type": "application/json" }, body: await c.body("/new-order", {}) });
      expect(ct.status).toBe(415);
      // private key in jwk rejected
      const priv = c.privateKey.export({ format: "jwk" });
      const pk = await c.post("/new-account", {}, { useJwk: true, header: { jwk: priv } });
      expect((pk.body as { type: string }).type).toContain("badPublicKey");
    });

    it("isolates accounts from each other's resources", async () => {
      const { server } = setup();
      const a = await account(server);
      const b = await account(server);
      const o = await a.post("/new-order", { identifiers: [{ type: "dns", value: "iso.example.org" }] });
      const order = o.body as { authorizations: string[] };
      expect((await b.post(rel(o.headers.Location!), "")).status).toBe(403);
      expect((await b.post(rel(order.authorizations[0]!), "")).status).toBe(403);
      expect((await b.post(rel(a.kid!), "")).status).toBe(403);
    });
  });

  it("account lifecycle: existing lookup, onlyReturnExisting, contacts, deactivation, key change", async () => {
    const { server } = setup({ tos: "https://example.test/tos" });
    const fresh = client(server);
    const noTos = await fresh.post("/new-account", { contact: ["mailto:a@example.com"] }, { useJwk: true });
    expect(noTos.status).toBe(400);
    const missing = await fresh.post("/new-account", { onlyReturnExisting: true }, { useJwk: true });
    expect((missing.body as { type: string }).type).toContain("accountDoesNotExist");
    const badContact = await fresh.post("/new-account", { termsOfServiceAgreed: true, contact: ["tel:+1555"] }, { useJwk: true });
    expect((badContact.body as { type: string }).type).toContain("invalidContact");
    const c = await account(server);
    const again = await c.post("/new-account", { onlyReturnExisting: true }, { useJwk: true });
    expect(again.status).toBe(200);
    expect(again.headers.Location).toBe(c.kid);

    // key rollover
    const newKp = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const newJwk = newKp.publicKey.export({ format: "jwk" }) as JsonWebKey;
    const inner = signJws({ header: { jwk: newJwk, url: `${base}/key-change` }, payload: { account: c.kid, oldKey: c.jwk }, privateKey: newKp.privateKey, alg: "ES256" });
    const kc = await c.post("/key-change", inner);
    expect(kc.status).toBe(200);
    // old key no longer works; new key does
    expect((await c.post(rel(c.kid!), "")).status).toBe(400);
    const r = await c.post(rel(c.kid!), "", { key: newKp.privateKey });
    expect(r.status).toBe(200);

    // deactivate → further requests unauthorized
    const d = await c.post(rel(c.kid!), { status: "deactivated" }, { key: newKp.privateKey });
    expect(d.body).toMatchObject({ status: "deactivated" });
    const after = await c.post("/new-order", { identifiers: [{ type: "dns", value: "x.example.org" }] }, { key: newKp.privateKey });
    expect(after.status).toBe(403);
  });

  it("enforces external account binding", async () => {
    const hmac = crypto.randomBytes(32);
    const { server } = setup({ eab: hmac });
    const d = await server.handle({ method: "GET", path: "/directory" });
    expect((d.body as { meta: { externalAccountRequired: boolean } }).meta.externalAccountRequired).toBe(true);
    const c = client(server);
    const none = await c.post("/new-account", { termsOfServiceAgreed: true }, { useJwk: true });
    expect((none.body as { type: string }).type).toContain("externalAccountRequired");
    const eab = (key: Uint8Array, kid = "kid-1", payloadJwk = c.jwk) => signHmacJws({ header: { kid, url: `${base}/new-account` }, payload: payloadJwk, key });
    const wrongKey = await c.post("/new-account", { externalAccountBinding: eab(crypto.randomBytes(32)) }, { useJwk: true });
    expect(wrongKey.status).toBe(401);
    const wrongKid = await c.post("/new-account", { externalAccountBinding: eab(hmac, "nope") }, { useJwk: true });
    expect(wrongKid.status).toBe(401);
    const otherJwk = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ format: "jwk" }) as JsonWebKey;
    const mismatch = await c.post("/new-account", { externalAccountBinding: eab(hmac, "kid-1", otherJwk) }, { useJwk: true });
    expect(mismatch.status).toBe(400);
    const ok = await c.post("/new-account", { externalAccountBinding: eab(hmac) }, { useJwk: true });
    expect(ok.status).toBe(201);
  });

  it("rejects bad identifiers and policy-denied names", async () => {
    const { server } = setup();
    const c = await account(server);
    expect(((await c.post("/new-order", { identifiers: [{ type: "dns", value: "bad_name.example" }] })).body as { type: string }).type).toContain("rejectedIdentifier");
    expect(((await c.post("/new-order", { identifiers: [{ type: "ip", value: "1.2.3.4" }] })).body as { type: string }).type).toContain("unsupportedIdentifier");
    expect(((await c.post("/new-order", { identifiers: [{ type: "dns", value: "x.forbidden.test" }] })).body as { type: string }).type).toContain("rejectedIdentifier");
    expect((await c.post("/new-order", { identifiers: [] })).status).toBe(400);
  });
});

function splitPem(s: string): string[] {
  return (s.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? []).map((x) => `${x}\n`);
}
