import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  createSshCa,
  formatSshPublicKey,
  loadSshPrivateKey,
  parseSshCertificate,
  parseSshPublicKey,
  signSshCertificate,
  sshFingerprint,
  verifySshCertificate,
  type SshCaAlgorithm,
} from "@/lib/ssh-ca";

const hasSshKeygen = (() => {
  try {
    execFileSync("which", ["ssh-keygen"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "keysquid-ssh-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));
let n = 0;
const write = (content: string, name = `f${n++}`, mode = 0o600) => {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, content, { mode });
  return p;
};
const keygen = (...args: string[]) => execFileSync("ssh-keygen", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

function subjectKey(kind: "ed25519" | "rsa" | "ecdsa-p256" | "ecdsa-p384") {
  const k =
    kind === "ed25519"
      ? crypto.generateKeyPairSync("ed25519")
      : kind === "rsa"
        ? crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
        : crypto.generateKeyPairSync("ec", { namedCurve: kind === "ecdsa-p256" ? "P-256" : "P-384" });
  return { ...k, line: formatSshPublicKey(k.publicKey, "user@laptop") };
}

const caAlgs: SshCaAlgorithm[] = ["ed25519", "rsa-4096", "ecdsa-p256"];
const cas = Object.fromEntries(caAlgs.map((a) => [a, createSshCa({ algorithm: a })])) as Record<SshCaAlgorithm, ReturnType<typeof createSshCa>>;

describe("SSH CA keys", () => {
  it.each(caAlgs)("createSshCa(%s) returns consistent PKCS#8, OpenSSH and public key", (alg) => {
    const ca = cas[alg];
    expect(ca.privateKeyPem).toContain("BEGIN PRIVATE KEY");
    expect(ca.privateKeyOpenSsh).toContain("BEGIN OPENSSH PRIVATE KEY");
    const prefix = { ed25519: "ssh-ed25519 ", "rsa-4096": "ssh-rsa ", "ecdsa-p256": "ecdsa-sha2-nistp256 " }[alg];
    expect(ca.publicKey.startsWith(prefix)).toBe(true);
    // both private encodings load to the same key
    const a = formatSshPublicKey(loadSshPrivateKey(ca.privateKeyPem));
    const b = formatSshPublicKey(loadSshPrivateKey(ca.privateKeyOpenSsh));
    expect(a).toBe(b);
    expect(ca.publicKey.startsWith(a)).toBe(true);
    expect(ca.fingerprint).toBe(sshFingerprint(ca.publicKey));
    // and signatures made from the OpenSSH form verify with the public key
    const msg = Buffer.from("hello");
    const k = loadSshPrivateKey(ca.privateKeyOpenSsh);
    const pub = parseSshPublicKey(ca.publicKey).keyObject;
    const h = alg === "ed25519" ? null : "sha256";
    expect(crypto.verify(h, msg, pub, crypto.sign(h, msg, k))).toBe(true);
  });

  it.skipIf(!hasSshKeygen)("ssh-keygen reads our OpenSSH private keys and agrees on fingerprints", () => {
    for (const alg of caAlgs) {
      const ca = cas[alg];
      const p = write(ca.privateKeyOpenSsh);
      const derived = keygen("-y", "-f", p).trim();
      expect(ca.publicKey.startsWith(derived)).toBe(true);
      const fp = keygen("-l", "-E", "sha256", "-f", write(ca.publicKey));
      expect(fp).toContain(ca.fingerprint);
    }
  });

  it("rejects malformed and weak public keys", () => {
    expect(() => parseSshPublicKey("ssh-ed25519 AAAA")).toThrow();
    const weak = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
    expect(() => formatSshPublicKey(weak.publicKey)).toThrow(/2048/);
    const ed = subjectKey("ed25519");
    expect(() => parseSshPublicKey(ed.line.replace("ssh-ed25519", "ssh-rsa"))).toThrow(/does not match/);
  });
});

describe("SSH certificate signing", () => {
  const now = Math.floor(Date.now() / 1000);
  const combos = caAlgs.flatMap((ca) => (["ed25519", "rsa", "ecdsa-p256", "ecdsa-p384"] as const).map((s) => [ca, s] as const));

  it.each(combos)("CA %s signs %s subject keys; parse + verify round-trips", (caAlg, subj) => {
    const ca = cas[caAlg];
    const sk = subjectKey(subj);
    const res = signSshCertificate({
      caPrivateKey: caAlg === "ed25519" ? ca.privateKeyOpenSsh : ca.privateKeyPem,
      publicKey: sk.line,
      certType: "user",
      keyId: "alice@example.com",
      principals: ["alice", "deploy"],
      validAfter: now - 60,
      validBefore: now + 3600,
      criticalOptions: { "force-command": "/usr/bin/whoami", "source-address": "10.0.0.0/8,192.168.1.10" },
      extensions: ["permit-pty", "permit-agent-forwarding"],
      serial: 42,
    });
    const expectedType = { ed25519: "ssh-ed25519", rsa: "ssh-rsa", "ecdsa-p256": "ecdsa-sha2-nistp256", "ecdsa-p384": "ecdsa-sha2-nistp384" }[subj];
    expect(res.certificate.startsWith(`${expectedType}-cert-v01@openssh.com `)).toBe(true);
    const parsed = parseSshCertificate(res.certificate);
    expect(parsed).toMatchObject({
      certType: "user",
      keyId: "alice@example.com",
      principals: ["alice", "deploy"],
      serial: 42n,
      validAfter: BigInt(now - 60),
      validBefore: BigInt(now + 3600),
      criticalOptions: { "force-command": "/usr/bin/whoami", "source-address": "10.0.0.0/8,192.168.1.10" },
      extensions: { "permit-agent-forwarding": "", "permit-pty": "" },
      signatureValid: true,
      caFingerprint: ca.fingerprint,
    });
    expect(parsed.signatureAlgorithm).toBe({ ed25519: "ssh-ed25519", "rsa-4096": "rsa-sha2-512", "ecdsa-p256": "ecdsa-sha2-nistp256" }[caAlg]);
    expect(sk.line.startsWith(parsed.publicKey)).toBe(true);
    expect(verifySshCertificate(res.certificate, { caPublicKey: ca.publicKey, certType: "user", principal: "alice" }).valid).toBe(true);

    if (hasSshKeygen) {
      const out = keygen("-L", "-f", write(res.certificate, `c${n++}-cert.pub`));
      expect(out).toContain(`Type: ${expectedType}-cert-v01@openssh.com user certificate`);
      expect(out).toContain(`Signing CA: `);
      expect(out).toContain(ca.fingerprint);
      expect(out).toContain('Key ID: "alice@example.com"');
      expect(out).toContain("Serial: 42");
      expect(out).toMatch(/Principals:\s*\n\s*alice\n\s*deploy/);
      expect(out).toMatch(/force-command \/usr\/bin\/whoami/);
      expect(out).toMatch(/source-address 10\.0\.0\.0\/8,192\.168\.1\.10/);
      expect(out).toMatch(/Extensions:\s*\n\s*permit-agent-forwarding\n\s*permit-pty/);
    }
  });

  it("host certificates with forever validity", () => {
    const sk = subjectKey("ed25519");
    const res = signSshCertificate({
      caPrivateKey: cas["rsa-4096"].privateKeyPem,
      publicKey: sk.line,
      certType: "host",
      keyId: "web01",
      principals: ["web01.example.com", "10.0.0.5"],
      validAfter: 0,
      validBefore: "forever",
      rsaSignatureAlgorithm: "rsa-sha2-256",
    });
    const parsed = parseSshCertificate(res.certificate);
    expect(parsed.certType).toBe("host");
    expect(parsed.extensions).toEqual({});
    expect(parsed.validBefore).toBe(0xffffffffffffffffn);
    expect(parsed.signatureAlgorithm).toBe("rsa-sha2-256");
    expect(parsed.signatureValid).toBe(true);
    if (hasSshKeygen) {
      const out = keygen("-L", "-f", write(res.certificate, `h${n++}-cert.pub`));
      expect(out).toContain("host certificate");
      expect(out).toContain("Valid: forever");
    }
  });

  it("defaults user extensions to ssh-keygen's set and serials to random", () => {
    const sk = subjectKey("ed25519");
    const res = signSshCertificate({ caPrivateKey: cas.ed25519.privateKeyPem, publicKey: sk.line, certType: "user", keyId: "k", principals: ["u"], validAfter: now, validBefore: now + 60 });
    expect(Object.keys(parseSshCertificate(res.certificate).extensions)).toEqual(["permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"]);
    const res2 = signSshCertificate({ caPrivateKey: cas.ed25519.privateKeyPem, publicKey: sk.line, certType: "user", keyId: "k", principals: ["u"], validAfter: now, validBefore: now + 60 });
    expect(res.serial).not.toBe(res2.serial);
  });

  it.each([
    ["no principals", { principals: [] }],
    ["bad principal", { principals: ["a b"] }],
    ["inverted validity", { validAfter: now + 10, validBefore: now }],
    ["empty keyId", { keyId: "" }],
    ["unknown extension", { extensions: ["permit-everything"] }],
    ["unknown critical option", { criticalOptions: { "run-as-root": "yes" } }],
    ["bad source-address", { criticalOptions: { "source-address": "10.0.0.0/33" } }],
    ["host cert with critical options", { certType: "host" as const, criticalOptions: { "force-command": "x" } }],
    ["host cert with user extension", { certType: "host" as const, extensions: ["permit-pty"] }],
    ["CA key as subject", { publicKey: cas.ed25519.publicKey }],
    ["certificate as subject key", { publicKey: "ssh-ed25519-cert-v01@openssh.com AAAA" }],
  ])("rejects %s", (_name, over) => {
    const sk = subjectKey("ed25519");
    expect(() =>
      signSshCertificate({ caPrivateKey: cas.ed25519.privateKeyPem, publicKey: sk.line, certType: "user", keyId: "k", principals: ["u"], validAfter: now, validBefore: now + 60, ...over }),
    ).toThrow();
  });

  it("allows custom @-namespaced extensions with data and empty principals when opted in", () => {
    const sk = subjectKey("ed25519");
    const res = signSshCertificate({
      caPrivateKey: cas.ed25519.privateKeyPem,
      publicKey: sk.line,
      certType: "user",
      keyId: "k",
      principals: [],
      allowAnyPrincipal: true,
      validAfter: now,
      validBefore: now + 60,
      extensions: { "login@keysquid.com": "alice", "permit-pty": "" },
    });
    expect(parseSshCertificate(res.certificate).extensions).toEqual({ "login@keysquid.com": "alice", "permit-pty": "" });
  });

  it("verifySshCertificate detects tampering, wrong CA, expiry and principal mismatch", () => {
    const sk = subjectKey("ed25519");
    const res = signSshCertificate({ caPrivateKey: cas.ed25519.privateKeyPem, publicKey: sk.line, certType: "user", keyId: "k", principals: ["alice"], validAfter: now - 10, validBefore: now + 60 });
    const [t, b64, c] = res.certificate.split(" ");
    const blob = Buffer.from(b64!, "base64");
    // flip a byte inside the key id region (well before the signature)
    const idx = blob.indexOf(Buffer.from("alice"));
    blob[idx]! ^= 0x01;
    const tampered = `${t} ${blob.toString("base64")} ${c}`;
    expect(parseSshCertificate(tampered).signatureValid).toBe(false);
    expect(verifySshCertificate(res.certificate, { caPublicKey: cas["rsa-4096"].publicKey }).errors).toContain("signed by an untrusted CA");
    expect(verifySshCertificate(res.certificate, { caPublicKey: cas.ed25519.publicKey, now: new Date((now + 120) * 1000) }).errors).toContain("expired");
    expect(verifySshCertificate(res.certificate, { caPublicKey: cas.ed25519.publicKey, principal: "root" }).errors).toContain("principal not listed");
    expect(verifySshCertificate(res.certificate, { caPublicKey: cas.ed25519.publicKey, certType: "host" }).valid).toBe(false);
  });

  it.skipIf(!hasSshKeygen)("parses and verifies certificates produced by ssh-keygen -s", () => {
    for (const alg of caAlgs) {
      const ca = cas[alg];
      const caPath = write(ca.privateKeyOpenSsh, `ca-${alg}`);
      const sk = subjectKey("ecdsa-p256");
      const pubPath = path.join(tmp, `sub-${alg}.pub`);
      fs.writeFileSync(pubPath, `${sk.line}\n`);
      keygen("-s", caPath, "-I", "interop-id", "-n", "bob,carol", "-V", "+1h", "-z", "7", "-O", "force-command=/bin/true", pubPath);
      const certLine = fs.readFileSync(path.join(tmp, `sub-${alg}-cert.pub`), "utf8");
      const parsed = parseSshCertificate(certLine);
      expect(parsed).toMatchObject({ keyId: "interop-id", principals: ["bob", "carol"], serial: 7n, signatureValid: true, criticalOptions: { "force-command": "/bin/true" } });
      expect(verifySshCertificate(certLine, { caPublicKey: ca.publicKey }).valid).toBe(true);
    }
  });
});
