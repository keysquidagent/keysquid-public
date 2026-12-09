import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import ssh2 from "ssh2";

const { utils } = ssh2;
import * as x509 from "../../src/lib/pki/x509";
import { ensureCryptoProvider } from "../../src/lib/pki/keys";
import { sshFingerprint } from "../../src/lib/ssh-ca/keys";

/**
 * The PAM listeners' own keys, generated on first start and kept in the
 * agent's data dir (mode 0600): an Ed25519 SSH host key and a self-signed
 * TLS certificate for the database listeners. Bring your own with
 * KEYSQUID_PAM_SSH_HOST_KEY / KEYSQUID_PAM_TLS_CERT + KEYSQUID_PAM_TLS_KEY.
 */

export function loadOrCreateHostKey(dataDir: string, envFile?: string): { key: string; fingerprint: string } {
  const file = envFile || join(dataDir, "pam-ssh-host-key");
  if (!existsSync(file)) {
    const kp = utils.generateKeyPairSync("ed25519", { comment: "keysquid-pam" });
    writeFileSync(file, kp.private, { mode: 0o600 });
    writeFileSync(`${file}.pub`, kp.public + "\n", { mode: 0o644 });
  }
  const key = readFileSync(file, "utf8");
  const parsed = utils.parseKey(key);
  if (parsed instanceof Error) throw new Error(`PAM SSH host key ${file}: ${parsed.message}`);
  const k = Array.isArray(parsed) ? parsed[0]! : parsed;
  return { key, fingerprint: sshFingerprint(k.getPublicSSH()) };
}

const toPem = (label: string, der: ArrayBuffer) => `-----BEGIN ${label}-----\n${Buffer.from(der).toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`;

export async function selfSignedCert(hosts: string[]): Promise<{ cert: string; key: string }> {
  ensureCryptoProvider();
  const alg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  const keys = (await globalThis.crypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
  const names = [...new Set(["localhost", ...hosts])].filter(Boolean);
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01" + randomBytes(15).toString("hex"),
    name: "CN=keysquid-pam",
    notBefore: new Date(Date.now() - 3600_000),
    notAfter: new Date(Date.now() + 5 * 365 * 86400_000),
    keys,
    signingAlgorithm: alg,
    extensions: [new x509.SubjectAlternativeNameExtension(names.map((n) => (/^[\d.]+$|:/.test(n) ? { type: "ip" as const, value: n } : { type: "dns" as const, value: n }))), new x509.BasicConstraintsExtension(false)],
  });
  return { cert: cert.toString("pem") + "\n", key: toPem("PRIVATE KEY", await globalThis.crypto.subtle.exportKey("pkcs8", keys.privateKey)) };
}

export async function loadOrCreateTls(dataDir: string, hosts: string[], env: { cert?: string; key?: string } = {}): Promise<{ cert: string; key: string }> {
  if (env.cert && env.key) return { cert: readFileSync(env.cert, "utf8"), key: readFileSync(env.key, "utf8") };
  const cf = join(dataDir, "pam-tls.crt");
  const kf = join(dataDir, "pam-tls.key");
  if (!existsSync(cf) || !existsSync(kf)) {
    const c = await selfSignedCert(hosts);
    writeFileSync(kf, c.key, { mode: 0o600 });
    writeFileSync(cf, c.cert, { mode: 0o644 });
  }
  return { cert: readFileSync(cf, "utf8"), key: readFileSync(kf, "utf8") };
}
