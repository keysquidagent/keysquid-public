import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Symmetric encryption for data the WEB tier itself must read back
 * (TOTP seeds). Provider and platform credentials never use this — they go
 * through the asymmetric vault.
 */
function appKey(): Buffer {
  const raw = process.env.APP_ENCRYPTION_KEY;
  if (!raw) {
    // Some hosts provision a generic ENCRYPTION_KEY; derive a dedicated 32-byte key from it.
    const generic = process.env.ENCRYPTION_KEY;
    if (!generic || generic.length < 32) throw new Error("APP_ENCRYPTION_KEY is not set");
    return Buffer.from(hkdfSync("sha256", Buffer.from(generic, "utf8"), Buffer.from("keysquid-app-key"), Buffer.from("app-encryption/v1"), 32));
  }
  const key = Buffer.from(raw, "base64url");
  if (key.length !== 32) throw new Error("APP_ENCRYPTION_KEY must be 32 bytes base64url");
  return key;
}

export function encryptApp(plaintext: string, context: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", appKey(), iv);
  c.setAAD(Buffer.from(context));
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url");
}

export function decryptApp(sealed: string, context: string): string {
  const buf = Buffer.from(sealed, "base64url");
  const d = createDecipheriv("aes-256-gcm", appKey(), buf.subarray(0, 12), { authTagLength: 16 });
  d.setAAD(Buffer.from(context));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString("utf8");
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

export function sha256(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function hmac(key: string, input: string): string {
  return createHmac("sha256", key).update(input).digest("hex");
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Show only the last 4 characters of a secret. */
export function hintFor(value: string): string {
  return value.length <= 8 ? "••••" : `••••${value.slice(-4)}`;
}
