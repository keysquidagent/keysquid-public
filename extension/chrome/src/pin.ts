/**
 * The cryptography behind "unlock with a PIN" (see background.ts for when each piece is kept and where).
 *   sealWithPin / openWithPin: data locked with a key stretched from the PIN (PBKDF2-SHA-256, 600,000 rounds, AES-256-GCM).
 *   sealPin / openPin:         the PIN itself locked with a key derived from the vault's user key (HKDF-SHA-256, AES-256-GCM).
 */
const enc = new TextEncoder();
const dec = new TextDecoder();
const bs = (u: Uint8Array) => u as unknown as BufferSource;
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export const PIN_ROUNDS = 600_000;
export type PinBox = { salt: string; iv: string; ct: string; tries: number };
export type PinOnDisk = { iv: string; ct: string };

/** 4 to 12 digits, and not one of the PINs people guess first. Returns why not, or null when fine. */
export function pinProblem(pin: string): string | null {
  if (!/^\d{4,12}$/.test(pin)) return "Use 4 to 12 digits.";
  if (/^(\d)\1+$/.test(pin) || "01234567890123456789".includes(pin) || "98765432109876543210".includes(pin)) return "That PIN is too easy to guess. Avoid repeats and runs like 1234.";
  return null;
}

async function pinAes(pin: string, salt: Uint8Array, rounds: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", bs(enc.encode(pin)), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: bs(salt), iterations: rounds }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function ukAes(uk: Uint8Array): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", bs(uk), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: bs(new Uint8Array(32)), info: bs(enc.encode("keysquid-extension-pin-v1")) }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function sealWithPin(pin: string, text: string, rounds = PIN_ROUNDS): Promise<PinBox> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: bs(iv) }, await pinAes(pin, salt, rounds), bs(enc.encode(text))));
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct), tries: 0 };
}
/** Throws when the PIN is wrong (or the box was changed). */
export async function openWithPin(pin: string, box: PinBox, rounds = PIN_ROUNDS): Promise<string> {
  return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bs(unb64(box.iv)) }, await pinAes(pin, unb64(box.salt), rounds), bs(unb64(box.ct))));
}
export async function sealPin(uk: Uint8Array, pin: string): Promise<PinOnDisk> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return { iv: b64(iv), ct: b64(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: bs(iv) }, await ukAes(uk), bs(enc.encode(pin))))) };
}
export async function openPin(uk: Uint8Array, disk: PinOnDisk): Promise<string> {
  return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bs(unb64(disk.iv)) }, await ukAes(uk), bs(unb64(disk.ct))));
}
