/**
 * Keysquid Passwords: the plaintext item model. It exists only in the browser
 * (and inside encrypted exports); the server stores `sealed` ciphertext of it.
 */

export type ItemType = "login" | "note" | "card" | "ssh" | "api";

export const ITEM_TYPES: { id: ItemType; label: string; plural: string }[] = [
  { id: "login", label: "Login", plural: "Logins" },
  { id: "note", label: "Secure note", plural: "Secure notes" },
  { id: "card", label: "Credit card", plural: "Credit cards" },
  { id: "ssh", label: "SSH key", plural: "SSH keys" },
  { id: "api", label: "API credential", plural: "API credentials" },
];

export const typeLabel = (t: ItemType) => ITEM_TYPES.find((x) => x.id === t)?.label ?? t;

export type Field = { label: string; value: string; concealed: boolean };

/**
 * A website passkey (WebAuthn credential, ES256) kept in the vault, made and used by Keysquid for Chrome/Firefox.
 * The private key is a PKCS#8 P-256 key: like every other secret here it only ever exists inside the sealed item.
 */
export type Passkey = {
  credentialId: string; // base64url
  rpId: string;
  rpName?: string;
  userHandle: string; // base64url
  userName: string;
  userDisplayName?: string;
  privateKey: string; // base64url PKCS#8
  alg: -7;
  signCount: number;
  createdAt: number;
};

export type ItemPayload = {
  v: 1;
  type: ItemType;
  title: string;
  tags: string[];
  favourite: boolean;
  notes: string;
  login?: { username: string; password: string; urls: string[]; totp?: string; passkeys?: Passkey[] };
  card?: { cardholder: string; number: string; expiry: string; cvv: string; brand?: string };
  ssh?: { privateKey: string; publicKey?: string; fingerprint?: string };
  api?: { credential: string; keyName?: string; provider?: string; host?: string; username?: string };
  fields: Field[];
  /** Previous passwords (newest first, at most HISTORY_MAX). */
  history: { password: string; at: number }[];
  /** When the password (or the credential) last changed, ms since epoch. */
  passwordChangedAt?: number;
  createdAt: number;
  updatedAt: number;
};

export const HISTORY_MAX = 20;

export function emptyItem(type: ItemType, now = Date.now()): ItemPayload {
  const base: ItemPayload = { v: 1, type, title: "", tags: [], favourite: false, notes: "", fields: [], history: [], createdAt: now, updatedAt: now };
  if (type === "login") base.login = { username: "", password: "", urls: [] };
  if (type === "card") base.card = { cardholder: "", number: "", expiry: "", cvv: "" };
  if (type === "ssh") base.ssh = { privateKey: "" };
  if (type === "api") base.api = { credential: "" };
  return base;
}

/** The secret a "password" column means for each type (used by health, history, CSV). */
export function primarySecret(p: ItemPayload): string {
  return p.login?.password ?? p.api?.credential ?? p.card?.number ?? p.ssh?.privateKey ?? "";
}

/**
 * Apply an edit and keep history: when the password (or API credential)
 * changes, the old one goes into `history` and `passwordChangedAt` moves.
 */
export function withEdit(prev: ItemPayload | null, next: ItemPayload, now = Date.now()): ItemPayload {
  const out: ItemPayload = { ...next, updatedAt: now, createdAt: prev?.createdAt ?? next.createdAt ?? now };
  const before = prev ? (prev.login?.password ?? prev.api?.credential ?? "") : "";
  const after = next.login?.password ?? next.api?.credential ?? "";
  if (!prev) out.passwordChangedAt = next.passwordChangedAt ?? (after ? now : undefined);
  else if (before !== after) {
    out.history = before ? [{ password: before, at: now }, ...(prev.history ?? [])].slice(0, HISTORY_MAX) : prev.history ?? [];
    out.passwordChangedAt = now;
  } else {
    out.history = prev.history ?? [];
    out.passwordChangedAt = prev.passwordChangedAt;
  }
  return out;
}

/** Validate an untrusted (decrypted or imported) payload into the current shape. */
export function normaliseItem(raw: unknown, now = Date.now()): ItemPayload {
  const r = (raw ?? {}) as Record<string, unknown>;
  const s = (v: unknown, max = 100_000) => (typeof v === "string" ? v.slice(0, max) : "");
  const type: ItemType = ITEM_TYPES.some((t) => t.id === r.type) ? (r.type as ItemType) : "note";
  const item = emptyItem(type, typeof r.createdAt === "number" ? r.createdAt : now);
  item.title = s(r.title, 300).trim() || "Untitled";
  item.tags = Array.isArray(r.tags) ? [...new Set(r.tags.map((t) => s(t, 60).trim()).filter(Boolean))].slice(0, 30) : [];
  item.favourite = r.favourite === true;
  item.notes = s(r.notes);
  item.updatedAt = typeof r.updatedAt === "number" ? r.updatedAt : item.createdAt;
  if (typeof r.passwordChangedAt === "number") item.passwordChangedAt = r.passwordChangedAt;
  const l = r.login as Record<string, unknown> | undefined;
  if (type === "login") item.login = { username: s(l?.username, 1000), password: s(l?.password, 10_000), urls: Array.isArray(l?.urls) ? (l!.urls as unknown[]).map((u) => s(u, 2000).trim()).filter(Boolean).slice(0, 20) : [], ...(s(l?.totp, 2000) ? { totp: s(l?.totp, 2000) } : {}) };
  if (type === "login" && Array.isArray(l?.passkeys)) {
    const B64U = /^[A-Za-z0-9_-]{1,2000}$/;
    const pks = (l!.passkeys as Record<string, unknown>[]).slice(0, 20).flatMap((k): Passkey[] => {
      if (!k || typeof k !== "object" || k.alg !== -7) return [];
      const credentialId = s(k.credentialId, 1400), userHandle = s(k.userHandle, 200), privateKey = s(k.privateKey, 2000), rpId = s(k.rpId, 255).toLowerCase();
      if (!B64U.test(credentialId) || !B64U.test(userHandle) || !B64U.test(privateKey) || !/^[a-z0-9.-]+$/.test(rpId)) return [];
      return [{ credentialId, rpId, userHandle, privateKey, alg: -7, userName: s(k.userName, 300), signCount: typeof k.signCount === "number" ? k.signCount : 0, createdAt: typeof k.createdAt === "number" ? k.createdAt : now, ...(s(k.rpName, 300) ? { rpName: s(k.rpName, 300) } : {}), ...(s(k.userDisplayName, 300) ? { userDisplayName: s(k.userDisplayName, 300) } : {}) }];
    });
    if (pks.length) item.login!.passkeys = pks;
  }
  const c = r.card as Record<string, unknown> | undefined;
  if (type === "card") item.card = { cardholder: s(c?.cardholder, 200), number: s(c?.number, 40), expiry: s(c?.expiry, 10), cvv: s(c?.cvv, 8), ...(s(c?.brand, 40) ? { brand: s(c?.brand, 40) } : {}) };
  const k = r.ssh as Record<string, unknown> | undefined;
  if (type === "ssh") item.ssh = { privateKey: s(k?.privateKey, 20_000), ...(s(k?.publicKey, 20_000) ? { publicKey: s(k?.publicKey, 20_000) } : {}), ...(s(k?.fingerprint, 200) ? { fingerprint: s(k?.fingerprint, 200) } : {}) };
  const a = r.api as Record<string, unknown> | undefined;
  if (type === "api") {
    item.api = { credential: s(a?.credential, 20_000) };
    for (const f of ["keyName", "provider", "host", "username"] as const) if (s(a?.[f], 500)) item.api[f] = s(a?.[f], 500);
  }
  item.fields = Array.isArray(r.fields) ? (r.fields as Record<string, unknown>[]).slice(0, 100).map((f) => ({ label: s(f?.label, 200), value: s(f?.value, 20_000), concealed: f?.concealed === true })).filter((f) => f.label || f.value) : [];
  item.history = Array.isArray(r.history) ? (r.history as Record<string, unknown>[]).filter((h) => typeof h?.password === "string" && h.password).slice(0, HISTORY_MAX).map((h) => ({ password: s(h.password, 10_000), at: typeof h.at === "number" ? h.at : 0 })) : [];
  return item;
}

/**
 * The websites typed into an item's "Websites" box: one per line, but spaces work too (an address can't contain
 * one), so two addresses pasted on one line are still two websites and never one broken one.
 */
export function splitUrls(text: string): string[] {
  return [...new Set(text.split(/\s+/).map((u) => u.trim()).filter(Boolean))];
}

/** Registrable-ish host of a URL for display and matching (no PSL: last two labels, three for co.uk-style). */
export function hostOf(url: string): string {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `https://${url}`);
    return u.hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "";
  }
}

export function siteOf(url: string): string {
  const h = hostOf(url);
  if (!h || /^\d+\.\d+\.\d+\.\d+$/.test(h) || !h.includes(".")) return h;
  const parts = h.split(".");
  const two = parts.slice(-2).join(".");
  return /^(co|com|org|net|ac|gov|edu)\.[a-z]{2}$/.test(two) && parts.length >= 3 ? parts.slice(-3).join(".") : two;
}
