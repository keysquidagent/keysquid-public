/**
 * Keysquid for Chrome, background service worker.
 *
 * Holds the connection (device token), unlocks the vault with the vault
 * password + Secret Key (same 2SKD crypto as keysquid.com, bundled here, no
 * remote code), decides which logins belong to which page, and fills only
 * into the top frame of the tab, after checking the page's origin again.
 *
 * Where things live:
 *   chrome.storage.local    device token, Secret Key (like the web app's "remember on this device"), pins, settings
 *   chrome.storage.session  the unlocked user key, in memory only (Chrome never writes it to disk; gone when the
 *                           browser closes), readable by the extension's own pages only, never by content scripts
 *   this worker's memory    encrypted vault snapshot, decrypted items (rebuilt on demand after the worker restarts)
 */
import { b64uDecode, b64uEncode, wipe } from "../../../src/lib/crypto/bytes";
import { openItem, openKeyset, openVaultMeta, parseSecretKey, encodeSecretKey, sealItem, unlockWithPassword, unwrapVaultKey, userFingerprint, type PublicKeyset, type StoredKeyset, type Unlocked, type VaultWrap } from "../../../src/lib/passwords/crypto";
import { emptyItem, withEdit, type ItemPayload } from "../../../src/lib/passwords/types";
import { parseTotp, totpCode } from "../../../src/lib/passwords/totp";
import { strength } from "../../../src/lib/passwords/generator";
import { openPin, openWithPin, pinProblem, sealPin, sealWithPin, type PinBox, type PinOnDisk } from "./pin";
import { displayHost, itemMatch, pageOf, sameSite, siteOf, type Page } from "./match";
import { createPasskey, rpIdProblem, usePasskey } from "./passkey";
import type { Passkey } from "../../../src/lib/passwords/types";

const API = __API__;

// ── Types shared with the popup and content script ───────────────────────────

export type Device = { token: string; deviceId: string; userId: string; email: string; workspaceId: string; workspaceName: string };
type Snapshot = {
  me: { userId: string; email: string };
  workspace: { id: string; name: string };
  userId: string;
  /** kemPub/kemSig/kemSealed: the post-quantum part of a v2 keyset (hybrid X25519 + ML-KEM-768 vault-key wraps), or null. */
  keyset: { encPub: string; signPub: string; kdf: StoredKeyset["kdf"]; ukWrap: string; keysetSealed: string; kemPub?: string | null; kemSig?: string | null; kemSealed?: string | null } | null;
  vaults: { id: string; kind: "personal" | "shared"; metaSealed: string; myRole: "view" | "edit" | "manage"; myWrap: VaultWrap }[];
  items: { id: string; vaultId: string; keyWrapped: string; sealed: string; revision: number; updatedAt: string }[];
  signers: { userId: string; encPub: string; signPub: string }[];
};
type DecItem = { id: string; vaultId: string; revision: number; payload: ItemPayload; itemKey: Uint8Array };
export type ListRow = { id: string; type: ItemPayload["type"]; title: string; username: string; host: string; vault: string; hasTotp: boolean; fav: boolean; flag: "weak" | "reused" | null; match: "exact" | "sub" | null };
type Pending = { tabId: number; origin: string; host: string; username: string; password: string; kind: "new" | "update"; itemId?: string; at: number };

// ── Small helpers ────────────────────────────────────────────────────────────

const local = chrome.storage.local;
const session = chrome.storage.session;
// The unlocked keys must never be readable by content scripts.
void session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
// The same for the device token and Secret Key: Chrome lets content scripts read storage.local unless told otherwise.
void local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});

async function getDevice(): Promise<Device | null> {
  return ((await local.get("device")).device as Device | undefined) ?? null;
}
async function prefs(): Promise<{ autoLockMin: number; copyTotp: boolean }> {
  const p = (await local.get("prefs")).prefs as { autoLockMin?: number; copyTotp?: boolean } | undefined;
  return { autoLockMin: [1, 5, 10, 30, 60, 240].includes(p?.autoLockMin ?? 0) ? p!.autoLockMin! : 10, copyTotp: p?.copyTotp !== false };
}
/** Websites you told Keysquid never to offer saving for (hosts only, kept on this computer). */
async function neverHosts(): Promise<string[]> {
  const v = (await local.get("never")).never;
  return Array.isArray(v) ? (v as unknown[]).filter((x): x is string => typeof x === "string").slice(0, 500) : [];
}

class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

async function api<T>(op: string, body: unknown, token?: string): Promise<T> {
  const r = await fetch(`${API}/api/ext/${op}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body ?? {}),
    credentials: "omit",
    cache: "no-store",
  });
  const j = (await r.json().catch(() => ({}))) as { error?: string };
  if (!r.ok) {
    if (r.status === 401) await forgetDevice(false);
    throw new ApiError(j.error || `Keysquid didn't answer (${r.status}).`, r.status);
  }
  return j as T;
}

// ── Unlocked state ───────────────────────────────────────────────────────────

type SessionKeys = { userId: string; uk: string; encPriv: string; signSeed: string; encPub: string; signPub: string; kemSeed?: string; kemPub?: string; kemSig?: string };
const sessionKeysOf = (u: Unlocked): SessionKeys => ({ userId: u.userId, uk: b64uEncode(u.uk), encPriv: b64uEncode(u.encPriv), signSeed: b64uEncode(u.signSeed), encPub: u.encPub, signPub: u.signPub, ...(u.kemSeed && u.kemPub && u.kemSig ? { kemSeed: b64uEncode(u.kemSeed), kemPub: u.kemPub, kemSig: u.kemSig } : {}) });
let unlocked: Unlocked | null = null;
let snapshot: Snapshot | null = null;
let snapshotAt = 0;
let decrypted: DecItem[] | null = null;
let vaultNames = new Map<string, string>();
let vaultKeys = new Map<string, Uint8Array>();
let pending: Pending | null = null;

async function touch() {
  await session.set({ lastActive: Date.now() });
}

async function loadUnlocked(): Promise<Unlocked | null> {
  const { keys: s, lastActive } = (await session.get(["keys", "lastActive"])) as { keys?: SessionKeys; lastActive?: number };
  // Auto-lock doesn't depend on the alarm firing on time (computer asleep, worker restarted): past the limit means locked.
  if ((unlocked || s) && (!lastActive || Date.now() - lastActive > (await prefs()).autoLockMin * 60_000)) {
    await lock();
    return null;
  }
  if (unlocked) return unlocked;
  if (!s) return null;
  unlocked = { userId: s.userId, uk: b64uDecode(s.uk), encPriv: b64uDecode(s.encPriv), signSeed: b64uDecode(s.signSeed), encPub: s.encPub, signPub: s.signPub, ...(s.kemSeed && s.kemPub && s.kemSig ? { kemSeed: b64uDecode(s.kemSeed), kemPub: s.kemPub, kemSig: s.kemSig } : {}) };
  return unlocked;
}

async function lock() {
  if (unlocked) wipe(unlocked.uk, unlocked.encPriv, unlocked.signSeed, unlocked.kemSeed);
  for (const k of vaultKeys.values()) wipe(k);
  for (const i of decrypted ?? []) wipe(i.itemKey);
  unlocked = null;
  decrypted = null;
  vaultKeys = new Map();
  vaultNames = new Map();
  pending = null;
  await session.remove(["keys", "lastActive"]);
  await badge();
}

async function forgetDevice(callServer: boolean) {
  const d = await getDevice();
  if (callServer && d) await api("disconnect", {}, d.token).catch(() => {});
  await lock();
  snapshot = null;
  // "Disconnect this browser" also forgets the Secret Key kept here; nothing of the account stays on this computer.
  await local.remove(callServer && d ? ["device", `sk:${d.userId}`, pinDiskKey(d.userId)] : "device");
  await session.remove("pin");
}

async function badge() {
  const on = !!(await loadUnlocked());
  await chrome.action.setBadgeText({ text: pending ? "1" : "" });
  await chrome.action.setBadgeBackgroundColor({ color: "#16a34a" });
  await chrome.action.setTitle({ title: on ? "Keysquid (unlocked)" : "Keysquid (locked)" });
  unlockedHint = on;
  direct.clear();
  changed();
}

// ── Pins: the public keys of people who shared a vault with me (trust on first use, like the web app) ──

async function pinCheck(me: string, signer: PublicKeyset): Promise<"ok" | "changed"> {
  if (signer.userId === me) return "ok";
  const key = `pins:${me}`;
  const pins = ((await local.get(key))[key] as Record<string, { fp: string }> | undefined) ?? {};
  const fp = await userFingerprint(signer);
  const known = pins[signer.userId];
  if (known && known.fp !== fp) return "changed";
  if (!known) {
    pins[signer.userId] = { fp };
    await local.set({ [key]: pins });
  }
  return "ok";
}

// ── Vault ────────────────────────────────────────────────────────────────────

async function refresh(force = false): Promise<Snapshot> {
  const d = await getDevice();
  if (!d) throw new Error("Connect Keysquid first.");
  if (!force && snapshot && Date.now() - snapshotAt < 60_000) return snapshot;
  const s = await api<Snapshot>("vault", {}, d.token);
  if (s.userId !== d.userId) throw new Error("This browser is connected to a different account. Disconnect and connect again.");
  snapshot = s;
  snapshotAt = Date.now();
  decrypted = null;
  return s;
}

/**
 * The keyset got its post-quantum part (on keysquid.com) while this browser was already unlocked: load it with the
 * user key held here, so vault keys that now have hybrid protection keep opening without asking for the password again.
 * The part is checked exactly as at unlock (bound to these keys and signed by them); a part that fails is ignored.
 */
async function ensureKem(u: Unlocked, s: Snapshot) {
  const k = s.keyset;
  if (u.kemSeed || !k?.kemPub || !k.kemSig || !k.kemSealed || k.encPub !== u.encPub) return;
  try {
    const full = await openKeyset({ userId: u.userId, encPub: k.encPub, signPub: k.signPub, keysetSealed: k.keysetSealed, kemPub: k.kemPub, kemSig: k.kemSig, kemSealed: k.kemSealed }, u.uk);
    u.kemSeed = full.kemSeed;
    u.kemPub = full.kemPub;
    u.kemSig = full.kemSig;
    wipe(full.uk, full.encPriv, full.signSeed);
    await session.set({ keys: sessionKeysOf(u) });
  } catch {
    /* hybrid vault keys stay closed here; the web app explains why */
  }
}

/** Decrypt everything this person can see (cached until the vault changes or the worker restarts). */
async function items(): Promise<DecItem[]> {
  const u = await loadUnlocked();
  if (!u) throw new Error("locked");
  const s = await refresh();
  if (decrypted) return decrypted;
  await ensureKem(u, s);
  const out: DecItem[] = [];
  const names = new Map<string, string>();
  for (const v of s.vaults) {
    try {
      let vk = vaultKeys.get(v.id);
      if (!vk) {
        const signer = v.myWrap.by === u.userId ? { userId: u.userId, encPub: u.encPub, signPub: u.signPub } : s.signers.find((x) => x.userId === v.myWrap.by);
        if (!signer) continue;
        // Someone's keys changed since this browser first saw them: don't open what they shared (possible key swap).
        if ((await pinCheck(u.userId, signer)) === "changed") continue;
        vk = await unwrapVaultKey(v.myWrap, v.id, u, signer);
        vaultKeys.set(v.id, vk);
      }
      names.set(v.id, v.kind === "personal" ? "Personal" : (await openVaultMeta(vk, v.id, v.metaSealed)).name);
    } catch {
      /* a vault that can't be opened is skipped; the web app explains why */
    }
  }
  for (const i of s.items) {
    const vk = vaultKeys.get(i.vaultId);
    if (!vk) continue;
    try {
      const { payload, itemKey } = await openItem(vk, i);
      out.push({ id: i.id, vaultId: i.vaultId, revision: i.revision, payload, itemKey });
    } catch {
      /* tampered ciphertext: never shown or filled */
    }
  }
  vaultNames = names;
  decrypted = out;
  return out;
}

const hostLabel = (p: ItemPayload) => {
  const u = p.login?.urls[0];
  if (!u) return "";
  return pageOf(/^[a-z]+:\/\//i.test(u) ? u : `https://${u}`)?.host.replace(/^www\./, "") ?? "";
};

const secretOf = (p: ItemPayload) => p.login?.password ?? "";
/** Passwords used by more than one login, and weak ones: worked out here on this computer from the unlocked vault. */
function flagsOf(all: DecItem[]): Map<string, "weak" | "reused"> {
  const seen = new Map<string, number>();
  for (const i of all) if (i.payload.type === "login" && secretOf(i.payload)) seen.set(secretOf(i.payload), (seen.get(secretOf(i.payload)) ?? 0) + 1);
  const out = new Map<string, "weak" | "reused">();
  for (const i of all) {
    const pw = i.payload.type === "login" ? secretOf(i.payload) : "";
    if (!pw) continue;
    if ((seen.get(pw) ?? 0) > 1) out.set(i.id, "reused");
    else if (strength(pw).score < 2) out.set(i.id, "weak");
  }
  return out;
}
function subtitleOf(p: ItemPayload): string {
  if (p.type === "card") return p.card?.number ? `${p.card.brand ? `${p.card.brand} ` : ""}•••• ${p.card.number.replace(/\s+/g, "").slice(-4)}` : "Card";
  if (p.type === "note") return "Secure note";
  if (p.type === "ssh") return p.ssh?.fingerprint ? `SSH key · ${p.ssh.fingerprint.slice(0, 24)}` : "SSH key";
  if (p.type === "api") return p.api?.username || p.api?.provider || p.api?.keyName || "API key";
  return p.login?.username ?? "";
}
function row(i: DecItem, page: Page | null, flags?: Map<string, "weak" | "reused">): ListRow {
  const p = i.payload;
  return { id: i.id, type: p.type, title: p.title, username: subtitleOf(p), host: hostLabel(p), vault: vaultNames.get(i.vaultId) ?? "", hasTotp: !!p.login?.totp, fav: !!p.favourite, flag: flags?.get(i.id) ?? null, match: page && p.type === "login" ? itemMatch(p.login?.urls ?? [], page) : null };
}

async function matchesFor(page: Page): Promise<DecItem[]> {
  const all = await items();
  return all
    .filter((i) => i.payload.type === "login" && itemMatch(i.payload.login?.urls ?? [], page))
    .sort((a, b) => (itemMatch(a.payload.login!.urls, page) === "exact" ? -1 : 0) - (itemMatch(b.payload.login!.urls, page) === "exact" ? -1 : 0) || a.payload.title.localeCompare(b.payload.title));
}

const exactFor = async (page: Page) => (await matchesFor(page)).filter((i) => itemMatch(i.payload.login?.urls ?? [], page) === "exact");

async function tabPage(tabId: number): Promise<Page | null> {
  const t = await chrome.tabs.get(tabId).catch(() => null);
  return pageOf(t?.url);
}

/** Fill one login into the tab's top frame. The content script checks the origin again before typing anything. */
async function fill(tabId: number, itemId: string, what: "login" | "totp" = "login", frame?: { id: number; url?: string }) {
  // From the panel or the shortcut: the main page. From a button in a field: that field's own frame and address.
  const page = frame ? pageOf(frame.url) : await tabPage(tabId);
  if (!page) throw new Error("Keysquid only fills on web pages.");
  const it = (await items()).find((i) => i.id === itemId);
  if (!it || it.payload.type !== "login" || !itemMatch(it.payload.login?.urls ?? [], page)) throw new Error("That login isn't for this website, so it wasn't filled.");
  const l = it.payload.login!;
  const totp = l.totp ? await totpNow(l.totp) : null;
  const msg = what === "totp" ? { type: "ks-fill", origin: page.origin, totp: totp?.code ?? "" } : { type: "ks-fill", origin: page.origin, username: l.username, password: l.password, totp: totp?.code ?? "" };
  const r = (await chrome.tabs.sendMessage(tabId, msg, { frameId: frame?.id ?? 0 }).catch(() => null)) as { ok?: boolean; filled?: number } | null;
  if (!r?.ok) throw new Error("Couldn't find a login form on this page. Copy the password instead.");
  const d = await getDevice();
  if (d) void api("event", { action: "filled", itemId, field: what === "totp" ? "totp" : "password" }, d.token).catch(() => {});
  await touch();
  // The site usually asks for the one-time code on the next screen: have it ready to paste.
  if (what === "login" && totp?.code && (await prefs()).copyTotp) await copyViaOffscreen(totp.code).catch(() => {});
  return { ...r, copiedCode: what === "login" && !!totp?.code && (await prefs()).copyTotp };
}

async function totpNow(secret: string): Promise<{ code: string; left: number } | null> {
  try {
    const r = await totpCode(parseTotp(secret));
    return { code: r.code, left: r.remaining };
  } catch {
    return null;
  }
}

/** Type one saved card into the tab's page (https only). The content script checks the origin again before typing. */
async function fillCardInto(tabId: number, itemId: string, frameOrigin?: string) {
  await touch();
  // From the panel: the page itself. From the button in a card field: every frame of that field's own origin
  // (payment providers split the number, date and code over several boxes of theirs), and nothing else on the page.
  const page = frameOrigin ? pageOf(frameOrigin) : await tabPage(tabId);
  const it = (await items()).find((i) => i.id === itemId);
  if (!page || page.scheme !== "https:") throw new Error("Cards are only filled on secure (https) pages.");
  if (!it?.payload.card) throw new Error("That card is gone.");
  const c = it.payload.card;
  const r = (await chrome.tabs.sendMessage(tabId, { type: "ks-fill-card", origin: page.origin, card: { name: c.cardholder, number: c.number.replace(/\s+/g, ""), expiry: c.expiry, cvv: c.cvv } }, frameOrigin ? {} : { frameId: 0 }).catch(() => null)) as { ok?: boolean } | null;
  if (!r?.ok) throw new Error(frameOrigin ? "Couldn't fill the card here. Copy the number from Keysquid instead." : "Couldn't find card fields on this page. If the shop shows them in a payment box, click the Keysquid button inside the card number field.");
}

// ── Adding and editing items from the panel ──────────────────────────────────

/** Change one item: read the newest copy, apply the change, seal it again with the same item key, save with its revision. */
async function editItem(itemId: string, change: (p: ItemPayload) => ItemPayload): Promise<string> {
  const d = await getDevice();
  if (!d) throw new Error("Connect Keysquid first.");
  await refresh(true);
  for (let attempt = 0; ; attempt++) {
    const it = (await items()).find((i) => i.id === itemId);
    const vk = it && vaultKeys.get(it.vaultId);
    if (!it || !vk) throw new Error("That item is gone.");
    const sealed = await sealItem(vk, it.vaultId, it.id, withEdit(it.payload, change(it.payload)), it.itemKey);
    try {
      await api("items", { items: [{ id: it.id, vaultId: it.vaultId, keyWrapped: sealed.keyWrapped, sealed: sealed.sealed, revision: it.revision }] }, d.token);
      break;
    } catch (e) {
      if (attempt > 0 || !(e instanceof ApiError) || !(e.status === 409 || /changed this item/i.test(e.message))) throw e;
      await refresh(true);
    }
  }
  await refresh(true);
  await touch();
  return itemId;
}

const str = (v: unknown, max: number) => String(v ?? "").slice(0, max);
async function saveItem(m: Msg): Promise<string> {
  const title = str(m.title, 200).trim();
  if (!title) throw new Error("Give it a name.");
  const type = m.itemType === "card" ? "card" : m.itemType === "note" ? "note" : "login";
  const url = str(m.url, 2000).trim();
  const apply = (p: ItemPayload): ItemPayload => {
    const next: ItemPayload = { ...p, title, notes: str(m.notes, 20_000), favourite: m.fav === undefined ? p.favourite : !!m.fav };
    if (p.type === "login") next.login = { ...p.login!, username: str(m.username, 1000), password: str(m.password, 10_000), urls: url ? [url, ...(p.login?.urls ?? []).slice(1)] : (p.login?.urls ?? []).slice(1), totp: str(m.totp, 500).trim() || undefined };
    if (p.type === "card") next.card = { ...p.card!, cardholder: str(m.cardName, 200), number: str(m.cardNumber, 40), expiry: str(m.cardExpiry, 10).replace(/^(\d{2})(\d{2})$/, "$1/$2"), cvv: str(m.cardCvv, 8) };
    return next;
  };
  if (typeof m.itemId === "string" && m.itemId) return editItem(m.itemId, apply);
  const d = await getDevice();
  if (!d) throw new Error("Connect Keysquid first.");
  await refresh(true);
  await items();
  const v = snapshot?.vaults.find((x) => (m.vaultId ? x.id === m.vaultId : x.kind === "personal"));
  const vk = v ? vaultKeys.get(v.id) : undefined;
  if (!v || !vk || v.myRole === "view") throw new Error(m.vaultId ? "You can't add items to that vault." : "Open Passwords on keysquid.com once to create your Personal vault.");
  const sealed = await sealItem(vk, v.id, crypto.randomUUID(), withEdit(null, apply(emptyItem(type))));
  wipe(sealed.itemKey);
  await api("items", { items: [{ id: sealed.id, vaultId: v.id, keyWrapped: sealed.keyWrapped, sealed: sealed.sealed }] }, d.token);
  await refresh(true);
  await touch();
  return sealed.id;
}

// ── Saving logins typed into websites ────────────────────────────────────────

async function personalVault(): Promise<{ id: string; vk: Uint8Array } | null> {
  const s = await refresh();
  await items();
  const v = s.vaults.find((x) => x.kind === "personal");
  const vk = v ? vaultKeys.get(v.id) : undefined;
  return v && vk ? { id: v.id, vk } : null;
}

async function onCapture(tabId: number, origin: string, username: string, password: string): Promise<{ show: "new" | "update" | "locked" | null; host?: string }> {
  const page = pageOf(origin);
  if (!page || !password || password.length > 10_000 || username.length > 1000) return { show: null };
  if ((await neverHosts()).includes(displayHost(page))) return { show: null };
  if (!(await loadUnlocked())) {
    pending = { tabId, origin: page.origin, host: displayHost(page), username, password, kind: "new", at: Date.now() };
    await badge();
    return { show: "locked", host: displayHost(page) };
  }
  // Only a login saved for exactly this host can be updated from here. A subdomain (which may belong to someone else:
  // user pages, hosted shops) must never be able to overwrite the password saved for the parent site.
  const ms = await exactFor(page);
  const same = ms.find((i) => (i.payload.login?.username ?? "") === username);
  if (same && same.payload.login?.password === password) return { show: null };
  const s = snapshot!;
  const writable = same && s.vaults.find((v) => v.id === same.vaultId && v.myRole !== "view");
  pending = { tabId, origin: page.origin, host: displayHost(page), username, password, kind: same && writable ? "update" : "new", itemId: same && writable ? same.id : undefined, at: Date.now() };
  await badge();
  return { show: pending.kind, host: pending.host };
}

async function savePending(): Promise<string> {
  const p = pending;
  if (!p || Date.now() - p.at > 10 * 60_000) throw new Error("Nothing to save any more.");
  const d = await getDevice();
  if (!d) throw new Error("Connect Keysquid first.");
  // Start from the newest copy, so an item someone just changed isn't rejected as a conflict (or overwritten).
  await refresh(true);
  if (!p.itemId) {
    const page = pageOf(p.origin);
    const same = page ? (await exactFor(page)).find((i) => (i.payload.login?.username ?? "") === p.username) : undefined;
    if (same && same.payload.login?.password === p.password) {
      pending = null;
      await badge();
      return p.host;
    }
    if (same && snapshot?.vaults.some((v) => v.id === same.vaultId && v.myRole !== "view")) Object.assign(p, { kind: "update", itemId: same.id });
  }
  if (p.kind === "update" && p.itemId) {
    // An update always carries the revision it was made from. If the server says the item changed meanwhile (409),
    // fetch the newest copy, put the new password on top of that, and try once more.
    for (let attempt = 0; ; attempt++) {
      const it = (await items()).find((i) => i.id === p.itemId);
      const vk = it && vaultKeys.get(it.vaultId);
      if (!it || !vk) throw new Error("That login is gone. Save it as a new one instead.");
      const next = withEdit(it.payload, { ...it.payload, login: { ...it.payload.login!, password: p.password } });
      const sealed = await sealItem(vk, it.vaultId, it.id, next, it.itemKey);
      try {
        await api("items", { items: [{ id: it.id, vaultId: it.vaultId, keyWrapped: sealed.keyWrapped, sealed: sealed.sealed, revision: it.revision }] }, d.token);
        break;
      } catch (e) {
        if (attempt > 0 || !(e instanceof ApiError) || !(e.status === 409 || /changed this item/i.test(e.message))) throw e;
        await refresh(true);
      }
    }
  } else {
    const pv = await personalVault();
    if (!pv) throw new Error("Open Passwords on keysquid.com once to create your Personal vault.");
    const item = emptyItem("login");
    item.title = p.host;
    item.login = { username: p.username, password: p.password, urls: [p.origin] };
    const sealed = await sealItem(pv.vk, pv.id, crypto.randomUUID(), withEdit(null, item));
    wipe(sealed.itemKey);
    await api("items", { items: [{ id: sealed.id, vaultId: pv.id, keyWrapped: sealed.keyWrapped, sealed: sealed.sealed }] }, d.token);
  }
  const host = p.host;
  pending = null;
  await refresh(true);
  await badge();
  await touch();
  return host;
}

// ── Connect (chrome.identity + one-time code + PKCE) ─────────────────────────

const b64url = (b: Uint8Array) => b64uEncode(b);
function platformName() {
  const ua = navigator.userAgent;
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "Mac" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "";
  const br = __FIREFOX__ ? "Firefox" : /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Brave/.test(ua) ? "Brave" : "Chrome";
  return os ? `${br} on ${os}` : br;
}

async function connect(): Promise<Device> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const state = b64url(crypto.getRandomValues(new Uint8Array(24)));
  // Firefox: the client is "firefox" and the answer comes back to https://<sha1 of our add-on id>.extensions.allizom.org.
  const client = __FIREFOX__ ? "firefox" : chrome.runtime.id;
  const expected = __FIREFOX__ ? new URL(chrome.identity.getRedirectURL()).origin : `https://${chrome.runtime.id}.chromiumapp.org`;
  const url = `${API}/extension/connect?ext=${client}&challenge=${challenge}&state=${state}`;
  const back = await chrome.identity.launchWebAuthFlow({ url, interactive: true });
  if (!back) throw new Error("Connecting was cancelled.");
  const r = new URL(back);
  if (r.origin !== expected) throw new Error("Unexpected answer from Keysquid.");
  if (r.searchParams.get("state") !== state) throw new Error("This connection request doesn't match. Try again.");
  if (r.searchParams.get("error")) throw new Error("Connecting was cancelled.");
  const code = r.searchParams.get("code") ?? "";
  const t = await api<{ token: string; deviceId: string; user: { id: string; email: string }; workspace: { id: string; name: string } }>("token", { code, verifier, name: platformName() });
  const d: Device = { token: t.token, deviceId: t.deviceId, userId: t.user.id, email: t.user.email, workspaceId: t.workspace.id, workspaceName: t.workspace.name };
  await lock();
  snapshot = null;
  await local.set({ device: d });
  return d;
}

async function unlock(password: string, secretKeyText: string | undefined, remember: boolean) {
  const d = await getDevice();
  if (!d) throw new Error("Connect Keysquid first.");
  const s = await refresh(true);
  if (!s.keyset) throw new Error("Set up Passwords on keysquid.com first (Passwords in the menu).");
  const skKey = `sk:${d.userId}`;
  let sk: Uint8Array;
  if (secretKeyText) sk = await parseSecretKey(secretKeyText);
  else {
    const saved = (await local.get(skKey))[skKey] as string | undefined;
    if (!saved) throw new Error("Enter your Secret Key (it starts with KSK1). It's in your Emergency Kit.");
    sk = b64uDecode(saved);
  }
  const stored: StoredKeyset = { userId: d.userId, ...s.keyset, recoverPersonal: true };
  const u = await unlockWithPassword(stored, password, sk);
  if (secretKeyText && remember) await local.set({ [skKey]: b64uEncode(sk) });
  wipe(sk);
  await lock();
  await session.set({ keys: sessionKeysOf(u), lastActive: Date.now() });
  unlocked = u;
  await armPin(u).catch(() => {});
  await items();
  await badge();
}

// ── Quick unlock with a PIN ──────────────────────────────────────────────────
// A PIN re-opens Keysquid after it locks, until the browser closes. How it is kept:
//   - While the browser runs: your unlocked keys, encrypted with a key stretched from the PIN (PBKDF2, 600,000
//     rounds), in Chrome's memory-only session storage. Five wrong PINs erase it.
//   - On disk: only the PIN itself, encrypted with your vault's user key, so the memory copy can be made again
//     after you unlock with your vault password. Nothing on disk can be opened with the PIN alone.
// After a browser restart you always need the vault password (and Secret Key if it isn't remembered).
const pinDiskKey = (userId: string) => `pin:${userId}`;
/** After a full unlock: if a PIN is set, put the PIN-locked copy of the keys in memory. */
async function armPin(u: Unlocked, pinNow?: string) {
  let pin = pinNow;
  if (!pin) {
    const disk = (await local.get(pinDiskKey(u.userId)))[pinDiskKey(u.userId)] as PinOnDisk | undefined;
    if (!disk) return void (await session.remove("pin"));
    pin = await openPin(u.uk, disk);
  }
  await session.set({ pin: await sealWithPin(pin, JSON.stringify(sessionKeysOf(u))) });
}
async function setPin(pin: string) {
  const u = await loadUnlocked();
  if (!u) throw new Error("Unlock first.");
  const why = pinProblem(pin);
  if (why) throw new Error(why);
  await local.set({ [pinDiskKey(u.userId)]: await sealPin(u.uk, pin) });
  await armPin(u, pin);
}
async function removePin() {
  const d = await getDevice();
  if (d) await local.remove(pinDiskKey(d.userId));
  await session.remove("pin");
}
async function unlockWithPin(pin: string) {
  const box = (await session.get("pin")).pin as PinBox | undefined;
  const d = await getDevice();
  if (!box || !d) throw new Error("Unlock with your vault password.");
  let keys: SessionKeys;
  try {
    keys = JSON.parse(await openWithPin(pin, box)) as SessionKeys;
    if (keys.userId !== d.userId) throw new Error("other account");
  } catch {
    const tries = box.tries + 1;
    if (tries >= 5) {
      await session.remove("pin");
      throw new Error("Too many wrong PINs. Unlock with your vault password.");
    }
    await session.set({ pin: { ...box, tries } });
    throw new Error(`Wrong PIN. ${5 - tries} ${5 - tries === 1 ? "try" : "tries"} left.`);
  }
  await session.set({ keys, lastActive: Date.now(), pin: { ...box, tries: 0 } });
  unlocked = null;
  await refresh(true);
  await items();
  await badge();
}

// ── Auto-lock ────────────────────────────────────────────────────────────────

// Created only if missing: this file runs again every time the worker wakes, and re-creating the alarm would push
// its next run a minute into the future each time (so it might never fire while you browse).
void chrome.alarms.get("autolock").then((a: unknown) => a || chrome.alarms.create("autolock", { periodInMinutes: 1 }));
chrome.alarms.onAlarm.addListener(async (a: { name: string }) => {
  if (a.name !== "autolock") return;
  const last = (await session.get("lastActive")).lastActive as number | undefined;
  if (!(await session.get("keys")).keys) return;
  if (!last || Date.now() - last > (await prefs()).autoLockMin * 60_000) await lock();
});
// Screen locked or computer asleep: lock right away.
chrome.idle.onStateChanged.addListener((s: string) => {
  if (s === "locked") void lock();
});
chrome.runtime.onStartup.addListener(() => void badge());
chrome.runtime.onInstalled.addListener(() => void badge());

// ── Clipboard clearing (an offscreen page does the actual clearing) ──────────

/** Put text on the clipboard from the background (through the offscreen page), then clear it after 90 seconds. */
async function copyViaOffscreen(text: string) {
  // Firefox: the background page has a document of its own and may write to the clipboard directly.
  if (__FIREFOX__) {
    await navigator.clipboard.writeText(text);
    return scheduleClipboardClear();
  }
  if (!(await chrome.offscreen.hasDocument())) await chrome.offscreen.createDocument({ url: "offscreen.html", reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Copy a one-time code after filling a login, and clear it from the clipboard later." });
  await chrome.runtime.sendMessage({ type: "ks-offscreen-copy", text });
  await scheduleClipboardClear();
}
async function scheduleClipboardClear() {
  await chrome.alarms.create("clipboard", { delayInMinutes: 1.5 });
}
chrome.alarms.onAlarm.addListener(async (a: { name: string }) => {
  if (a.name !== "clipboard") return;
  if (__FIREFOX__) return void navigator.clipboard.writeText("").catch(() => {});
  try {
    if (!(await chrome.offscreen.hasDocument())) await chrome.offscreen.createDocument({ url: "offscreen.html", reasons: [chrome.offscreen.Reason.CLIPBOARD], justification: "Clear a copied password from the clipboard after 90 seconds." });
    await chrome.runtime.sendMessage({ type: "ks-offscreen-clear" });
  } catch {
    /* best effort */
  }
});

// ── The side panel ───────────────────────────────────────────────────────────
// Keysquid opens as a full-height panel at the side of the window (the toolbar icon and Ctrl+Shift+K open it).
if (!__FIREFOX__) void chrome.sidePanel?.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
// Chrome only lets the panel open in the same instant as your click or key press: by the time the vault has been
// read it is too late. So what a click will do is worked out beforehand ("prep", sent when a page shows our button
// and again when the pointer reaches it) and remembered per tab. No answer remembered = open the panel, the safe choice.
const direct = new Map<string, { origin: string; ok: boolean; one: boolean }>();
const dkey = (tabId: number, frameId = 0) => `${tabId}:${frameId}`;
let unlockedHint = false;
const wantsPanel = (tabId: number, origin: string, pick: boolean, needOne = false, frameId = 0) => {
  const h = direct.get(dkey(tabId, frameId));
  return pick || !h || h.origin !== origin || !h.ok || (needOne && !h.one);
};
/** Open the panel for this tab, after a click on our button in a page or the fill shortcut. */
// In Firefox the panel is the sidebar. It only opens from a toolbar click, a menu or a shortcut (in a page, the
// content script shows a message instead), so the toolbar icon toggles it here.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const sidebar = __FIREFOX__ ? ((globalThis as any).browser?.sidebarAction ?? chrome.sidebarAction) : null;
if (__FIREFOX__) chrome.action.onClicked.addListener(() => void sidebar?.toggle().catch(() => {}));
function openPanel(tabId: number): Promise<void> {
  if (__FIREFOX__) return Promise.resolve(sidebar?.open()).catch(() => {});
  return chrome.sidePanel.open({ tabId }).catch(() => {});
}
/** Tell an open panel that something it shows has changed (locked, unlocked, a login to save). */
function changed() {
  void chrome.runtime.sendMessage({ type: "ks-changed" }).catch(() => {});
}


// ── Website passkeys ─────────────────────────────────────────────────────────
// The page script (passkey-page.ts) forwards navigator.credentials requests; the content script asks you in its
// dialog. Everything that matters is decided here, from Chrome's own record of the frame: which site this is, whether
// it may use that passkey domain, and the origin written into the signed data.

type PkFound = { item: DecItem; pk: Passkey };
async function passkeysFor(rpId: string): Promise<PkFound[]> {
  return (await items()).flatMap((item) => (item.payload.login?.passkeys ?? []).filter((pk) => pk.rpId === rpId).map((pk) => ({ item, pk })));
}
const b64list = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, 64) : []);

async function passkeyRequest(m: Msg, sender: Sender, origin: string): Promise<unknown> {
  const page = pageOf(sender.url);
  const req = (m.req ?? {}) as Record<string, unknown>;
  const rpId = String(req.rpId ?? "").toLowerCase().slice(0, 253);
  if (!page || page.origin !== origin) return { state: "none" };
  if (rpIdProblem(page, rpId)) return { state: "error", error: "SecurityError" };
  // Keysquid's own sign-in passkeys can't live inside the vault they unlock.
  if (siteOf(rpId) === "keysquid.com") return { state: "none" };
  const challenge = String(req.challenge ?? "");
  if (!/^[A-Za-z0-9_-]{16,1400}$/.test(challenge)) return { state: "none" };
  const top = pageOf(sender.tab?.url)?.origin;
  const topOrigin = sender.frameId === 0 ? undefined : top;
  // Not connected: stay out of the way entirely (the browser's own prompt opens).
  if (!(await getDevice())) return { state: "none" };
  if (!(await loadUnlocked())) return m.type === "pkCheck" ? { state: "locked" } : Promise.reject(new Error("Keysquid is locked."));
  await touch();

  if (m.type === "pkCheck" && m.kind === "get") {
    // Sign in: the passkeys saved for this domain (only the ones the website asked for, when it named them).
    const allow = b64list(req.allow);
    const found = (await passkeysFor(rpId)).filter((f) => !allow.length || allow.includes(f.pk.credentialId));
    if (!found.length) return { state: "none" };
    return { state: "ok", rpId, options: found.slice(0, 8).map((f) => ({ id: f.pk.credentialId, title: f.item.payload.title, userName: f.pk.userName })) };
  }
  if (m.type === "pkGet") {
    const f = (await passkeysFor(rpId)).find((x) => x.pk.credentialId === m.credentialId);
    if (!f) throw new Error("That passkey is gone.");
    return { result: await usePasskey(f.pk, { rpId, challenge }, origin, topOrigin) };
  }

  // Making one.
  const u = (req.user ?? {}) as Record<string, unknown>;
  const userId = String(u.id ?? "");
  const userName = String(u.name ?? "").slice(0, 300);
  if (!/^[A-Za-z0-9_-]{1,100}$/.test(userId)) return { state: "none" };
  const exclude = b64list(req.exclude);
  const have = await passkeysFor(rpId);
  if (exclude.length && have.some((f) => exclude.includes(f.pk.credentialId))) return m.type === "pkCheck" ? { state: "error", error: "InvalidStateError" } : Promise.reject(new Error("A passkey for this account is already saved in Keysquid."));
  if (m.type === "pkCheck") return { state: "ok", rpId, userName };

  const reg = await createPasskey({ rpId, user: { id: userId, name: userName }, challenge }, origin, topOrigin);
  const pk: Passkey = { ...reg.passkey, rpName: String(req.rpName ?? "").slice(0, 200) || undefined, userName, userDisplayName: String(u.displayName ?? "").slice(0, 300) || undefined, alg: -7, createdAt: Date.now() };
  const add = (p: ItemPayload): ItemPayload => ({ ...p, login: { ...p.login!, passkeys: [...(p.login?.passkeys ?? []).filter((k) => !(k.rpId === rpId && k.userHandle === userId)), pk].slice(-20) } });
  // Put it on the login you already have for this site and account, otherwise a new login in your Personal vault.
  const writable = (it: DecItem) => snapshot?.vaults.some((v) => v.id === it.vaultId && v.myRole !== "view");
  const same = (await matchesFor(page)).find((i) => writable(i) && userName && (i.payload.login?.username ?? "").toLowerCase() === userName.toLowerCase());
  if (same) await editItem(same.id, add);
  else {
    const d = await getDevice();
    const pv = await personalVault();
    if (!d || !pv) throw new Error("Open Passwords on keysquid.com once to create your Personal vault.");
    const item = emptyItem("login");
    item.title = String(req.rpName ?? "").trim().slice(0, 200) || displayHost(page);
    item.login = { username: userName, password: "", urls: [page.origin], passkeys: [pk] };
    const sealed = await sealItem(pv.vk, pv.id, crypto.randomUUID(), withEdit(null, item));
    wipe(sealed.itemKey);
    await api("items", { items: [{ id: sealed.id, vaultId: pv.id, keyWrapped: sealed.keyWrapped, sealed: sealed.sealed }] }, d.token);
    await refresh(true);
  }
  changed();
  return { result: reg.response };
}

// ── Messages ─────────────────────────────────────────────────────────────────

type Msg = { type: string; [k: string]: unknown };
type Sender = { id?: string; url?: string; origin?: string; frameId?: number; tab?: { id?: number; url?: string } };
// Our own popup page (Chrome sets sender.url; a web page or content script can never claim it).
const fromPopup = (s: Sender) => s.id === chrome.runtime.id && (s.url ?? "").startsWith(`chrome-extension://${chrome.runtime.id}/popup.html`);
/** Our content script in any frame of a tab (embedded payment boxes): allowed to ask for a card fill and nothing else. */
const fromFrame = (s: Sender) => s.id === chrome.runtime.id && !!s.tab && typeof s.tab.id === "number" && typeof s.frameId === "number" && !(s.url ?? "").startsWith("chrome-extension://");
/** A frame that may handle logins: the main page, or an https frame of the same site as the https page around it. */
const loginFrame = (s: Sender) => s.frameId === 0 || sameSite(pageOf(s.tab?.url), pageOf(s.url));
const fromContent = (s: Sender) => s.id === chrome.runtime.id && !!s.tab && typeof s.frameId === "number" && loginFrame(s) && typeof s.tab.id === "number" && !(s.url ?? "").startsWith("chrome-extension://");

async function handle(m: Msg, sender: Sender): Promise<unknown> {
  if (fromPopup(sender)) {
    switch (m.type) {
      case "state": {
        const d = await getDevice();
        const u = await loadUnlocked();
        const hasSk = d ? !!(await local.get(`sk:${d.userId}`))[`sk:${d.userId}`] : false;
        return { connected: !!d, email: d?.email ?? "", workspace: d?.workspaceName ?? "", unlocked: !!u, hasSecretKey: hasSk, autoLockMin: (await prefs()).autoLockMin, copyTotp: (await prefs()).copyTotp, pin: d ? !!(await local.get(pinDiskKey(d.userId)))[pinDiskKey(d.userId)] : false, pinReady: !!(await session.get("pin")).pin, pending: pending && u ? { kind: pending.kind, host: pending.host, username: pending.username } : null, version: chrome.runtime.getManifest().version };
      }
      case "connect":
        await connect();
        return { ok: true };
      case "unlock":
        await unlock(String(m.password ?? ""), m.secretKey ? String(m.secretKey) : undefined, m.remember !== false);
        return { ok: true };
      case "lock":
        await lock();
        return { ok: true };
      case "pinUnlock":
        await unlockWithPin(String(m.pin ?? ""));
        return { ok: true };
      case "pinSet":
        await setPin(String(m.pin ?? ""));
        return { ok: true };
      case "pinRemove":
        await removePin();
        return { ok: true };
      case "list": {
        await touch();
        const page = typeof m.tabId === "number" ? await tabPage(m.tabId) : null;
        if (m.reload) await refresh(true);
        const all = await items();
        const flags = flagsOf(all);
        const rows = all.map((i) => row(i, page, flags));
        return { site: page ? displayHost(page) : "", rows: rows.sort((a, b) => Number(b.fav) - Number(a.fav) || a.title.localeCompare(b.title)), vaults: [...new Set(rows.map((r) => r.vault).filter(Boolean))].sort() };
      }
      case "fill": {
        const r = await fill(Number(m.tabId), String(m.itemId), m.what === "totp" ? "totp" : "login");
        return { ok: true, copiedCode: r.copiedCode };
      }
      case "item": {
        // Everything about one item that is safe to show at once. Secrets (password, card number, hidden fields,
        // keys) are not in here: each is fetched with "reveal" only when you ask to see or copy it.
        await touch();
        const all = await items();
        const it = all.find((i) => i.id === m.itemId);
        if (!it) throw new Error("That item is gone.");
        const p = it.payload;
        const page = typeof m.tabId === "number" ? await tabPage(m.tabId) : null;
        const v = snapshot?.vaults.find((x) => x.id === it.vaultId);
        return {
          ...row(it, page, flagsOf(all)),
          vaultId: it.vaultId,
          canEdit: !!v && v.myRole !== "view",
          urls: p.login?.urls ?? [],
          passkeys: (p.login?.passkeys ?? []).map((k) => ({ rpId: k.rpId, userName: k.userName, createdAt: k.createdAt })),
          loginUsername: p.login?.username ?? p.api?.username ?? "",
          hasPassword: !!(p.login?.password || p.api?.credential),
          notes: p.notes ?? "",
          fields: (p.fields ?? []).map((x, n) => ({ n, label: x.label, concealed: x.concealed, value: x.concealed ? "" : x.value })),
          card: p.card ? { cardholder: p.card.cardholder, last4: p.card.number.replace(/\s+/g, "").slice(-4), expiry: p.card.expiry, brand: p.card.brand ?? "", hasCvv: !!p.card.cvv } : null,
          ssh: p.ssh ? { publicKey: p.ssh.publicKey ?? "", fingerprint: p.ssh.fingerprint ?? "" } : null,
          changedAt: p.passwordChangedAt ?? null,
          history: (p.history ?? []).length,
        };
      }
      case "vaults": {
        await refresh();
        await items();
        return { vaults: (snapshot?.vaults ?? []).filter((v) => v.myRole !== "view" && vaultKeys.has(v.id)).map((v) => ({ id: v.id, name: vaultNames.get(v.id) ?? "Vault", personal: v.kind === "personal" })) };
      }
      case "editData": {
        // The current values of one item for the edit form (your own panel only, after unlocking).
        await touch();
        const it = (await items()).find((i) => i.id === m.itemId);
        if (!it) throw new Error("That item is gone.");
        const p = it.payload;
        return { type: p.type, title: p.title, username: p.login?.username ?? "", password: p.login?.password ?? "", url: p.login?.urls[0] ?? "", totp: p.login?.totp ?? "", notes: p.notes ?? "", fav: !!p.favourite, card: p.card ?? null, vaultId: it.vaultId };
      }
      case "saveItem":
        return { ok: true, id: await saveItem(m) };
      case "trash": {
        const d = await getDevice();
        if (!d) throw new Error("Connect Keysquid first.");
        await api("trash", { id: String(m.itemId) }, d.token);
        await refresh(true);
        await badge();
        return { ok: true };
      }
      case "fav": {
        return { ok: true, id: await editItem(String(m.itemId), (p) => ({ ...p, favourite: !p.favourite })) };
      }
      case "fillCard":
        await fillCardInto(Number(m.tabId), String(m.itemId));
        return { ok: true };
      case "never": {
        const list = await neverHosts();
        const host = String(m.host ?? "").toLowerCase().slice(0, 255);
        if (m.op === "add" && host && !list.includes(host)) await local.set({ never: [...list, host] });
        if (m.op === "remove") await local.set({ never: list.filter((h) => h !== host) });
        return { hosts: await neverHosts() };
      }
      case "genHistory": {
        // The last passwords the generator made, in memory only (gone when the browser closes or Keysquid locks).
        const cur = ((await session.get("gen")).gen as { value: string; at: number }[] | undefined) ?? [];
        if (typeof m.add === "string" && m.add) await session.set({ gen: [{ value: m.add.slice(0, 200), at: Date.now() }, ...cur.filter((g) => g.value !== m.add)].slice(0, 10) });
        if (m.clear) await session.remove("gen");
        return { history: (await loadUnlocked()) ? (((await session.get("gen")).gen as { value: string; at: number }[] | undefined) ?? []) : [] };
      }
      case "reveal": {
        // For copying from the popup: the popup writes it to the clipboard (it has the click), then we clear it later.
        await touch();
        const it = (await items()).find((i) => i.id === m.itemId);
        if (!it) throw new Error("That item is gone.");
        const f = String(m.field);
        const p = it.payload;
        const fieldN = /^field:(\d+)$/.exec(f);
        const v =
          f === "username" ? p.login?.username ?? p.api?.username ?? ""
          : f === "password" ? p.login?.password ?? p.api?.credential ?? ""
          : f === "totp" ? (p.login?.totp ? (await totpNow(p.login.totp))?.code ?? "" : "")
          : f === "card.number" ? p.card?.number ?? ""
          : f === "card.cvv" ? p.card?.cvv ?? ""
          : f === "card.name" ? p.card?.cardholder ?? ""
          : f === "card.expiry" ? p.card?.expiry ?? ""
          : f === "notes" ? p.notes ?? ""
          : f === "ssh.private" ? p.ssh?.privateKey ?? ""
          : f === "ssh.public" ? p.ssh?.publicKey ?? ""
          : fieldN ? p.fields?.[Number(fieldN[1])]?.value ?? ""
          : "";
        if (m.peek) return { value: v };
        if (f !== "username") await scheduleClipboardClear();
        const d = await getDevice();
        if (d && (f === "password" || f === "totp")) void api("event", { action: "copied", itemId: it.id, field: f === "totp" ? "totp" : "password" }, d.token).catch(() => {});
        return { value: v };
      }
      case "totp": {
        const it = (await items()).find((i) => i.id === m.itemId);
        return it?.payload.login?.totp ? await totpNow(it.payload.login.totp) : null;
      }
      case "savePending":
        return { ok: true, host: await savePending() };
      case "dismissPending":
        pending = null;
        await badge();
        return { ok: true };
      case "prefs":
        await local.set({ prefs: { ...(await prefs()), ...(m.autoLockMin !== undefined ? { autoLockMin: Number(m.autoLockMin) } : {}), ...(m.copyTotp !== undefined ? { copyTotp: !!m.copyTotp } : {}) } });
        return { ok: true };
      case "showSecretKey": {
        const d = await getDevice();
        const sk = d ? ((await local.get(`sk:${d.userId}`))[`sk:${d.userId}`] as string | undefined) : undefined;
        if (!sk || !(await loadUnlocked())) throw new Error("Unlock first.");
        return { secretKey: await encodeSecretKey(b64uDecode(sk)) };
      }
      case "forgetSecretKey": {
        const d = await getDevice();
        if (d) await local.remove(`sk:${d.userId}`);
        return { ok: true };
      }
      case "disconnect":
        await forgetDevice(true);
        return { ok: true };
    }
    throw new Error("Unknown request.");
  }
  if (fromFrame(sender) && m.type === "frameOk") return { ok: loginFrame(sender) };
  if (fromFrame(sender) && (m.type === "cardClick" || m.type === "cardChoice")) {
    const tabId = sender.tab!.id!;
    // The frame's real origin comes from Chrome, never from the page.
    const origin = sender.origin ?? pageOf(sender.url)?.origin ?? "";
    switch (m.type) {
      case "cardClick": {
        // The button in a card-number field: one saved card fills at once, several show a menu (names and last four digits only).
        const page = pageOf(sender.url);
        if (!page || page.origin !== origin || page.scheme !== "https:") return { action: "none" };
        if (!(await loadUnlocked())) return { action: "popup" };
        const cards = (await items()).filter((i) => i.payload.type === "card" && i.payload.card?.number).sort((x, y) => Number(!!y.payload.favourite) - Number(!!x.payload.favourite) || x.payload.title.localeCompare(y.payload.title));
        if (m.pick) return { action: "popup" };
        if (!cards.length) return { action: "none-saved" };
        if (cards.length === 1) {
          await fillCardInto(tabId, cards[0]!.id, origin);
          return { action: "filled" };
        }
        return { action: "choose", options: cards.slice(0, 8).map((i) => ({ id: i.id, title: i.payload.title, username: subtitleOf(i.payload) })) };
      }
      case "cardChoice":
        await fillCardInto(tabId, String(m.itemId), origin);
        return { action: "filled" };
    }
  }
  if (fromContent(sender)) {
    const tabId = sender.tab!.id!;
    // The page's real origin comes from Chrome, never from the page.
    const origin = sender.origin ?? pageOf(sender.url)?.origin ?? "";
    switch (m.type) {
      case "prep": {
        const page = pageOf(sender.url);
        const on = !!(await loadUnlocked());
        unlockedHint = on;
        const ms = on && page && page.origin === origin ? await matchesFor(page) : [];
        // Unlocked: the page handles every case itself (fills, shows a menu to pick from, or offers to generate one).
        direct.set(dkey(tabId, sender.frameId), { origin, ok: on, one: on && ms.length === 1 && itemMatch(ms[0]!.payload.login?.urls ?? [], page!) === "exact" });
        // The button on a "verification code" field only makes sense when a login saved for this site has a code to give.
        return { otp: ms.some((i) => !!i.payload.login?.totp) };
      }
      case "fieldClick": {
        const page = pageOf(sender.url);
        if (!page || page.origin !== origin) return { action: "none" };
        if (!(await loadUnlocked())) {
          return { action: "popup" };
        }
        const ms = await matchesFor(page);
        // One click fills straight away only for a login saved for exactly this host. A login saved for a parent
        // domain (e.g. "google.com" on sites.google.com) is offered in the side panel, where you pick it yourself.
        // m.pick: the content script couldn't confirm its button was plainly visible (possible clickjacking), so you choose in the side panel.
        if (!m.pick && ms.length === 1 && itemMatch(ms[0]!.payload.login?.urls ?? [], page) === "exact") {
          await fill(tabId, ms[0]!.id, m.otp ? "totp" : "login", { id: sender.frameId ?? 0, url: sender.url });
          return { action: "filled" };
        }
        // Several logins for this site: a small menu on the field lets you pick. Only names and usernames go to the
        // page's tab, and only when its button was plainly visible (not a possible clickjack: then you pick in the panel).
        if (!m.pick && ms.length > 0) return { action: "choose", options: ms.slice(0, 8).map((i) => ({ id: i.id, title: i.payload.title, username: i.payload.login?.username ?? "" })) };
        return { action: ms.length ? "popup" : "none-saved" };
      }
      case "fillChoice": {
        // The item is checked against this page again inside fill(): a page can't ask for another site's login.
        await fill(tabId, String(m.itemId), m.otp ? "totp" : "login", { id: sender.frameId ?? 0, url: sender.url });
        return { action: "filled" };
      }
      case "neverSave": {
        if (pending && pending.tabId === tabId && pending.origin === origin) {
          const list = await neverHosts();
          if (!list.includes(pending.host)) await local.set({ never: [...list, pending.host] });
          pending = null;
          await badge();
        }
        return { ok: true };
      }
      case "pendingBar": {
        // Most sites load a new page right after you sign in: show the save bar there (same tab, same site, 2 minutes).
        const page = pageOf(sender.url);
        if (!pending || pending.tabId !== tabId || !page || displayHost(page) !== pending.host || Date.now() - pending.at > 120_000) return { show: null };
        return { show: (await loadUnlocked()) ? pending.kind : "locked", host: pending.host };
      }
      case "pkCheck":
      case "pkCreate":
      case "pkGet":
        return passkeyRequest(m, sender, origin);
      case "capture":
        return onCapture(tabId, origin, String(m.username ?? "").slice(0, 1000), String(m.password ?? ""));
      case "saveBar":
        // Only the tab and site the login was typed on may save or dismiss it (an old bar in another tab can't).
        if (!pending || pending.tabId !== tabId || pending.origin !== origin) return { ok: false };
        if (m.choice === "save") {
          if (!(await loadUnlocked())) {
            return { ok: false, locked: true };
          }
          return { ok: true, host: await savePending() };
        }
        pending = null;
        await badge();
        return { ok: true };
    }
  }
  return null;
}

chrome.runtime.onMessage.addListener((m: Msg, sender: Sender, reply: (r: unknown) => void) => {
  if (!m || typeof m.type !== "string" || m.type.startsWith("ks-offscreen") || m.type === "ks-changed") return false;
  // The panel can only be opened right now, while Chrome still counts this as your click (see `direct`).
  if (fromFrame(sender) && m.type === "cardClick" && (!unlockedHint || m.pick)) void openPanel(sender.tab!.id!);
  if (fromContent(sender)) {
    const tabId = sender.tab!.id!;
    const origin = sender.origin ?? pageOf(sender.url)?.origin ?? "";
    if ((m.type === "fieldClick" && wantsPanel(tabId, origin, !!m.pick, false, sender.frameId ?? 0)) || (m.type === "saveBar" && m.choice === "save" && !unlockedHint)) void openPanel(tabId);
  }
  handle(m, sender)
    .then((r) => reply({ ok: true, data: r }))
    .catch((e: Error) => reply({ ok: false, error: e.message === "locked" ? "Keysquid is locked." : e.message }));
  return true;
});

// Keyboard shortcut: fill the best login for this page.
chrome.commands.onCommand.addListener(async (cmd: string, tab?: { id?: number; url?: string }) => {
  if (cmd !== "fill-login" || !tab?.id) return;
  const page = pageOf(tab.url);
  await fillBest(tab);
});
/** The shortcut and the right-click menu: fill when exactly one login fits this page, otherwise the panel opens to pick. */
async function fillBest(tab: { id?: number; url?: string }) {
  if (!tab.id) return;
  const page = pageOf(tab.url);
  // The shortcut has no "prep" from a hover, so with nothing remembered the panel opens (and the fill still happens).
  if (wantsPanel(tab.id, page?.origin ?? "", false, true)) void openPanel(tab.id);
  if (!page || !(await loadUnlocked())) return;
  const ms = await matchesFor(page);
  if (ms.length === 1 && itemMatch(ms[0]!.payload.login?.urls ?? [], page) === "exact") await fill(tab.id, ms[0]!.id).catch(() => {});
}

// ── Right-click menu ─────────────────────────────────────────────────────────
function makeMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "ks-fill", title: "Fill login with Keysquid", contexts: ["page", "editable"] });
    chrome.contextMenus.create({ id: "ks-gen", title: "Generate a password here", contexts: ["editable"] });
    chrome.contextMenus.create({ id: "ks-open", title: "Open Keysquid", contexts: ["page", "editable"] });
  });
}
chrome.runtime.onInstalled.addListener(makeMenus);
chrome.runtime.onStartup.addListener(makeMenus);
chrome.contextMenus.onClicked.addListener((info: { menuItemId: string }, tab?: { id?: number; url?: string }) => {
  if (!tab?.id) return;
  if (info.menuItemId === "ks-open") return void openPanel(tab.id);
  if (info.menuItemId === "ks-fill") return void fillBest(tab);
  const page = pageOf(tab.url);
  if (info.menuItemId === "ks-gen" && page) void chrome.tabs.sendMessage(tab.id, { type: "ks-generate", origin: page.origin }, { frameId: 0 }).catch(() => {});
});
