import { DEFAULT_PASSPHRASE, DEFAULT_RANDOM, passphrase, randomPassword, strength } from "../../../src/lib/passwords/generator";

/**
 * Keysquid for Chrome, toolbar popup: connect, unlock, see the logins for
 * this website, fill or copy, and settings. Everything shown is built with
 * textContent (item titles are your own data, but never HTML).
 */


type State = { connected: boolean; email: string; workspace: string; unlocked: boolean; hasSecretKey: boolean; autoLockMin: number; copyTotp: boolean; pin: boolean; pinReady: boolean; pending: { kind: "new" | "update" | "locked"; host: string; username: string } | null; version: string };
type Kind = "login" | "note" | "card" | "ssh" | "api";
type Row = { id: string; type: Kind; title: string; username: string; host: string; vault: string; hasTotp: boolean; fav: boolean; flag: "weak" | "reused" | null; match: "exact" | "sub" | null };
type Item = Row & {
  vaultId: string; canEdit: boolean; urls: string[]; loginUsername: string; hasPassword: boolean; notes: string;
  fields: { n: number; label: string; concealed: boolean; value: string }[];
  card: { cardholder: string; last4: string; expiry: string; brand: string; hasCvv: boolean } | null;
  ssh: { publicKey: string; fingerprint: string } | null;
  changedAt: number | null; history: number;
};

const app = document.getElementById("app")!;
let tabId: number | null = null;
/** True on the connect, unlock and logins screens: those follow the tab you are on and the lock state. */
let home = false;

async function bg<T = unknown>(m: Record<string, unknown>): Promise<T> {
  const r = (await chrome.runtime.sendMessage(m)) as { ok: boolean; data?: T; error?: string } | undefined;
  if (!r?.ok) throw new Error(r?.error ?? "Keysquid isn't responding. Try again.");
  return r.data as T;
}

// ── Tiny DOM helper ──────────────────────────────────────────────────────────

type Child = Node | string | null | undefined | false;
function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...kids: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
    else if (k === "class") el.className = String(v);
    else if (k === "text") el.textContent = String(v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of kids) if (c) el.append(typeof c === "string" ? document.createTextNode(c) : c);
  return el;
}
const svg = (inner: string, size = 16) => {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("width", String(size));
  s.setAttribute("height", String(size));
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "2");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = inner; // constant icon markup only
  return s;
};
const ICON = {
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  gear: '<path d="M4 6h10M18 6h2M4 12h2M10 12h10M4 18h10M18 18h2"/><circle cx="16" cy="6" r="2"/><circle cx="8" cy="12" r="2"/><circle cx="16" cy="18" r="2"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  ext: '<path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M10.6 5.1A10.6 10.6 0 0 1 12 5c6.4 0 10 7 10 7a17.6 17.6 0 0 1-3 3.9M6.5 6.6A17.3 17.3 0 0 0 2 12s3.6 7 10 7a10 10 0 0 0 4.6-1.1M3 3l18 18M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  back: '<path d="m15 18-6-6 6-6"/>',
  chev: '<path d="m9 18 6-6-6-6"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M14 9l2 2"/>',
  shield: '<path d="M12 3 4 6v6c0 5 3.4 8 8 9 4.6-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  check: '<path d="m5 12 5 5 9-10"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  alert: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.01"/>',
  card: '<rect x="2.5" y="5" width="19" height="14" rx="2.5"/><path d="M2.5 10h19M6.5 15h4"/>',
  note: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h7M9 17h5"/>',
  term: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="m7 9 3 3-3 3M12.5 15H17"/>',
  star: '<path d="m12 3 2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 16.9 6.600 19.800l1.100-6.100L3.200 9.400l6.100-.800z"/>',
  wand: '<rect x="3.5" y="3.5" width="17" height="17" rx="4"/><path d="M8.5 8.5v.01M15.5 8.5v.01M12 12v.01M8.5 15.5v.01M15.5 15.5v.01" stroke-width="2.6"/>',
  redo: '<path d="M20 11a8 8 0 1 0-2.300 5.700M20 4v7h-7"/>',
  edit: '<path d="M4 20h4l10.500-10.500a2.100 2.100 0 0 0-3-3L5 17z"/><path d="m14 8 3 3"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
};
function mark(size = 16) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "5 4.8 38.5 38.5");
  s.setAttribute("width", String(size));
  s.setAttribute("height", String(size));
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("fill", "currentColor");
  p.setAttribute("fill-rule", "evenodd");
  p.setAttribute("d", __MARK_PATH__);
  s.append(p);
  return s;
}

// ── Shared pieces ────────────────────────────────────────────────────────────

const iconBtn = (icon: string, label: string, onclick: (e: Event) => void) => h("button", { class: "icon-btn", type: "button", title: label, "aria-label": label, onclick }, svg(icon));

/** Brand header: logo, account line with a lock light, then actions. */
function topBar(st: State | null, extra: Child[] = []) {
  const line = !st?.connected ? h("span", { text: "Password manager" }) : h("span", { title: st.email }, h("i", { class: st.unlocked ? "on" : "" }), st.unlocked ? "Unlocked" : "Locked");
  return h("header", { class: "bar" }, h("span", { class: "mark" }, mark()), h("div", { class: "who" }, h("b", { text: "Keysquid" }), line), ...extra);
}
/** Header for inner screens: a back arrow and a title. */
function backBar(title: string, onBack: () => void, extra: Child[] = []) {
  return h("header", { class: "bar", style: "padding-left:8px" }, iconBtn(ICON.back, "Back", onBack), h("span", { class: "title", text: title }), ...extra);
}
function hero(kind: "welcome" | "lock", small = false) {
  return h("div", { class: kind === "lock" ? (small ? "hero sm xs" : "hero sm") : "hero", "aria-hidden": "true" },
    h("span", { class: "ring r3" }), h("span", { class: "ring r2" }), h("span", { class: "ring r1" }),
    kind === "welcome" && h("span", { class: "chip c1" }, h("i", {}), "••••••••••"),
    kind === "welcome" && h("span", { class: "chip c2" }, "Filled"),
    h("span", { class: "tile" }, mark(kind === "lock" ? (small ? 27 : 32) : 38), h("span", { class: kind === "lock" ? "badge lock" : "badge" }, svg(kind === "lock" ? ICON.lock : ICON.check, 13))),
  );
}
function render(...nodes: Child[]) {
  app.replaceChildren(...(nodes.filter(Boolean) as Node[]));
}
const errorEl = () => h("p", { class: "err", role: "alert" });
function busy(btn: HTMLButtonElement, on: boolean, label: string) {
  btn.disabled = on;
  btn.replaceChildren(on ? h("span", { class: "spin" }) : "", label);
}
let toastTimer = 0;
function toast(text: string, bad = false) {
  app.querySelector(".toast")?.remove();
  window.clearTimeout(toastTimer);
  const el = h("div", { class: bad ? "toast bad" : "toast", role: "status" }, svg(bad ? ICON.alert : ICON.check, 14), text);
  app.append(el);
  toastTimer = window.setTimeout(() => el.remove(), 2600);
}
/** A confirm sheet inside the popup (a browser confirm() box would close or freeze it). */
function confirmSheet(title: string, body: string, yes: string): Promise<boolean> {
  return new Promise((done) => {
    const close = (v: boolean) => { scrim.remove(); done(v); };
    const ok = h("button", { class: "btn solid-danger", type: "button", text: yes, onclick: () => close(true) });
    const scrim = h("div", { class: "scrim", role: "dialog", "aria-modal": "true", "aria-label": title, onclick: (e: Event) => { if (e.target === scrim) close(false); } },
      h("div", { class: "sheet" }, h("h2", { text: title }), h("p", { text: body }), h("div", { class: "r" }, h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: () => close(false) }), ok)));
    app.append(scrim);
    ok.focus();
  });
}
// ── Website icons ────────────────────────────────────────────────────────────
// Real site icons come from Chrome's own icon store on this computer (the "favicon" permission): the ones Chrome
// already saved for websites you have visited. Nothing is fetched from the web, so no server learns which sites
// are in your vault. A site Chrome has no icon for keeps its coloured letter tile.
const iconUrl = (host: string) => chrome.runtime.getURL(`/_favicon/?pageUrl=${encodeURIComponent(`https://${host}`)}&size=64`);
const iconBytes = async (host: string) => new Uint8Array(await (await fetch(iconUrl(host))).arrayBuffer());
let blankIcon: Promise<Uint8Array | null> | null = null;
const iconCache = new Map<string, Promise<string | null>>();
function siteIcon(host: string): Promise<string | null> {
  let p = iconCache.get(host);
  if (!p) {
    // Chrome answers with a grey globe when it has no icon: compare with the globe it gives for a site that cannot exist.
    blankIcon ??= iconBytes("no-such-site.keysquid.invalid").catch(() => null);
    p = (async () => {
      const [blank, mine] = await Promise.all([blankIcon, iconBytes(host)]);
      if (!blank || !mine.length || (mine.length === blank.length && mine.every((v, i) => v === blank[i]))) return null;
      return URL.createObjectURL(new Blob([mine], { type: "image/png" }));
    })().catch(() => null);
    iconCache.set(host, p);
  }
  return p;
}
/** The site's icon when Chrome has it, otherwise a letter tile with a steady colour per website. */
function avatar(r: { title: string; host: string }, large = false) {
  const name = (r.title || r.host || "?").replace(/^https?:\/\//, "").replace(/^www\./, "");
  let n = 0;
  for (const c of r.host || name) n = (n * 31 + c.charCodeAt(0)) % 360;
  const el = h("span", { class: large ? "av lg" : "av", style: `background:hsl(${n} 42% 17%);color:hsl(${n} 85% 80%)`, text: name.slice(0, 1) });
  const host = r.host.replace(/^https?:\/\//, "").split("/")[0];
  if (host)
    if (!__FIREFOX__) void siteIcon(host).then((src) => {
      if (!src) return;
      el.className += " pic";
      el.removeAttribute("style");
      el.replaceChildren(h("img", { src, alt: "", width: large ? "28" : "20", height: large ? "28" : "20" }));
    });
  return el;
}
function field(label: string, input: HTMLInputElement, opts: { mono?: boolean; reveal?: boolean } = {}) {
  const box = h("span", { class: `inp${opts.mono ? " mono" : ""}${opts.reveal ? " has-btn" : ""}` }, input);
  if (opts.reveal) {
    const eye = iconBtn(ICON.eye, "Show password", () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      eye.replaceChildren(svg(show ? ICON.eyeOff : ICON.eye));
      eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
      eye.title = show ? "Hide password" : "Show password";
    });
    box.append(eye);
  }
  return h("label", { class: "fld" }, h("span", { text: label }), box);
}

// ── Screens ──────────────────────────────────────────────────────────────────

function connectScreen(st: State) {
  home = true;
  const err = errorEl();
  const btn = h("button", { class: "btn primary", type: "button" }, "Connect to Keysquid") as HTMLButtonElement;
  btn.addEventListener("click", async () => {
    busy(btn, true, "Waiting for keysquid.com…");
    err.textContent = "";
    try {
      await bg({ type: "connect" });
      await start();
    } catch (e) {
      err.textContent = (e as Error).message;
      busy(btn, false, "Connect to Keysquid");
    }
  });
  const feat = (icon: string, t: string, d: string) => h("div", { class: "feat" }, h("span", { class: "ic" }, svg(icon, 15)), h("div", {}, h("b", { text: t }), h("span", { text: d })));
  render(
    topBar(st),
    h("div", { class: "body" },
      hero("welcome"),
      h("div", { class: "lead" }, h("h1", { text: "Your passwords, on every site" }), h("p", { class: "sub", text: "Connect this browser to your Keysquid vault. It takes one click on keysquid.com." })),
      h("div", { class: "pad" },
        h("div", { class: "card" },
          feat(ICON.shield, "Only you can open it", "Keysquid never sees your passwords."),
          feat(ICON.bolt, "Fills when you click", "Only on the website a login belongs to."),
          feat(ICON.clock, "Locks itself", "When you're away or your screen locks."),
        ),
      ),
    ),
    h("div", { class: "bottom" }, btn, err, h("p", { class: "small center", style: "margin:10px 0 0" }, "New to Keysquid? ", h("a", { href: `${__API__}/signup`, target: "_blank", text: "Create an account" }))),
  );
}

/** Locked, with a PIN set and the browser not restarted since the last full unlock: the PIN is enough. */
function pinScreen(st: State) {
  home = true;
  const err = errorEl();
  const pin = h("input", { type: "password", inputmode: "numeric", autocomplete: "off", placeholder: "PIN", maxlength: "12", style: "text-align:center;letter-spacing:.3em;font-size:18px" }) as HTMLInputElement;
  const btn = h("button", { class: "btn primary", type: "submit", form: "pinf" }, svg(ICON.lock, 15), "Unlock") as HTMLButtonElement;
  const form = h("form", { id: "pinf" },
    h("div", { class: "card acct" }, h("span", { class: "av user" }, svg(ICON.user, 16)), h("div", { class: "t" }, h("b", { text: st.email }), h("span", { text: st.workspace }))),
    field("PIN", pin),
    err,
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    busy(btn, true, "Unlocking…");
    try {
      await bg({ type: "pinUnlock", pin: pin.value });
      await start();
    } catch (e) {
      err.textContent = (e as Error).message;
      btn.disabled = false;
      btn.replaceChildren(svg(ICON.lock, 15), "Unlock");
      pin.value = "";
      if (/vault password/.test((e as Error).message)) window.setTimeout(() => unlockScreen({ ...st, pinReady: false }), 1200);
      else pin.focus();
    }
  });
  render(
    topBar(st, [iconBtn(ICON.gear, "Settings", () => void settingsScreen(st))]),
    h("div", { class: "body" }, hero("lock"), h("div", { class: "lead" }, h("h1", { text: "Unlock Keysquid" }), h("p", { class: "sub", text: "Enter your PIN." })), h("div", { class: "pad" }, form)),
    h("div", { class: "bottom" }, btn, h("p", { class: "small center", style: "margin:10px 0 0" }, h("button", { class: "link", type: "button", text: "Use my vault password instead", onclick: () => unlockScreen({ ...st, pinReady: false }) }))),
  );
  pin.focus();
}

function unlockScreen(st: State) {
  home = true;
  const err = errorEl();
  const pw = h("input", { type: "password", id: "pw", autocomplete: "current-password", placeholder: "Enter your vault password" }) as HTMLInputElement;
  const sk = h("input", { type: "text", id: "sk", autocomplete: "off", spellcheck: "false", placeholder: "KSK1-XXXXX-XXXXX-…" }) as HTMLInputElement;
  const remember = h("input", { type: "checkbox", checked: true }) as HTMLInputElement;
  const btn = h("button", { class: "btn primary", type: "submit" }, svg(ICON.lock, 15), "Unlock") as HTMLButtonElement;
  const form = h("form", { id: "unlock" },
    h("div", { class: "card acct" }, h("span", { class: "av user" }, svg(ICON.user, 16)), h("div", { class: "t" }, h("b", { text: st.email }), h("span", { text: st.workspace }))),
    !st.hasSecretKey && field("Secret Key", sk, { mono: true }),
    !st.hasSecretKey && h("label", { class: "check" }, remember, "Remember the Secret Key in this browser"),
    field("Vault password", pw, { reveal: true }),
    err,
  );
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    busy(btn, true, "Unlocking…");
    try {
      await bg({ type: "unlock", password: pw.value, secretKey: st.hasSecretKey ? undefined : sk.value, remember: remember.checked });
      pw.value = "";
      await start();
    } catch (e) {
      err.textContent = (e as Error).message;
      btn.disabled = false;
      btn.replaceChildren(svg(ICON.lock, 15), "Unlock");
      pw.select();
    }
  });
  btn.setAttribute("form", "unlock");
  render(
    topBar(st, [iconBtn(ICON.gear, "Settings", () => settingsScreen(st))]),
    h("div", { class: "body" },
      hero("lock", !st.hasSecretKey),
      h("div", { class: "lead" }, h("h1", { text: "Unlock Keysquid" }), h("p", { class: "sub", text: st.hasSecretKey ? "Enter your vault password to see your logins." : "First time in this browser: enter your Secret Key too. It's on your Emergency Kit." })),
      h("div", { class: "pad" }, form),
    ),
    h("div", { class: "bottom" }, btn, h("p", { class: "small center", style: "margin:10px 0 0" }, "Don't have one yet? ", h("a", { href: `${__API__}/app/passwords`, target: "_blank", text: "Create a new vault" }))),
  );
  (st.hasSecretKey ? pw : sk).focus();
}

// ── Logins list ──────────────────────────────────────────────────────────────

const KIND_ICON: Record<Kind, string> = { login: ICON.key, note: ICON.note, card: ICON.card, ssh: ICON.term, api: ICON.key };
const KIND_NAME: Record<Kind, string> = { login: "Login", note: "Secure note", card: "Card", ssh: "SSH key", api: "API key" };
/** A site icon or letter tile for logins; a plain symbol tile for cards, notes and keys. */
function tile(r: { type: Kind; title: string; host: string }, large = false) {
  if (r.type === "login") return avatar(r, large);
  return h("span", { class: large ? "av lg user" : "av user" }, svg(KIND_ICON[r.type], large ? 22 : 16));
}

function listRow(r: Row, onFill: (() => void) | null, onOpen: () => void) {
  const stop = (fn: () => void) => (e: Event) => { e.stopPropagation(); fn(); };
  const copyable = r.type === "login" || r.type === "api";
  const acts = h("span", { class: "acts" },
    copyable && r.username ? iconBtn(ICON.user, "Copy username", stop(() => void copyField(r.id, "username", "Username"))) : null,
    copyable ? iconBtn(ICON.key, "Copy password", stop(() => void copyField(r.id, "password", "Password"))) : null,
    r.type === "card" ? iconBtn(ICON.copy, "Copy card number", stop(() => void copyField(r.id, "card.number", "Card number"))) : null,
    onFill ? h("button", { class: "btn fill", type: "button", text: "Fill", onclick: stop(onFill) }) : null,
  );
  const sub = [r.username, r.vault !== "Personal" ? r.vault : "", r.match === "sub" && r.host ? `saved for ${r.host}` : ""].filter(Boolean).join(" · ") || r.host || KIND_NAME[r.type];
  const name = h("b", {}, r.title, r.fav ? h("span", { class: "fav", title: "Favourite" }, svg(ICON.star, 11)) : null, r.flag ? h("span", { class: "flag", title: r.flag === "reused" ? "Reused password" : "Weak password" }) : null);
  const el = h("div", { class: "row", tabindex: "0", role: "button" }, tile(r), h("span", { class: "t" }, name, h("span", { text: sub })), acts);
  el.addEventListener("click", onOpen);
  el.addEventListener("keydown", (e) => (e.key === "Enter" && e.target === el ? onOpen() : undefined));
  return el;
}

type Filter = "all" | "fav" | "login" | "card" | "note" | "other";
let filter: Filter = "all";
let vaultFilter = "";

async function listScreen(st: State, q = ""): Promise<void> {
  home = true;
  let data: { site: string; rows: Row[]; vaults: string[] };
  try {
    data = await bg({ type: "list", tabId });
  } catch (e) {
    if ((e as Error).message.includes("locked")) return start();
    render(topBar(st), h("div", { class: "body pad" }, h("div", { class: "banner" }, svg(ICON.alert, 15), (e as Error).message)));
    return;
  }
  if (vaultFilter && !data.vaults.includes(vaultFilter)) vaultFilter = "";
  const search = h("input", { type: "search", placeholder: "Search your vault", value: q, "aria-label": "Search your vault" }) as HTMLInputElement;
  const body = h("div", { class: "body pad" });
  const chips = h("div", { class: "chips" });
  const fillIt = (r: Row) => async () => {
    try {
      const out = await bg<{ copiedCode?: boolean }>({ type: "fill", tabId, itemId: r.id });
      toast(out.copiedCode ? "Filled · one-time code copied" : "Filled on this page");
    } catch (e) {
      toast((e as Error).message, true);
    }
  };
  const group = (rows: Row[], back: () => string, here = false) => h("div", { class: here ? "card here" : "card" }, ...rows.map((r) => listRow(r, r.match ? fillIt(r) : null, () => void detailScreen(st, r.id, back()))));
  const empty = (icon: string, t: string, d: string) => h("div", { class: "empty" }, h("span", { class: "ic" }, svg(icon, 16)), h("b", { text: t }), d);
  const inFilter = (r: Row) => (filter === "all" || (filter === "fav" ? r.fav : filter === "other" ? r.type === "ssh" || r.type === "api" : r.type === filter)) && (!vaultFilter || r.vault === vaultFilter);
  const draw = () => {
    const have = (f: Filter) => f === "all" || data.rows.some((r) => (f === "fav" ? r.fav : f === "other" ? r.type === "ssh" || r.type === "api" : r.type === f));
    const chip = (f: Filter, label: string) => have(f) ? h("button", { class: filter === f ? "chipb on" : "chipb", type: "button", text: label, onclick: () => { filter = f; draw(); } }) : null;
    const vsel = data.vaults.length > 1 ? (h("select", { class: "sel chipsel", "aria-label": "Vault" }, h("option", { value: "", text: "All vaults", selected: !vaultFilter }), ...data.vaults.map((v) => h("option", { value: v, text: v, selected: v === vaultFilter }))) as HTMLSelectElement) : null;
    vsel?.addEventListener("change", () => { vaultFilter = vsel.value; draw(); });
    chips.replaceChildren(...([chip("all", "All"), chip("fav", "Favourites"), chip("login", "Logins"), chip("card", "Cards"), chip("note", "Notes"), chip("other", "Keys"), vsel].filter(Boolean) as Node[]));
    const term = search.value.trim().toLowerCase();
    const pool = data.rows.filter(inFilter);
    const here = data.rows.filter((r) => r.match);
    const all = term ? pool.filter((r) => `${r.title} ${r.username} ${r.host}`.toLowerCase().includes(term)) : pool;
    const count = (n: number) => h("em", { text: String(n) });
    const label = filter === "all" ? "Everything" : filter === "fav" ? "Favourites" : filter === "login" ? "Logins" : filter === "card" ? "Cards" : filter === "note" ? "Notes" : "Keys";
    const nodes: Child[] = term
      ? [h("div", { class: "label" }, "Results", count(all.length)), all.length ? group(all, () => search.value) : empty(ICON.search, "Nothing found", `Nothing matches "${search.value.trim()}".`)]
      : [
          data.site && filter === "all" ? h("div", { class: "label" }, "This website", h("em", { text: data.site })) : null,
          data.site && filter === "all" ? (here.length ? group(here, () => "", true) : h("div", { class: "empty" }, h("span", { class: "ic" }, svg(ICON.globe, 16)), h("b", { text: "No login saved for this website" }), "Sign in here and Keysquid offers to save it.", h("button", { class: "btn ghost", type: "button", style: "margin-top:8px", text: "Add a login for this site", onclick: () => void editScreen(st, null, { url: `https://${data.site}`, title: data.site }) }))) : null,
          h("div", { class: "label" }, label, count(pool.length)),
          pool.length ? group(pool, () => "") : empty(ICON.plus, data.rows.length ? "Nothing here" : "Your vault is empty", data.rows.length ? "No items of this kind yet." : "Add your first login with the + button, or save one as you sign in."),
        ];
    body.replaceChildren(...(nodes.filter(Boolean) as Node[]));
  };
  search.addEventListener("input", draw);
  draw();
  render(
    topBar(st, [
      iconBtn(ICON.plus, "Add an item", () => void editScreen(st, null)),
      iconBtn(ICON.wand, "Password generator", () => void generatorScreen(st)),
      iconBtn(ICON.gear, "Settings", () => void settingsScreen(st)),
      iconBtn(ICON.lock, "Lock", async () => { await bg({ type: "lock" }); await start(); }),
    ]),
    h("div", { class: "search" }, h("span", { class: "inp" }, (() => { const s = svg(ICON.search, 15); s.classList.add("lead-ic"); return s; })(), search), chips),
    st.pending && pendingCard(st),
    body,
    h("div", { class: "foot" }, h("a", { href: `${__API__}/app/passwords`, target: "_blank" }, "Open my vault", svg(ICON.ext, 12)), h("span", { class: "hint" }, h("kbd", { text: "Ctrl" }), h("kbd", { text: "Shift" }), h("kbd", { text: "L" }), "to fill")),
  );
  search.focus();
}

function pendingCard(st: State) {
  const p = st.pending!;
  const who = `${p.host}${p.username ? ` · ${p.username}` : ""}`;
  const title = h("b", { text: p.kind === "update" ? "Update this password?" : "Save this login?" });
  const msg = h("p", { text: who });
  const save = h("button", { class: "btn fill", type: "button", text: p.kind === "update" ? "Update" : "Save" }) as HTMLButtonElement;
  const no = h("button", { class: "btn ghost", type: "button", style: "height:30px", text: "Not now" });
  const buttons = h("div", { class: "r" }, save, no);
  const card = h("div", { class: "pending" }, h("span", { class: "ic" }, svg(ICON.key, 15)), h("div", { class: "t" }, title, msg, buttons));
  save.addEventListener("click", async () => {
    const label = save.textContent ?? "Save";
    busy(save, true, "Saving…");
    try {
      await bg({ type: "savePending" });
      st.pending = null;
      toast("Saved in Keysquid");
      await listScreen(st);
    } catch (e) {
      msg.textContent = (e as Error).message;
      busy(save, false, label);
    }
  });
  no.addEventListener("click", async () => {
    await bg({ type: "dismissPending" });
    st.pending = null;
    card.remove();
  });
  return card;
}



async function copyField(id: string, f: string, label: string) {
  try {
    const { value } = await bg<{ value: string }>({ type: "reveal", itemId: id, field: f });
    if (!value) return toast(`No ${label.toLowerCase()} saved`, true);
    await navigator.clipboard.writeText(value);
    toast(f === "username" || f === "card.name" || f === "card.expiry" || f === "ssh.public" ? `${label} copied` : `${label} copied · clears in 90 seconds`);
  } catch (e) {
    toast((e as Error).message, true);
  }
}

// ── One item ─────────────────────────────────────────────────────────────────

async function detailScreen(st: State, id: string, back: string): Promise<void> {
  home = false;
  let it: Item;
  try {
    it = await bg<Item>({ type: "item", itemId: id, tabId });
  } catch (e) {
    toast((e as Error).message, true);
    return listScreen(st, back);
  }
  let timer = 0;
  const leave = () => window.clearInterval(timer);
  /** A row with a label, a value, an optional "show" eye for hidden values, and a copy button. */
  const row = (label: string, shown: string, f: string | null, o: { hidden?: boolean; lead?: Child; wrap?: boolean; code?: boolean } = {}) => {
    const val = h("b", { class: `${o.code ? "code" : ""}${o.wrap ? " wrap" : ""}`, text: o.hidden ? "••••••••••••" : shown });
    let open = false;
    const eye = o.hidden && f ? iconBtn(ICON.eye, `Show ${label.toLowerCase()}`, async () => {
      open = !open;
      try {
        val.textContent = open ? (await bg<{ value: string }>({ type: "reveal", itemId: id, field: f, peek: true })).value : "••••••••••••";
        val.classList.toggle("wrap", open);
        eye!.replaceChildren(svg(open ? ICON.eyeOff : ICON.eye));
      } catch (e) {
        toast((e as Error).message, true);
      }
    }) : null;
    return h("div", { class: "field" }, o.lead, h("span", { class: "v" }, h("span", { text: label }), val), eye, f ? iconBtn(ICON.copy, `Copy ${label.toLowerCase()}`, () => void copyField(id, f, label)) : null);
  };
  const totpBox = h("div", { class: "card", style: "margin-top:10px" });
  totpBox.hidden = true;
  const ring = (left: number) => {
    const c = 2 * Math.PI * 10;
    const el = h("span", { class: "ringt", text: String(left) });
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 26 26");
    s.innerHTML = `<circle cx="13" cy="13" r="10" fill="none" stroke="rgba(255,255,255,.1)" stroke-width="2.4"/><circle cx="13" cy="13" r="10" fill="none" stroke="${left <= 5 ? "#ff7a7a" : "#3fcf72"}" stroke-width="2.4" stroke-linecap="round" stroke-dasharray="${c}" stroke-dashoffset="${c * (1 - Math.min(left, 30) / 30)}"/>`;
    el.prepend(s);
    return el;
  };
  const tick = async () => {
    const t = await bg<{ code: string; left: number } | null>({ type: "totp", itemId: id }).catch(() => null);
    totpBox.hidden = !t;
    totpBox.replaceChildren(t ? row("One-time code", t.code.replace(/(\d{3})(\d{3})/, "$1 $2"), "totp", { lead: ring(t.left), code: true }) : "");
  };
  if (it.hasTotp) {
    await tick();
    timer = window.setInterval(tick, 1000);
  }
  const main: Child[] = [];
  if (it.type === "login" || it.type === "api") main.push(it.loginUsername ? row("Username", it.loginUsername, "username") : null, it.hasPassword ? row(it.type === "api" ? "Key" : "Password", "", "password", { hidden: true }) : null);
  if (it.type === "card" && it.card) main.push(it.card.cardholder ? row("Name on card", it.card.cardholder, "card.name") : null, row("Card number", `•••• •••• •••• ${it.card.last4}`, "card.number", { hidden: true }), it.card.expiry ? row("Expires", it.card.expiry, "card.expiry") : null, it.card.hasCvv ? row("Security code", "", "card.cvv", { hidden: true }) : null);
  if (it.type === "ssh" && it.ssh) main.push(it.ssh.fingerprint ? row("Fingerprint", it.ssh.fingerprint, null, { wrap: true }) : null, it.ssh.publicKey ? row("Public key", it.ssh.publicKey, "ssh.public") : null, row("Private key", "", "ssh.private", { hidden: true }));
  const passkeys = ((it as { passkeys?: { rpId: string; userName: string; createdAt: number }[] }).passkeys ?? []).map((k) => h("div", { class: "field" }, h("span", { class: "v" }, h("span", { text: "Passkey" }), h("b", { text: `${k.userName || "Saved"} · ${k.rpId}` })), h("span", { class: "small", text: new Date(k.createdAt).toLocaleDateString(undefined, { day: "numeric", month: "short" }) })));
  const sites = it.urls.filter(Boolean).map((u) => h("div", { class: "field" }, h("span", { class: "v" }, h("span", { text: "Website" }), h("b", { text: u.replace(/^https?:\/\//, "") })), h("a", { class: "icon-btn", href: /^https?:\/\//.test(u) ? u : `https://${u}`, target: "_blank", rel: "noreferrer", title: "Open website", "aria-label": "Open website" }, svg(ICON.ext, 15))));
  const extra = it.fields.map((x) => row(x.label || "Field", x.value, `field:${x.n}`, { hidden: x.concealed, wrap: !x.concealed }));
  const fillBtn = it.match ? (h("button", { class: "btn primary", type: "button" }, svg(ICON.bolt, 15), "Fill on this page") as HTMLButtonElement) : it.type === "card" ? (h("button", { class: "btn primary", type: "button" }, svg(ICON.card, 15), "Fill card on this page") as HTMLButtonElement) : null;
  fillBtn?.addEventListener("click", async () => {
    try {
      if (it.type === "card") {
        await bg({ type: "fillCard", tabId, itemId: id });
        toast("Card filled on this page");
      } else {
        const out = await bg<{ copiedCode?: boolean }>({ type: "fill", tabId, itemId: id });
        toast(out.copiedCode ? "Filled · one-time code copied" : "Filled on this page");
      }
    } catch (e) {
      toast((e as Error).message, true);
    }
  });
  const star = iconBtn(ICON.star, it.fav ? "Remove from favourites" : "Add to favourites", async () => {
    try {
      await bg({ type: "fav", itemId: id });
      leave();
      await detailScreen(st, id, back);
    } catch (e) {
      toast((e as Error).message, true);
    }
  });
  if (it.fav) star.classList.add("on");
  render(
    backBar(KIND_NAME[it.type], () => { leave(); void listScreen(st, back); }, [
      it.canEdit && star,
      it.canEdit && (it.type === "login" || it.type === "card" || it.type === "note") && iconBtn(ICON.edit, "Edit", () => { leave(); void editScreen(st, id); }),
      it.canEdit && iconBtn(ICON.trash, "Delete", async () => {
        if (!(await confirmSheet(`Delete "${it.title}"?`, "It moves to the trash. You can restore it from Passwords on keysquid.com.", "Delete"))) return;
        try {
          await bg({ type: "trash", itemId: id });
          leave();
          toast("Moved to the trash");
          await listScreen(st, back);
        } catch (e) {
          toast((e as Error).message, true);
        }
      }),
    ]),
    h("div", { class: "body pad" },
      h("div", { class: "head" }, tile(it, true), h("div", { class: "t" }, h("h1", { text: it.title }), h("span", { text: [it.host, it.vault].filter(Boolean).join(" · ") || KIND_NAME[it.type] }))),
      it.flag && h("div", { class: "warn" }, svg(ICON.alert, 15), h("div", {}, h("b", { text: it.flag === "reused" ? "This password is used on more than one login" : "This password is easy to guess" }), it.flag === "reused" ? "If one of those sites leaks it, the others are open too. Change it to a unique one." : "Change it to a long random one from the generator.")),
      (main.filter(Boolean) as Node[]).length ? h("div", { class: "card" }, ...main) : null,
      totpBox,
      passkeys.length ? h("div", { class: "card", style: "margin-top:10px" }, ...passkeys) : null,
      sites.length ? h("div", { class: "card", style: "margin-top:10px" }, ...sites) : null,
      extra.length ? h("div", { class: "card", style: "margin-top:10px" }, ...extra) : null,
      it.notes ? h("div", { class: "card", style: "margin-top:10px" }, h("div", { class: "field" }, h("span", { class: "v" }, h("span", { text: "Notes" }), h("p", { class: "notes", text: it.notes })), iconBtn(ICON.copy, "Copy notes", () => void copyField(id, "notes", "Notes")))) : null,
      it.changedAt ? h("p", { class: "small", style: "margin:12px 4px 0", text: `Password last changed ${new Date(it.changedAt).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}${it.history ? ` · ${it.history} earlier password${it.history === 1 ? "" : "s"} kept on keysquid.com` : ""}` }) : null,
      it.type === "login" && !it.match && h("p", { class: "small", style: "margin:12px 4px 0", text: "This login belongs to another website, so it can't be filled on this page. You can still copy it." }),
    ),
    fillBtn && h("div", { class: "bottom" }, fillBtn),
  );
}

// ── Add or edit an item ──────────────────────────────────────────────────────

async function editScreen(st: State, id: string | null, preset: { url?: string; title?: string; password?: string } = {}): Promise<void> {
  home = false;
  type Data = { type: Kind; title: string; username: string; password: string; url: string; totp: string; notes: string; fav: boolean; card: { cardholder: string; number: string; expiry: string; cvv: string } | null; vaultId: string };
  let d: Data = { type: "login", title: preset.title ?? "", username: "", password: preset.password ?? "", url: preset.url ?? "", totp: "", notes: "", fav: false, card: null, vaultId: "" };
  let vaults: { id: string; name: string; personal: boolean }[] = [];
  try {
    if (id) d = await bg<Data>({ type: "editData", itemId: id });
    else vaults = (await bg<{ vaults: typeof vaults }>({ type: "vaults" })).vaults;
  } catch (e) {
    toast((e as Error).message, true);
    return start();
  }
  let kind: Kind = d.type;
  const inp = (type: string, value: string, placeholder: string, extra: Record<string, unknown> = {}) => h("input", { type, value, placeholder, autocomplete: "off", spellcheck: "false", ...extra }) as HTMLInputElement;
  const title = inp("text", d.title, "For example GitHub");
  const user = inp("text", d.username, "Email or username");
  const pass = inp("password", d.password, "Password");
  const url = inp("text", d.url, "https://example.com");
  const totp = inp("text", d.totp, "Setup key or otpauth:// link");
  const cName = inp("text", d.card?.cardholder ?? "", "Name on card");
  const cNum = inp("text", d.card?.number ?? "", "Card number", { inputmode: "numeric" });
  const cExp = inp("text", d.card?.expiry ?? "", "MM/YY");
  const cCvv = inp("password", d.card?.cvv ?? "", "Security code", { inputmode: "numeric" });
  // Typed digits fall into shape on their own: 0931 becomes 09/31, and the card number is grouped in fours.
  const expShape = (v: string) => { const n = v.replace(/\D/g, "").slice(0, 4); return n.length > 2 ? `${n.slice(0, 2)}/${n.slice(2)}` : n; };
  const numShape = (v: string) => v.replace(/\D/g, "").slice(0, 19).replace(/(.{4})(?=.)/g, "$1 ");
  cExp.value = expShape(cExp.value);
  cNum.value = numShape(cNum.value);
  cExp.maxLength = 5;
  cExp.addEventListener("input", () => (cExp.value = expShape(cExp.value)));
  cNum.addEventListener("input", () => (cNum.value = numShape(cNum.value)));
  cCvv.maxLength = 4;
  const notes = h("textarea", { class: "ta", rows: "4", placeholder: "Anything else to remember" }) as HTMLTextAreaElement;
  notes.value = d.notes;
  const vsel = vaults.length > 1 ? (h("select", { class: "sel", style: "width:100%;height:42px" }, ...vaults.map((v) => h("option", { value: v.id, text: v.name, selected: v.personal }))) as HTMLSelectElement) : null;
  const meter = h("div", { class: "meter" }, h("i", {}), h("span", {}));
  const rate = () => {
    const s = strength(pass.value);
    (meter.firstChild as HTMLElement).style.cssText = pass.value ? `width:${(s.score + 1) * 20}%;background:${s.score < 2 ? "#ff7a7a" : s.score < 3 ? "#f5c451" : "#3fcf72"}` : "width:0";
    (meter.lastChild as HTMLElement).textContent = pass.value ? s.label : "";
  };
  pass.addEventListener("input", rate);
  const passField = field("Password", pass, { reveal: true });
  const gen = h("button", { class: "link", type: "button", text: "Generate", onclick: () => { pass.value = randomPassword().value; pass.type = "text"; rate(); void bg({ type: "genHistory", add: pass.value }).catch(() => {}); } });
  passField.firstChild!.appendChild(gen);
  passField.classList.add("with-link");
  rate();
  const form = h("form", { id: "edit" });
  const err = errorEl();
  const draw = () => {
    const kinds = !id ? h("div", { class: "seg" }, ...(["login", "card", "note"] as Kind[]).map((k) => h("button", { type: "button", class: kind === k ? "on" : "", text: KIND_NAME[k].replace("Secure note", "Note"), onclick: () => { kind = k; draw(); } }))) : null;
    form.replaceChildren(...([
      kinds,
      field("Name", title),
      kind === "login" && field("Username", user),
      kind === "login" && passField,
      kind === "login" && meter,
      kind === "login" && field("Website", url),
      kind === "login" && field("One-time code setup key (optional)", totp, { mono: true }),
      kind === "card" && field("Name on card", cName),
      kind === "card" && field("Card number", cNum, { mono: true }),
      kind === "card" && h("div", { class: "two" }, field("Expires", cExp), field("Security code", cCvv, { reveal: true })),
      h("label", { class: "fld" }, h("span", { text: "Notes" }), notes),
      vsel && h("label", { class: "fld" }, h("span", { text: "Save in" }), vsel),
      err,
    ].filter(Boolean) as Node[]));
  };
  draw();
  const save = h("button", { class: "btn primary", type: "submit", form: "edit" }, id ? "Save changes" : "Add to Keysquid") as HTMLButtonElement;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    err.textContent = "";
    busy(save, true, "Saving…");
    try {
      const r = await bg<{ id: string }>({ type: "saveItem", itemId: id ?? undefined, itemType: kind, vaultId: vsel?.value || undefined, title: title.value, username: user.value, password: pass.value, url: url.value, totp: totp.value, notes: notes.value, cardName: cName.value, cardNumber: cNum.value, cardExpiry: cExp.value, cardCvv: cCvv.value });
      toast(id ? "Saved" : "Added to Keysquid");
      await detailScreen(st, r.id, "");
    } catch (e) {
      err.textContent = (e as Error).message;
      busy(save, false, id ? "Save changes" : "Add to Keysquid");
    }
  });
  render(backBar(id ? "Edit" : "Add an item", () => void (id ? detailScreen(st, id, "") : start())), h("div", { class: "body pad" }, form), h("div", { class: "bottom" }, save));
  if (!id) title.focus();
}

// ── Password generator ───────────────────────────────────────────────────────

const genOpts = { mode: "password" as "password" | "passphrase", length: DEFAULT_RANDOM.length, upper: true, digits: true, symbols: true, words: 6, separator: "-", capitalise: true, number: true };
async function generatorScreen(st: State): Promise<void> {
  home = false;
  let value = "";
  let bits = 0;
  const out = h("div", { class: "genv", "aria-live": "polite" });
  const bars = h("div", { class: "gbars" }, h("i", {}), h("i", {}), h("i", {}), h("i", {}));
  const verdict = h("span", { class: "gverdict" });
  const hist = h("div", {});
  const controls = h("div", {});
  const paint = () => {
    out.replaceChildren(...Array.from(value).map((c) => h("span", { class: /\d/.test(c) ? "d" : /[^A-Za-z0-9]/.test(c) ? "s" : "", text: c })));
    out.classList.toggle("long", value.length > 30);
    const s = strength(value, bits);
    const colour = s.score < 2 ? "#ff7a7a" : s.score < 3 ? "#f5c451" : "#3fcf72";
    Array.from(bars.children).forEach((el, n) => ((el as HTMLElement).style.background = n < Math.max(1, s.score) ? colour : ""));
    verdict.replaceChildren(h("b", { style: `color:${colour}`, text: s.label }), ` · ${bits} bits`);
  };
  const make = () => {
    const r = genOpts.mode === "passphrase"
      ? passphrase({ words: genOpts.words, separator: genOpts.separator, capitalise: genOpts.capitalise, number: genOpts.number })
      : randomPassword({ ...DEFAULT_RANDOM, length: genOpts.length, upper: genOpts.upper, digits: genOpts.digits, symbols: genOpts.symbols });
    value = r.value;
    bits = r.bits;
    paint();
    out.classList.remove("pop");
    void out.offsetWidth;
    out.classList.add("pop");
  };
  const loadHistory = async (add?: string) => {
    const r = await bg<{ history: { value: string; at: number }[] }>({ type: "genHistory", add }).catch(() => ({ history: [] }));
    hist.replaceChildren(...(r.history.length ? [
      h("div", { class: "label" }, "Recently copied", h("button", { class: "link", type: "button", text: "Clear", onclick: async () => { await bg({ type: "genHistory", clear: true }); await loadHistory(); } })),
      h("div", { class: "card" }, ...r.history.map((g) => h("div", { class: "field" }, h("span", { class: "v" }, h("span", { text: new Date(g.at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) }), h("b", { text: g.value })), iconBtn(ICON.copy, "Copy", async () => { await navigator.clipboard.writeText(g.value); toast("Copied"); })))),
    ] : []));
  };
  /** A pill you switch on or off (at least one of the letter, number and symbol pills stays on by the generator's own rules). */
  const pill = (sample: string, label: string, on: boolean, set: (v: boolean) => void) => {
    const b = h("button", { type: "button", class: on ? "gpill on" : "gpill", "aria-pressed": String(on) }, h("b", { text: sample }), h("span", { text: label }));
    b.addEventListener("click", () => { set(!b.classList.contains("on")); drawControls(); make(); });
    return b;
  };
  const slider = (label: string, min: number, max: number, val: number, set: (v: number) => void, presets: number[]) => {
    const n = h("b", { class: "gnum", text: String(val) });
    const r = h("input", { type: "range", class: "grange", min: String(min), max: String(max), value: String(val), "aria-label": label }) as HTMLInputElement;
    const fillTrack = () => r.style.setProperty("--p", `${((Number(r.value) - min) / (max - min)) * 100}%`);
    fillTrack();
    r.addEventListener("input", () => { set(Number(r.value)); n.textContent = r.value; fillTrack(); make(); });
    return h("div", { class: "gslide" },
      h("div", { class: "gslide-h" }, h("span", { text: label }), n),
      r,
      h("div", { class: "gpresets" }, ...presets.map((p) => h("button", { type: "button", class: p === val ? "on" : "", text: String(p), onclick: () => { set(p); drawControls(); make(); } }))),
    );
  };
  const drawControls = () => {
    controls.replaceChildren(
      h("div", { class: "seg" }, ...(["password", "passphrase"] as const).map((m) => h("button", { type: "button", class: genOpts.mode === m ? "on" : "", text: m === "password" ? "Password" : "Passphrase", onclick: () => { genOpts.mode = m; drawControls(); make(); } }))),
      ...(genOpts.mode === "password"
        ? [
            h("div", { class: "card gcard" }, slider("Length", 8, 64, genOpts.length, (v) => (genOpts.length = v), [12, 16, 20, 32])),
            h("div", { class: "gpills" }, pill("A–Z", "Capitals", genOpts.upper, (v) => (genOpts.upper = v)), pill("0–9", "Numbers", genOpts.digits, (v) => (genOpts.digits = v)), pill("#$&", "Symbols", genOpts.symbols, (v) => (genOpts.symbols = v))),
          ]
        : [
            h("div", { class: "card gcard" }, slider("Words", 3, 10, genOpts.words, (v) => (genOpts.words = v), [4, 5, 6, 8])),
            h("div", { class: "gpills" }, pill("Aa", "Capitals", genOpts.capitalise, (v) => (genOpts.capitalise = v)), pill("7", "A number", genOpts.number, (v) => (genOpts.number = v))),
            h("div", { class: "gsep" }, h("span", { text: "Between words" }), h("div", { class: "gpresets" }, ...([["-", "-"], [".", "."], ["_", "_"], [" ", "space"]] as const).map(([v, l]) => h("button", { type: "button", class: genOpts.separator === v ? "on" : "", text: l, onclick: () => { genOpts.separator = v; drawControls(); make(); } })))),
          ]),
    );
  };
  drawControls();
  make();
  await loadHistory();
  const copy = h("button", { class: "btn primary", type: "button", style: "flex:1.4" }, svg(ICON.copy, 15), "Copy") as HTMLButtonElement;
  copy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(value);
    toast("Copied");
    await loadHistory(value);
  });
  const use = h("button", { class: "btn second", type: "button", style: "flex:1", text: "Save as login", onclick: async () => { await loadHistory(value); void editScreen(st, null, { password: value }); } });
  render(
    backBar("Password generator", () => void start()),
    h("div", { class: "body pad" },
      h("div", { class: "ghero" },
        out,
        h("div", { class: "gmeta" }, h("div", { class: "gstrength" }, bars, verdict), h("button", { class: "gagain", type: "button", title: "Make another", "aria-label": "Make another", onclick: make }, svg(ICON.redo, 16))),
      ),
      h("div", { style: "margin-top:14px", class: "gcontrols" }, controls),
      hist,
    ),
    h("div", { class: "bottom", style: "display:flex;gap:8px" }, use, copy),
  );
}

/** A sheet to choose a PIN (typed twice). */
function pinSheet(st: State) {
  const a = h("input", { type: "password", inputmode: "numeric", autocomplete: "off", placeholder: "4 to 12 digits", maxlength: "12" }) as HTMLInputElement;
  const b = h("input", { type: "password", inputmode: "numeric", autocomplete: "off", placeholder: "Type it again", maxlength: "12" }) as HTMLInputElement;
  const err = errorEl();
  const close = () => scrim.remove();
  const ok = h("button", { class: "btn primary", type: "submit", style: "flex:1;height:40px;box-shadow:none", text: "Set PIN" }) as HTMLButtonElement;
  const form = h("form", { class: "sheet" }, h("h2", { text: "Choose a PIN" }), h("p", { text: "The PIN unlocks Keysquid after it locks, until you close the browser. Five wrong tries and it asks for your vault password." }), h("span", { class: "inp" }, a), h("span", { class: "inp", style: "margin-top:8px" }, b), err, h("div", { class: "r", style: "margin-top:14px" }, h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: close }), ok));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (a.value !== b.value) return void (err.textContent = "The two don't match.");
    try {
      await bg({ type: "pinSet", pin: a.value });
      st.pin = true;
      st.pinReady = true;
      close();
      toast("PIN set");
      void settingsScreen(st);
    } catch (e) {
      err.textContent = (e as Error).message;
    }
  });
  const scrim = h("div", { class: "scrim", role: "dialog", "aria-modal": "true", "aria-label": "Choose a PIN", onclick: (e: Event) => { if (e.target === scrim) close(); } }, form);
  app.append(scrim);
  a.focus();
}

// ── Settings ─────────────────────────────────────────────────────────────────

async function settingsScreen(st: State): Promise<void> {
  home = false;
  const sel = h("select", { id: "al", class: "sel", "aria-label": "Lock after being idle for" }, ...[1, 5, 10, 30, 60, 240].map((n) => h("option", { value: String(n), selected: n === st.autoLockMin, text: n < 60 ? `${n} minute${n === 1 ? "" : "s"}` : `${n / 60} hour${n === 60 ? "" : "s"}` }))) as HTMLSelectElement;
  sel.addEventListener("change", async () => {
    st.autoLockMin = Number(sel.value);
    await bg({ type: "prefs", autoLockMin: st.autoLockMin });
    toast("Saved");
  });
  const code = h("input", { type: "checkbox", checked: st.copyTotp }) as HTMLInputElement;
  code.addEventListener("change", async () => {
    st.copyTotp = code.checked;
    await bg({ type: "prefs", copyTotp: st.copyTotp });
    toast("Saved");
  });
  const never = st.connected ? (await bg<{ hosts: string[] }>({ type: "never" }).catch(() => ({ hosts: [] as string[] }))).hosts : [];
  const skOut = h("div", {});
  const set = (t: string, d: string, ...right: Child[]) => h("div", { class: "set" }, h("div", { class: "t" }, h("b", { text: t }), d ? h("span", { text: d }) : null), ...right);
  const keys = (...k: string[]) => h("span", { class: "keys" }, ...k.map((x) => h("kbd", { text: x })));
  render(
    backBar("Settings", () => void start()),
    h("div", { class: "body pad" },
      h("div", { class: "label" }, "Security"),
      h("div", { class: "card" }, set("Lock when idle for", "Also locks when your screen locks or you close the browser.", sel)),
      st.connected && st.unlocked && h("div", { class: "card", style: "margin-top:10px" }, set(st.pin ? "PIN unlock is on" : "Unlock with a PIN", st.pin ? "Works until you close the browser. After that you need your vault password again." : "Faster than your vault password after Keysquid locks. Until you close the browser.",
        st.pin
          ? h("button", { class: "btn ghost", type: "button", text: "Remove", onclick: async () => { await bg({ type: "pinRemove" }); st.pin = false; st.pinReady = false; toast("PIN removed"); void settingsScreen(st); } })
          : h("button", { class: "btn ghost", type: "button", text: "Set a PIN", onclick: () => void pinSheet(st) }))),
      h("div", { class: "label" }, "Filling"),
      h("div", { class: "card" }, h("label", { class: "set" }, h("div", { class: "t" }, h("b", { text: "Copy the one-time code after filling" }), h("span", { text: "Ready to paste on the next screen. Cleared after 90 seconds." })), code)),
      st.connected && h("div", { class: "label" }, "Secret Key"),
      st.connected && h("div", { class: "card" },
        set(st.hasSecretKey ? "Saved in this browser" : "Not saved in this browser", st.hasSecretKey ? "You only type your vault password to unlock." : "You type it each time you unlock.",
          st.hasSecretKey && st.unlocked && h("button", { class: "btn ghost", type: "button", text: "Show", onclick: async () => { try { const r = await bg<{ secretKey: string }>({ type: "showSecretKey" }); skOut.replaceChildren(h("div", { class: "sk" }, h("div", { class: "sk-g" }, ...r.secretKey.split("-").map((g) => h("span", { text: g }))), h("button", { class: "btn ghost", type: "button", text: "Copy", onclick: async () => { await navigator.clipboard.writeText(r.secretKey); toast("Secret Key copied"); } }))); } catch (e) { toast((e as Error).message, true); } } }),
          st.hasSecretKey && h("button", { class: "btn ghost", type: "button", text: "Forget", onclick: async () => { if (await confirmSheet("Forget the Secret Key?", "This browser stops remembering it. You'll type it the next time you unlock.", "Forget")) { await bg({ type: "forgetSecretKey" }); st.hasSecretKey = false; void settingsScreen(st); } } }),
        ),
        skOut,
      ),
      never.length ? h("div", { class: "label" }, "Never save for these sites") : null,
      never.length ? h("div", { class: "card" }, ...never.map((host) => set(host, "", h("button", { class: "btn ghost", type: "button", text: "Remove", onclick: async () => { await bg({ type: "never", op: "remove", host }); void settingsScreen(st); } })))) : null,
      st.connected && h("div", { class: "label" }, "Connection"),
      st.connected && h("div", { class: "card" },
        h("div", { class: "set" }, h("span", { class: "av user" }, svg(ICON.user, 16)), h("div", { class: "t" }, h("b", { text: st.email }), h("span", { text: st.workspace }))),
        set("Disconnect this browser", "Connect again any time to fill passwords.", h("button", { class: "btn ghost danger", type: "button", text: "Disconnect", onclick: async () => { if (await confirmSheet("Disconnect this browser?", "Keysquid stops filling passwords here until you connect again. Nothing in your vault is deleted.", "Disconnect")) { await bg({ type: "disconnect" }); await start(); } } })),
      ),
      h("div", { class: "label" }, "Shortcuts"),
      h("div", { class: "card" }, set("Fill the login for this website", "", keys("Ctrl", "Shift", "L")), set("Open Keysquid", "", __FIREFOX__ ? keys("Alt", "Shift", "K") : keys("Ctrl", "Shift", "K")), set("Right-click a page", "Fill, generate a password, or open Keysquid.")),
      h("p", { class: "small center", style: "margin:16px 0 2px", text: `Keysquid for ${__FIREFOX__ ? "Firefox" : "Chrome"} ${st.version} · on Mac use ⌘ instead of Ctrl` }),
    ),
  );
}

async function start(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = typeof tab?.id === "number" ? tab.id : null;
  let st: State;
  try {
    st = await bg<State>({ type: "state" });
  } catch (e) {
    render(topBar(null), h("div", { class: "body pad" }, h("div", { class: "banner" }, svg(ICON.alert, 15), (e as Error).message)));
    return;
  }
  if (!st.connected) return connectScreen(st);
  if (!st.unlocked) return st.pinReady ? pinScreen(st) : unlockScreen(st);
  return listScreen(st);
}

void start();

// The panel stays open while you browse: follow the tab you are on, and the lock state, unless you are typing.
let again = 0;
function refresh() {
  window.clearTimeout(again);
  again = window.setTimeout(() => {
    const typing = document.activeElement instanceof HTMLInputElement && document.activeElement.value !== "";
    if (home && !typing && !app.querySelector(".scrim")) void start();
  }, 150);
}
chrome.tabs?.onActivated?.addListener(refresh);
chrome.tabs?.onUpdated?.addListener((_id: number, info: { status?: string; url?: string }, tab: { active?: boolean }) => { if (tab.active && (info.status === "complete" || info.url)) refresh(); });
chrome.runtime.onMessage?.addListener((m: { type?: string }) => { if (m?.type === "ks-changed") refresh(); return false; });

export {};
