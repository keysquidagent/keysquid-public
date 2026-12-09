/**
 * Keysquid for Chrome, on web pages (top frame only).
 *
 * - Puts a small Keysquid button inside login fields. Clicking it (a real click,
 *   not one the page faked) asks the background to fill. The page never sees
 *   your list of logins: choosing between several happens in the Keysquid side panel.
 * - Fills only when the background's message names this page's exact origin.
 * - After you sign in or sign up, offers to save or update the login. The bar
 *   lives in a closed shadow root and only reacts to real clicks.
 *
 * Nothing secret is stored here; passwords pass through only while filling or
 * when you type them into the page yourself.
 */



import { randomPassword } from "../../../src/lib/passwords/generator";

/** The main page. Inside embedded frames (payment boxes) Keysquid only offers to fill a card: no logins, no saving. */
const TOP = window.top === window;
/**
 * Logins are handled on the main page, and in embedded frames of the same site once the background (which knows
 * both addresses for certain) confirms it. Other frames only ever get the card button.
 */
let LOGINS = TOP;
/** Fields a page marked as not for password managers (Keysquid's own vault password and Secret Key boxes). */
const ignored = (el: Element) => !!el.closest("[data-keysquid-ignore]");

const send = (m: Record<string, unknown>): Promise<{ ok: boolean; data?: any; error?: string }> => chrome.runtime.sendMessage(m).catch(() => ({ ok: false })); // eslint-disable-line @typescript-eslint/no-explicit-any

const MARK = `<svg viewBox="5 4.8 38.5 38.5" width="14" height="14" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="${__MARK_PATH__}"/></svg>`;

// ── Finding login fields ─────────────────────────────────────────────────────

const visible = (el: HTMLElement) => {
  const r = el.getBoundingClientRect();
  const cs = getComputedStyle(el);
  if (!(r.width > 20 && r.height > 12 && cs.visibility !== "hidden" && cs.display !== "none" && Number(cs.opacity) > 0.1)) return false;
  // A field parked off the page, or inside something the page made see-through, is not a field you can see.
  if (r.right + window.scrollX <= 0 || r.bottom + window.scrollY <= 0) return false;
  for (let p = el.parentElement; p; p = p.parentElement) if (Number(getComputedStyle(p).opacity) <= 0.1) return false;
  return true;
};

// ── Clickjacking guard ───────────────────────────────────────────────────────
// Our button and save bar sit in the page, so the page can restyle or cover them (make them see-through, park them
// under something you want to click). Chrome itself reports whether an element is really visible: not transparent,
// not transformed, not covered (IntersectionObserver v2). A click only counts if the element was plainly visible
// before the click and still is just after it.
const seenSince = new WeakMap<Element, number>();
// Firefox has no visibility tracking (IntersectionObserver v2): there, "on screen" plus the click checks below.
const IOV2 = typeof IntersectionObserverEntry !== "undefined" && "isVisible" in IntersectionObserverEntry.prototype;
const watcher = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      const ok = (IOV2 ? (e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible === true : e.isIntersecting) && e.intersectionRatio >= 0.9;
      if (!ok) seenSince.delete(e.target);
      else if (!seenSince.has(e.target)) seenSince.set(e.target, performance.now());
    }
  },
  { threshold: [0, 0.9, 1], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
);
async function plainlyVisible(host: HTMLElement, e: MouseEvent): Promise<boolean> {
  const since = seenSince.get(host);
  const cs = getComputedStyle(host);
  const r = host.getBoundingClientRect();
  if (since === undefined || performance.now() - since < 250) return false;
  if (host.parentElement !== document.documentElement || cs.opacity !== "1" || cs.visibility !== "visible" || cs.transform !== "none" || cs.filter !== "none") return false;
  if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) return false;
  // Without visibility tracking, at least nothing may sit on top of the button where it was clicked.
  const onTop = () => document.elementFromPoint(e.clientX, e.clientY) === host;
  if (!IOV2 && !onTop()) return false;
  // Chrome reports changes at most every 100 ms: wait for a hide or cover that happened right at the click.
  await new Promise((done) => window.setTimeout(done, 180));
  return seenSince.get(host) === since && (IOV2 || onTop());
}
const isPw = (el: Element): el is HTMLInputElement => LOGINS && !ignored(el) && el instanceof HTMLInputElement && el.type === "password" && !el.disabled && !el.readOnly;
const isText = (el: Element): el is HTMLInputElement => el instanceof HTMLInputElement && ["text", "email", "tel", ""].includes(el.type) && !el.disabled && !el.readOnly;
const OTP = /(one-time|otp|totp|2fa|mfa|verification|auth.?code|security.?code)/i;
const isOtp = (el: HTMLInputElement) => el.autocomplete === "one-time-code" || (OTP.test(`${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`) && (el.maxLength <= 10 || el.maxLength < 0) && el.type !== "password");
const USERNAME = /(user|login|email|e-mail|account|identifier|phone)/i;

/** The username field that goes with a password field: same form, the last text-like input before it. */
function usernameFor(pw: HTMLInputElement): HTMLInputElement | null {
  const scope: ParentNode = pw.form ?? document;
  const inputs = Array.from(scope.querySelectorAll("input")).filter((i) => isText(i) && visible(i) && !isOtp(i));
  const before = inputs.filter((i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
  const named = before.filter((i) => i.autocomplete === "username" || i.autocomplete === "email" || USERNAME.test(`${i.name} ${i.id} ${i.type} ${i.placeholder}`));
  return named.at(-1) ?? before.at(-1) ?? null;
}

/** A username-only first step (Google, Microsoft…): a text field marked as username with no password field yet. */
function lonelyUsername(): HTMLInputElement | null {
  if (document.querySelector('input[type="password"]')) return null;
  return Array.from(document.querySelectorAll("input")).find((i): i is HTMLInputElement => isText(i) && visible(i) && (i.autocomplete === "username" || i.autocomplete === "email" || /^(username|email|login|identifier)$/i.test(i.name))) ?? null;
}

// ── Filling ──────────────────────────────────────────────────────────────────

function setValue(el: HTMLInputElement, v: string) {
  el.focus();
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  setter ? setter.call(el, v) : (el.value = v);
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

function fill(m: { username?: string; password?: string; totp?: string }): number {
  let n = 0;
  if (m.password !== undefined) {
    const pws = Array.from(document.querySelectorAll("input")).filter((i): i is HTMLInputElement => isPw(i) && visible(i));
    // Sign-up / change-password forms have two or three password fields: fill only the first ("current" or "new").
    const pw = pws.find((p) => p.autocomplete === "current-password") ?? pws[0];
    const user = pw ? usernameFor(pw) : lonelyUsername();
    if (user && m.username) {
      setValue(user, m.username);
      n++;
    }
    if (pw && m.password) {
      setValue(pw, m.password);
      n++;
    }
  }
  if (m.totp) {
    const otp = Array.from(document.querySelectorAll("input")).find((i): i is HTMLInputElement => i instanceof HTMLInputElement && isOtp(i) && visible(i));
    if (otp && (m.password === undefined || n === 0)) {
      setValue(otp, m.totp);
      n++;
    }
  }
  return n;
}

/**
 * Everything that names a field: its own attributes, its <label>, what aria-labelledby points to, and failing all
 * that the short text right around it (floating labels are often a sibling element, not an attribute).
 */
function hintOf(el: HTMLInputElement | HTMLSelectElement): string {
  const parts = [el.name, el.id, el.getAttribute("placeholder") ?? "", el.getAttribute("aria-label") ?? "", el.getAttribute("data-testid") ?? ""];
  for (const l of Array.from(el.labels ?? [])) parts.push(l.textContent ?? "");
  for (const id of (el.getAttribute("aria-labelledby") ?? "").split(/\s+/).filter(Boolean)) parts.push(document.getElementById(id)?.textContent ?? "");
  let hint = parts.join(" ").replace(/\s+/g, " ").trim();
  if (hint.replace(/[^a-z]/gi, "").length < 3) {
    for (let p = el.parentElement, n = 0; p && n < 3; p = p.parentElement, n++) {
      const t = (p.textContent ?? "").replace(/\s+/g, " ").trim();
      if (t && t.length <= 60) {
        hint += ` ${t}`;
        break;
      }
    }
  }
  return hint.slice(0, 300);
}

type CardFill = { name: string; number: string; expiry: string; cvv: string };
/** Card fields are found by the standard autocomplete names shops put on them (cc-number, cc-exp, …), then by their labels. */
function fillCard(c: CardFill): number {
  // "09/31", "09-2031", "0931" and "092031" all mean the same.
  const digits = c.expiry.replace(/\D/g, "");
  const [mm = "", yy = ""] = /[\/\-\s]/.test(c.expiry) ? c.expiry.split(/[\/\-\s]+/) : [digits.slice(0, 2), digits.slice(2)];
  const year4 = yy.length === 2 ? `20${yy}` : yy;
  const want: [RegExp, RegExp, string][] = [
    [/^cc-number$/, CARD_NO, c.number],
    [/^(cc-name|ccname)$/, /(name.?on.?card|card.?holder|cc.?name|cardname|billing.?name|naam.?op|kaarthouder|karteninhaber|titulaire|titular)/i, c.name],
    [/^cc-exp$/, /(expir|exp.?date|cardexp|verval|ablauf|g[uü]ltig|mm\s*\/?\s*(yy|jj|aa))/i, mm && yy ? `${mm}/${yy.slice(-2)}` : c.expiry],
    [/^cc-exp-month$/, /(exp.*month|card.?month)/i, mm],
    [/^cc-exp-year$/, /(exp.*year|card.?year)/i, year4],
    [/^cc-csc$/, /(cvc|cvv|csc|cid\b|security.?code|beveiligingscode|pr[uü]fziffer|sicherheitscode)/i, c.cvv],
  ];
  const inputs = Array.from(document.querySelectorAll("input, select")).filter((i): i is HTMLInputElement => (i instanceof HTMLInputElement || i instanceof HTMLSelectElement) && visible(i as HTMLElement) && !(i as HTMLInputElement).disabled);
  const used = new Set<Element>();
  let n = 0;
  for (const [auto, label, value] of want) {
    if (!value) continue;
    const el = inputs.find((i) => !used.has(i) && auto.test(i.autocomplete ?? "")) ?? inputs.find((i) => !used.has(i) && !/^cc-/.test(i.autocomplete ?? "") && label.test(hintOf(i)));
    if (!el) continue;
    used.add(el);
    if (el instanceof HTMLSelectElement) {
      const sel = el as HTMLSelectElement;
      const opt = Array.from(sel.options).find((o) => o.value === value || o.value === String(Number(value)) || o.text.trim() === value || o.value === value.slice(-2));
      if (!opt) continue;
      sel.value = opt.value;
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    } else setValue(el, value);
    n++;
  }
  return n;
}

chrome.runtime.onMessage.addListener((m: { type?: string; origin?: string; username?: string; password?: string; totp?: string }, sender: { id?: string }, reply: (r: unknown) => void) => {
  if (sender.id !== chrome.runtime.id || (m?.type !== "ks-fill" && m?.type !== "ks-generate" && m?.type !== "ks-fill-card")) return false;
  // The background names the origin it matched the login to. If the page navigated since, fill nothing.
  if (m.type === "ks-fill-card") {
    // Sent to every frame of the tab: only frames of the origin the card was asked for act, and only one that
    // actually filled something answers.
    if (m.origin !== location.origin || location.protocol !== "https:") return false;
    const n = fillCard((m as unknown as { card: CardFill }).card);
    if (n > 0) reply({ ok: true, filled: n });
    return false;
  }
  if (!LOGINS || m.origin !== location.origin) {
    reply({ ok: false });
    return false;
  }
  if (m.type === "ks-generate") {
    // From the right-click menu: into the password field you are in, or the first one on the page.
    const a = document.activeElement;
    const target = a instanceof HTMLInputElement && isPw(a) ? a : Array.from(document.querySelectorAll("input")).find((i): i is HTMLInputElement => isPw(i) && visible(i));
    if (target) generateInto(target);
    else toast("Click into a password field first, then choose Generate.");
    reply({ ok: !!target });
    return false;
  }
  const filled = fill(m);
  reply({ ok: filled > 0, filled });
  return false;
});

// ── A new password for a sign-up form ────────────────────────────────────────

/** A password field on a sign-up or change-password form: marked "new-password", or one of two or more in its form. */
function isNewPw(el: HTMLInputElement): boolean {
  if (!isPw(el) || el.autocomplete === "current-password") return false;
  if (el.autocomplete === "new-password") return true;
  const scope: ParentNode = el.form ?? document;
  return Array.from(scope.querySelectorAll("input")).filter((i) => isPw(i) && visible(i) && i.autocomplete !== "current-password").length >= 2;
}
/**
 * Make a strong password here in the page's own tab and type it into the new-password field(s) ("password" and
 * "confirm password"). Nothing is sent anywhere: when you submit the form, Keysquid offers to save it as usual.
 */
function generateInto(field: HTMLInputElement) {
  const { value } = randomPassword();
  const scope: ParentNode = field.form ?? document;
  const targets = Array.from(scope.querySelectorAll("input")).filter((i): i is HTMLInputElement => isPw(i) && visible(i) && i.autocomplete !== "current-password");
  for (const t of targets.includes(field) ? targets : [field]) setValue(t, value);
  field.focus();
  toast("Strong password filled in. Finish signing up and Keysquid offers to save it.");
}

// ── The Keysquid button inside fields ────────────────────────────────────────

type Btn = { host: HTMLElement; field: HTMLInputElement; otp: boolean; gen: boolean; card: boolean };
const buttons = new Map<HTMLInputElement, Btn>();

function makeButton(field: HTMLInputElement, otp: boolean, gen = false, card = false): Btn {
  const host = document.createElement("keysquid-button");
  host.style.cssText = "all:initial;position:absolute;z-index:2147483646;width:22px;height:22px;";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>button{all:unset;box-sizing:border-box;width:22px;height:22px;border-radius:7px;display:grid;place-items:center;background:#09090b;color:#fff;cursor:pointer;box-shadow:0 0 0 1px rgba(255,255,255,.16),0 2px 6px rgba(0,0,0,.3);transition:transform .12s}button:hover{transform:scale(1.08)}button:focus-visible{outline:2px solid #7aa7ff;outline-offset:1px}</style><button type="button" title="${gen ? "Generate a strong password with Keysquid" : card ? "Fill a card with Keysquid" : "Fill with Keysquid"}" aria-label="${gen ? "Generate a strong password with Keysquid" : card ? "Fill a card with Keysquid" : "Fill with Keysquid"}">${MARK}</button>`;
  const b = root.querySelector("button")!;
  b.addEventListener("mousedown", (e) => e.preventDefault());
  // Lets the background work out, before the click, whether it will fill straight away or open the side panel.
  if (LOGINS) {
    b.addEventListener("pointerenter", () => void send({ type: "prep" }));
    void send({ type: "prep" });
  }
  b.addEventListener("click", async (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (!e.isTrusted) return;
    // On a sign-up form the button makes a new password instead of looking for a saved one.
    if (gen) return generateInto(field);
    // The button must be plainly visible, at its normal size, on the field it belongs to. If the page moved, hid or
    // covered it, nothing is filled from here: the side panel opens instead and you choose the login there.
    const hr = host.getBoundingClientRect();
    const fr = field.getBoundingClientRect();
    const cx = hr.left + hr.width / 2;
    const cy = hr.top + hr.height / 2;
    const onField = Math.abs(hr.width - 22) < 2 && Math.abs(hr.height - 22) < 2 && cx > fr.left && cx < fr.right && cy > fr.top && cy < fr.bottom && visible(field);
    const pick = !(onField && (await plainlyVisible(host, e)));
    if (card) {
      const c = await send({ type: "cardClick", pick });
      if (c?.data?.action === "choose") {
        const opts = c.data.options as { id: string; title: string; username: string }[];
        // A payment box only a line or two tall has no room for a menu: the first card (favourites first) is used.
        if (window.innerHeight < 220) return void send({ type: "cardChoice", itemId: opts[0]!.id });
        return chooser(field, opts, "Choose a card", (id) => send({ type: "cardChoice", itemId: id }));
      }
      if (__FIREFOX__ && c?.data?.action === "popup") return toast("Open Keysquid from its toolbar icon to unlock, then click here again.");
      if (c?.data?.action === "none-saved") toast("No card saved in Keysquid yet. Add one with + in the Keysquid panel.");
      else if (c && !c.ok) toast(c.error ?? "Couldn't fill the card.");
      return;
    }
    const r = await send({ type: "fieldClick", otp, pick });
    // Firefox only opens its sidebar from the toolbar, a menu or a shortcut, not from a click in a page.
    if (__FIREFOX__ && r?.data?.action === "popup") return toast("Open Keysquid from its toolbar icon to unlock or pick a login, then click here again.");
    if (r?.data?.action === "choose") return chooser(field, r.data.options as { id: string; title: string; username: string }[], "Choose a login", (id) => send({ type: "fillChoice", itemId: id, otp }));
    if (r?.data?.action === "none-saved") {
      if (!otp && isPw(field)) toast("No saved login for this website yet.", { label: "Generate a password", run: () => generateInto(field) });
      else toast("No saved login for this website yet. Sign in and Keysquid offers to save it.");
    }
  });
  document.documentElement.appendChild(host);
  watcher.observe(host);
  return { host, field, otp, gen, card };
}

/** Something large sits on top of the field (a loading screen, the next step sliding in): the field is there but you can't see it. */
function covered(field: HTMLInputElement, r: DOMRect): boolean {
  const x = r.left + Math.min(24, r.width / 4);
  const y = r.top + r.height / 2;
  if (x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) return false;
  const top = document.elementFromPoint(x, y);
  if (!top || top === field || field.contains(top) || top.contains(field) || top.tagName.startsWith("KEYSQUID-")) return false;
  const t = top.getBoundingClientRect();
  return t.width * t.height > 6 * r.width * r.height;
}

function place(b: Btn) {
  const r = b.field.getBoundingClientRect();
  if (!b.field.isConnected || !visible(b.field) || r.width < 60 || covered(b.field, r)) {
    b.host.style.display = "none";
    return;
  }
  b.host.style.display = "block";
  b.host.style.top = `${r.top + window.scrollY + (r.height - 22) / 2}px`;
  b.host.style.left = `${r.right + window.scrollX - 22 - 6}px`;
}

const CARD_NO = /(card.?(number|no|num)\b|cardnumber|ccnum|kaartnummer|kartennummer|num[eé]ro.?de.?carte|n[uú]mero.?de.?tarjeta)/i;
/** The card-number box of a payment form: marked cc-number, or named or labelled as one. */
function isCardNumber(el: HTMLInputElement): boolean {
  if (!(isText(el) || (el as HTMLInputElement).type === "number")) return false;
  if (el.autocomplete === "cc-number") return true;
  return !/^cc-/.test(el.autocomplete ?? "") && CARD_NO.test(hintOf(el));
}
let otpOk = false;
let otpAsked = 0;
function scan() {
  const fields: [HTMLInputElement, boolean][] = [];
  const gens: HTMLInputElement[] = [];
  let sawOtp = false;
  let cardField: HTMLInputElement | null = null;
  for (const el of Array.from(document.querySelectorAll("input"))) {
    if (!(el instanceof HTMLInputElement) || !visible(el)) continue;
    if (isCardNumber(el)) {
      if (!cardField) cardField = el;
      continue;
    }
    if (!LOGINS) continue;
    if (isNewPw(el)) gens.push(el);
    else if (isPw(el)) {
      fields.push([el, false]);
      const u = usernameFor(el);
      if (u) fields.push([u, false]);
    } else if (isText(el) && isOtp(el)) {
      // A code field gets the button only when a login saved for this site has a one-time code (asked below).
      sawOtp = true;
      if (otpOk) fields.push([el, true]);
    }
  }
  if (sawOtp && Date.now() - otpAsked > 5000) {
    otpAsked = Date.now();
    void send({ type: "prep" }).then((r) => {
      const ok = !!r?.data?.otp;
      if (ok !== otpOk) {
        otpOk = ok;
        schedule();
      }
    });
  }
  // A code field that no longer qualifies loses its button.
  for (const [f, b] of buttons) if (b.otp && !otpOk) { watcher.unobserve(b.host); b.host.remove(); buttons.delete(f); }
  const lone = LOGINS ? lonelyUsername() : null;
  if (lone) fields.push([lone, false]);
  for (const [f, otp] of fields) if (!buttons.has(f)) buttons.set(f, makeButton(f, otp));
  // A card-number field on a secure page: one button there fills the whole card.
  if (cardField && location.protocol === "https:" && !buttons.has(cardField)) buttons.set(cardField, makeButton(cardField, false, false, true));
  // Only the first new-password field gets the button: it fills the "confirm" field too.
  if (gens[0] && !buttons.has(gens[0])) buttons.set(gens[0], makeButton(gens[0], false, true));
  // A field that changed kind (a login form turned into a sign-up form) gets the right button on the next pass.
  for (const [f, b] of buttons) if (f.isConnected && b.gen !== (f === gens[0])) { watcher.unobserve(b.host); b.host.remove(); buttons.delete(f); }
  for (const [f, b] of buttons) {
    if (!f.isConnected) {
      watcher.unobserve(b.host);
      b.host.remove();
      buttons.delete(f);
    } else place(b);
  }
}

let scanTimer = 0;
const schedule = () => {
  window.clearTimeout(scanTimer);
  scanTimer = window.setTimeout(scan, 250);
};
new MutationObserver(schedule).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden"] });
window.addEventListener("resize", () => buttons.forEach(place), { passive: true });
// Pages also move or hide fields without touching the DOM (an animation, a font loading, a panel sliding away):
// keep each button on its field, and take it away when the field is gone, a few times a second while any exist.
window.setInterval(() => {
  if (!buttons.size || document.hidden) return;
  for (const [f, b] of buttons) {
    if (f.isConnected) place(b);
    else {
      watcher.unobserve(b.host);
      b.host.remove();
      buttons.delete(f);
    }
  }
}, 300);
window.addEventListener("scroll", () => buttons.forEach(place), { passive: true, capture: true });
schedule();
if (!TOP) void send({ type: "frameOk" }).then((r) => {
  if (r?.data?.ok) {
    LOGINS = true;
    schedule();
  }
});

// ── Picking between several logins, right at the field ───────────────────────

let menu: HTMLElement | null = null;
function chooser(field: HTMLInputElement, options: { id: string; title: string; username: string }[], heading: string, pickOne: (id: string) => Promise<{ ok: boolean; error?: string }>) {
  menu?.remove();
  const el = document.createElement("keysquid-menu");
  const r = field.getBoundingClientRect();
  const width = Math.max(240, Math.min(r.width, 340));
  el.style.cssText = `all:initial;position:absolute;z-index:2147483647;top:${r.bottom + window.scrollY + 6}px;left:${Math.max(8, r.right + window.scrollX - width)}px;width:${width}px;`;
  const root = el.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    .m{font:13px/1.35 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#f5f5f6;background:#111114;border:1px solid rgba(255,255,255,.12);border-radius:14px;box-shadow:0 24px 60px -16px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.3);padding:6px;box-sizing:border-box;-webkit-font-smoothing:antialiased}
    .h{display:flex;align-items:center;gap:8px;padding:6px 8px 8px;font-size:11.5px;color:#73737d;font-weight:600;letter-spacing:.04em;text-transform:uppercase}
    .h span{width:18px;height:18px;border-radius:5px;background:#fff;color:#09090b;display:grid;place-items:center}.h svg{width:11px;height:11px}
    button{all:unset;box-sizing:border-box;display:flex;align-items:center;gap:10px;width:100%;padding:8px;border-radius:9px;cursor:pointer}
    button:hover,button:focus-visible{background:#1f1f25}
    i{flex:none;width:28px;height:28px;border-radius:8px;display:grid;place-items:center;font-style:normal;font-weight:600;text-transform:uppercase;background:#212126}
    b{display:block;font-weight:550;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    small{display:block;font-size:12px;color:#a3a3ad;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .t{min-width:0;flex:1}
  </style><div class="m" role="listbox"><div class="h"><span>${MARK}</span><em style="font-style:normal"></em></div></div>`;
  root.querySelector("em")!.textContent = heading;
  const box = root.querySelector(".m")!;
  const close = () => { el.remove(); document.removeEventListener("mousedown", away, true); document.removeEventListener("keydown", esc, true); if (menu === el) menu = null; };
  const away = (e: Event) => { if (e.target !== el) close(); };
  const esc = (e: KeyboardEvent) => { if (e.key === "Escape") close(); };
  for (const o of options) {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("role", "option");
    const av = document.createElement("i");
    av.textContent = (o.title || "?").slice(0, 1);
    const t = document.createElement("span");
    t.className = "t";
    const name = document.createElement("b");
    name.textContent = o.title;
    const user = document.createElement("small");
    user.textContent = o.username || "No username";
    if (!o.username && heading !== "Choose a login") user.textContent = "";
    t.append(name, user);
    b.append(av, t);
    b.addEventListener("mousedown", (e) => e.preventDefault());
    b.addEventListener("click", async (e) => {
      if (!e.isTrusted) return;
      // Same rule as the button: the menu must have been plainly visible, or nothing is filled.
      if (!(await plainlyVisible(el, e))) return;
      close();
      const r2 = await pickOne(o.id);
      if (!r2?.ok) toast(r2?.error ?? "Couldn't fill that. Open Keysquid from the toolbar icon.");
    });
    box.appendChild(b);
  }
  document.documentElement.appendChild(el);
  watcher.observe(el);
  menu = el;
  window.setTimeout(() => { document.addEventListener("mousedown", away, true); document.addEventListener("keydown", esc, true); }, 0);
}

// ── Offering to save what you typed ──────────────────────────────────────────

let lastCapture = "";
function capture() {
  if (!LOGINS) return;
  const pw = Array.from(document.querySelectorAll("input")).find((i): i is HTMLInputElement => isPw(i) && i.value.length > 0);
  if (!pw) return;
  const u = usernameFor(pw);
  const key = `${u?.value ?? ""}\u0000${pw.value}`;
  if (key === lastCapture) return;
  lastCapture = key;
  void send({ type: "capture", username: u?.value ?? "", password: pw.value }).then((r) => {
    const show = r?.data?.show as "new" | "update" | "locked" | null;
    if (show) saveBar(show, r.data.host as string);
  });
}
// Only real submissions by the person: a form submit, Enter in a password field, or a click on a submit button.
document.addEventListener("submit", (e) => e.isTrusted && capture(), true);
document.addEventListener("keydown", (e) => e.isTrusted && e.key === "Enter" && e.target instanceof HTMLInputElement && (isPw(e.target) || isText(e.target)) && capture(), true);
document.addEventListener("click", (e) => {
  if (!e.isTrusted) return;
  const t = (e.target as Element | null)?.closest?.('button, input[type="submit"], [role="button"]');
  if (t && document.querySelector('input[type="password"]')) window.setTimeout(capture, 0);
}, true);

let bar: HTMLElement | null = null;
function saveBar(kind: "new" | "update" | "locked", host: string) {
  bar?.remove();
  const el = document.createElement("keysquid-save");
  el.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
  const root = el.attachShadow({ mode: "closed" });
  const text = kind === "locked" ? `Unlock it to save this login for ${host}.` : host;
  root.innerHTML = `<style>
    .b{font:13.5px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#f5f5f6;background:#111114;border:1px solid rgba(255,255,255,.12);border-radius:16px;box-shadow:0 24px 60px -16px rgba(0,0,0,.7),0 2px 6px rgba(0,0,0,.3);padding:14px;width:336px;box-sizing:border-box;animation:in .22s cubic-bezier(.2,.8,.2,1);-webkit-font-smoothing:antialiased}
    @keyframes in{from{opacity:0;transform:translateY(-8px)}}
    .h{display:flex;gap:11px;align-items:flex-start}.m{flex:none;width:34px;height:34px;border-radius:10px;background:#fff;color:#09090b;display:grid;place-items:center}
    .m svg{width:19px;height:19px}.tx{min-width:0;flex:1}
    b{display:block;font-weight:600;font-size:14px;letter-spacing:-.01em}
    p{margin:1px 0 0;color:#a3a3ad;font-size:12.5px;overflow-wrap:anywhere}
    .x{all:unset;cursor:pointer;flex:none;align-self:flex-start;width:26px;height:26px;border-radius:8px;display:grid;place-items:center;color:#73737d;font-size:17px;line-height:1}.x:hover{background:#212126;color:#f5f5f6}
    .r{display:flex;gap:8px;margin-top:13px}
    .r button{all:unset;box-sizing:border-box;cursor:pointer;flex:1;text-align:center;font-weight:600;font-size:13px;height:36px;line-height:36px;border-radius:10px}
    .r .y{background:#fff;color:#09090b}.r .y:hover{background:#ececf0}.r .n{color:#f5f5f6;border:1px solid rgba(255,255,255,.14)}.r .n:hover{background:#18181c}button:focus-visible{outline:2px solid #7aa7ff;outline-offset:2px}
    .f{margin-top:11px;padding-top:10px;border-top:1px solid rgba(255,255,255,.07);font-size:11.5px;color:#73737d;display:flex;align-items:center;gap:6px}.f i{flex:none;width:6px;height:6px;border-radius:99px;background:#3fcf72}.nv{all:unset;cursor:pointer;color:#a3a3ad;text-decoration:underline;text-underline-offset:2px;white-space:nowrap}.nv:hover{color:#f5f5f6}
  </style><div class="b" role="dialog" aria-label="Keysquid"><div class="h"><span class="m">${MARK}</span><div class="tx"><b></b><p></p></div><button class="x" type="button" aria-label="Close">×</button></div><div class="r"><button class="n" type="button">Not now</button><button class="y" type="button"></button></div><div class="f"><i></i><span style="flex:1">Encrypted on this computer before it is saved</span>${kind === "new" ? '<button class="nv" type="button">Never for this site</button>' : ""}</div></div>`;
  root.querySelector(".nv")?.addEventListener("click", (e) => {
    if (!(e as MouseEvent).isTrusted) return;
    void send({ type: "neverSave" });
    el.remove();
  });
  root.querySelector("b")!.textContent = kind === "update" ? "Update this password?" : kind === "locked" ? "Keysquid is locked" : "Save this login?";
  root.querySelector(".x")!.addEventListener("click", (e) => {
    if (!(e as MouseEvent).isTrusted) return;
    void send({ type: "saveBar", choice: "dismiss" });
    el.remove();
  });
  root.querySelector("p")!.textContent = text;
  const yes = root.querySelector(".y") as HTMLButtonElement;
  yes.textContent = kind === "update" ? "Update" : kind === "locked" ? "Unlock" : "Save";
  root.querySelector(".n")!.addEventListener("click", (e) => {
    if (!(e as MouseEvent).isTrusted) return;
    void send({ type: "saveBar", choice: "dismiss" });
    el.remove();
  });
  let saving = false;
  yes.addEventListener("click", async (e) => {
    if (!(e as MouseEvent).isTrusted || saving) return;
    // Show at once that the click landed: sealing and saving can take a second or two.
    saving = true;
    const label = yes.textContent;
    yes.textContent = kind === "locked" ? "Opening…" : "Saving…";
    yes.style.opacity = "0.7";
    const again = () => { saving = false; yes.textContent = label; yes.style.opacity = "1"; };
    // A bar the page made invisible or covered saves nothing; the offer stays in the side panel.
    if (!(await plainlyVisible(el, e as MouseEvent))) return again();
    const r = await send({ type: "saveBar", choice: "save" });
    if (r?.ok && r.data?.ok) {
      root.querySelector("b")!.textContent = "Saved in Keysquid";
      root.querySelector("p")!.textContent = host;
      root.querySelector(".r")!.remove();
      window.setTimeout(() => el.remove(), 1800);
    } else if (r?.data?.locked) {
      root.querySelector("b")!.textContent = "Keysquid is locked";
      root.querySelector("p")!.textContent = "Unlock it from the toolbar icon, then save from there.";
      root.querySelector(".r")!.remove();
      window.setTimeout(() => el.remove(), 5000);
    } else {
      root.querySelector("p")!.textContent = r?.error ?? "Couldn't save. Open Keysquid from the toolbar icon and save it there.";
      again();
    }
  });
  document.documentElement.appendChild(el);
  watcher.observe(el);
  bar = el;
  window.setTimeout(() => el.isConnected && el.remove(), 45_000);
}

// After a sign-in the site usually loads a new page: the background remembers what was typed (in memory only).
if (TOP) void send({ type: "pendingBar" }).then((r) => {
  const show = r?.data?.show as "new" | "update" | "locked" | null;
  if (show) saveBar(show, r.data.host as string);
});

function toast(text: string, action?: { label: string; run: () => void }) {
  document.querySelector("keysquid-toast")?.remove();
  const el = document.createElement("keysquid-toast");
  el.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
  const root = el.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>div{font:500 13px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif;color:#f5f5f6;background:#111114;border:1px solid rgba(255,255,255,.12);border-radius:13px;padding:11px 14px 11px 12px;max-width:340px;box-shadow:0 24px 60px -16px rgba(0,0,0,.7);display:flex;gap:10px;align-items:center;animation:in .2s ease-out}@keyframes in{from{opacity:0;transform:translateY(-8px)}}span{flex:none;width:24px;height:24px;border-radius:7px;background:#fff;color:#09090b;display:grid;place-items:center}button{all:unset;cursor:pointer;flex:none;font:600 12.5px/1 system-ui,sans-serif;background:#fff;color:#09090b;padding:8px 11px;border-radius:9px;white-space:nowrap}button:hover{background:#ececf0}button:focus-visible{outline:2px solid #7aa7ff;outline-offset:2px}</style><div><span>${MARK}</span><em style="font-style:normal"></em></div>`;
  root.querySelector("em")!.textContent = text;
  if (action) {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = action.label;
    b.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      el.remove();
      action.run();
    });
    root.querySelector("div")!.appendChild(b);
  }
  document.documentElement.appendChild(el);
  window.setTimeout(() => el.remove(), action ? 9000 : 4000);
}

export {};

// ── Passkeys: the bridge from the page script (passkey-page.ts) and the dialog ────────────────────────────────────
// The page asks; Keysquid answers only after you click in this dialog. The dialog lives in a closed shadow root and
// only reacts to real clicks on it while it is plainly visible, like the save bar.

type PkReq = { id: string; kind?: "create" | "get"; cancel?: boolean; req?: Record<string, unknown> };
let pkOpen: { id: string; close: () => void } | null = null;
const pkReply = (id: string, body: Record<string, unknown>) => document.dispatchEvent(new CustomEvent("keysquid-passkey-response", { detail: JSON.stringify({ id, ...body }) }));

/** The site's own icon (from the page itself, so nothing new is fetched from anywhere else), or its first letter. */
function siteIcon(host: string): HTMLElement {
  const box = document.createElement("span");
  box.className = "si";
  box.textContent = (host.replace(/^www\./, "")[0] ?? "?").toUpperCase();
  const link = document.querySelector<HTMLLinkElement>('link[rel~="icon"][href]');
  const img = document.createElement("img");
  img.alt = "";
  img.referrerPolicy = "no-referrer";
  img.onload = () => box.replaceChildren(img);
  img.src = link?.href && /^https:/.test(link.href) ? link.href : `${location.origin}/favicon.ico`;
  return box;
}

function pkDialog(title: string, host: string, who: string, rows: { label: string; small?: string; run: () => Promise<void> }[], other: () => void, cancel: () => void) {
  pkOpen?.close();
  const el = document.createElement("keysquid-passkey");
  el.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;";
  const root = el.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    .b{position:relative;overflow:hidden;box-sizing:border-box;width:320px;padding:28px 20px 14px;text-align:center;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#f5f5f6;background:#0d0d10;border:1px solid rgba(255,255,255,.08);border-radius:22px;box-shadow:0 30px 70px -20px rgba(0,0,0,.6),0 2px 8px rgba(0,0,0,.25);animation:in .24s cubic-bezier(.2,.8,.2,1);-webkit-font-smoothing:antialiased}
    .b:before{content:"";position:absolute;left:50%;top:-80px;width:260px;height:200px;transform:translateX(-50%);background:radial-gradient(closest-side,rgba(255,255,255,.14),transparent);pointer-events:none}
    @keyframes in{from{opacity:0;transform:translateY(-8px) scale(.98)}}
    .x{all:unset;position:absolute;top:12px;right:12px;width:28px;height:28px;border-radius:8px;display:grid;place-items:center;cursor:pointer;color:#6e6e78;font-size:19px;line-height:1}.x:hover{background:#1c1c21;color:#f5f5f6}
    .m{position:relative;width:54px;height:54px;margin:0 auto 16px;border-radius:16px;background:#fff;color:#0a0a0b;display:grid;place-items:center;box-shadow:0 0 0 6px rgba(255,255,255,.06)}.m svg{width:26px;height:26px}
    b.t{display:block;font-size:18px;font-weight:650;letter-spacing:-.015em}
    .s{margin:10px 0 20px;display:flex;flex-direction:column;align-items:center;gap:6px;color:#a3a3ad;font-size:13px;overflow-wrap:anywhere}
    .c{display:inline-flex;align-items:center;gap:7px;max-width:100%;background:#fff;color:#0a0a0b;border-radius:999px;padding:4px 11px 4px 6px;font-weight:600;font-size:12.5px}
    .si{flex:none;width:16px;height:16px;border-radius:4px;background:#0a0a0b;color:#fff;font-size:10px;font-weight:700;display:grid;place-items:center;overflow:hidden}.si img{width:16px;height:16px;object-fit:contain;background:#fff}
    .l{display:grid;gap:8px}
    .o{all:unset;box-sizing:border-box;cursor:pointer;display:flex;flex-direction:column;align-items:center;padding:12px;border-radius:12px;border:1px solid rgba(255,255,255,.1);background:#18181c;color:#f5f5f6;font-weight:600;font-size:13.5px;overflow-wrap:anywhere;transition:background .15s}
    .o:hover{background:#222228}.o small{font-weight:400;font-size:12px;opacity:.6}
    .o:first-child{background:#fff;color:#0a0a0b;border-color:#fff}.o:first-child:hover{background:#ececf0}
    .o.p{height:44px;padding:0;justify-content:center;font-weight:650}
    .o[disabled]{opacity:.6;cursor:default}
    .n{all:unset;box-sizing:border-box;width:100%;display:block;margin-top:4px;padding:11px;border-radius:12px;cursor:pointer;color:#a3a3ad;font-weight:550;font-size:13.5px}.n:hover{color:#f5f5f6;background:#16161a}
    button:focus-visible{outline:2px solid #7aa7ff;outline-offset:2px}
  </style><div class="b" role="dialog" aria-label="Keysquid passkey"><button class="x" type="button" aria-label="Cancel">×</button><div class="m">${MARK}</div><b class="t"></b><div class="s"><span class="c"></span></div><div class="l"></div><button class="n" type="button">Use another device</button></div>`;
  root.querySelector(".t")!.textContent = title;
  const chip = root.querySelector(".c")!;
  chip.append(siteIcon(host), host);
  if (who) {
    const w = document.createElement("span");
    w.textContent = who;
    root.querySelector(".s")!.appendChild(w);
  }
  const list = root.querySelector(".l")!;
  let busy = false;
  const close = () => {
    watcher.unobserve(el);
    el.remove();
    if (pkOpen?.close === close) pkOpen = null;
  };
  for (const r of rows) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = r.small === undefined && rows.length === 1 ? "o p" : "o";
    b.append(r.label);
    if (r.small) {
      const s = document.createElement("small");
      s.textContent = r.small;
      b.append(s);
    }
    b.addEventListener("click", async (e) => {
      if (!e.isTrusted || busy || !(await plainlyVisible(el, e))) return;
      busy = true;
      for (const x of Array.from(list.querySelectorAll("button"))) (x as HTMLButtonElement).disabled = true;
      await r.run();
      close();
    });
    list.appendChild(b);
  }
  root.querySelector(".n")!.addEventListener("click", (e) => {
    if (!(e as MouseEvent).isTrusted || busy) return;
    close();
    other();
  });
  root.querySelector(".x")!.addEventListener("click", (e) => {
    if (!(e as MouseEvent).isTrusted || busy) return;
    close();
    cancel();
  });
  document.documentElement.appendChild(el);
  watcher.observe(el);
  return close;
}

document.addEventListener("keysquid-passkey-request", (ev) => {
  let m: PkReq;
  try {
    m = JSON.parse(String((ev as CustomEvent).detail));
  } catch {
    return;
  }
  if (!m || typeof m.id !== "string") return;
  if (m.cancel) {
    if (pkOpen?.id === m.id) pkOpen.close();
    return;
  }
  // Only frames where logins are handled answer at all; elsewhere the page's own prompt opens.
  if (!LOGINS || (m.kind !== "create" && m.kind !== "get") || !m.req) return;
  pkReply(m.id, { ack: true });
  const id = m.id;
  const req = m.req;
  void (async () => {
    const c = await send({ type: "pkCheck", kind: m.kind, req });
    const d = c?.data as { state?: string; error?: string; rpId?: string; userName?: string; options?: { id: string; title: string; userName: string }[] } | undefined;
    if (!c?.ok || !d) return pkReply(id, { fallback: true });
    if (d.state === "error") return pkReply(id, { error: d.error ?? "NotAllowedError" });
    if (d.state === "locked") {
      toast("Keysquid is locked. Unlock it from the toolbar to save and use passkeys there.");
      return pkReply(id, { fallback: true });
    }
    if (d.state !== "ok") return pkReply(id, { fallback: true });
    const other = () => pkReply(id, { fallback: true });
    const cancel = () => pkReply(id, { error: "NotAllowedError" });
    const finish = async (msg: Record<string, unknown>) => {
      const r = await send(msg);
      if (r?.ok && r.data?.result) pkReply(id, { result: r.data.result });
      else {
        toast(r?.error ?? "Keysquid couldn't do that. Try again, or use another device.");
        pkReply(id, { error: "NotAllowedError" });
      }
    };
    if (m.kind === "create") {
      const close = pkDialog("Save this passkey?", d.rpId ?? location.hostname, d.userName ?? "", [{ label: "Save in Keysquid", run: () => finish({ type: "pkCreate", req }) }], other, cancel);
      pkOpen = { id, close };
    } else {
      const close = pkDialog("Sign in with a passkey", d.rpId ?? location.hostname, "", (d.options ?? []).map((o) => ({ label: o.userName || o.title, small: o.userName ? o.title : "", run: () => finish({ type: "pkGet", req, credentialId: o.id }) })), other, cancel);
      pkOpen = { id, close };
    }
  })();
});
