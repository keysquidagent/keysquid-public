import { b64uDecode, b64uEncode, concat, ctEqual, fromHex, hex, utf8 } from "./bytes";
import { ed25519PublicKey, ed25519Sign, ed25519Verify, kidOf, sha256 } from "./curves";

/**
 * Keyset statements: the signed list of a workspace's key generations and of
 * every holder its keyring is wrapped to (design §3). Browsers, agents, the
 * server and the offline CLI all verify the same chain with these rules, so a
 * server that swaps in its own public key or its own "recovery" holder is
 * caught by everyone who pinned an earlier epoch.
 */

export type KeyState = "current" | "retiring";
export type KeyEntry = { gen: number; pub: string; kid: string; state: KeyState; until: string };
export type HolderKind = "agent" | "recovery";
export type HolderRole = "primary" | "standby" | "recovery";
export type Holder = { id: string; kind: HolderKind; role: HolderRole; pub: string; spub: string; label: string; agent: string; shares: number };
export type Reason = "bootstrap" | "add_holder" | "remove_holder" | "replace_agent" | "rekey" | "destroy_key" | "recover";
export type Statement = { t: "keywheel.keyset"; v: 1; ws: string; epoch: number; prev: string; created: string; reason: Reason; keys: KeyEntry[]; holders: Holder[] };
export type KeysetRecord = { statement: Statement; signer: string; sig: string };

const DOMAIN = concat(utf8("keywheel/keyset/v1"), new Uint8Array([0]));
const REASONS: Reason[] = ["bootstrap", "add_holder", "remove_holder", "replace_agent", "rekey", "destroy_key", "recover"];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX16 = /^[0-9a-f]{16}$/;
const B64U32 = /^[A-Za-z0-9_-]{43}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
export const MAX_HOLDERS = 16;
export const MAX_KEYS = 8;

/**
 * Canonical JSON: sorted keys, no whitespace, strings via JSON.stringify,
 * only non-negative safe integers. Anything else is refused, so two
 * implementations can't disagree about the bytes that were signed.
 */
export function canonicalJson(v: unknown): string {
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error("canonical: only non-negative integers");
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    const keys = Object.keys(v).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(",")}}`;
  }
  throw new Error(`canonical: unsupported value ${typeof v}`);
}

export const statementBytes = (s: Statement) => concat(DOMAIN, utf8(canonicalJson(s)));
export async function statementHash(s: Statement): Promise<Uint8Array> {
  return sha256(statementBytes(s));
}
export const statementHashHex = async (s: Statement) => hex(await statementHash(s));

/** Holder ids and key ids are kid(pub) in hex. */
export async function idOf(pubB64u: string): Promise<string> {
  return hex(await kidOf(b64uDecode(pubB64u)));
}

/**
 * A holder's fingerprint over BOTH of its public keys (X25519 encryption + Ed25519 signing), so
 * confirming it binds the key that receives the keyring AND the key that may sign later epochs.
 * Computed by whoever shows or checks it (browser, agent log), never taken from the server.
 *   upper(hex(SHA-256("keywheel/holder-fp/v1" || 0x00 || pub || spub))[0:24]) in groups of 4
 */
export async function holderFingerprint(pubB64u: string, spubB64u: string): Promise<string> {
  const pub = b64uDecode(pubB64u);
  const spub = b64uDecode(spubB64u);
  if (pub.length !== 32 || spub.length !== 32) throw new Error("holder keys must be 32 bytes");
  return shortFingerprint(hex(await sha256(concat(utf8("keywheel/holder-fp/v1"), new Uint8Array([0]), pub, spub))));
}

/** The pre-0.4 agent fingerprint (encryption key only), still printed by agents for comparison. */
export async function legacyFingerprint(pubB64u: string): Promise<string> {
  return shortFingerprint(hex(await sha256(b64uDecode(pubB64u))));
}

/** Short human fingerprint of a workspace key or keyset hash: 6 groups of 4 hex. */
export function shortFingerprint(hexDigest: string): string {
  return hexDigest.slice(0, 24).toUpperCase().match(/.{4}/g)!.join("-");
}

// ── Shape validation ─────────────────────────────────────────────────────────

function fail(msg: string): never {
  throw new Error(`keyset: ${msg}`);
}

/** Structural validation of an untrusted statement. Returns it typed, or throws. */
export async function parseStatement(raw: unknown): Promise<Statement> {
  const s = raw as Statement;
  if (!s || typeof s !== "object" || Array.isArray(s)) fail("not an object");
  const allowed = ["t", "v", "ws", "epoch", "prev", "created", "reason", "keys", "holders"];
  for (const k of Object.keys(s)) if (!allowed.includes(k)) fail(`unknown field ${k}`);
  if (s.t !== "keywheel.keyset" || s.v !== 1) fail("unknown type or version");
  if (typeof s.ws !== "string" || !UUID.test(s.ws)) fail("bad workspace id");
  if (!Number.isSafeInteger(s.epoch) || s.epoch < 1) fail("bad epoch");
  if (typeof s.prev !== "string" || !(s.epoch === 1 ? s.prev === "" : /^[0-9a-f]{64}$/.test(s.prev))) fail("bad prev hash");
  if (typeof s.created !== "string" || !ISO.test(s.created)) fail("bad created time");
  if (!REASONS.includes(s.reason)) fail("bad reason");
  if (!Array.isArray(s.keys) || s.keys.length < 1 || s.keys.length > MAX_KEYS) fail("bad keys list");
  if (!Array.isArray(s.holders) || s.holders.length < 1 || s.holders.length > MAX_HOLDERS) fail("bad holders list");
  let lastGen = 0;
  let current = 0;
  const kids = new Set<string>();
  for (const k of s.keys) {
    if (!k || typeof k !== "object" || Object.keys(k).sort().join(",") !== "gen,kid,pub,state,until") fail("bad key entry");
    if (!Number.isSafeInteger(k.gen) || k.gen <= lastGen) fail("key generations must ascend");
    lastGen = k.gen;
    if (typeof k.pub !== "string" || !B64U32.test(k.pub)) fail("bad key pub");
    if (k.kid !== (await idOf(k.pub))) fail("key id doesn't match its public key");
    if (kids.has(k.kid)) fail("duplicate key");
    kids.add(k.kid);
    if (k.state === "current") current++;
    else if (k.state !== "retiring") fail("bad key state");
    if (typeof k.until !== "string" || !(k.until === "" || ISO.test(k.until))) fail("bad key until");
    if (k.state === "retiring" && !k.until) fail("a retiring key needs a destroy-after time");
  }
  if (current !== 1) fail("exactly one current key is required");
  if (s.keys[s.keys.length - 1]!.state !== "current") fail("the newest key must be the current one");
  const ids = new Set<string>();
  let primaries = 0;
  for (const h of s.holders) {
    if (!h || typeof h !== "object" || Object.keys(h).sort().join(",") !== "agent,id,kind,label,pub,role,shares,spub") fail("bad holder entry");
    if (typeof h.pub !== "string" || !B64U32.test(h.pub) || typeof h.spub !== "string" || !B64U32.test(h.spub)) fail("bad holder keys");
    if (h.id !== (await idOf(h.pub))) fail("holder id doesn't match its public key");
    if (ids.has(h.id)) fail("duplicate holder");
    ids.add(h.id);
    if (!(h.kind === "agent" ? h.role === "primary" || h.role === "standby" : h.kind === "recovery" && h.role === "recovery")) fail("bad holder kind/role");
    if (h.role === "primary") primaries++;
    if (typeof h.label !== "string" || h.label.length > 60) fail("bad holder label");
    if (typeof h.agent !== "string" || !(h.agent === "" || UUID.test(h.agent)) || (h.kind === "recovery" && h.agent !== "")) fail("bad holder agent id");
    if (!Number.isSafeInteger(h.shares) || h.shares < 0 || h.shares > 16 || (h.kind === "agent" && h.shares !== 0)) fail("bad holder shares");
  }
  if (primaries > 1) fail("at most one primary agent");
  return s;
}

// ── Transition rules (design §3.1) ───────────────────────────────────────────

export const holderFloorOk = (s: Statement) => s.holders.length >= 2 && s.holders.some((h) => h.kind === "recovery") && s.holders.some((h) => h.kind === "agent");

/** Checks that `next` is a legal successor of `prev` (both already parsed). Throws with a reason. */
export async function checkTransition(prev: Statement, next: Statement): Promise<void> {
  if (next.ws !== prev.ws) fail("workspace changed");
  if (next.epoch !== prev.epoch + 1) fail(`epoch must be ${prev.epoch + 1}`);
  if (next.prev !== (await statementHashHex(prev))) fail("prev hash doesn't match the previous keyset");
  // Keys
  const prevByGen = new Map(prev.keys.map((k) => [k.gen, k]));
  const maxPrev = Math.max(...prev.keys.map((k) => k.gen));
  const prevCurrent = prev.keys.find((k) => k.state === "current")!;
  const nextCurrent = next.keys.find((k) => k.state === "current")!;
  for (const k of next.keys) {
    const p = prevByGen.get(k.gen);
    if (p) {
      if (p.pub !== k.pub) fail(`key generation ${k.gen} changed its public key`);
      if (p.state === "retiring" && k.state === "current") fail("a retiring key can't become current again");
      if (p.state === "retiring" && k.until !== p.until) fail("a retiring key's destroy-after time can't change");
    } else {
      if (k.gen <= maxPrev) fail(`key generation ${k.gen} was destroyed and can't come back`);
      if (k.gen !== maxPrev + 1 || k.state !== "current") fail("a new key generation must be the next number and current");
      if (next.reason !== "rekey") fail("only a rekey can add a key generation");
    }
  }
  const added = next.keys.filter((k) => !prevByGen.has(k.gen));
  if (added.length > 1) fail("one new key generation at a time");
  if (nextCurrent.gen !== prevCurrent.gen) {
    if (added.length !== 1 || added[0]!.gen !== nextCurrent.gen) fail("the current key can only change by a rekey");
    const old = next.keys.find((k) => k.gen === prevCurrent.gen);
    if (old && old.state !== "retiring") fail("after a rekey the old key must be retiring");
  } else if (next.reason === "rekey") fail("a rekey must add a new key generation");
  const dropped = prev.keys.filter((k) => !next.keys.some((n) => n.gen === k.gen));
  if (dropped.length) {
    if (next.reason !== "destroy_key") fail("only destroy_key can drop a key generation");
    if (dropped.some((k) => k.state !== "retiring")) fail("only a retiring key can be destroyed");
  } else if (next.reason === "destroy_key") fail("destroy_key must drop a key generation");
  // Holders
  const nextIds = new Set(next.holders.map((h) => h.id));
  const removed = prev.holders.filter((h) => !nextIds.has(h.id));
  for (const h of next.holders) {
    const p = prev.holders.find((x) => x.id === h.id);
    if (p && (p.pub !== h.pub || p.spub !== h.spub || p.kind !== h.kind)) fail(`holder ${h.id} changed its keys`);
  }
  if (removed.length && !holderFloorOk(next)) fail("this change would leave fewer than 2 holders (at least one agent and one recovery key are required)");
  if (prev.holders.some((h) => h.kind === "recovery") && !next.holders.some((h) => h.kind === "recovery")) fail("the recovery key can be replaced but not removed");
}

// ── Signatures ───────────────────────────────────────────────────────────────

export async function signStatement(s: Statement, signerId: string, signSeed: Uint8Array): Promise<KeysetRecord> {
  return { statement: s, signer: signerId, sig: b64uEncode(await ed25519Sign(signSeed, statementBytes(s))) };
}

async function sigOk(s: Statement, sig: string, spub: string) {
  let sigB: Uint8Array;
  try {
    sigB = b64uDecode(sig);
  } catch {
    return false;
  }
  return ed25519Verify(b64uDecode(spub), statementBytes(s), sigB);
}

/** Verify one record against the previous verified statement (or as epoch 1). */
export async function verifyRecord(rec: KeysetRecord, prev: Statement | null): Promise<Statement> {
  if (!rec || typeof rec !== "object" || typeof rec.signer !== "string" || typeof rec.sig !== "string") fail("bad record");
  const s = await parseStatement(rec.statement);
  if (!prev) {
    if (s.epoch !== 1) fail("the chain must start at epoch 1");
    if (s.reason !== "bootstrap" || s.keys.length !== 1 || s.keys[0]!.gen !== 1) fail("epoch 1 must be a bootstrap with one key");
  } else await checkTransition(prev, s);
  const signers = (prev ?? s).holders;
  const signer = signers.find((h) => h.id === rec.signer);
  if (!signer) fail(prev ? "signed by a key that wasn't a holder of the previous keyset" : "bootstrap must be signed by one of its holders");
  if (!(await sigOk(s, rec.sig, signer.spub))) fail(`bad signature on epoch ${s.epoch}`);
  return s;
}

export type Pin = { epoch: number; hash: string };
export type VerifiedChain = { statements: Statement[]; hashes: string[]; latest: Statement; latestHash: string };

/**
 * Verify a whole chain from epoch 1. If `pin` is given, the chain must contain
 * exactly that (epoch, hash): a server can't rewrite history a client saw.
 */
export async function verifyChain(records: KeysetRecord[], o: { workspaceId?: string; pin?: Pin | null } = {}): Promise<VerifiedChain> {
  if (!Array.isArray(records) || !records.length) fail("empty chain");
  const statements: Statement[] = [];
  const hashes: string[] = [];
  let prev: Statement | null = null;
  for (const r of records) {
    prev = await verifyRecord(r, prev);
    statements.push(prev);
    hashes.push(await statementHashHex(prev));
  }
  const latest = statements[statements.length - 1]!;
  if (o.workspaceId && latest.ws !== o.workspaceId) fail("keyset is for another workspace");
  if (o.pin) {
    const h = hashes[o.pin.epoch - 1];
    if (o.pin.epoch > latest.epoch) fail(`the server rolled the keyset back from epoch ${o.pin.epoch} to ${latest.epoch}`);
    if (!h || !ctEqual(utf8(h), utf8(o.pin.hash))) fail(`epoch ${o.pin.epoch} differs from the one pinned on this device`);
  }
  return { statements, hashes, latest, latestHash: hashes[hashes.length - 1]! };
}

export const currentKey = (s: Statement) => s.keys.find((k) => k.state === "current")!;

// ── Builders ─────────────────────────────────────────────────────────────────

export async function makeHolder(o: { kind: HolderKind; role: HolderRole; pub: string; spub: string; label?: string; agent?: string; shares?: number }): Promise<Holder> {
  return { id: await idOf(o.pub), kind: o.kind, role: o.role, pub: o.pub, spub: o.spub, label: (o.label ?? "").slice(0, 60), agent: o.agent ?? "", shares: o.shares ?? 0 };
}

export async function keyEntry(gen: number, pub: string, state: KeyState = "current", until = ""): Promise<KeyEntry> {
  return { gen, pub, kid: await idOf(pub), state, until };
}

const nowIso = (d = new Date()) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

export async function bootstrapStatement(o: { ws: string; key: string; holder: Holder; now?: Date }): Promise<Statement> {
  return { t: "keywheel.keyset", v: 1, ws: o.ws, epoch: 1, prev: "", created: nowIso(o.now), reason: "bootstrap", keys: [await keyEntry(1, o.key)], holders: [o.holder] };
}

/** The next statement after `prev` with the given changes. Callers then check and sign it. */
export async function nextStatement(prev: Statement, change: { reason: Reason; add?: Holder[]; remove?: string[]; keys?: KeyEntry[]; roles?: Record<string, HolderRole>; now?: Date }): Promise<Statement> {
  const remove = new Set(change.remove ?? []);
  let holders = prev.holders.filter((h) => !remove.has(h.id));
  for (const h of change.add ?? []) {
    holders = holders.filter((x) => x.id !== h.id);
    holders.push(h);
  }
  holders = holders.map((h) => (change.roles?.[h.id] ? { ...h, role: change.roles[h.id]! } : h));
  // A new primary demotes the old one.
  const newPrimary = (change.add ?? []).find((h) => h.role === "primary")?.id ?? Object.entries(change.roles ?? {}).find(([, r]) => r === "primary")?.[0];
  if (newPrimary) holders = holders.map((h) => (h.role === "primary" && h.id !== newPrimary ? { ...h, role: "standby" } : h));
  holders.sort((a, b) => (a.id < b.id ? -1 : 1));
  return { t: "keywheel.keyset", v: 1, ws: prev.ws, epoch: prev.epoch + 1, prev: await statementHashHex(prev), created: nowIso(change.now), reason: change.reason, keys: change.keys ?? prev.keys, holders };
}

// ── Holder acks (design §7.3 step 4) ─────────────────────────────────────────

const ackBytes = (ws: string, epoch: number, hashHex: string) => concat(utf8("keywheel/holder-ack/v1"), new Uint8Array([0]), utf8(ws), new Uint8Array([(epoch >>> 24) & 255, (epoch >>> 16) & 255, (epoch >>> 8) & 255, epoch & 255]), fromHex(hashHex));
export async function signAck(ws: string, epoch: number, hashHex: string, signSeed: Uint8Array) {
  return b64uEncode(await ed25519Sign(signSeed, ackBytes(ws, epoch, hashHex)));
}
export async function verifyAck(ws: string, epoch: number, hashHex: string, spub: string, sig: string) {
  try {
    return await ed25519Verify(b64uDecode(spub), ackBytes(ws, epoch, hashHex), b64uDecode(sig));
  } catch {
    return false;
  }
}

export { ed25519PublicKey };
