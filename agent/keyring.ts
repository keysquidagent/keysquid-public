import { existsSync, readFileSync, renameSync, writeFileSync, chmodSync } from "node:fs";
import { b64uDecode, b64uEncode, randomBytes } from "../src/lib/crypto/bytes";
import { x25519Generate } from "../src/lib/crypto/curves";
import { agentHolderKeys, currentRoot, reEpoch, unwrapKeyring, wipeKeyring, wrapKeyring, type Keyring } from "../src/lib/crypto/keyring";
import {
  bootstrapStatement, checkTransition, currentKey, holderFingerprint, keyEntry, makeHolder, nextStatement, signAck, signStatement, statementHashHex, verifyChain,
  type HolderKind, type HolderRole, type KeysetRecord, type Pin, type Reason, type Statement,
} from "../src/lib/crypto/keyset";
import { isPq3Sealed, open, privateKeyFromRaw, publicKeyFromRaw, seal, withKem, type VaultPrivateKey, type VaultPublicKey } from "../src/lib/crypto/vault";
import { addGeneration, holderKemOk, pqWrapHeader, ringKemPub, signHolderKem, signVaultKem, unwrapPqRing, wipePqRing, wrapPqRing, type PqRing, type VaultKemAnnouncement } from "../src/lib/crypto/pq-ring";
import { contextOf, type SealedItem } from "../src/lib/keys/sealed";
import type { ResealUpdate } from "../src/lib/keys/sealed";
import { multiRootVersionAuth } from "../src/lib/keys/root-auth";
import type { RpcTransport } from "../src/engine/store-rpc";
import type { JobRow } from "../src/engine/store";

/**
 * The agent's side of workspace keys. The agent's own key
 * file is its HOLDER key; the workspace key generations and the workspace
 * root secret come from the keyring, which Keysquid stores only wrapped to
 * each holder. Every keyset the server shows is verified against the chain
 * this agent pinned in /data/keyset.json before the agent trusts it.
 */

export type KeyringOpts = {
  call: RpcTransport;
  holderPrivateKey: string; // b64u, the agent's own X25519 key (keystore.ts)
  workspaceId: string;
  pinFile: string;
  log: (msg: string, extra?: Record<string, unknown>) => void;
  alert: (title: string, body: string) => void;
  /** With KEYSQUID_APPROVERS set: holder changes need an owner's passkey approval. */
  checkApproval?: (job: JobRow) => string | null;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  /** Called when the workspace root secret changed (after a rekey): derived client tokens must be re-derived. */
  onRootChange?: () => void;
  /** Called when this agent is no longer a holder (it was replaced). */
  onRemoved?: () => void;
  /** 0.5.1: this agent's own ML-KEM-768 seed (agent/keystore.ts loadHolderKemSeed). Without it: no post-quantum ring. */
  holderKemSeed?: Uint8Array;
};

export type KeyringHandle = {
  /** Every live workspace key generation, for opening (updated in place). */
  keys: VaultPrivateKey[];
  /** The current workspace key: seal everything new to it. */
  pub(): VaultPublicKey;
  /** Root secrets (b64u), oldest first; the last is current. */
  roots(): string[];
  root(): string;
  epoch(): number;
  legacy: boolean;
  refresh(): Promise<void>;
  /** Run pending key tasks, a re-seal batch and the destroy check. */
  work(): Promise<void>;
  info(): Record<string, unknown>;
  /** Seal new values with the hybrid post-quantum format v3 once every holder has the ring (the control plane says the plan includes it). */
  setPq(on: boolean): void;
  /** For the heartbeat: this agent's signed ML-KEM key (hkem) and, once ready, the signed v3 sealing key (kem3). */
  pqInfo(): { hkem?: { kemPub: string; kemSig: string }; kem3?: VaultKemAnnouncement; pq?: { ring: number | null; ready: boolean; waiting?: string } };
};

type State = {
  workspaceId: string;
  chain: KeysetRecord[];
  me: { agentId: string; holderId: string | null; role: "primary" | "standby"; intent: string | null; ackedEpoch: number | null; isHolder: boolean; compromised: boolean };
  wrap: string | null;
  pins: { epoch: number; hash: string }[];
  resealing: boolean;
};

const RETIRE_MS = 30 * 86400_000;

function readPin(file: string, ws: string): Pin | null {
  if (!existsSync(file)) return null;
  try {
    const p = JSON.parse(readFileSync(file, "utf8")) as { v: number; ws: string; epoch: number; hash: string };
    if (p.v !== 1 || p.ws !== ws || !Number.isSafeInteger(p.epoch) || !/^[0-9a-f]{64}$/.test(p.hash)) throw new Error("bad");
    return { epoch: p.epoch, hash: p.hash };
  } catch {
    throw new Error(`${file} is corrupt or for another workspace. Check it; delete it only if you trust the keyset Keysquid shows right now.`);
  }
}
function writePin(file: string, ws: string, pin: Pin) {
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify({ v: 1, ws, epoch: pin.epoch, hash: pin.hash }), { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, file);
}

const toVaultKeys = (k: Keyring) => k.keys.map((x) => privateKeyFromRaw(b64uEncode(x.priv)));

export async function startKeyring(o: KeyringOpts): Promise<KeyringHandle> {
  const sleep = o.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const now = o.now ?? (() => new Date());
  const holderPriv = b64uDecode(o.holderPrivateKey);
  const me = await agentHolderKeys(holderPriv);
  const keys: VaultPrivateKey[] = [];
  let ring: Keyring | null = null;
  let latest: Statement | null = null;
  let pin = readPin(o.pinFile, o.workspaceId);
  let lastPinAlert = 0;
  let removed = false;
  // ── Post-quantum ring state (0.5.1, src/lib/crypto/pq-ring.ts) ──
  let pqRing: PqRing | null = null;
  let pqReady = false;
  let pqWaiting: string | null = null;
  let pqUnsupported = false;
  let pqAlerted = false;
  let pqLastWraps: { holder: string; version: number }[] = [];
  let hkem: { kemPub: string; kemSig: string } | null = null;
  let kem3: VaultKemAnnouncement | null = null;
  const attachSeeds = () => {
    for (const k of keys) {
      const raw = k.raw.toString("base64url");
      const seeds = (pqRing?.entries ?? []).filter((e) => e.pub === raw).map((e) => e.seed);
      if (seeds.length) k.kemSeeds = seeds;
      else delete k.kemSeeds;
    }
  };
  const currentKem = (): string | null => {
    if (!latest || !pqRing) return null;
    const cur = currentKey(latest);
    const e = pqRing.entries.find((x) => x.gen === cur.gen && x.pub === cur.pub);
    return e ? ringKemPub(e.seed) : null;
  };

  const fetchState = async (): Promise<State | null> => {
    try {
      return (await o.call("keys.state", [])) as State;
    } catch (e) {
      if (/Unknown operation keys\.state/.test((e as Error).message)) return null; // control plane without workspace keys
      throw e;
    }
  };

  /** Verify the chain from our pin; adopt the newest statement. Throws on anything suspicious. */
  const verify = async (st: State) => {
    const v = await verifyChain(st.chain, { workspaceId: o.workspaceId, pin });
    // Every pin a browser reported must be part of the same chain (detects a server showing browsers another keyset).
    for (const p of st.pins ?? []) {
      if (v.hashes[p.epoch - 1] !== p.hash && Date.now() - lastPinAlert > 3600_000) {
        lastPinAlert = Date.now();
        o.log("KEYSET MISMATCH: a browser pinned a keyset that isn't in the chain this agent verified", { epoch: p.epoch });
        o.alert("Keysquid showed someone a different workspace key", `A browser in your workspace pinned keyset epoch ${p.epoch} with a fingerprint that doesn't match the chain your agent verified. Someone may be trying to make browsers seal secrets to another key. Don't enter new secrets until you've checked Keysquid → Agent.`);
      }
    }
    return v;
  };

  const adopt = async (st: State, why: string) => {
    const v = await verify(st);
    const s = v.latest;
    if (!st.me.isHolder || !st.wrap) return false;
    const next = await unwrapKeyring(st.wrap, s, holderPriv);
    const rootChanged = !!ring && b64uEncode(currentRoot(ring).secret) !== b64uEncode(currentRoot(next).secret);
    const prevEpoch = latest?.epoch;
    const prevHolders = new Set((latest?.holders ?? []).map((h) => h.id));
    wipeKeyring(ring);
    ring = next;
    latest = s;
    keys.splice(0, keys.length, ...toVaultKeys(next));
    attachSeeds();
    pin = { epoch: s.epoch, hash: v.latestHash };
    writePin(o.pinFile, o.workspaceId, pin);
    if ((st.me.ackedEpoch ?? 0) < s.epoch) await o.call("keys.ack", [s.epoch, await signAck(o.workspaceId, s.epoch, v.latestHash, me.signSeed)]);
    if (prevEpoch !== s.epoch) o.log(`workspace keyset epoch ${s.epoch} (${why})`, { keyGenerations: s.keys.map((k) => `${k.gen}:${k.state}`), holders: s.holders.map((h) => `${h.kind}:${h.role}:${h.id}`), fingerprint: v.latestHash.slice(0, 24) });
    if (prevEpoch !== undefined && prevEpoch !== s.epoch)
      for (const h of s.holders.filter((x) => !prevHolders.has(x.id))) o.log(`WARNING: new holder of the workspace key in epoch ${s.epoch}: ${h.kind} ${h.label} fingerprint ${await holderFingerprint(h.pub, h.spub)}`, { level: "warn" });
    if (rootChanged) o.onRootChange?.();
    return true;
  };

  // ── Start: bootstrap, or wait for the keyring to be handed over ──
  let legacy = false;
  for (let attempt = 0; ; attempt++) {
    const st = await fetchState();
    if (!st) {
      legacy = true;
      o.log("this Keysquid control plane doesn't support workspace keys yet: using the agent key directly");
      ring = { ws: o.workspaceId, epoch: 0, keys: [{ gen: 1, priv: holderPriv.slice() }], roots: [{ gen: 1, secret: holderPriv.slice() }] };
      keys.splice(0, 0, ...toVaultKeys(ring));
      break;
    }
    if (!st.chain.length) {
      if (st.me.role === "primary") {
        // Upgrade path: this agent's key becomes workspace key generation 1 and root 1, so nothing is re-encrypted.
        const holder = await makeHolder({ kind: "agent", role: "primary", pub: me.pub, spub: me.spub, label: "Primary agent", agent: st.me.agentId });
        const s = await bootstrapStatement({ ws: o.workspaceId, key: me.pub, holder, now: now() });
        const r: Keyring = { ws: o.workspaceId, epoch: 1, keys: [{ gen: 1, priv: holderPriv.slice() }], roots: [{ gen: 1, secret: holderPriv.slice() }] };
        const rec = await signStatement(s, holder.id, me.signSeed);
        await o.call("keys.publish", [{ record: rec, wraps: [{ holder: holder.id, blob: await wrapKeyring(r, s, holder) }] }]);
        wipeKeyring(r);
        o.log("created the workspace keyset: this agent's key is now workspace key generation 1. Create a recovery kit in Keysquid → Agent.");
        continue;
      }
      if (attempt % 30 === 0) o.log("waiting for the primary agent to create the workspace keyset");
    } else if (await adopt(st, "start")) break;
    else if (attempt % 30 === 0) o.log(st.me.compromised ? "this agent is marked compromised and won't receive the workspace key" : "waiting for the workspace key to be handed to this agent: confirm it in Keysquid → Agent (another agent hands it over), or use your recovery kit at /recover");
    await sleep(10_000);
  }

  let pqOn = false;
  const h: KeyringHandle = {
    keys,
    legacy,
    pub: () => {
      const p = publicKeyFromRaw(latest ? currentKey(latest).pub : me.pub);
      const kem = pqReady ? currentKem() : null;
      return kem ? withKem(p, kem, 3) : p;
    },
    setPq(on: boolean) {
      pqOn = on;
      if (!on) pqReady = false;
    },
    pqInfo: () => ({ hkem: hkem ?? undefined, kem3: pqReady ? (kem3 ?? undefined) : undefined, pq: { ring: pqRing?.version ?? null, ready: pqReady, ...(pqWaiting ? { waiting: pqWaiting } : {}) } }),
    roots: () => ring!.roots.map((r) => b64uEncode(r.secret)),
    root: () => b64uEncode(currentRoot(ring!).secret),
    epoch: () => latest?.epoch ?? 0,
    async refresh() {
      if (legacy || removed) return;
      const st = await fetchState();
      if (!st) return;
      if (!st.me.isHolder && latest) {
        removed = true;
        o.log("this agent is no longer a holder of the workspace key (it was replaced). Stopping.");
        o.onRemoved?.();
        return;
      }
      const top = st.chain[st.chain.length - 1]?.statement;
      if (top && top.epoch !== latest?.epoch) await adopt(st, top.reason);
      else await verify(st);
    },
    async work() {
      if (legacy || removed || !latest || !ring) return;
      for (let i = 0; i < 5; i++) {
        const t = (await o.call("keys.claimTask", [])) as { id: string; kind: string; payload: Record<string, string>; workspaceId: string } | null;
        if (!t) break;
        try {
          const result = await runTask(t);
          await o.call("keys.finishTask", [t.id, { ok: true, result }]);
        } catch (e) {
          o.log(`key task ${t.kind} failed: ${(e as Error).message}`);
          await o.call("keys.finishTask", [t.id, { ok: false, error: (e as Error).message }]).catch(() => {});
        }
      }
      await pqWork().catch((e) => o.log(`post-quantum ring: ${(e as Error).message}`));
      const mine = latest.holders.find((x) => x.agent && x.id === holderIdOf());
      if (latest.keys.some((k) => k.state === "retiring") && mine?.role === "primary") await resealBatch();
      // Values of the CURRENT generation still on v1/v2 move to v3 (disjoint from the rekey re-seal above).
      if (pqReady && mine?.role === "primary" && latest) await pqResealBatch().catch((e) => o.log(`post-quantum re-seal: ${(e as Error).message}`));
    },
    info: () => ({ keysetEpoch: latest?.epoch ?? null, keyGenerations: latest?.keys.map((k) => ({ gen: k.gen, state: k.state })) ?? [], holder: !legacy }),
  };

  function holderIdOf() {
    return latest?.holders.find((x) => x.pub === me.pub)?.id;
  }

  /** Sign, wrap to every holder and publish `next`, then adopt it. */
  async function publish(next: Statement, r: Keyring) {
    await checkTransition(latest!, next);
    const rec = await signStatement(next, holderIdOf()!, me.signSeed);
    const re = reEpoch(r, next.epoch);
    const wraps = await Promise.all(next.holders.map(async (x) => ({ holder: x.id, blob: await wrapKeyring(re, next, x) })));
    wipeKeyring(re);
    await o.call("keys.publish", [{ record: rec, wraps }]);
    const st = await fetchState();
    if (st) await adopt(st, next.reason);
    return { epoch: next.epoch, hash: await statementHashHex(next) };
  }

  async function runTask(t: { id: string; kind: string; payload: Record<string, string>; workspaceId: string }) {
    // Security review C1: the control plane is never trusted to decide who holds the key.
    const refused = keyTaskRefusal(t, latest!, o.checkApproval ? (job) => o.checkApproval!(job as unknown as JobRow) : null, o.workspaceId);
    if (refused) {
      o.log(`REFUSED key task ${t.kind}: ${refused}`);
      throw new Error(`refused: ${refused}`);
    }
    const p = t.payload;
    const list = (s?: string) => (s ? s.split(",").filter(Boolean) : []);
    if (t.kind === "add_holder") {
      // Loud: the owner compares this with the fingerprint their browser showed for the kit / agent.
      const fp = await holderFingerprint(p.pub!, p.spub!);
      o.log(`ADDING A HOLDER of the workspace key: ${p.holderKind} ${p.label ?? ""} fingerprint ${fp}`, { holderFingerprint: fp });
      o.alert("A new holder was added to your workspace key", `Your agent is giving the workspace key to a ${p.holderKind === "recovery" ? "recovery kit" : "new agent"} with fingerprint ${fp}. If that isn't the fingerprint your browser showed you, open Keysquid → Agent now.`);
    }
    const roles = p.promote ? { [p.promote]: "primary" as HolderRole } : undefined;
    // Never remove the last holders of the post-quantum ring while this agent doesn't have it (values would be lost).
    const removing = list(p.remove);
    if (removing.length && !pqRing && pqLastWraps.some((w) => removing.includes(w.holder)) && !pqLastWraps.some((w) => !removing.includes(w.holder))) {
      throw new Error("refused: that would remove the only holder of the post-quantum key. Test your recovery kit first (Agent → Recovery kit) so this agent receives it");
    }
    switch (t.kind) {
      case "add_holder": {
        const kind = p.holderKind as HolderKind;
        const holder = await makeHolder({ kind, role: (kind === "recovery" ? "recovery" : p.role === "primary" ? "primary" : "standby") as HolderRole, pub: p.pub!, spub: p.spub!, label: p.label, agent: p.agent, shares: Number(p.shares ?? 0) });
        const next = await nextStatement(latest!, { reason: list(p.remove).length ? "replace_agent" : "add_holder", add: [holder], remove: list(p.remove), roles, now: now() });
        return publish(next, ring!);
      }
      case "remove_holder": {
        const next = await nextStatement(latest!, { reason: (p.reason as Reason) === "replace_agent" ? "replace_agent" : "remove_holder", remove: list(p.remove), roles, now: now() });
        return publish(next, ring!);
      }
      case "rekey": {
        // New workspace key generation and a new, independent root secret.
        const fresh = await x25519Generate();
        const gen = Math.max(...latest!.keys.map((k) => k.gen)) + 1;
        const until = new Date(now().getTime() + RETIRE_MS).toISOString().replace(/\.\d{3}Z$/, "Z");
        const keysNext = [...latest!.keys.map((k) => (k.state === "current" ? { ...k, state: "retiring" as const, until } : k)), await keyEntry(gen, b64uEncode(fresh.pub))];
        const rootGen = Math.max(...ring!.roots.map((r) => r.gen)) + 1;
        const r: Keyring = { ws: ring!.ws, epoch: latest!.epoch, keys: [...ring!.keys.map((k) => ({ gen: k.gen, priv: k.priv.slice() })), { gen, priv: fresh.priv }], roots: [...ring!.roots.map((x) => ({ gen: x.gen, secret: x.secret.slice() })), { gen: rootGen, secret: randomBytes(32) }] };
        const next = await nextStatement(latest!, { reason: "rekey", keys: keysNext, remove: list(p.remove), roles, now: now() });
        const out = await publish(next, r);
        wipeKeyring(r);
        o.log("rekeyed: new workspace key generation; re-sealing every value in the background", { gen });
        return out;
      }
      case "destroy_key":
        return destroyRetiring();
      default:
        throw new Error(`unknown key task ${t.kind}`);
    }
  }

  async function destroyRetiring() {
    const why = (await o.call("keys.destroyCheck", [])) as string | null;
    if (why) return { skipped: why };
    const t = now().getTime();
    const drop = new Set(latest!.keys.filter((k) => k.state === "retiring" && new Date(k.until).getTime() <= t).map((k) => k.gen));
    const r: Keyring = { ws: ring!.ws, epoch: latest!.epoch, keys: ring!.keys.filter((k) => !drop.has(k.gen)).map((k) => ({ gen: k.gen, priv: k.priv.slice() })), roots: [{ gen: currentRoot(ring!).gen, secret: currentRoot(ring!).secret.slice() }] };
    const next = await nextStatement(latest!, { reason: "destroy_key", keys: latest!.keys.filter((k) => !drop.has(k.gen)), now: now() });
    const out = await publish(next, r);
    wipeKeyring(r);
    o.log("destroyed the old workspace key generation", { gens: [...drop] });
    return out;
  }

  async function resealBatch() {
    const { items } = (await o.call("keys.resealNext", [100])) as { toKid: string | null; items: SealedItem[] };
    if (!items.length) {
      const due = latest!.keys.some((k) => k.state === "retiring" && new Date(k.until).getTime() <= now().getTime());
      if (due) await destroyRetiring().catch((e) => o.log(`destroy check: ${(e as Error).message}`));
      return;
    }
    const cur = h.pub();
    const roots = h.roots();
    const oldAuth = multiRootVersionAuth(roots.slice(0, -1).length ? roots.slice(0, -1) : roots, true);
    const newAuth = multiRootVersionAuth([roots[roots.length - 1]!], true);
    const updates: ResealUpdate[] = [];
    const failed: { kind: SealedItem["kind"]; id: string; index?: number; error: string }[] = [];
    for (const it of items) {
      try {
        const c = contextOf(it);
        const pt = open(keys, it.sealed, c);
        const sealed = seal(cur, pt, c);
        const u: ResealUpdate = { kind: it.kind, id: it.id, index: it.index, old: it.sealed, sealed };
        // Re-tag only values whose old tag verifies: a forged row is not laundered into a valid one.
        if (it.kind === "version" && it.tag) {
          const base = { id: it.id, secretId: it.secretId!, externalId: it.externalId ?? null, externalMeta: it.externalMeta ?? {} };
          u.tag = oldAuth.ok({ ...base, valueSealed: it.sealed, valueTag: it.tag }) ? newAuth.tag({ ...base, valueSealed: sealed }) : null;
        }
        if (it.kind === "kv" && it.tag && it.kv) {
          const base = { id: it.id, ...it.kv };
          u.tag = oldAuth.kvOk({ ...base, valueSealed: it.sealed, valueTag: it.tag }) ? newAuth.kvTag({ ...base, valueSealed: sealed }) : null;
        }
        updates.push(u);
      } catch (e) {
        failed.push({ kind: it.kind, id: it.id, index: it.index, error: (e as Error).message.slice(0, 200) });
      }
    }
    const r = (await o.call("keys.resealApply", [updates, failed])) as { written: number };
    o.log("re-sealed a batch", { written: r.written, failed: failed.length });
  }

  type PqState = { mine: string | null; wraps: { holder: string; version: number }[]; holders: { id: string; kemPub: string | null; kemSig: string | null }[]; v3Values?: boolean };

  /**
   * The post-quantum ring: open ours, let the primary create/extend it (never fork one that
   * other holders already have), hand it to every holder whose own ML-KEM key verifies, and switch to v3 sealing
   * only when EVERY holder of the current keyset (other agents, the recovery kit) has the current version.
   */
  async function pqWork() {
    if (!o.holderKemSeed || pqUnsupported || !latest || !ring) return;
    const myId = holderIdOf();
    if (!myId) return;
    const meH = latest.holders.find((x) => x.id === myId)!;
    if (!hkem) {
      const kemPub = ringKemPub(o.holderKemSeed);
      hkem = { kemPub, kemSig: await signHolderKem(o.workspaceId, { id: myId, pub: me.pub, spub: me.spub }, me.signSeed, kemPub) };
    }
    let st: PqState;
    try {
      st = (await o.call("keys.pqState", [])) as PqState;
    } catch (e) {
      if (/Unknown operation keys\.pqState/.test((e as Error).message)) {
        pqUnsupported = true;
        o.log("this Keysquid control plane doesn't support the post-quantum ring yet: values stay on the classical format");
        return;
      }
      throw e;
    }
    // 1. Open our wrap when it is newer than what we hold.
    if (st.mine) {
      const { version } = pqWrapHeader(st.mine);
      if (!pqRing || version > pqRing.version) {
        try {
          const r = await unwrapPqRing(st.mine, o.workspaceId, { id: myId, pub: me.pub }, holderPriv, o.holderKemSeed);
          for (const e of r.entries) {
            const k = latest.keys.find((x) => x.gen === e.gen);
            if (k && k.pub !== e.pub) throw new Error(`ring entry for generation ${e.gen} doesn't match the signed keyset`);
          }
          wipePqRing(pqRing);
          pqRing = r;
          attachSeeds();
          kem3 = null;
          o.log(`post-quantum ring version ${r.version} received`, { generations: r.entries.map((e) => e.gen) });
        } catch (e) {
          // Most likely this agent's own ML-KEM seed was lost and replaced: drop the stale wrap so a holder re-wraps it.
          o.log(`couldn't open this agent's post-quantum ring (version ${version}): ${(e as Error).message}. Asking for a new copy.`);
          await o.call("keys.pqForget", []).catch(() => {});
          st.wraps = st.wraps.filter((w) => w.holder !== myId);
        }
      }
    }
    pqLastWraps = st.wraps;
    const have = new Map(st.wraps.map((w) => [w.holder, w.version]));
    const others = st.wraps.some((w) => w.holder !== myId);
    // 2. The primary creates the ring, adds a seed for a new key generation, and drops destroyed generations.
    // A ring is only ever CREATED when no holder has one and no value uses v3 yet (never fork or replace a lost one).
    if (meH.role === "primary" && pqOn && (pqRing || (!others && !st.v3Values))) {
      const cur = currentKey(latest);
      const live = latest.keys.map((k) => k.gen);
      const hasCur = !!pqRing?.entries.some((e) => e.gen === cur.gen && e.pub === cur.pub);
      const stale = !!pqRing?.entries.some((e) => !live.includes(e.gen));
      if (!hasCur || stale) {
        const next: PqRing = hasCur ? { ws: pqRing!.ws, version: pqRing!.version + 1, entries: pqRing!.entries.filter((e) => live.includes(e.gen)).map((e) => ({ ...e, seed: e.seed.slice() })) } : addGeneration(pqRing, o.workspaceId, cur.gen, cur.pub, live);
        // Our own wrap goes first: if publishing fails, nothing changed anywhere.
        const own = await wrapPqRing(next, { id: myId, pub: me.pub, kemPub: hkem.kemPub });
        await o.call("keys.pqPublish", [[{ holder: myId, blob: own }]]);
        wipePqRing(pqRing);
        pqRing = next;
        attachSeeds();
        kem3 = null;
        have.set(myId, next.version);
        o.log(`post-quantum ring version ${next.version} created`, { generations: next.entries.map((e) => e.gen) });
      }
    }
    // 3. Hand the ring to every holder that lacks this version and whose own ML-KEM key verifies.
    pqWaiting = null;
    if (pqRing) {
      const out: { holder: string; blob: string }[] = [];
      const missing: string[] = [];
      for (const hd of latest.holders) {
        if (have.get(hd.id) === pqRing.version) continue;
        const rec = hd.id === myId ? hkem : st.holders.find((x) => x.id === hd.id);
        if (rec && (await holderKemOk(o.workspaceId, hd, rec))) out.push({ holder: hd.id, blob: await wrapPqRing(pqRing, { id: hd.id, pub: hd.pub, kemPub: rec.kemPub! }) });
        else missing.push(hd.kind === "recovery" ? "the recovery kit (open Keysquid → Agent → Recovery kit and test the kit once)" : `agent ${hd.label || hd.id} (update it to 0.5.1 or later)`);
      }
      if (out.length) {
        await o.call("keys.pqPublish", [out]);
        for (const w of out) have.set(w.holder, pqRing.version);
        o.log("handed the post-quantum ring to holders", { holders: out.map((w) => w.holder), version: pqRing.version });
      }
      if (missing.length) pqWaiting = `post-quantum sealing waits for: ${missing.join("; ")}`;
    } else if (others || st.v3Values) {
      pqWaiting = "this agent hasn't received the workspace's post-quantum ring yet; another agent hands it over, or test the recovery kit in Keysquid → Agent → Recovery kit";
      if (!pqAlerted) {
        pqAlerted = true;
        o.log(`WARNING: ${pqWaiting}. Until then values sealed with the post-quantum format can't be opened by this agent.`, { level: "warn" });
      }
    }
    // 4. Ready = the current generation has a seed and every holder has this ring version.
    const ready = pqOn && !!currentKem() && latest.holders.every((x) => have.get(x.id) === pqRing!.version);
    if (ready && !pqReady) o.log("post-quantum sealing (format v3) is on: every holder has the ring");
    if (!ready && pqReady) o.log("post-quantum sealing paused: not every holder has the current ring", { waiting: pqWaiting });
    pqReady = ready;
    if (ready && !kem3) {
      const cur = currentKey(latest);
      kem3 = await signVaultKem(o.workspaceId, myId, me.signSeed, cur.pub, currentKem()!);
    }
  }

  /** Background migration: values in v1 or v2 for the CURRENT key generation are re-sealed to v3. Idempotent (compare-and-swap). */
  async function pqResealBatch() {
    let res: { items: SealedItem[] };
    try {
      res = (await o.call("keys.pqResealNext", [100])) as { items: SealedItem[] };
    } catch (e) {
      if (/Unknown operation/.test((e as Error).message)) return;
      throw e;
    }
    if (!res.items.length) return;
    const cur = h.pub();
    if (!cur.kem) return;
    const roots = h.roots();
    const anyAuth = multiRootVersionAuth(roots, true);
    const newAuth = multiRootVersionAuth([roots[roots.length - 1]!], true);
    const updates: ResealUpdate[] = [];
    const failed: { kind: SealedItem["kind"]; id: string; index?: number; error: string }[] = [];
    for (const it of res.items) {
      if (isPq3Sealed(it.sealed)) continue;
      try {
        const c = contextOf(it);
        const pt = open(keys, it.sealed, c);
        const sealed = seal(cur, pt, c);
        const u: ResealUpdate = { kind: it.kind, id: it.id, index: it.index, old: it.sealed, sealed };
        if (it.kind === "version" && it.tag) {
          const base = { id: it.id, secretId: it.secretId!, externalId: it.externalId ?? null, externalMeta: it.externalMeta ?? {} };
          u.tag = anyAuth.ok({ ...base, valueSealed: it.sealed, valueTag: it.tag }) ? newAuth.tag({ ...base, valueSealed: sealed }) : null;
        }
        if (it.kind === "kv" && it.tag && it.kv) {
          const base = { id: it.id, ...it.kv };
          u.tag = anyAuth.kvOk({ ...base, valueSealed: it.sealed, valueTag: it.tag }) ? newAuth.kvTag({ ...base, valueSealed: sealed }) : null;
        }
        updates.push(u);
      } catch (e) {
        failed.push({ kind: it.kind, id: it.id, index: it.index, error: (e as Error).message.slice(0, 200) });
      }
    }
    const r = (await o.call("keys.pqResealApply", [updates, failed])) as { written: number };
    o.log("re-sealed a batch to the post-quantum format", { written: r.written, failed: failed.length });
  }

  return h;
}

/**
 * One-shot: the current workspace root secret (b64u) for CLI commands such as
 * `gateway-token`. Verifies the chain against the local pin. Falls back to the
 * holder key itself when the workspace has no keyset yet (it IS root 1 then).
 */
export async function fetchRoot(o: { call: RpcTransport; holderPrivateKey: string; workspaceId: string; pinFile: string }): Promise<string> {
  let st: State;
  try {
    st = (await o.call("keys.state", [])) as State;
  } catch (e) {
    if (/Unknown operation keys\.state/.test((e as Error).message)) return o.holderPrivateKey;
    throw e;
  }
  if (!st.chain.length) return o.holderPrivateKey;
  const v = await verifyChain(st.chain, { workspaceId: o.workspaceId, pin: readPin(o.pinFile, o.workspaceId) });
  if (!st.me.isHolder || !st.wrap) throw new Error("this agent doesn't hold the workspace key yet");
  const ring = await unwrapKeyring(st.wrap, v.latest, b64uDecode(o.holderPrivateKey));
  const root = b64uEncode(currentRoot(ring).secret);
  wipeKeyring(ring);
  return root;
}

/**
 * Which key tasks this agent will run (security review C1). With approvers pinned, every task needs
 * a fresh owner passkey approval of exactly its payload. Without approvers, the server is not
 * trusted to change who holds the workspace key, so the agent only runs:
 *   - adding the FIRST recovery kit (a fresh setup must reach two holders; the fingerprint is logged
 *     and alerted so the owner can compare it with the kit page), and
 *   - a rekey or destroy that adds and removes nobody (new key material is wrapped only to the
 *     holders already in the signed keyset; no role changes).
 * Everything else (a new agent, removing a holder, replacing the kit) goes through /recover, where
 * the owner's browser signs the new epoch with the recovery kit itself. Returns null to allow.
 */
export function keyTaskRefusal(
  t: { id: string; kind: string; payload: Record<string, string> },
  latest: Statement,
  checkApproval: ((job: { id: string; kind: string; workspaceId: string; payload: Record<string, string> }) => string | null) | null,
  workspaceId: string,
): string | null {
  const p = t.payload ?? {};
  const list = (s?: string) => (s ? s.split(",").filter(Boolean) : []);
  if (!["add_holder", "remove_holder", "rekey", "destroy_key"].includes(t.kind)) return `unknown key task ${t.kind}`;
  if (checkApproval) return checkApproval({ id: t.id, kind: `keyset_${t.kind}`, workspaceId, payload: p });
  const noHolderChange = !list(p.remove).length && (!p.promote || latest.holders.some((h) => h.id === p.promote && h.role === "primary"));
  if (t.kind === "add_holder") {
    const firstKit = p.holderKind === "recovery" && !list(p.remove).length && !p.promote && !latest.holders.some((h) => h.kind === "recovery");
    return firstKit ? null : "without passkey approvals (KEYSQUID_APPROVERS) only the first recovery kit can be added here; hand the key to a new agent with your recovery kit at /recover";
  }
  if ((t.kind === "rekey" || t.kind === "destroy_key") && noHolderChange) return null;
  return "without passkey approvals (KEYSQUID_APPROVERS) the agent won't change who holds the workspace key on Keysquid's say-so; use your recovery kit at /recover";
}