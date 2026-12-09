#!/usr/bin/env node
// keysquid-recover: decrypt a Keysquid export bundle with your recovery kit, offline.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Keysquid
//
// Zero dependencies (Node >= 20, node:crypto only) and no network access, so it
// keeps working if Keysquid's servers, or Keysquid itself, are gone. It is an
// independent implementation of the formats in FORMAT.md (identifiers such as
// "keywheel/keyset/v1" are a frozen namespace from the product's earlier name):
//   * keyset chain (canonical JSON, SHA-256, Ed25519 signatures)
//   * recovery kit text (Crockford base32 + checksum) or t-of-n Shamir shares (GF(2^8), 0x11B)
//   * keyring wrap: HPKE RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM
//   * vault ciphertext v1: X25519 + HKDF-SHA256 + AES-256-GCM with the row context as AAD
//
// Usage:
//   keysquid-recover --bundle export.json --kit-file kit.txt [--out secrets.json]
//   keysquid-recover --bundle export.json --share KWS1-... --share KWS1-... --verify
//   KEYSQUID_RECOVERY_KIT="KWR1-..." keysquid-recover --bundle export.json --out secrets.json
//   keysquid-recover --bundle export.json --kit -          (read the kit from stdin)
//
//   --verify   check the kit opens the keyring and every item, print a summary, write no plaintext
//   --out F    write the decrypted items as JSON to F (mode 0600); without it, a summary is printed
//
// Treat the output file like the secrets themselves, and create a new recovery kit afterwards.

import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, verify as edVerify } from "node:crypto";
import { readFileSync, writeFileSync, chmodSync } from "node:fs";

const enc = (s) => Buffer.from(s, "utf8");
const sha256 = (b) => createHash("sha256").update(b).digest();
const die = (msg) => {
  process.stderr.write(`keysquid-recover: ${msg}\n`);
  process.exit(1);
};

// ── Canonical JSON and keyset chain ──────────────────────────────────────────
export function canonical(v) {
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error("canonical: only non-negative integers");
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
  throw new Error("canonical: unsupported value");
}
const KEYSET_DOMAIN = Buffer.concat([enc("keywheel/keyset/v1"), Buffer.from([0])]);
const stmtBytes = (s) => Buffer.concat([KEYSET_DOMAIN, enc(canonical(s))]);
const stmtHash = (s) => sha256(stmtBytes(s));
const kid = (pub) => sha256(pub).subarray(0, 8).toString("hex");
const edPub = (raw) => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]), format: "der", type: "spki" });
const xPub = (raw) => createPublicKey({ key: { kty: "OKP", crv: "X25519", x: raw.toString("base64url") }, format: "jwk" });
const xPriv = (raw) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), raw]), format: "der", type: "pkcs8" });
const xPubOf = (raw) => Buffer.from(createPublicKey(xPriv(raw)).export({ format: "jwk" }).x, "base64url");

/** Verify signatures and the hash chain. (The server, agents and browsers also enforce the holder policy.) */
export function verifyChain(records, workspaceId) {
  let prev = null;
  for (const r of records) {
    const s = r.statement;
    if (s.t !== "keywheel.keyset" || s.v !== 1) throw new Error("unknown keyset format");
    if (s.ws !== workspaceId) throw new Error("keyset is for another workspace");
    if (s.epoch !== (prev ? prev.epoch + 1 : 1)) throw new Error(`keyset epochs aren't consecutive at ${s.epoch}`);
    if (s.prev !== (prev ? stmtHash(prev).toString("hex") : "")) throw new Error(`keyset ${s.epoch} doesn't chain to ${s.epoch - 1}`);
    for (const h of s.holders) if (h.id !== kid(Buffer.from(h.pub, "base64url"))) throw new Error("holder id doesn't match its key");
    for (const k of s.keys) if (k.kid !== kid(Buffer.from(k.pub, "base64url"))) throw new Error("key id doesn't match its key");
    if (prev) for (const k of s.keys) {
      const p = prev.keys.find((x) => x.gen === k.gen);
      if (p && p.pub !== k.pub) throw new Error(`key generation ${k.gen} changed at epoch ${s.epoch}`);
    }
    const signer = (prev ?? s).holders.find((h) => h.id === r.signer);
    if (!signer) throw new Error(`epoch ${s.epoch} is signed by an unknown key`);
    if (!edVerify(null, stmtBytes(s), edPub(Buffer.from(signer.spub, "base64url")), Buffer.from(r.sig, "base64url"))) throw new Error(`bad signature on epoch ${s.epoch}`);
    prev = s;
  }
  if (!prev) throw new Error("the bundle has no keyset");
  return prev;
}

// ── Recovery kit and shares ──────────────────────────────────────────────────
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const norm = (t) => t.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
function b32decode(s, n) {
  const out = Buffer.alloc(n);
  let acc = 0, bits = 0, o = 0;
  for (const ch of s) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`"${ch}" isn't a valid character`);
    acc = ((acc << 5) | v) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      if (o < n) out[o++] = (acc >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return out;
}
export function parseKit(text) {
  let n = norm(text);
  if (n.startsWith("KWR1")) n = n.slice(4);
  if (n.length !== 56) throw new Error("a recovery key has 56 characters after KWR1");
  const p = b32decode(n, 35);
  const want = sha256(Buffer.concat([enc("keywheel/recovery-kit/v1"), Buffer.from([0]), p.subarray(0, 33)])).subarray(0, 2);
  if (p[0] !== 1 || !want.equals(p.subarray(33))) throw new Error("the recovery key has a typo (checksum mismatch)");
  return p.subarray(1, 33);
}
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x; LOG[x] = i;
  let x2 = x << 1; if (x2 & 0x100) x2 ^= 0x11b; x = x2 ^ x;
}
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const div = (a, b) => (a ? EXP[(LOG[a] + 255 - LOG[b]) % 255] : 0);
export function combineShares(texts) {
  const shares = texts.map((t) => {
    let n = norm(t);
    if (n.startsWith("KWS1")) n = n.slice(4);
    if (n.length !== 80) throw new Error("a recovery share has 80 characters after KWS1");
    const b = b32decode(n, 50);
    const want = sha256(Buffer.concat([enc("keywheel/recovery-share/v1"), Buffer.from([0]), b.subarray(0, 48)])).subarray(0, 2);
    if (b[0] !== 2 || !want.equals(b.subarray(48))) throw new Error("a share has a typo (checksum mismatch)");
    return { t: b[1], x: b[3], set: b.subarray(4, 8).toString("hex"), holder: b.subarray(8, 16).toString("hex"), y: b.subarray(16, 48) };
  });
  const f = shares[0];
  if (!f || shares.length < f.t) throw new Error(`this kit needs ${f?.t ?? 2} shares`);
  if (shares.some((s) => s.set !== f.set || s.holder !== f.holder)) throw new Error("these shares come from different kits");
  if (new Set(shares.map((s) => s.x)).size !== shares.length) throw new Error("the same share was given twice");
  const use = shares.slice(0, f.t);
  const out = Buffer.alloc(32);
  for (let i = 0; i < use.length; i++) {
    let num = 1, den = 1;
    for (let j = 0; j < use.length; j++) if (i !== j) { num = mul(num, use[j].x); den = mul(den, use[j].x ^ use[i].x); }
    const li = div(num, den);
    for (let b = 0; b < 32; b++) out[b] ^= mul(use[i].y[b], li);
  }
  return { secret: out, holder: f.holder };
}
const sub = (ikm, info) => Buffer.from(hkdfSync("sha256", ikm, enc("keywheel/v1"), enc(info), 32));
export function recoveryKey(secret) {
  const priv = sub(secret, "keywheel/recovery/x25519/v1");
  const pub = xPubOf(priv);
  return { priv, pub, id: kid(pub) };
}

// ── HPKE base mode open (RFC 9180) ───────────────────────────────────────────
const hmac = (k, d) => createHmac("sha256", k.length ? k : Buffer.alloc(32)).update(d).digest();
function expand(prk, info, L) {
  const out = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < L; i++) { t = hmac(prk, Buffer.concat([t, info, Buffer.from([i])])); out.push(t); }
  return Buffer.concat(out).subarray(0, L);
}
const u16 = (n) => Buffer.from([n >> 8, n & 255]);
const lExtract = (suite, salt, label, ikm) => hmac(salt, Buffer.concat([enc("HPKE-v1"), suite, enc(label), ikm]));
const lExpand = (suite, prk, label, info, L) => expand(prk, Buffer.concat([u16(L), enc("HPKE-v1"), suite, enc(label), info]), L);
export function hpkeOpen(skR, encap, info, aad, ct) {
  const KEM = Buffer.concat([enc("KEM"), u16(0x20)]);
  const HPKE = Buffer.concat([enc("HPKE"), u16(0x20), u16(1), u16(2)]);
  const E = Buffer.alloc(0);
  const dh = diffieHellman({ privateKey: xPriv(skR), publicKey: xPub(encap) });
  if (dh.equals(Buffer.alloc(32))) throw new Error("invalid encapsulated key");
  const ss = lExpand(KEM, lExtract(KEM, E, "eae_prk", dh), "shared_secret", Buffer.concat([encap, xPubOf(skR)]), 32);
  const ctx = Buffer.concat([Buffer.from([0]), lExtract(HPKE, E, "psk_id_hash", E), lExtract(HPKE, E, "info_hash", info)]);
  const secret = lExtract(HPKE, ss, "secret", E);
  const key = lExpand(HPKE, secret, "key", ctx, 32);
  const nonce = lExpand(HPKE, secret, "base_nonce", ctx, 12);
  const d = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}

// ── Keyring and vault ciphertext ─────────────────────────────────────────────
const uuid16 = (u) => Buffer.from(u.replace(/-/g, ""), "hex");
export function unwrapKeyring(blobB64u, statement, holderPriv) {
  const b = Buffer.from(blobB64u, "base64url");
  if (b[0] !== 1 || b.readUInt16BE(1) !== 0x20 || b.readUInt16BE(3) !== 1 || b.readUInt16BE(5) !== 2) throw new Error("unsupported wrap format");
  const holderId = b.subarray(7, 15).toString("hex");
  const epoch = Buffer.alloc(4); epoch.writeUInt32BE(statement.epoch);
  const info = Buffer.concat([enc("keywheel/keyring-wrap/v1"), Buffer.from([0]), uuid16(statement.ws), epoch, Buffer.from(holderId, "hex")]);
  const pt = hpkeOpen(holderPriv, b.subarray(15, 47), info, stmtHash(statement), b.subarray(47));
  if (pt.subarray(0, 4).toString() !== "KWKR" || pt[4] !== 1) throw new Error("malformed keyring");
  if (pt.subarray(5, 21).toString("hex") !== statement.ws.replace(/-/g, "") || pt.readUInt32BE(21) !== statement.epoch) throw new Error("keyring is for another keyset");
  let o = 25;
  const keys = [];
  for (let n = pt[o++], i = 0; i < n; i++, o += 36) keys.push({ gen: pt.readUInt32BE(o), priv: pt.subarray(o + 4, o + 36) });
  for (const k of keys) {
    const want = statement.keys.find((x) => x.gen === k.gen);
    if (!want || xPubOf(k.priv).toString("base64url") !== want.pub) throw new Error(`keyring key ${k.gen} doesn't match the keyset`);
  }
  return keys;
}
export function openSealed(keys, sealedB64u, context) {
  const buf = Buffer.from(sealedB64u, "base64url");
  if (buf.length < 69 || buf[0] !== 1) throw new Error("malformed ciphertext");
  const id = buf.subarray(1, 9).toString("hex");
  const k = keys.find((x) => kid(xPubOf(x.priv)) === id);
  if (!k) throw new Error(`sealed to key ${id}, which isn't in the keyring`);
  const ephPub = buf.subarray(9, 41);
  const shared = diffieHellman({ privateKey: xPriv(k.priv), publicKey: xPub(ephPub) });
  const key = Buffer.from(hkdfSync("sha256", shared, Buffer.concat([ephPub, xPubOf(k.priv)]), enc("keywheel/vault/v1"), 32));
  const d = createDecipheriv("aes-256-gcm", key, buf.subarray(41, 53), { authTagLength: 16 });
  d.setAAD(enc(context));
  d.setAuthTag(buf.subarray(53, 69));
  return Buffer.concat([d.update(buf.subarray(69)), d.final()]).toString("utf8");
}

export function recover(bundle, secret, holderHint) {
  if (bundle.format !== "keysquid-export/v1") throw new Error("not a keysquid-export/v1 bundle");
  const latest = verifyChain(bundle.keysets, bundle.workspaceId);
  const rk = recoveryKey(secret);
  if (holderHint && holderHint !== rk.id) throw new Error("the shares don't combine to their recovery key; one of them is wrong");
  const holder = latest.holders.find((h) => h.id === rk.id && h.kind === "recovery");
  if (!holder) throw new Error(`this kit (recovery key ${rk.id}) isn't a holder of the newest keyset (epoch ${latest.epoch}). Use the kit that was active when the bundle was made.`);
  const wrap = bundle.wraps.find((w) => w.epoch === latest.epoch && w.holder === rk.id);
  if (!wrap) throw new Error("the bundle has no keyring wrapped to this kit");
  const keys = unwrapKeyring(wrap.blob, latest, rk.priv);
  const out = [];
  const failed = [];
  for (const it of bundle.items) {
    try {
      const pt = openSealed(keys, it.sealed, it.context);
      let value;
      try { value = JSON.parse(pt); } catch { value = pt; }
      out.push({ table: it.table, id: it.id, column: it.column, label: it.label ?? "", value });
    } catch (e) {
      failed.push({ table: it.table, id: it.id, error: e.message });
    }
  }
  return { epoch: latest.epoch, keys: keys.length, items: out, failed };
}

// ── CLI ──────────────────────────────────────────────────────────────────────
function args(argv) {
  const a = { share: [] };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === "--verify") a.verify = true;
    else if (k === "--help" || k === "-h") a.help = true;
    else if (["--bundle", "--kit", "--kit-file", "--out", "--share"].includes(k)) {
      const v = argv[++i];
      if (v === undefined) die(`${k} needs a value`);
      if (k === "--share") a.share.push(v); else a[k.slice(2).replace("-f", "F")] = v;
    } else die(`unknown argument ${k} (see --help)`);
  }
  return a;
}

function main() {
  const a = args(process.argv.slice(2));
  if (a.help || !a.bundle) {
    process.stdout.write(readFileSync(new URL(import.meta.url), "utf8").split("\n").filter((l) => l.startsWith("//")).slice(0, 26).map((l) => l.slice(3)).join("\n") + "\n");
    process.exit(a.help ? 0 : 1);
  }
  const bundle = JSON.parse(readFileSync(a.bundle, "utf8"));
  let secret, hint;
  const kitText = a.kit === "-" ? readFileSync(0, "utf8") : a.kit ?? (a.kitFile ? readFileSync(a.kitFile, "utf8") : process.env.KEYSQUID_RECOVERY_KIT);
  try {
    if (a.share.length) ({ secret, holder: hint } = combineShares(a.share));
    else if (kitText) secret = parseKit(kitText.match(/KWR1[-\s0-9A-Za-z]+/)?.[0] ?? kitText);
    else die("give the recovery kit (--kit-file, --kit -, KEYSQUID_RECOVERY_KIT) or at least two --share values");
    const r = recover(bundle, secret, hint);
    process.stderr.write(`keyset epoch ${r.epoch} verified; keyring has ${r.keys} key generation(s); opened ${r.items.length} of ${bundle.items.length} item(s)\n`);
    for (const f of r.failed) process.stderr.write(`  could not open ${f.table}/${f.id}: ${f.error}\n`);
    if (a.verify) process.exit(r.failed.length ? 2 : 0);
    if (!a.out) {
      for (const it of r.items) process.stdout.write(`${it.table}\t${it.id}\t${it.label}\n`);
      process.stderr.write("no --out given: listed the items only. Add --out secrets.json to write the values.\n");
      process.exit(r.failed.length ? 2 : 0);
    }
    writeFileSync(a.out, JSON.stringify({ workspaceId: bundle.workspaceId, recoveredAt: new Date().toISOString(), items: r.items }, null, 2), { mode: 0o600 });
    chmodSync(a.out, 0o600);
    process.stderr.write(`wrote ${r.items.length} item(s) to ${a.out} (mode 0600). Treat it like the secrets themselves.\n`);
    process.exit(r.failed.length ? 2 : 0);
  } catch (e) {
    die(e.message);
  } finally {
    secret?.fill?.(0);
  }
}

if (process.argv[1] && new URL(import.meta.url).pathname === new URL(`file://${process.argv[1]}`).pathname) main();
