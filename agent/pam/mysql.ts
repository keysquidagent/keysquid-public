import { constants, createHash, publicEncrypt, randomInt } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import { deniedBy, sqlSummary } from "../../src/lib/pam/policy";
import type { PamSealed } from "../../src/engine/pam-types";
import { cstr, FrameReader, mysqlFrame, replaying } from "./wire";
import type { Admitted, PamCore } from "./runtime";

/**
 * MySQL listener. The client logs in with user = session id and the
 * one-time secret (mysql_native_password, TLS required). The agent logs in
 * upstream with the sealed credential (native, caching_sha2 or cleartext over
 * TLS) using the same capability flags the client chose, then relays
 * packets, reading COM_QUERY / COM_STMT_PREPARE to record and block.
 * LOAD DATA LOCAL, compression and COM_CHANGE_USER are not offered.
 */
const C = {
  LONG_PASSWORD: 0x1,
  FOUND_ROWS: 0x2,
  LONG_FLAG: 0x4,
  CONNECT_WITH_DB: 0x8,
  PROTOCOL_41: 0x200,
  INTERACTIVE: 0x400,
  SSL: 0x800,
  TRANSACTIONS: 0x2000,
  SECURE_CONNECTION: 0x8000,
  MULTI_STATEMENTS: 0x10000,
  MULTI_RESULTS: 0x20000,
  PS_MULTI_RESULTS: 0x40000,
  PLUGIN_AUTH: 0x80000,
  CONNECT_ATTRS: 0x100000,
  PLUGIN_AUTH_LENENC: 0x200000,
};
const OFFERED = C.LONG_PASSWORD | C.FOUND_ROWS | C.LONG_FLAG | C.CONNECT_WITH_DB | C.PROTOCOL_41 | C.INTERACTIVE | C.SSL | C.TRANSACTIONS | C.SECURE_CONNECTION | C.MULTI_STATEMENTS | C.MULTI_RESULTS | C.PS_MULTI_RESULTS | C.PLUGIN_AUTH | C.PLUGIN_AUTH_LENENC;
const COM_QUIT = 0x01;
const COM_QUERY = 0x03;
const COM_CHANGE_USER = 0x11;
const COM_STMT_PREPARE = 0x16;

const packet = (seq: number, payload: Buffer) => {
  const h = Buffer.alloc(4);
  h.writeUIntLE(payload.length, 0, 3);
  h[3] = seq & 0xff;
  return Buffer.concat([h, payload]);
};
const u16 = (n: number) => Buffer.from([n & 0xff, (n >> 8) & 0xff]);
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
export const mysqlErr = (seq: number, code: number, message: string, state = "HY000") => packet(seq, Buffer.concat([Buffer.from([0xff]), u16(code), Buffer.from(`#${state}`), Buffer.from(message, "utf8")]));
const okPacket = (seq: number) => packet(seq, Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]));
const sha1 = (b: Buffer | string) => createHash("sha1").update(b).digest();
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();
const xor = (a: Buffer, b: Buffer) => Buffer.from(a.map((x, i) => x ^ b[i % b.length]!));

export function nativeToken(password: string, scramble: Buffer): Buffer {
  if (!password) return Buffer.alloc(0);
  const h1 = sha1(password);
  return xor(h1, sha1(Buffer.concat([scramble, sha1(h1)])));
}
export function cachingSha2Token(password: string, scramble: Buffer): Buffer {
  if (!password) return Buffer.alloc(0);
  const h1 = sha256(password);
  return xor(h1, sha256(Buffer.concat([sha256(h1), scramble])));
}

function lenenc(b: Buffer, off: number): [number, number] {
  const f = b[off]!;
  if (f < 0xfb) return [f, off + 1];
  if (f === 0xfc) return [b.readUInt16LE(off + 1), off + 3];
  if (f === 0xfd) return [b.readUIntLE(off + 1, 3), off + 4];
  return [Number(b.readBigUInt64LE(off + 1)), off + 9];
}

export function parseHandshakeResponse(p: Buffer) {
  const caps = p.readUInt32LE(0);
  let off = 32;
  const [user, o1] = cstr(p, off);
  off = o1;
  let auth: Buffer;
  if (caps & C.PLUGIN_AUTH_LENENC) {
    const [n, o] = lenenc(p, off);
    auth = p.subarray(o, o + n);
    off = o + n;
  } else if (caps & C.SECURE_CONNECTION) {
    const n = p[off]!;
    auth = p.subarray(off + 1, off + 1 + n);
    off += 1 + n;
  } else {
    const [s, o] = cstr(p, off);
    auth = Buffer.from(s, "latin1");
    off = o;
  }
  let database = "";
  if (caps & C.CONNECT_WITH_DB && off < p.length) [database, off] = cstr(p, off);
  let plugin = "";
  if (caps & C.PLUGIN_AUTH && off < p.length) [plugin, off] = cstr(p, off);
  return { caps, user, auth, database, plugin };
}

function serverHandshake(scramble: Buffer, connId: number): Buffer {
  return Buffer.concat([
    Buffer.from([10]),
    Buffer.from("8.0.36-keysquid-pam\0"),
    u32(connId),
    scramble.subarray(0, 8),
    Buffer.from([0]),
    u16(OFFERED & 0xffff),
    Buffer.from([45]),
    u16(0x0002),
    u16(OFFERED >>> 16),
    Buffer.from([21]),
    Buffer.alloc(10),
    scramble.subarray(8, 20),
    Buffer.from([0]),
    Buffer.from("mysql_native_password\0"),
  ]);
}

const scrambleBytes = () => Buffer.from(Array.from({ length: 20 }, () => randomInt(0x21, 0x7e)));

/** Log in to the target with the sealed credential, using the client's capability flags. */
export async function mysqlUpstream(sealed: PamSealed, clientCaps: number): Promise<{ sock: Duplex; reader: FrameReader }> {
  let sock: Duplex = await new Promise<net.Socket>((resolve, reject) => {
    const s = net.connect({ host: sealed.host, port: sealed.port });
    s.setTimeout(15_000, () => s.destroy(new Error("timed out connecting to the target")));
    s.once("connect", () => (s.setTimeout(0), resolve(s)));
    s.once("error", reject);
  });
  let reader = new FrameReader(sock, mysqlFrame);
  const hs = await reader.next(15_000);
  const p = hs.subarray(4);
  if (p[0] === 0xff) throw new Error(`target refused: ${p.subarray(3).toString("utf8")}`);
  if (p[0] !== 10) throw new Error("unexpected MySQL handshake");
  let [, off] = cstr(p, 1);
  off += 4;
  const s1 = p.subarray(off, off + 8);
  off += 9;
  let serverCaps = p.readUInt16LE(off);
  off += 2;
  let scramble = s1;
  let plugin = "mysql_native_password";
  if (off < p.length) {
    off += 3;
    serverCaps |= p.readUInt16LE(off) << 16;
    off += 2;
    const alen = p[off]!;
    off += 11;
    const n = Math.max(13, alen - 8);
    scramble = Buffer.concat([s1, p.subarray(off, off + n - 1)]);
    off += n;
    if (serverCaps & C.PLUGIN_AUTH && off < p.length) plugin = cstr(p, off)[0];
  }
  const mode = sealed.config?.tls ?? "verify-full";
  const db = sealed.config?.database ?? "";
  let caps = ((clientCaps & OFFERED & serverCaps) | C.PROTOCOL_41 | C.SECURE_CONNECTION | (serverCaps & C.PLUGIN_AUTH)) & ~C.SSL & ~C.CONNECT_WITH_DB & ~C.PLUGIN_AUTH_LENENC;
  if (db) caps |= C.CONNECT_WITH_DB;
  let seq = 1;
  let secure = false;
  if (mode !== "disable") {
    if (!(serverCaps & C.SSL)) throw new Error("the target doesn't offer TLS (set the resource's TLS to disable if that's intended)");
    caps |= C.SSL;
    sock.write(packet(seq++, Buffer.concat([u32(caps), u32(16 * 1024 * 1024), Buffer.from([45]), Buffer.alloc(23)])));
    reader.detach();
    sock = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const t = tls.connect({ socket: sock as net.Socket, servername: net.isIP(sealed.host) ? undefined : sealed.host, rejectUnauthorized: mode === "verify-full", ...(sealed.config?.ca ? { ca: sealed.config.ca } : {}) });
      t.once("secureConnect", () => resolve(t));
      t.once("error", reject);
    });
    reader = new FrameReader(sock, mysqlFrame);
    secure = true;
  }
  const password = sealed.credential.password ?? "";
  const token = (pl: string, scr: Buffer) => {
    if (pl === "mysql_native_password") return nativeToken(password, scr);
    if (pl === "caching_sha2_password") return cachingSha2Token(password, scr);
    if (pl === "mysql_clear_password" && secure) return Buffer.from(password + "\0");
    throw new Error(`unsupported auth plugin ${pl} on the target`);
  };
  const auth = token(plugin, scramble);
  sock.write(
    packet(
      seq++,
      Buffer.concat([u32(caps), u32(16 * 1024 * 1024), Buffer.from([45]), Buffer.alloc(23), Buffer.from(sealed.username + "\0"), Buffer.from([auth.length]), auth, db ? Buffer.from(db + "\0") : Buffer.alloc(0), caps & C.PLUGIN_AUTH ? Buffer.from(plugin + "\0") : Buffer.alloc(0)]),
    ),
  );
  for (;;) {
    const f = await reader.next(15_000);
    seq = (f[3]! + 1) & 0xff;
    const r = f.subarray(4);
    if (r[0] === 0x00) return { sock, reader };
    if (r[0] === 0xff) throw new Error(`target refused the login: ${r.subarray(9).toString("utf8")}`);
    if (r[0] === 0xfe) {
      const [pl, o] = cstr(r, 1);
      plugin = pl;
      scramble = r.subarray(o, r[r.length - 1] === 0 ? r.length - 1 : r.length);
      sock.write(packet(seq, token(plugin, scramble)));
    } else if (r[0] === 0x01) {
      if (r[1] === 0x03) continue;
      if (r[1] === 0x04) {
        if (secure) sock.write(packet(seq, Buffer.from(password + "\0")));
        else sock.write(packet(seq, Buffer.from([0x02])));
      } else {
        // The server's RSA public key (caching_sha2 full auth without TLS).
        const pem = r.subarray(1).toString("utf8");
        const enc = publicEncrypt({ key: pem, padding: constants.RSA_PKCS1_OAEP_PADDING }, xor(Buffer.from(password + "\0"), scramble));
        sock.write(packet(seq, enc));
      }
    } else throw new Error("unexpected reply during the target login");
  }
}

export function startMysqlListener(core: PamCore, o: { host: string; port: number; tls: { cert: string; key: string } }): Promise<net.Server> {
  const secureContext = tls.createSecureContext({ cert: o.tls.cert, key: o.tls.key, minVersion: "TLSv1.2" });
  let connId = 1;
  const server = net.createServer((raw) => {
    void handle(core, raw, secureContext, connId++).catch((e) => {
      core.log("pam: mysql connection error", { error: (e as Error).message });
      raw.destroy();
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port, o.host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}

async function handle(core: PamCore, raw: net.Socket, secureContext: tls.SecureContext, connId: number) {
  const ip = raw.remoteAddress ?? "";
  raw.on("error", () => {});
  const scramble = scrambleBytes();
  raw.write(packet(0, serverHandshake(scramble, connId)));
  let sock: Duplex = raw;
  let reader = new FrameReader(raw, mysqlFrame);
  let f = await reader.next();
  let seq = f[3]!;
  let p = f.subarray(4);
  if (p.length === 32 && p.readUInt32LE(0) & C.SSL) {
    const t = new tls.TLSSocket(replaying(raw, reader.detach()), { isServer: true, secureContext });
    t.on("error", () => {});
    sock = t;
    reader = new FrameReader(t, mysqlFrame);
    f = await reader.next();
    seq = f[3]!;
    p = f.subarray(4);
  } else return raw.end(mysqlErr(seq + 1, 1045, "Keysquid privileged access requires TLS (--ssl-mode=REQUIRED)", "28000"));
  const hr = parseHandshakeResponse(p);
  let token = hr.auth;
  if (hr.plugin && hr.plugin !== "mysql_native_password") {
    // Ask for mysql_native_password over our scramble.
    sock.write(packet(++seq, Buffer.concat([Buffer.from([0xfe]), Buffer.from("mysql_native_password\0"), scramble, Buffer.from([0])])));
    const r = await reader.next();
    seq = r[3]!;
    token = r.subarray(4);
  }
  if (core.throttled(ip)) return sock.end(mysqlErr(seq + 1, 1045, "too many failed logins, wait a few minutes", "28000"));
  const local = core.sessions.verifyMysql(hr.user, scramble, token);
  if (!local) {
    core.failed(ip);
    core.log("pam: mysql login refused", { from: ip, user: hr.user.slice(0, 40) });
    return sock.end(mysqlErr(seq + 1, 1045, "Access denied (session ended, expired or unknown)", "28000"));
  }
  let adm: Admitted;
  let up: Awaited<ReturnType<typeof mysqlUpstream>>;
  try {
    adm = await core.admit(local, "mysql", ip);
    up = await mysqlUpstream(adm.sealed, hr.caps);
  } catch (e) {
    core.log("pam: mysql session refused", { session: local.id, error: (e as Error).message });
    core.audit("pam.session_refused", local.resourceId, { session: local.id, error: (e as Error).message.slice(0, 300) });
    return sock.end(mysqlErr(seq + 1, 1045, `Keysquid refused the session: ${(e as Error).message.slice(0, 200)}`, "28000"));
  }
  sock.write(okPacket(seq + 1));
  relay(core, adm, sock, reader, up);
}

function relay(core: PamCore, a: Admitted, client: Duplex, creader: FrameReader, up: { sock: Duplex; reader: FrameReader }) {
  const rec = core.recorder(a);
  rec.sqlHeader({ kind: "mysql", resource: `${a.sealed.username}@${a.sealed.host}:${a.sealed.port} (${a.resource.name})`, database: a.sealed.config?.database ?? "" });
  let closed = false;
  const close = (reason: string) => {
    if (closed) return;
    closed = true;
    try {
      client.end(mysqlErr(0, 1927, `Keysquid: ${reason}`, "70100"));
    } catch {
      /* gone */
    }
    up.sock.destroy();
    tracked.done();
    void rec.close();
  };
  const tracked = core.track(a.local, { close });
  let pending: { query: string } | null = null;

  up.reader.stream((f) => {
    // The first packet after a command is its answer (OK, ERR or a result set header).
    if (pending) {
      const r = f.subarray(4);
      const p = pending;
      pending = null;
      if (r[0] === 0xff) rec.sql({ query: p.query, error: r.subarray(9).toString("utf8") });
      else if (r[0] === 0x00) rec.sql({ query: p.query, rows: `OK ${lenenc(r, 1)[0]} affected` });
      else rec.sql({ query: p.query, rows: "result set" });
    }
    core.sessions.count(a.local.id, { bytes: f.length });
    client.write(f);
  });
  creader.stream((f) => {
    tracked.touch();
    const seq = f[3]!;
    const cmd = f[4];
    if (seq === 0 && cmd === COM_CHANGE_USER) {
      rec.sql({ query: "COM_CHANGE_USER", blocked: "changing user is not allowed" });
      return client.write(mysqlErr(1, 1227, "Keysquid: changing user isn't allowed in a privileged session", "42000"));
    }
    if (seq === 0 && (cmd === COM_QUERY || cmd === COM_STMT_PREPARE)) {
      const q = f.subarray(5).toString("utf8");
      if (q.trim()) core.sessions.count(a.local.id, { commands: 1 });
      const refused = deniedBy(a.policy, q);
      if (refused) {
        core.sessions.count(a.local.id, { blocked: 1 });
        rec.sql({ query: sqlSummary(q), blocked: refused });
        core.audit("pam.command_blocked", a.resource.id, { session: a.local.id, by: a.local.userEmail, statement: sqlSummary(q).slice(0, 500), rule: refused.slice(0, 200) });
        return client.write(mysqlErr(1, 1142, `blocked by Keysquid policy: ${refused}`, "42000"));
      }
      if (pending) rec.sql({ query: pending.query });
      pending = { query: sqlSummary(q) };
    }
    up.sock.write(f);
    if (seq === 0 && cmd === COM_QUIT) close("client quit");
  });
  client.on("close", () => close("client disconnected"));
  up.sock.on("close", () => close("target closed the connection"));
  up.sock.on("error", () => {});
}
