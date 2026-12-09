import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";
import net from "node:net";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import { deniedBy, sqlSummary } from "../../src/lib/pam/policy";
import { pgSsl } from "../../src/lib/pam/rotate";
import type { PamSealed } from "../../src/engine/pam-types";
import { cstr, FrameReader, pgFrame, replaying, startupFrame } from "./wire";
import type { Admitted, PamCore } from "./runtime";

/**
 * Postgres listener. The client logs in with user = session id and password
 * = the one-time secret, over TLS only (the agent's certificate). The agent
 * then logs in upstream with the sealed credential (cleartext, MD5 or
 * SCRAM-SHA-256; TLS per the resource) and relays messages, reading Query
 * and Parse to record and block statements.
 */
const SSL_REQUEST = 80877103;
const GSS_REQUEST = 80877104;
const CANCEL_REQUEST = 80877102;
const PROTOCOL_3 = 196608;
/** Client startup parameters passed through (never user, database or options). */
const PASS_PARAMS = new Set(["application_name", "client_encoding", "DateStyle", "TimeZone", "extra_float_digits", "search_path", "IntervalStyle"]);

const msg = (type: string, body: Buffer) => {
  const h = Buffer.alloc(5);
  h.write(type, 0, "latin1");
  h.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([h, body]);
};
const int32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(n);
  return b;
};
const z = (s: string) => Buffer.from(s + "\0", "utf8");
export const pgError = (code: string, message: string, severity = "ERROR") => msg("E", Buffer.concat([z(`S${severity}`), z(`V${severity}`), z(`C${code}`), z(`M${message}`), Buffer.from([0])]));
const ready = (tx: string) => msg("Z", Buffer.from(tx, "latin1"));

export function parseStartup(f: Buffer): { code: number; params: Record<string, string> } {
  const code = f.readInt32BE(4);
  const params: Record<string, string> = {};
  if (code === PROTOCOL_3) {
    let off = 8;
    while (off < f.length - 1) {
      const [k, o1] = cstr(f, off);
      if (!k) break;
      const [v, o2] = cstr(f, o1);
      params[k] = v;
      off = o2;
    }
  }
  return { code, params };
}

const errorFields = (body: Buffer) => {
  const out: Record<string, string> = {};
  let off = 0;
  while (off < body.length && body[off] !== 0) {
    const t = String.fromCharCode(body[off]!);
    const [v, next] = cstr(body, off + 1);
    out[t] = v;
    off = next;
  }
  return out;
};

/** Log in to the target with the sealed credential. Resolves once AuthenticationOk arrived. */
export async function pgUpstream(sealed: PamSealed, extra: Record<string, string>): Promise<{ sock: Duplex; reader: FrameReader; authOk: Buffer }> {
  let sock: Duplex = await new Promise<net.Socket>((resolve, reject) => {
    const s = net.connect({ host: sealed.host, port: sealed.port });
    s.setTimeout(15_000, () => s.destroy(new Error("timed out connecting to the target")));
    s.once("connect", () => (s.setTimeout(0), resolve(s)));
    s.once("error", reject);
  });
  const ssl = pgSsl(sealed);
  let reader = new FrameReader(sock, startupFrame);
  if (ssl) {
    sock.write(Buffer.concat([int32(8), int32(SSL_REQUEST)]));
    const answer = (await reader.bytes(1, 15_000)).toString("latin1");
    reader.detach();
    if (answer !== "S") {
      sock.destroy();
      throw new Error("the target doesn't offer TLS (set the resource's TLS to disable if that's intended)");
    }
    sock = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const t = tls.connect({ socket: sock as net.Socket, servername: net.isIP(sealed.host) ? undefined : sealed.host, rejectUnauthorized: ssl.rejectUnauthorized, ...(ssl.ca ? { ca: ssl.ca } : {}) });
      t.once("secureConnect", () => resolve(t));
      t.once("error", reject);
    });
    reader = new FrameReader(sock, pgFrame);
  } else reader.framer = pgFrame;
  const user = sealed.username;
  const password = sealed.credential.password ?? "";
  const params: Record<string, string> = { ...extra, user, database: sealed.config?.database || "postgres" };
  if (!params.application_name) params.application_name = "keysquid-pam";
  const body = Buffer.concat([int32(PROTOCOL_3), ...Object.entries(params).flatMap(([k, v]) => [z(k), z(v)]), Buffer.from([0])]);
  sock.write(Buffer.concat([int32(body.length + 4), body]));

  let scram: { nonce: string; bare: string; salted?: Buffer; auth?: string } | null = null;
  for (;;) {
    const f = await reader.next(15_000);
    const type = String.fromCharCode(f[0]!);
    const b = f.subarray(5);
    if (type === "E") {
      sock.destroy();
      throw new Error(`target refused the login: ${errorFields(b).M ?? "error"}`);
    }
    if (type !== "R") continue;
    const code = b.readInt32BE(0);
    if (code === 0) return { sock, reader, authOk: Buffer.from(f) };
    if (code === 3) sock.write(msg("p", z(password)));
    else if (code === 5) {
      const inner = createHash("md5").update(password + user).digest("hex");
      sock.write(msg("p", z("md5" + createHash("md5").update(Buffer.concat([Buffer.from(inner), b.subarray(4, 8)])).digest("hex"))));
    } else if (code === 10) {
      const mechs = b.subarray(4).toString("utf8").split("\0").filter(Boolean);
      if (!mechs.includes("SCRAM-SHA-256")) throw new Error(`unsupported SASL mechanisms: ${mechs.join(", ")}`);
      const nonce = randomBytes(18).toString("base64");
      scram = { nonce, bare: `n=*,r=${nonce}` };
      const first = Buffer.from(`n,,${scram.bare}`);
      sock.write(msg("p", Buffer.concat([z("SCRAM-SHA-256"), int32(first.length), first])));
    } else if (code === 11 && scram) {
      const serverFirst = b.subarray(4).toString("utf8");
      const kv = Object.fromEntries(serverFirst.split(",").map((p) => [p[0], p.slice(2)]));
      if (!kv.r?.startsWith(scram.nonce) || !kv.s || !kv.i) throw new Error("bad SCRAM challenge from the target");
      const salted = pbkdf2Sync(password.normalize("NFKC"), Buffer.from(kv.s, "base64"), Number(kv.i), 32, "sha256");
      const clientKey = createHmac("sha256", salted).update("Client Key").digest();
      const storedKey = createHash("sha256").update(clientKey).digest();
      const noProof = `c=biws,r=${kv.r}`;
      const auth = `${scram.bare},${serverFirst},${noProof}`;
      const sig = createHmac("sha256", storedKey).update(auth).digest();
      const proof = Buffer.alloc(32);
      for (let i = 0; i < 32; i++) proof[i] = clientKey[i]! ^ sig[i]!;
      scram.salted = salted;
      scram.auth = auth;
      sock.write(msg("p", Buffer.from(`${noProof},p=${proof.toString("base64")}`)));
    } else if (code === 12 && scram?.salted) {
      const v = b.subarray(4).toString("utf8").replace(/^v=/, "");
      const want = createHmac("sha256", createHmac("sha256", scram.salted).update("Server Key").digest()).update(scram.auth!).digest();
      const got = Buffer.from(v, "base64");
      if (got.length !== want.length || !timingSafeEqual(got, want)) throw new Error("the target's SCRAM signature is wrong (not the server we expected?)");
    } else throw new Error(`unsupported authentication method ${code} on the target`);
  }
}

export function startPgListener(core: PamCore, o: { host: string; port: number; tls: { cert: string; key: string } }): Promise<net.Server> {
  const secureContext = tls.createSecureContext({ cert: o.tls.cert, key: o.tls.key, minVersion: "TLSv1.2" });
  const server = net.createServer((raw) => {
    void handle(core, raw, secureContext).catch((e) => {
      core.log("pam: postgres connection error", { error: (e as Error).message });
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

async function handle(core: PamCore, raw: net.Socket, secureContext: tls.SecureContext) {
  const ip = raw.remoteAddress ?? "";
  raw.on("error", () => {});
  let sock: Duplex = raw;
  let reader = new FrameReader(raw, startupFrame);
  let start = parseStartup(await reader.next());
  let secure = false;
  for (let i = 0; i < 3 && (start.code === SSL_REQUEST || start.code === GSS_REQUEST); i++) {
    if (start.code === GSS_REQUEST) {
      raw.write("N");
      start = parseStartup(await reader.next());
      continue;
    }
    const rest = reader.detach();
    raw.write("S");
    const t = new tls.TLSSocket(replaying(raw, rest), { isServer: true, secureContext });
    t.on("error", () => {});
    sock = t;
    secure = true;
    reader = new FrameReader(t, startupFrame);
    start = parseStartup(await reader.next());
  }
  const fatal = (code: string, m: string) => {
    sock.end(pgError(code, m, "FATAL"));
  };
  if (start.code === CANCEL_REQUEST) return sock.end();
  if (start.code !== PROTOCOL_3) return fatal("08P01", "unsupported protocol");
  if (!secure) return fatal("28000", "Keysquid privileged access requires TLS (sslmode=require)");
  if (core.throttled(ip)) return fatal("28000", "too many failed logins, wait a few minutes");
  const user = start.params.user ?? "";
  sock.write(msg("R", int32(3)));
  reader.framer = pgFrame;
  const pw = await reader.next();
  if (pw[0] !== 0x70) return fatal("08P01", "expected a password");
  const [secret] = cstr(pw, 5);
  const local = core.sessions.verify(user, secret);
  if (!local) {
    core.failed(ip);
    core.log("pam: postgres login refused", { from: ip, user: user.slice(0, 40) });
    return fatal("28P01", "password authentication failed (session ended, expired or unknown)");
  }
  let adm: Admitted;
  let up: Awaited<ReturnType<typeof pgUpstream>>;
  try {
    adm = await core.admit(local, "postgres", ip);
    const extra: Record<string, string> = {};
    for (const [k, v] of Object.entries(start.params)) if (PASS_PARAMS.has(k)) extra[k] = v.slice(0, 200);
    up = await pgUpstream(adm.sealed, extra);
  } catch (e) {
    core.log("pam: postgres session refused", { session: local.id, error: (e as Error).message });
    core.audit("pam.session_refused", local.resourceId, { session: local.id, error: (e as Error).message.slice(0, 300) });
    return fatal("28000", `Keysquid refused the session: ${(e as Error).message.slice(0, 200)}`);
  }
  relay(core, adm, sock, reader, up);
}

type Pending = { query: string; blocked: string | null; done?: boolean; error?: string; rows?: string };

function relay(core: PamCore, a: Admitted, client: Duplex, creader: FrameReader, up: { sock: Duplex; reader: FrameReader; authOk: Buffer }) {
  const rec = core.recorder(a);
  rec.sqlHeader({ kind: "postgres", resource: `${a.sealed.username}@${a.sealed.host}:${a.sealed.port} (${a.resource.name})`, database: a.sealed.config?.database || "postgres" });
  let closed = false;
  const close = (reason: string) => {
    if (closed) return;
    closed = true;
    try {
      client.end(pgError("57P01", `Keysquid: ${reason}`, "FATAL"));
    } catch {
      /* gone */
    }
    up.sock.destroy();
    tracked.done();
    void rec.close();
  };
  const tracked = core.track(a.local, { close });
  let tx = "I";
  let skipping = false;
  const pending: Pending[] = [];
  const finish = () => {
    while (pending.length) {
      const p = pending.shift()!;
      rec.sql({ query: p.query, blocked: p.blocked, error: p.error, rows: p.rows });
    }
  };

  client.write(up.authOk);
  up.reader.stream((f) => {
    const t = String.fromCharCode(f[0]!);
    if (t === "Z") {
      tx = String.fromCharCode(f[5]!);
      finish();
    } else if (t === "C") {
      const p = pending.find((x) => !x.done && !x.blocked);
      if (p) {
        p.done = true;
        p.rows = cstr(f, 5)[0].slice(0, 60);
      }
    } else if (t === "E") {
      const p = pending.find((x) => !x.done && !x.blocked);
      if (p) {
        p.done = true;
        p.error = errorFields(f.subarray(5)).M ?? "error";
      }
    }
    core.sessions.count(a.local.id, { bytes: f.length });
    client.write(f);
  });
  creader.stream((f) => {
    tracked.touch();
    const t = String.fromCharCode(f[0]!);
    if (t === "X") return up.sock.write(f);
    if (skipping) {
      // After a refused Parse: drop everything up to Sync, then answer it ourselves.
      if (t === "S") {
        skipping = false;
        client.write(ready(tx));
        finish();
      }
      return;
    }
    if (t === "Q" || t === "P") {
      const q = t === "Q" ? cstr(f, 5)[0] : cstr(f, cstr(f, 5)[1])[0];
      if (q.trim()) core.sessions.count(a.local.id, { commands: 1 });
      const refused = deniedBy(a.policy, q);
      pending.push({ query: sqlSummary(q), blocked: refused });
      if (refused) {
        core.sessions.count(a.local.id, { blocked: 1 });
        core.audit("pam.command_blocked", a.resource.id, { session: a.local.id, by: a.local.userEmail, statement: sqlSummary(q).slice(0, 500), rule: refused.slice(0, 200) });
        client.write(pgError("42501", `blocked by Keysquid policy: ${refused}`));
        if (t === "Q") {
          client.write(ready(tx));
          finish();
        } else skipping = true;
        return;
      }
    }
    up.sock.write(f);
  });
  client.on("close", () => close("client disconnected"));
  up.sock.on("close", () => close("target closed the connection"));
  up.sock.on("error", () => {});
}
