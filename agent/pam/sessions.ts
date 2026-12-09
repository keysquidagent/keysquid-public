import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createHash, timingSafeEqual } from "node:crypto";
import type { HostKeyMemory, PamKind } from "../../src/engine/pam-types";

/**
 * The agent's own record of PAM sessions. One-time secrets are never stored:
 * only SHA-256 (for SSH / Postgres) and MySQL's SHA1(SHA1()) verifier, both
 * of a random 192-bit secret. This file (default /data/pam-sessions.json,
 * mode 0600) is what makes a session valid, not Keysquid's database: the control
 * plane can't mint a session, revive an ended one or retarget one.
 */
export type LocalSession = {
  id: string;
  resourceId: string;
  kind: PamKind;
  userEmail: string;
  /** sha256(secret) hex */
  v: string;
  /** sha1(sha1(secret)) hex: MySQL native password verifier */
  m: string;
  exp: number;
  ended?: number;
  endReason?: string;
  /** Next recording chunk number. */
  seq: number;
  connectedAt?: number;
  bytes: number;
  commands: number;
  blocked: number;
};

type Shape = { v: 1; sessions: Record<string, LocalSession>; hostKeys: Record<string, string> };

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest();
const sha1 = (s: string | Buffer) => createHash("sha1").update(s).digest();
const eq = (a: Buffer, b: Buffer) => a.length === b.length && timingSafeEqual(a, b);

export class PamSessions {
  private s: Shape = { v: 1, sessions: {}, hostKeys: {} };
  private dirty = false;
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly file: string | null,
    private readonly now: () => number = Date.now,
  ) {
    if (file && existsSync(file)) {
      try {
        const raw = JSON.parse(readFileSync(file, "utf8")) as Shape;
        if (raw?.v === 1) this.s = { v: 1, sessions: raw.sessions ?? {}, hostKeys: raw.hostKeys ?? {} };
      } catch {
        throw new Error(`${file} is corrupt. Remove it to end every PAM session (users start new ones).`);
      }
    }
    this.prune();
  }

  /** Write now (session changes that grant or remove access are saved immediately). */
  save() {
    if (!this.file) return;
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(this.s), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file);
    this.dirty = false;
  }
  /** Counters are saved lazily. */
  private touch() {
    this.dirty = true;
    if (this.timer || !this.file) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.dirty) this.save();
    }, 5000);
    this.timer.unref?.();
  }

  register(r: { id: string; resourceId: string; kind: PamKind; secret: string; expiresAt: Date; userEmail: string }) {
    if (this.s.sessions[r.id]) throw new Error("session id reused");
    this.s.sessions[r.id] = {
      id: r.id,
      resourceId: r.resourceId,
      kind: r.kind,
      userEmail: r.userEmail,
      v: sha256(r.secret).toString("hex"),
      m: sha1(sha1(r.secret)).toString("hex"),
      exp: r.expiresAt.getTime(),
      seq: 0,
      bytes: 0,
      commands: 0,
      blocked: 0,
    };
    this.save();
  }

  /** A session that may still be used (exists, not ended, not expired). */
  live(id: string): LocalSession | null {
    const s = this.s.sessions[id];
    if (!s || s.ended || s.exp <= this.now()) return null;
    return s;
  }

  verify(id: string, secret: string): LocalSession | null {
    const s = this.live(id);
    const got = sha256(String(secret ?? ""));
    // Compare even for unknown ids (constant-ish time).
    const ok = eq(got, Buffer.from(s?.v ?? "00".repeat(32), "hex"));
    return s && ok ? s : null;
  }

  /** MySQL native password: token = SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw))). */
  verifyMysql(id: string, scramble: Buffer, token: Buffer): LocalSession | null {
    const s = this.live(id);
    const h2 = Buffer.from(s?.m ?? "00".repeat(20), "hex");
    if (token.length !== 20) return null;
    const mix = sha1(Buffer.concat([scramble, h2]));
    const h1 = Buffer.alloc(20);
    for (let i = 0; i < 20; i++) h1[i] = token[i]! ^ mix[i]!;
    return s && eq(sha1(h1), h2) ? s : null;
  }

  get(id: string): LocalSession | undefined {
    return this.s.sessions[id];
  }

  end(id: string, reason: string): boolean {
    const s = this.s.sessions[id];
    if (!s || s.ended) return false;
    s.ended = this.now();
    s.endReason = reason.slice(0, 200);
    this.save();
    return true;
  }

  /** Sessions past their expiry that haven't been marked ended yet. */
  expired(): LocalSession[] {
    const t = this.now();
    return Object.values(this.s.sessions).filter((s) => !s.ended && s.exp <= t);
  }

  nextSeq(id: string): number {
    const s = this.s.sessions[id];
    if (!s) throw new Error("unknown session");
    const n = s.seq++;
    this.save();
    return n;
  }

  count(id: string, d: { bytes?: number; commands?: number; blocked?: number }) {
    const s = this.s.sessions[id];
    if (!s) return;
    s.bytes += d.bytes ?? 0;
    s.commands += d.commands ?? 0;
    s.blocked += d.blocked ?? 0;
    this.touch();
  }

  markConnected(id: string) {
    const s = this.s.sessions[id];
    if (s && !s.connectedAt) {
      s.connectedAt = this.now();
      this.touch();
    }
  }

  /** Forget sessions that ended or expired more than a day ago (their ids are UUIDs: never reissued). */
  prune() {
    const cutoff = this.now() - 86400_000;
    let changed = false;
    for (const [id, s] of Object.entries(this.s.sessions))
      if ((s.ended ?? s.exp) < cutoff && s.exp < cutoff) {
        delete this.s.sessions[id];
        changed = true;
      }
    if (changed) this.save();
  }

  readonly hostKeys: HostKeyMemory = {
    get: (rid) => this.s.hostKeys[rid],
    set: (rid, fp) => {
      this.s.hostKeys[rid] = fp;
      this.save();
    },
  };
}
