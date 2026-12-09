import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import type { EngineDeps } from "../../src/engine/deps";
import { openPamResource } from "../../src/engine/pam";
import type { PamKind, PamResourceRow, PamRuntime, PamSealed, PamSessionRow, PamStore } from "../../src/engine/pam-types";
import { compilePolicy, type CompiledPolicy } from "../../src/lib/pam/policy";
import { PamSessions, type LocalSession } from "./sessions";
import { Recorder } from "./recorder";

export type Log = (msg: string, extra?: Record<string, unknown>) => void;

export type Conn = { close(reason: string): void };

export type Admitted = { local: LocalSession; row: PamSessionRow; resource: PamResourceRow; sealed: PamSealed; policy: CompiledPolicy };

/** Everything the listeners share. */
export class PamCore {
  readonly conns = new Map<string, Set<Conn>>();
  readonly listeners = new Map<PamKind, { host: string; port: number }>();
  private failures = new Map<string, { n: number; since: number }>();
  private readonly tagKey: Buffer;

  constructor(
    readonly deps: EngineDeps,
    readonly store: PamStore,
    readonly sessions: PamSessions,
    readonly workspaceId: string,
    readonly log: Log,
    agentPrivateKeyB64u: string,
    readonly idleMs: number,
  ) {
    this.tagKey = Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-pam"), Buffer.from("keywheel/pam-tag/v1"), 32));
  }

  /** Too many bad logins from one address: slow down guessing (secrets are 192-bit, this is hygiene). */
  throttled(ip: string): boolean {
    const f = this.failures.get(ip);
    if (!f) return false;
    if (Date.now() - f.since > 5 * 60_000) return this.failures.delete(ip), false;
    return f.n >= 20;
  }
  failed(ip: string) {
    const f = this.failures.get(ip);
    if (!f || Date.now() - f.since > 5 * 60_000) this.failures.set(ip, { n: 1, since: Date.now() });
    else f.n++;
    if (this.failures.size > 10_000) this.failures.clear();
  }

  audit(action: string, targetId: string, meta: Record<string, unknown>) {
    void this.deps.store.audit({ workspaceId: this.workspaceId, actor: "agent", action, targetType: "pam_resource", targetId, meta }).catch((e) => this.log("pam: audit failed", { error: (e as Error).message }));
  }

  /**
   * Admit a connection for a session the agent minted. The control plane's
   * session row must still match the agent's own record (same resource and
   * user, still active), and the resource must open (approval + binding).
   */
  async admit(local: LocalSession, kind: PamKind, clientAddr: string): Promise<Admitted> {
    if (local.kind !== kind) throw new Error(`this session is for ${local.kind}, not ${kind}`);
    const row = await this.store.getSession(local.id);
    if (!row || row.resourceId !== local.resourceId || row.userEmail !== local.userEmail || row.workspaceId !== this.workspaceId) throw new Error("the session record in Keysquid doesn't match the agent's (tampered?)");
    if (row.status !== "active") throw new Error("the session was ended");
    const resource = await this.store.getResource(local.resourceId);
    if (!resource || resource.kind !== kind) throw new Error("resource not found");
    const { sealed } = await openPamResource(this.deps, resource, this.workspaceId);
    const first = !local.connectedAt;
    this.sessions.markConnected(local.id);
    void this.store.updateSession(local.id, { ...(first ? { connectedAt: new Date() } : {}), clientAddr: clientAddr.slice(0, 100) }).catch(() => {});
    this.audit("pam.session_connected", resource.id, { session: local.id, by: local.userEmail, from: clientAddr });
    return { local, row, resource, sealed, policy: compilePolicy(sealed.policy) };
  }

  recorder(a: Admitted): Recorder {
    return new Recorder({
      sessionId: a.local.id,
      store: this.store,
      pub: this.deps.pub,
      policy: a.policy,
      nextSeq: () => this.sessions.nextSeq(a.local.id),
      onChunk: () => this.pushStats(a.local.id),
      log: this.log,
    });
  }

  pushStats(id: string) {
    const s = this.sessions.get(id);
    if (!s) return;
    void this.store.updateSession(id, { bytes: Math.min(s.bytes, 2 ** 31 - 1), commandCount: s.commands, blockedCount: s.blocked, recordingChunks: s.seq }).catch(() => {});
  }

  /**
   * Track a live connection: closed when the session is ended, expires or
   * sits idle. Returns `touch` (call on user input) and `done`.
   */
  track(local: LocalSession, c: Conn): { touch(): void; done(): void } {
    let set = this.conns.get(local.id);
    if (!set) this.conns.set(local.id, (set = new Set()));
    set.add(c);
    let last = Date.now();
    const timer = setInterval(() => {
      const s = this.sessions.get(local.id);
      if (!s || s.ended) c.close("session ended");
      else if (s.exp <= Date.now()) c.close("session expired");
      else if (this.idleMs && Date.now() - last > this.idleMs) c.close("idle timeout");
    }, 2000);
    timer.unref?.();
    return {
      touch: () => void (last = Date.now()),
      done: () => {
        clearInterval(timer);
        set!.delete(c);
        if (!set!.size) this.conns.delete(local.id);
        this.pushStats(local.id);
      },
    };
  }

  /** End a session: refuse its credential from now on and drop its connections. */
  async end(id: string, reason: string): Promise<boolean> {
    this.sessions.end(id, reason);
    const live = this.conns.get(id);
    for (const c of live ?? []) c.close(reason);
    return !!live?.size;
  }

  /** Mark sessions past their expiry as ended (agent timer). */
  async sweep(): Promise<number> {
    let n = 0;
    for (const s of this.sessions.expired()) {
      await this.end(s.id, "expired");
      await this.store.updateSession(s.id, { status: "ended", endedAt: new Date(), endReason: "expired" }).catch(() => {});
      this.audit("pam.session_expired", s.resourceId, { session: s.id, by: s.userEmail });
      n++;
    }
    this.sessions.prune();
    return n;
  }

  runtime(): PamRuntime {
    return {
      register: (s) => this.sessions.register(s),
      end: (id, reason) => this.end(id, reason),
      connectInfo: (kind) => this.listeners.get(kind) ?? null,
      tag: (data) => createHmac("sha256", this.tagKey).update(data).digest("base64url"),
      tagOk: (data, tag) => {
        if (!tag) return false;
        const want = Buffer.from(createHmac("sha256", this.tagKey).update(data).digest("base64url"));
        const got = Buffer.from(tag);
        return want.length === got.length && timingSafeEqual(want, got);
      },
      hostKeys: this.sessions.hostKeys,
    };
  }
}
