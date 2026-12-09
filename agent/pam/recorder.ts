import { StringDecoder } from "node:string_decoder";
import { sealJson, type VaultPublicKey } from "../../src/lib/crypto/vault";
import { maskText, type CompiledPolicy } from "../../src/lib/pam/policy";
import { pamCtx, type PamStore } from "../../src/engine/pam-types";

/**
 * Session recording. SSH: asciicast v2 (header line, then [t, "o"|"i", text]
 * events). SQL: one JSON object per line ({t, query, blocked, error?, rows?}).
 * Everything is masked (default masks + the resource's rules) before it is
 * sealed to the agent's own key, chunk by chunk, each chunk bound to its
 * session and position (pam-rec:<session>:<seq>).
 *
 * Terminal output is coalesced per line before masking, so a secret echoed
 * one keystroke at a time is still masked as a whole.
 */
const CHUNK_BYTES = 48 * 1024;
const FLUSH_MS = 10_000;
const PENDING_MAX = 4096;

export type RecorderOptions = {
  sessionId: string;
  store: PamStore;
  pub: VaultPublicKey;
  policy: CompiledPolicy;
  nextSeq(): number;
  onChunk?(bytes: number): void;
  log(msg: string, extra?: Record<string, unknown>): void;
};

export class Recorder {
  private lines: string[] = [];
  private size = 0;
  private readonly t0 = Date.now();
  private pendingOut = "";
  private pendingAt = 0;
  private chain: Promise<void> = Promise.resolve();
  private timer: NodeJS.Timeout;
  private closed = false;
  private readonly dec = new StringDecoder("utf8");
  chunks = 0;

  constructor(private readonly o: RecorderOptions) {
    this.timer = setInterval(() => {
      this.flushOutput(true);
      void this.flush();
    }, FLUSH_MS);
    this.timer.unref?.();
  }

  private t() {
    return Math.round((Date.now() - this.t0) / 1000 * 1e6) / 1e6;
  }
  private mask(s: string) {
    return maskText(this.o.policy, s);
  }
  private push(line: string) {
    if (this.closed) return;
    this.lines.push(line);
    this.size += line.length + 1;
    if (this.size >= CHUNK_BYTES) void this.flush();
  }

  /** asciicast v2 header (one per connection). */
  header(h: { width: number; height: number; title: string; term?: string }) {
    this.push(JSON.stringify({ version: 2, width: h.width || 80, height: h.height || 24, timestamp: Math.floor(this.t0 / 1000), title: h.title, env: { TERM: h.term ?? "xterm" } }));
  }
  /** Terminal output (raw bytes from the server). */
  output(data: Buffer | string) {
    const s = typeof data === "string" ? data : this.dec.write(data);
    if (!s) return;
    if (!this.pendingOut) this.pendingAt = this.t();
    this.pendingOut += s;
    this.flushOutput(false);
  }
  private flushOutput(all: boolean) {
    if (!this.pendingOut) return;
    const cut = all || this.pendingOut.length > PENDING_MAX ? this.pendingOut.length : this.pendingOut.lastIndexOf("\n") + 1;
    if (cut <= 0) return;
    const out = this.pendingOut.slice(0, cut);
    this.pendingOut = this.pendingOut.slice(cut);
    this.push(JSON.stringify([this.pendingAt, "o", this.mask(out)]));
    this.pendingAt = this.t();
  }
  /** A line the user typed (masked; "[hidden]" for password prompts). */
  input(line: string) {
    this.flushOutput(true);
    this.push(JSON.stringify([this.t(), "i", this.mask(line) + "\n"]));
  }
  /** A note shown to the user (e.g. a blocked command). */
  notice(text: string) {
    this.flushOutput(true);
    this.push(JSON.stringify([this.t(), "o", text]));
  }
  /** One SQL statement. */
  sql(e: { query: string; blocked?: string | null; error?: string; rows?: string; conn?: number }) {
    this.push(JSON.stringify({ t: this.t(), query: this.mask(e.query).slice(0, 20_000), blocked: e.blocked ?? null, ...(e.error ? { error: this.mask(e.error).slice(0, 1000) } : {}), ...(e.rows ? { rows: e.rows } : {}) }));
  }
  sqlHeader(h: { kind: string; resource: string; database: string }) {
    this.push(JSON.stringify({ version: "keysquid-sql-1", timestamp: Math.floor(this.t0 / 1000), ...h }));
  }

  /** Seal and upload what we have (serialised: chunks stay in order). */
  flush(): Promise<void> {
    if (!this.lines.length) return this.chain;
    const text = this.lines.join("\n") + "\n";
    this.lines = [];
    this.size = 0;
    this.chain = this.chain.then(async () => {
      const seq = this.o.nextSeq();
      const sealed = sealJson(this.o.pub, { text }, pamCtx.recording(this.o.sessionId, seq));
      for (let attempt = 0; ; attempt++) {
        try {
          await this.o.store.appendRecording(this.o.sessionId, seq, sealed, Buffer.byteLength(text));
          this.chunks++;
          this.o.onChunk?.(Buffer.byteLength(text));
          return;
        } catch (e) {
          if (attempt >= 3) {
            this.o.log("pam: couldn't upload a recording chunk", { session: this.o.sessionId, seq, error: (e as Error).message });
            return;
          }
          await new Promise((r) => setTimeout(r, 500 * 2 ** attempt));
        }
      }
    });
    return this.chain;
  }

  async close() {
    if (this.closed) return this.chain;
    const rest = this.dec.end();
    if (rest) this.pendingOut += rest;
    this.flushOutput(true);
    clearInterval(this.timer);
    await this.flush();
    this.closed = true;
    return this.chain;
  }
}
