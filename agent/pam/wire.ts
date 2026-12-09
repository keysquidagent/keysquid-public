import { Duplex } from "node:stream";
import type { Socket } from "node:net";

/**
 * Framed reads from a socket, for the database protocol listeners: first
 * awaited one frame at a time (handshakes), then switched to a callback per
 * frame (relay). `frame` returns the full length of the next frame once the
 * buffer holds one, else null.
 */
export type Framer = (buf: Buffer) => number | null;

export const pgFrame: Framer = (b) => (b.length >= 5 ? (b.readInt32BE(1) < 4 ? -1 : b.length >= 1 + b.readInt32BE(1) ? 1 + b.readInt32BE(1) : null) : null);
export const startupFrame: Framer = (b) => (b.length >= 4 ? (b.readInt32BE(0) < 8 || b.readInt32BE(0) > 10_000 ? -1 : b.length >= b.readInt32BE(0) ? b.readInt32BE(0) : null) : null);
export const mysqlFrame: Framer = (b) => (b.length >= 4 ? (b.length >= 4 + b.readUIntLE(0, 3) ? 4 + b.readUIntLE(0, 3) : null) : null);

/** Biggest single frame we buffer (protects the agent from memory blow-ups). */
const MAX_FRAME = 64 * 1024 * 1024;

export class FrameReader {
  private buf: Buffer = Buffer.alloc(0);
  private waiter: (() => void) | null = null;
  private err: Error | null = null;
  private sink: ((frame: Buffer) => void) | null = null;
  private readonly onData = (d: Buffer) => {
    this.buf = this.buf.length ? Buffer.concat([this.buf, d]) : d;
    if (this.buf.length > MAX_FRAME) return this.fail(new Error("frame too large"));
    this.pump();
  };
  private readonly onEnd = () => this.fail(new Error("connection closed"));
  private readonly onError = (e: Error) => this.fail(e);

  constructor(
    private readonly sock: Duplex,
    public framer: Framer,
  ) {
    sock.on("data", this.onData);
    sock.on("end", this.onEnd);
    sock.on("close", this.onEnd);
    sock.on("error", this.onError);
  }

  private fail(e: Error) {
    if (!this.err) this.err = e;
    const w = this.waiter;
    this.waiter = null;
    w?.();
  }

  private pump() {
    if (this.sink) {
      for (;;) {
        const n = this.framer(this.buf);
        if (n === -1) return this.fail(new Error("malformed frame"));
        if (n === null) return;
        const f = this.buf.subarray(0, n);
        this.buf = this.buf.subarray(n);
        this.sink(f);
        if (!this.sink) return;
      }
    }
    const w = this.waiter;
    this.waiter = null;
    w?.();
  }

  /** Next whole frame (handshake phase). */
  async next(timeoutMs = 30_000): Promise<Buffer> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const n = this.framer(this.buf);
      if (n === -1) throw new Error("malformed frame");
      if (n !== null) {
        const f = Buffer.from(this.buf.subarray(0, n));
        this.buf = this.buf.subarray(n);
        return f;
      }
      if (this.err) throw this.err;
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("timed out waiting for the client");
      await new Promise<void>((r) => {
        const t = setTimeout(r, left);
        this.waiter = () => (clearTimeout(t), r());
      });
    }
  }

  /** Raw bytes (for single-byte answers like the SSLRequest reply). */
  async bytes(n: number, timeoutMs = 30_000): Promise<Buffer> {
    const saved = this.framer;
    this.framer = (b) => (b.length >= n ? n : null);
    try {
      return await this.next(timeoutMs);
    } finally {
      this.framer = saved;
    }
  }

  /** Switch to callback mode for every following frame. */
  stream(sink: (frame: Buffer) => void) {
    this.sink = sink;
    this.pump();
  }

  /** Stop reading (before a TLS upgrade); returns anything already buffered. */
  detach(): Buffer {
    this.sock.off("data", this.onData);
    this.sock.off("end", this.onEnd);
    this.sock.off("close", this.onEnd);
    this.sock.off("error", this.onError);
    this.sink = null;
    const rest = this.buf;
    this.buf = Buffer.alloc(0);
    return rest;
  }
}

export const cstr = (b: Buffer, off: number): [string, number] => {
  const end = b.indexOf(0, off);
  if (end < 0) throw new Error("unterminated string");
  return [b.subarray(off, end).toString("utf8"), end + 1];
};

/**
 * A socket to upgrade to TLS whose first bytes we already read (clients may
 * send their TLS hello right behind the upgrade request). Without leftovers
 * the socket itself is used.
 */
export function replaying(raw: Socket, rest: Buffer): Duplex {
  if (!rest.length) return raw;
  const d = new Duplex({
    read() {
      raw.resume();
    },
    write(chunk, _enc, cb) {
      raw.write(chunk, cb);
    },
    final(cb) {
      raw.end();
      cb();
    },
    destroy(err, cb) {
      raw.destroy(err ?? undefined);
      cb(err);
    },
  });
  d.push(rest);
  raw.on("data", (c: Buffer) => {
    if (!d.push(c)) raw.pause();
  });
  raw.on("end", () => d.push(null));
  raw.on("close", () => d.destroy());
  raw.on("error", (e) => d.destroy(e));
  return d;
}
