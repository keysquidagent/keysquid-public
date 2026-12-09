/** SSH wire encoding (RFC 4251 §5): uint32, uint64, string, mpint. */

export class SshWriter {
  private parts: Buffer[] = [];
  uint32(n: number): this {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0);
    this.parts.push(b);
    return this;
  }
  uint64(n: bigint): this {
    if (n < 0n || n > 0xffffffffffffffffn) throw new Error("uint64 out of range");
    const b = Buffer.alloc(8);
    b.writeBigUInt64BE(n);
    this.parts.push(b);
    return this;
  }
  string(v: Uint8Array | string): this {
    const b = typeof v === "string" ? Buffer.from(v, "utf8") : Buffer.from(v);
    this.uint32(b.length);
    this.parts.push(b);
    return this;
  }
  /** mpint from unsigned big-endian magnitude. */
  mpint(mag: Uint8Array): this {
    let i = 0;
    while (i < mag.length && mag[i] === 0) i++;
    let b = Buffer.from(mag.subarray(i));
    if (b.length && b[0]! & 0x80) b = Buffer.concat([Buffer.of(0), b]);
    return this.string(b);
  }
  raw(b: Uint8Array): this {
    this.parts.push(Buffer.from(b));
    return this;
  }
  bytes(): Buffer {
    return Buffer.concat(this.parts);
  }
}

export class SshReader {
  private off = 0;
  constructor(private readonly buf: Buffer) {}
  private need(n: number) {
    if (this.off + n > this.buf.length) throw new Error("ssh: truncated data");
  }
  uint32(): number {
    this.need(4);
    const v = this.buf.readUInt32BE(this.off);
    this.off += 4;
    return v;
  }
  uint64(): bigint {
    this.need(8);
    const v = this.buf.readBigUInt64BE(this.off);
    this.off += 8;
    return v;
  }
  string(): Buffer {
    const n = this.uint32();
    this.need(n);
    const v = this.buf.subarray(this.off, this.off + n);
    this.off += n;
    return v;
  }
  text(): string {
    const b = this.string();
    const s = b.toString("utf8");
    if (Buffer.from(s, "utf8").compare(b) !== 0) throw new Error("ssh: invalid UTF-8");
    return s;
  }
  /** mpint → unsigned magnitude (rejects negatives). */
  mpint(): Buffer {
    const b = this.string();
    if (b.length && b[0]! & 0x80) throw new Error("ssh: negative mpint");
    let i = 0;
    while (i < b.length && b[i] === 0) i++;
    return b.subarray(i);
  }
  get offset() {
    return this.off;
  }
  done(): boolean {
    return this.off === this.buf.length;
  }
  rest(): Buffer {
    return this.buf.subarray(this.off);
  }
}

/** Parse a packed list of strings (principals). */
export function unpackStrings(b: Buffer): string[] {
  const r = new SshReader(b);
  const out: string[] = [];
  while (!r.done()) out.push(r.text());
  return out;
}

export const b64u = (b: Buffer) => b.toString("base64url");
export const fromB64u = (s: string) => Buffer.from(s, "base64url");
