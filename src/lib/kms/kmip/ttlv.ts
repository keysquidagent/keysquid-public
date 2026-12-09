/**
 * KMIP TTLV encoding (KMIP 1.x / 2.0 §9.1 "TTLV Encoding").
 *
 *   Tag (3 bytes) | Type (1 byte) | Length (4 bytes) | Value (padded to 8 bytes)
 *
 * Decoding is strict: unknown types, non-zero padding, wrong fixed lengths and
 * trailing bytes are rejected, and depth/size are bounded.
 */

export enum ItemType {
  Structure = 0x01,
  Integer = 0x02,
  LongInteger = 0x03,
  BigInteger = 0x04,
  Enumeration = 0x05,
  Boolean = 0x06,
  TextString = 0x07,
  ByteString = 0x08,
  DateTime = 0x09,
  Interval = 0x0a,
  DateTimeExtended = 0x0b,
}

export type TtlvValue = TtlvItem[] | number | bigint | boolean | string | Uint8Array | Date;

export interface TtlvItem {
  tag: number;
  type: ItemType;
  value: TtlvValue;
}

/** Tags used by this implementation (KMIP 1.4 §9.1.3.1 / 2.0 §11.1). */
export const Tag = {
  ActivationDate: 0x420001,
  Attribute: 0x420008,
  AttributeIndex: 0x420009,
  AttributeName: 0x42000a,
  AttributeValue: 0x42000b,
  Authentication: 0x42000c,
  BatchCount: 0x42000d,
  BatchErrorContinuationOption: 0x42000e,
  BatchItem: 0x42000f,
  BatchOrderOption: 0x420010,
  BlockCipherMode: 0x420011,
  CompromiseOccurrenceDate: 0x420021,
  CryptographicAlgorithm: 0x420028,
  CryptographicLength: 0x42002a,
  CryptographicParameters: 0x42002b,
  CryptographicUsageMask: 0x42002c,
  DeactivationDate: 0x42002f,
  DestroyDate: 0x420033,
  InitialDate: 0x420039,
  IVCounterNonce: 0x42003d,
  KeyBlock: 0x420040,
  KeyFormatType: 0x420042,
  KeyMaterial: 0x420043,
  KeyValue: 0x420045,
  LastChangeDate: 0x420048,
  MaximumItems: 0x42004f,
  MaximumResponseSize: 0x420050,
  Name: 0x420053,
  NameType: 0x420054,
  NameValue: 0x420055,
  ObjectType: 0x420057,
  Operation: 0x42005c,
  PaddingMethod: 0x42005f,
  ProtocolVersion: 0x420069,
  ProtocolVersionMajor: 0x42006a,
  ProtocolVersionMinor: 0x42006b,
  QueryFunction: 0x420074,
  RequestHeader: 0x420077,
  RequestMessage: 0x420078,
  RequestPayload: 0x420079,
  ResponseHeader: 0x42007a,
  ResponseMessage: 0x42007b,
  ResponsePayload: 0x42007c,
  ResultMessage: 0x42007d,
  ResultReason: 0x42007e,
  ResultStatus: 0x42007f,
  RevocationMessage: 0x420080,
  RevocationReason: 0x420081,
  RevocationReasonCode: 0x420082,
  ServerInformation: 0x420088,
  State: 0x42008d,
  SymmetricKey: 0x42008f,
  TemplateAttribute: 0x420091,
  TimeStamp: 0x420092,
  UniqueBatchItemID: 0x420093,
  UniqueIdentifier: 0x420094,
  VendorIdentification: 0x42009d,
  Data: 0x4200c2,
  TagLength: 0x4200ce,
  OffsetItems: 0x4200d4,
  AuthenticatedEncryptionAdditionalData: 0x4200fe,
  AuthenticatedEncryptionTag: 0x4200ff,
  Attributes: 0x420125,
} as const;

export const MAX_MESSAGE_BYTES = 1 << 20;
const MAX_DEPTH = 32;

// ---------------------------------------------------------------- builders

export const structure = (tag: number, value: TtlvItem[]): TtlvItem => ({ tag, type: ItemType.Structure, value });
export const integer = (tag: number, value: number): TtlvItem => ({ tag, type: ItemType.Integer, value });
export const longInteger = (tag: number, value: bigint): TtlvItem => ({ tag, type: ItemType.LongInteger, value });
export const bigInteger = (tag: number, value: bigint): TtlvItem => ({ tag, type: ItemType.BigInteger, value });
export const enumeration = (tag: number, value: number): TtlvItem => ({ tag, type: ItemType.Enumeration, value });
export const boolean = (tag: number, value: boolean): TtlvItem => ({ tag, type: ItemType.Boolean, value });
export const text = (tag: number, value: string): TtlvItem => ({ tag, type: ItemType.TextString, value });
export const bytes = (tag: number, value: Uint8Array): TtlvItem => ({ tag, type: ItemType.ByteString, value });
export const dateTime = (tag: number, value: Date): TtlvItem => ({ tag, type: ItemType.DateTime, value });
export const interval = (tag: number, value: number): TtlvItem => ({ tag, type: ItemType.Interval, value });

// ---------------------------------------------------------------- encoding

const pad8 = (n: number) => (8 - (n % 8)) % 8;

function encodeValue(item: TtlvItem): Buffer {
  const v = item.value;
  switch (item.type) {
    case ItemType.Structure:
      if (!Array.isArray(v)) throw new Error("ttlv: structure value must be an array");
      return Buffer.concat(v.map(encodeItem));
    case ItemType.Integer: {
      const b = Buffer.alloc(4);
      b.writeInt32BE(v as number);
      return b;
    }
    case ItemType.Enumeration:
    case ItemType.Interval: {
      const b = Buffer.alloc(4);
      b.writeUInt32BE(v as number);
      return b;
    }
    case ItemType.LongInteger: {
      const b = Buffer.alloc(8);
      b.writeBigInt64BE(BigInt(v as bigint));
      return b;
    }
    case ItemType.DateTime: {
      const b = Buffer.alloc(8);
      b.writeBigInt64BE(BigInt(Math.floor((v as Date).getTime() / 1000)));
      return b;
    }
    case ItemType.DateTimeExtended: {
      const b = Buffer.alloc(8);
      b.writeBigInt64BE(BigInt((v as Date).getTime()) * 1000n);
      return b;
    }
    case ItemType.Boolean: {
      const b = Buffer.alloc(8);
      b.writeBigUInt64BE(v ? 1n : 0n);
      return b;
    }
    case ItemType.TextString:
      return Buffer.from(v as string, "utf8");
    case ItemType.ByteString:
      return Buffer.from(v as Uint8Array);
    case ItemType.BigInteger: {
      // two's complement, length a multiple of 8, sign-extended
      let n = BigInt(v as bigint);
      let len = 8;
      const fits = (l: number) => n >= -(1n << BigInt(l * 8 - 1)) && n < 1n << BigInt(l * 8 - 1);
      while (!fits(len)) len += 8;
      if (n < 0n) n += 1n << BigInt(len * 8);
      const hex = n.toString(16).padStart(len * 2, "0");
      return Buffer.from(hex, "hex");
    }
    default:
      throw new Error(`ttlv: unsupported type ${item.type}`);
  }
}

export function encodeItem(item: TtlvItem): Buffer {
  if (!Number.isInteger(item.tag) || item.tag < 0 || item.tag > 0xffffff) throw new Error("ttlv: bad tag");
  const value = encodeValue(item);
  const h = Buffer.alloc(8);
  h.writeUIntBE(item.tag, 0, 3);
  h.writeUInt8(item.type, 3);
  h.writeUInt32BE(value.length, 4);
  return Buffer.concat([h, value, Buffer.alloc(pad8(value.length))]);
}

export const encodeTtlv = (item: TtlvItem): Uint8Array => new Uint8Array(encodeItem(item));

// ---------------------------------------------------------------- decoding

const FIXED: Partial<Record<ItemType, number>> = {
  [ItemType.Integer]: 4,
  [ItemType.Enumeration]: 4,
  [ItemType.Interval]: 4,
  [ItemType.LongInteger]: 8,
  [ItemType.DateTime]: 8,
  [ItemType.DateTimeExtended]: 8,
  [ItemType.Boolean]: 8,
};

function decodeAt(buf: Buffer, off: number, end: number, depth: number): { item: TtlvItem; next: number } {
  if (depth > MAX_DEPTH) throw new Error("ttlv: nesting too deep");
  if (off + 8 > end) throw new Error("ttlv: truncated header");
  const tag = buf.readUIntBE(off, 3);
  const type = buf.readUInt8(off + 3) as ItemType;
  const len = buf.readUInt32BE(off + 4);
  const vStart = off + 8;
  const vEnd = vStart + len;
  const padded = vEnd + pad8(len);
  if (padded > end) throw new Error("ttlv: truncated value");
  for (let i = vEnd; i < padded; i++) if (buf[i] !== 0) throw new Error("ttlv: non-zero padding");
  if ((tag >> 16) !== 0x42 && (tag >> 16) !== 0x54) throw new Error(`ttlv: invalid tag 0x${tag.toString(16)}`);
  const fixed = FIXED[type];
  if (fixed !== undefined && len !== fixed) throw new Error(`ttlv: bad length ${len} for type ${type}`);
  const raw = buf.subarray(vStart, vEnd);
  let value: TtlvValue;
  switch (type) {
    case ItemType.Structure: {
      const children: TtlvItem[] = [];
      let p = vStart;
      while (p < vEnd) {
        const r = decodeAt(buf, p, vEnd, depth + 1);
        children.push(r.item);
        p = r.next;
      }
      value = children;
      break;
    }
    case ItemType.Integer:
      value = raw.readInt32BE(0);
      break;
    case ItemType.Enumeration:
    case ItemType.Interval:
      value = raw.readUInt32BE(0);
      break;
    case ItemType.LongInteger:
      value = raw.readBigInt64BE(0);
      break;
    case ItemType.DateTime:
      value = new Date(Number(raw.readBigInt64BE(0)) * 1000);
      break;
    case ItemType.DateTimeExtended:
      value = new Date(Number(raw.readBigInt64BE(0) / 1000n));
      break;
    case ItemType.Boolean: {
      const b = raw.readBigUInt64BE(0);
      if (b > 1n) throw new Error("ttlv: invalid boolean");
      value = b === 1n;
      break;
    }
    case ItemType.TextString: {
      const s = raw.toString("utf8");
      if (Buffer.from(s, "utf8").compare(raw) !== 0) throw new Error("ttlv: invalid UTF-8");
      value = s;
      break;
    }
    case ItemType.ByteString:
      value = new Uint8Array(raw);
      break;
    case ItemType.BigInteger: {
      if (len % 8 !== 0 || len === 0) throw new Error("ttlv: big integer length must be a non-zero multiple of 8");
      let n = BigInt(`0x${raw.toString("hex")}`);
      if (raw[0]! & 0x80) n -= 1n << BigInt(len * 8);
      value = n;
      break;
    }
    default:
      throw new Error(`ttlv: unknown item type 0x${(type as number).toString(16)}`);
  }
  return { item: { tag, type, value }, next: padded };
}

export function decodeTtlv(input: Uint8Array): TtlvItem {
  if (input.length > MAX_MESSAGE_BYTES) throw new Error("ttlv: message too large");
  const buf = Buffer.from(input.buffer, input.byteOffset, input.length);
  const { item, next } = decodeAt(buf, 0, buf.length, 0);
  if (next !== buf.length) throw new Error("ttlv: trailing data");
  return item;
}

/** Length of the first TTLV message in a stream buffer, or undefined if the header is incomplete. */
export function ttlvMessageLength(buf: Uint8Array): number | undefined {
  if (buf.length < 8) return undefined;
  const len = Buffer.from(buf.buffer, buf.byteOffset, buf.length).readUInt32BE(4);
  return 8 + len + pad8(len);
}

// ---------------------------------------------------------------- navigation helpers

export function children(item: TtlvItem | undefined): TtlvItem[] {
  return item && Array.isArray(item.value) ? item.value : [];
}
export function find(item: TtlvItem | undefined, tag: number): TtlvItem | undefined {
  return children(item).find((c) => c.tag === tag);
}
export function findAll(item: TtlvItem | undefined, tag: number): TtlvItem[] {
  return children(item).filter((c) => c.tag === tag);
}
