/**
 * KMIP server request handling — BETA.
 *
 * Supports protocol 1.0–1.4 (TemplateAttribute / named Attribute encoding) and
 * 2.0 (Attributes structure). Operations: Create (AES symmetric keys),
 * Get (Raw key format), Destroy, Activate, Revoke, Locate, Query,
 * DiscoverVersions, Encrypt / Decrypt (AES-GCM).
 *
 * Transport (TLS 1.2+ with mutual auth, port 5696) is the caller's job: read a
 * full message (see `ttlvMessageLength`), call `handle()`, write the result.
 * The `authorize` hook receives the client identity the caller established.
 */
import crypto from "node:crypto";
import {
  ItemType,
  Tag,
  type TtlvItem,
  bytes,
  children,
  dateTime,
  decodeTtlv,
  encodeTtlv,
  enumeration,
  find,
  findAll,
  integer,
  structure,
  text,
} from "./ttlv";

export const Operation = {
  Create: 0x01,
  Locate: 0x08,
  Get: 0x0a,
  Activate: 0x12,
  Revoke: 0x13,
  Destroy: 0x14,
  Query: 0x18,
  DiscoverVersions: 0x1e,
  Encrypt: 0x1f,
  Decrypt: 0x20,
} as const;
export const ObjectType = { SymmetricKey: 0x02 } as const;
export const CryptographicAlgorithm = { AES: 0x03 } as const;
export const State = { PreActive: 1, Active: 2, Deactivated: 3, Compromised: 4, Destroyed: 5, DestroyedCompromised: 6 } as const;
export const ResultStatus = { Success: 0, OperationFailed: 1 } as const;
export const ResultReason = {
  ItemNotFound: 0x01,
  AuthenticationNotSuccessful: 0x03,
  InvalidMessage: 0x04,
  OperationNotSupported: 0x05,
  MissingData: 0x06,
  InvalidField: 0x07,
  FeatureNotSupported: 0x08,
  CryptographicFailure: 0x0a,
  IllegalOperation: 0x0b,
  PermissionDenied: 0x0c,
  KeyFormatTypeNotSupported: 0x10,
  GeneralFailure: 0x100,
  WrongKeyLifecycleState: 0x43,
} as const;
export const UsageMask = { Encrypt: 0x04, Decrypt: 0x08, Export: 0x40 } as const;
const KeyFormatType = { Raw: 0x01, TransparentSymmetricKey: 0x07 } as const;
const BlockCipherMode = { GCM: 0x09 } as const;
const RevocationReasonCode = { KeyCompromise: 0x02, CACompromise: 0x03 } as const;
const QueryFunction = { Operations: 0x01, Objects: 0x02, ServerInformation: 0x03 } as const;
const NameType = { UninterpretedTextString: 0x01 } as const;

export interface KmipManagedObject {
  uniqueIdentifier: string;
  objectType: number;
  cryptographicAlgorithm: number;
  cryptographicLength: number;
  cryptographicUsageMask: number;
  /** Raw key bytes; emptied on Destroy. */
  material: Uint8Array;
  state: number;
  names: string[];
  initialDate: Date;
  activationDate?: Date;
  deactivationDate?: Date;
  destroyDate?: Date;
  compromiseOccurrenceDate?: Date;
  lastChangeDate: Date;
  revocationReasonCode?: number;
  revocationMessage?: string;
  /** Opaque owner/tenant label set by the caller's authorize hook context. */
  owner?: string;
}

export interface KmipLocateFilter {
  objectType?: number;
  cryptographicAlgorithm?: number;
  state?: number;
  name?: string;
  owner?: string;
}

export interface KmipKeyStore {
  create(o: KmipManagedObject): Promise<void>;
  get(uniqueIdentifier: string): Promise<KmipManagedObject | null>;
  update(o: KmipManagedObject): Promise<void>;
  locate(filter: KmipLocateFilter): Promise<string[]>;
}

export interface KmipClientContext {
  /** Identity established by the transport (e.g. client cert subject). */
  identity?: string;
}

export interface KmipServerConfig {
  store: KmipKeyStore;
  vendorIdentification?: string;
  /** Return false to deny (→ PermissionDenied). Called once per batch item. */
  authorize?(ctx: KmipClientContext, operation: number, object?: KmipManagedObject): boolean | Promise<boolean>;
  now?: () => Date;
  randomId?: () => string;
  /** Allow Get to return key material (default true; requires Export usage bit if `requireExportBit`). */
  requireExportBit?: boolean;
}

export const SUPPORTED_VERSIONS: [number, number][] = [
  [2, 0],
  [1, 4],
  [1, 3],
  [1, 2],
  [1, 1],
  [1, 0],
];

class KmipError extends Error {
  constructor(
    public readonly reason: number,
    message: string,
  ) {
    super(message);
  }
}

// 1.x attribute names ↔ tags
const ATTR_NAMES: Record<string, number> = {
  "Cryptographic Algorithm": Tag.CryptographicAlgorithm,
  "Cryptographic Length": Tag.CryptographicLength,
  "Cryptographic Usage Mask": Tag.CryptographicUsageMask,
  Name: Tag.Name,
  "Object Type": Tag.ObjectType,
  State: Tag.State,
  "Activation Date": Tag.ActivationDate,
  "Unique Identifier": Tag.UniqueIdentifier,
};

interface Attrs {
  cryptographicAlgorithm?: number;
  cryptographicLength?: number;
  cryptographicUsageMask?: number;
  names: string[];
  objectType?: number;
  state?: number;
  activationDate?: Date;
}

function readAttr(attrs: Attrs, tag: number, value: TtlvItem) {
  const num = () => {
    if (typeof value.value !== "number") throw new KmipError(ResultReason.InvalidField, "attribute value has wrong type");
    return value.value;
  };
  switch (tag) {
    case Tag.CryptographicAlgorithm:
      attrs.cryptographicAlgorithm = num();
      break;
    case Tag.CryptographicLength:
      attrs.cryptographicLength = num();
      break;
    case Tag.CryptographicUsageMask:
      attrs.cryptographicUsageMask = num();
      break;
    case Tag.ObjectType:
      attrs.objectType = num();
      break;
    case Tag.State:
      attrs.state = num();
      break;
    case Tag.ActivationDate:
      if (!(value.value instanceof Date)) throw new KmipError(ResultReason.InvalidField, "Activation Date must be a DateTime");
      attrs.activationDate = value.value;
      break;
    case Tag.Name: {
      const nv = find(value, Tag.NameValue);
      if (!nv || typeof nv.value !== "string") throw new KmipError(ResultReason.InvalidField, "Name requires NameValue");
      if (nv.value.length > 256) throw new KmipError(ResultReason.InvalidField, "Name too long");
      attrs.names.push(nv.value);
      break;
    }
    default:
      // other attributes are accepted and ignored
      break;
  }
}

/** Parse attributes in either 1.x (Attribute{Name,Index,Value}) or 2.0 (Attributes{<tags>}) form. */
function parseAttributes(container: TtlvItem | undefined): Attrs {
  const attrs: Attrs = { names: [] };
  for (const c of children(container)) {
    if (c.tag === Tag.Attribute) {
      const name = find(c, Tag.AttributeName)?.value;
      const value = find(c, Tag.AttributeValue);
      if (typeof name !== "string" || !value) throw new KmipError(ResultReason.InvalidField, "malformed Attribute");
      const tag = ATTR_NAMES[name];
      if (tag !== undefined) readAttr(attrs, tag, value);
    } else if (c.tag === Tag.TemplateAttribute || c.tag === Tag.Attributes) {
      const inner = parseAttributes(c);
      Object.assign(attrs, { ...inner, names: [...attrs.names, ...inner.names] });
    } else readAttr(attrs, c.tag, c);
  }
  return attrs;
}

function attrItem(v2: boolean, name: string, tag: number, value: TtlvItem): TtlvItem {
  if (v2) return { ...value, tag };
  return structure(Tag.Attribute, [text(Tag.AttributeName, name), { ...value, tag: Tag.AttributeValue }]);
}

export class KmipServer {
  constructor(private readonly cfg: KmipServerConfig) {}

  private now() {
    return this.cfg.now?.() ?? new Date();
  }

  /** Process one encoded RequestMessage; always returns an encoded ResponseMessage. */
  async handle(request: Uint8Array, ctx: KmipClientContext = {}): Promise<Uint8Array> {
    let major = 1;
    let minor = 4;
    let msg: TtlvItem;
    try {
      msg = decodeTtlv(request);
      if (msg.tag !== Tag.RequestMessage || msg.type !== ItemType.Structure) throw new Error("not a RequestMessage");
    } catch (e) {
      return this.encodeResponse(major, minor, [this.failure(undefined, undefined, ResultReason.InvalidMessage, (e as Error).message)]);
    }
    const header = find(msg, Tag.RequestHeader);
    const pv = find(header, Tag.ProtocolVersion);
    const reqMajor = find(pv, Tag.ProtocolVersionMajor)?.value;
    const reqMinor = find(pv, Tag.ProtocolVersionMinor)?.value;
    if (typeof reqMajor === "number" && typeof reqMinor === "number") {
      const supported = SUPPORTED_VERSIONS.some(([a, b]) => a === reqMajor && b === reqMinor);
      if (supported) {
        major = reqMajor;
        minor = reqMinor;
      } else if (reqMajor === 1 && reqMinor > 4) {
        minor = 4;
      } else {
        return this.encodeResponse(major, minor, [this.failure(undefined, undefined, ResultReason.InvalidMessage, "unsupported protocol version")]);
      }
    } else {
      return this.encodeResponse(major, minor, [this.failure(undefined, undefined, ResultReason.InvalidMessage, "missing protocol version")]);
    }
    const items = findAll(msg, Tag.BatchItem);
    const batchCount = find(header, Tag.BatchCount)?.value;
    if (items.length === 0 || batchCount !== items.length || items.length > 64)
      return this.encodeResponse(major, minor, [this.failure(undefined, undefined, ResultReason.InvalidMessage, "batch count mismatch")]);

    const v2 = major >= 2;
    const results: TtlvItem[] = [];
    for (const item of items) {
      const op = find(item, Tag.Operation)?.value as number | undefined;
      const batchId = find(item, Tag.UniqueBatchItemID);
      try {
        if (typeof op !== "number") throw new KmipError(ResultReason.InvalidMessage, "missing Operation");
        const payload = await this.dispatch(op, find(item, Tag.RequestPayload), v2, ctx);
        results.push(
          structure(Tag.BatchItem, [
            enumeration(Tag.Operation, op),
            ...(batchId ? [batchId] : []),
            enumeration(Tag.ResultStatus, ResultStatus.Success),
            structure(Tag.ResponsePayload, payload),
          ]),
        );
      } catch (e) {
        if (e instanceof KmipError) results.push(this.failure(op, batchId, e.reason, e.message));
        else results.push(this.failure(op, batchId, ResultReason.GeneralFailure, "internal error"));
      }
    }
    return this.encodeResponse(major, minor, results);
  }

  private failure(op: number | undefined, batchId: TtlvItem | undefined, reason: number, message: string): TtlvItem {
    return structure(Tag.BatchItem, [
      ...(op !== undefined ? [enumeration(Tag.Operation, op)] : []),
      ...(batchId ? [batchId] : []),
      enumeration(Tag.ResultStatus, ResultStatus.OperationFailed),
      enumeration(Tag.ResultReason, reason),
      text(Tag.ResultMessage, message.slice(0, 256)),
    ]);
  }

  private encodeResponse(major: number, minor: number, items: TtlvItem[]): Uint8Array {
    return encodeTtlv(
      structure(Tag.ResponseMessage, [
        structure(Tag.ResponseHeader, [
          structure(Tag.ProtocolVersion, [integer(Tag.ProtocolVersionMajor, major), integer(Tag.ProtocolVersionMinor, minor)]),
          dateTime(Tag.TimeStamp, this.now()),
          integer(Tag.BatchCount, items.length),
        ]),
        ...items,
      ]),
    );
  }

  private async authorize(ctx: KmipClientContext, op: number, obj?: KmipManagedObject) {
    if (this.cfg.authorize && !(await this.cfg.authorize(ctx, op, obj))) throw new KmipError(ResultReason.PermissionDenied, "permission denied");
  }

  private async load(payload: TtlvItem | undefined, ctx: KmipClientContext, op: number): Promise<KmipManagedObject> {
    const uid = find(payload, Tag.UniqueIdentifier)?.value;
    if (typeof uid !== "string" || !uid) throw new KmipError(ResultReason.MissingData, "Unique Identifier required (ID placeholders not supported)");
    const obj = await this.cfg.store.get(uid);
    if (!obj) throw new KmipError(ResultReason.ItemNotFound, "object not found");
    await this.authorize(ctx, op, obj);
    return obj;
  }

  private async dispatch(op: number, payload: TtlvItem | undefined, v2: boolean, ctx: KmipClientContext): Promise<TtlvItem[]> {
    switch (op) {
      case Operation.Create:
        return this.create(payload, ctx);
      case Operation.Get:
        return this.get(payload, ctx);
      case Operation.Activate:
        return this.activate(payload, ctx);
      case Operation.Revoke:
        return this.revoke(payload, ctx);
      case Operation.Destroy:
        return this.destroy(payload, ctx);
      case Operation.Locate:
        return this.locate(payload, ctx);
      case Operation.Query:
        await this.authorize(ctx, op);
        return this.query(payload);
      case Operation.DiscoverVersions:
        return SUPPORTED_VERSIONS.map(([a, b]) => structure(Tag.ProtocolVersion, [integer(Tag.ProtocolVersionMajor, a), integer(Tag.ProtocolVersionMinor, b)]));
      case Operation.Encrypt:
        return this.crypt(payload, ctx, true);
      case Operation.Decrypt:
        return this.crypt(payload, ctx, false);
      default:
        throw new KmipError(ResultReason.OperationNotSupported, `operation 0x${op.toString(16)} not supported`);
    }
  }

  private async create(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    await this.authorize(ctx, Operation.Create);
    const objectType = find(payload, Tag.ObjectType)?.value;
    if (objectType !== ObjectType.SymmetricKey) throw new KmipError(ResultReason.InvalidField, "only Symmetric Key objects can be created");
    const attrs = parseAttributes(payload);
    if (attrs.cryptographicAlgorithm !== CryptographicAlgorithm.AES) throw new KmipError(ResultReason.InvalidField, "Cryptographic Algorithm must be AES");
    const len = attrs.cryptographicLength ?? 256;
    if (![128, 192, 256].includes(len)) throw new KmipError(ResultReason.InvalidField, "Cryptographic Length must be 128, 192 or 256");
    if (attrs.names.length) {
      for (const n of attrs.names) if ((await this.cfg.store.locate({ name: n, owner: ctx.identity })).length) throw new KmipError(ResultReason.IllegalOperation, `name "${n}" already in use`);
    }
    const now = this.now();
    const active = attrs.activationDate !== undefined && attrs.activationDate <= now;
    const obj: KmipManagedObject = {
      uniqueIdentifier: this.cfg.randomId?.() ?? crypto.randomUUID(),
      objectType: ObjectType.SymmetricKey,
      cryptographicAlgorithm: CryptographicAlgorithm.AES,
      cryptographicLength: len,
      cryptographicUsageMask: attrs.cryptographicUsageMask ?? UsageMask.Encrypt | UsageMask.Decrypt,
      material: new Uint8Array(crypto.randomBytes(len / 8)),
      state: active ? State.Active : State.PreActive,
      names: attrs.names,
      initialDate: now,
      activationDate: attrs.activationDate,
      lastChangeDate: now,
      owner: ctx.identity,
    };
    await this.cfg.store.create(obj);
    return [enumeration(Tag.ObjectType, obj.objectType), text(Tag.UniqueIdentifier, obj.uniqueIdentifier)];
  }

  private async get(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    const obj = await this.load(payload, ctx, Operation.Get);
    if (obj.state === State.Destroyed || obj.state === State.DestroyedCompromised) throw new KmipError(ResultReason.WrongKeyLifecycleState, "object destroyed");
    const fmt = find(payload, Tag.KeyFormatType)?.value;
    if (fmt !== undefined && fmt !== KeyFormatType.Raw) throw new KmipError(ResultReason.KeyFormatTypeNotSupported, "only Raw key format is supported");
    if (find(payload, 0x42004e /* Key Wrapping Specification */)) throw new KmipError(ResultReason.FeatureNotSupported, "key wrapping not supported");
    if (this.cfg.requireExportBit && !(obj.cryptographicUsageMask & UsageMask.Export)) throw new KmipError(ResultReason.PermissionDenied, "object is not exportable");
    return [
      enumeration(Tag.ObjectType, obj.objectType),
      text(Tag.UniqueIdentifier, obj.uniqueIdentifier),
      structure(Tag.SymmetricKey, [
        structure(Tag.KeyBlock, [
          enumeration(Tag.KeyFormatType, KeyFormatType.Raw),
          structure(Tag.KeyValue, [bytes(Tag.KeyMaterial, obj.material)]),
          enumeration(Tag.CryptographicAlgorithm, obj.cryptographicAlgorithm),
          integer(Tag.CryptographicLength, obj.cryptographicLength),
        ]),
      ]),
    ];
  }

  private async activate(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    const obj = await this.load(payload, ctx, Operation.Activate);
    if (obj.state !== State.PreActive) throw new KmipError(ResultReason.WrongKeyLifecycleState, "object is not Pre-Active");
    obj.state = State.Active;
    obj.activationDate = this.now();
    obj.lastChangeDate = obj.activationDate;
    await this.cfg.store.update(obj);
    return [text(Tag.UniqueIdentifier, obj.uniqueIdentifier)];
  }

  private async revoke(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    const obj = await this.load(payload, ctx, Operation.Revoke);
    const rr = find(payload, Tag.RevocationReason);
    const code = find(rr, Tag.RevocationReasonCode)?.value;
    if (typeof code !== "number") throw new KmipError(ResultReason.MissingData, "Revocation Reason required");
    if (obj.state === State.Destroyed || obj.state === State.DestroyedCompromised) throw new KmipError(ResultReason.WrongKeyLifecycleState, "object destroyed");
    const now = this.now();
    if (code === RevocationReasonCode.KeyCompromise || code === RevocationReasonCode.CACompromise) {
      obj.state = State.Compromised;
      const cod = find(payload, Tag.CompromiseOccurrenceDate)?.value;
      obj.compromiseOccurrenceDate = cod instanceof Date ? cod : now;
    } else {
      if (obj.state !== State.Active && obj.state !== State.PreActive && obj.state !== State.Deactivated)
        throw new KmipError(ResultReason.WrongKeyLifecycleState, "object cannot be deactivated");
      obj.state = State.Deactivated;
      obj.deactivationDate = now;
    }
    obj.revocationReasonCode = code;
    const m = find(rr, Tag.RevocationMessage)?.value;
    if (typeof m === "string") obj.revocationMessage = m.slice(0, 256);
    obj.lastChangeDate = now;
    await this.cfg.store.update(obj);
    return [text(Tag.UniqueIdentifier, obj.uniqueIdentifier)];
  }

  private async destroy(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    const obj = await this.load(payload, ctx, Operation.Destroy);
    if (obj.state === State.Active) throw new KmipError(ResultReason.WrongKeyLifecycleState, "Active objects must be revoked before destruction");
    if (obj.state === State.Destroyed || obj.state === State.DestroyedCompromised) throw new KmipError(ResultReason.WrongKeyLifecycleState, "object already destroyed");
    obj.material.fill(0);
    obj.material = new Uint8Array(0);
    obj.state = obj.state === State.Compromised ? State.DestroyedCompromised : State.Destroyed;
    obj.destroyDate = this.now();
    obj.lastChangeDate = obj.destroyDate;
    await this.cfg.store.update(obj);
    return [text(Tag.UniqueIdentifier, obj.uniqueIdentifier)];
  }

  private async locate(payload: TtlvItem | undefined, ctx: KmipClientContext): Promise<TtlvItem[]> {
    await this.authorize(ctx, Operation.Locate);
    const attrs = parseAttributes(payload);
    if (attrs.names.length > 1) throw new KmipError(ResultReason.InvalidField, "at most one Name filter");
    const max = find(payload, Tag.MaximumItems)?.value;
    const offset = find(payload, Tag.OffsetItems)?.value;
    let ids = await this.cfg.store.locate({
      objectType: attrs.objectType,
      cryptographicAlgorithm: attrs.cryptographicAlgorithm,
      state: attrs.state,
      name: attrs.names[0],
      owner: ctx.identity,
    });
    if (typeof offset === "number" && offset > 0) ids = ids.slice(offset);
    if (typeof max === "number" && max >= 0) ids = ids.slice(0, max);
    return ids.slice(0, 1000).map((id) => text(Tag.UniqueIdentifier, id));
  }

  private query(payload: TtlvItem | undefined): TtlvItem[] {
    const fns = findAll(payload, Tag.QueryFunction).map((f) => f.value);
    const out: TtlvItem[] = [];
    if (fns.includes(QueryFunction.Operations)) for (const op of Object.values(Operation)) out.push(enumeration(Tag.Operation, op));
    if (fns.includes(QueryFunction.Objects)) out.push(enumeration(Tag.ObjectType, ObjectType.SymmetricKey));
    if (fns.includes(QueryFunction.ServerInformation)) {
      out.push(text(Tag.VendorIdentification, this.cfg.vendorIdentification ?? "Keysquid KMIP (beta)"));
      out.push(structure(Tag.ServerInformation, []));
    }
    return out;
  }

  private async crypt(payload: TtlvItem | undefined, ctx: KmipClientContext, enc: boolean): Promise<TtlvItem[]> {
    const op = enc ? Operation.Encrypt : Operation.Decrypt;
    const obj = await this.load(payload, ctx, op);
    if (obj.state !== State.Active) throw new KmipError(ResultReason.WrongKeyLifecycleState, "key is not Active");
    if (!(obj.cryptographicUsageMask & (enc ? UsageMask.Encrypt : UsageMask.Decrypt))) throw new KmipError(ResultReason.PermissionDenied, "usage mask forbids this operation");
    const params = find(payload, Tag.CryptographicParameters);
    const mode = find(params, Tag.BlockCipherMode)?.value ?? BlockCipherMode.GCM;
    if (mode !== BlockCipherMode.GCM) throw new KmipError(ResultReason.FeatureNotSupported, "only GCM mode is supported");
    const tagLen = (find(params, Tag.TagLength)?.value as number | undefined) ?? 16;
    if (tagLen !== 16) throw new KmipError(ResultReason.InvalidField, "Tag Length must be 16");
    const data = find(payload, Tag.Data)?.value;
    if (!(data instanceof Uint8Array)) throw new KmipError(ResultReason.MissingData, "Data required");
    const aad = find(payload, Tag.AuthenticatedEncryptionAdditionalData)?.value;
    const ivIn = find(payload, Tag.IVCounterNonce)?.value;
    const alg = `aes-${obj.cryptographicLength}-gcm` as crypto.CipherGCMTypes;
    if (enc) {
      if (ivIn !== undefined && (!(ivIn instanceof Uint8Array) || ivIn.length !== 12)) throw new KmipError(ResultReason.InvalidField, "IV must be 12 bytes");
      // Server-generated IVs are strongly preferred; caller-supplied IVs risk reuse.
      const iv = ivIn instanceof Uint8Array ? Buffer.from(ivIn) : crypto.randomBytes(12);
      const c = crypto.createCipheriv(alg, obj.material, iv, { authTagLength: 16 });
      if (aad instanceof Uint8Array) c.setAAD(aad);
      const ct = Buffer.concat([c.update(data), c.final()]);
      const out = [text(Tag.UniqueIdentifier, obj.uniqueIdentifier), bytes(Tag.Data, ct)];
      if (!(ivIn instanceof Uint8Array)) out.push(bytes(Tag.IVCounterNonce, iv));
      out.push(bytes(Tag.AuthenticatedEncryptionTag, c.getAuthTag()));
      return out;
    }
    const tag = find(payload, Tag.AuthenticatedEncryptionTag)?.value;
    if (!(ivIn instanceof Uint8Array) || ivIn.length !== 12) throw new KmipError(ResultReason.MissingData, "IV (12 bytes) required");
    if (!(tag instanceof Uint8Array) || tag.length !== 16) throw new KmipError(ResultReason.MissingData, "Authenticated Encryption Tag (16 bytes) required");
    try {
      const d = crypto.createDecipheriv(alg, obj.material, ivIn, { authTagLength: 16 });
      if (aad instanceof Uint8Array) d.setAAD(aad);
      d.setAuthTag(tag);
      const pt = Buffer.concat([d.update(data), d.final()]);
      return [text(Tag.UniqueIdentifier, obj.uniqueIdentifier), bytes(Tag.Data, pt)];
    } catch {
      throw new KmipError(ResultReason.CryptographicFailure, "authentication failed");
    }
  }
}

/** In-memory key store (tests / single-process use). */
export class MemoryKmipKeyStore implements KmipKeyStore {
  objects = new Map<string, KmipManagedObject>();
  async create(o: KmipManagedObject) {
    this.objects.set(o.uniqueIdentifier, structuredClone(o));
  }
  async get(id: string) {
    const o = this.objects.get(id);
    return o ? structuredClone(o) : null;
  }
  async update(o: KmipManagedObject) {
    this.objects.set(o.uniqueIdentifier, structuredClone(o));
  }
  async locate(f: KmipLocateFilter) {
    return [...this.objects.values()]
      .filter(
        (o) =>
          (f.objectType === undefined || o.objectType === f.objectType) &&
          (f.cryptographicAlgorithm === undefined || o.cryptographicAlgorithm === f.cryptographicAlgorithm) &&
          (f.state === undefined || o.state === f.state) &&
          (f.name === undefined || o.names.includes(f.name)) &&
          (f.owner === undefined || o.owner === f.owner),
      )
      .map((o) => o.uniqueIdentifier);
  }
}

// ---------------------------------------------------------------- client-side helpers

export function buildRequest(params: {
  version?: [number, number];
  items: { operation: number; payload: TtlvItem[]; batchId?: Uint8Array }[];
}): Uint8Array {
  const [maj, min] = params.version ?? [1, 4];
  return encodeTtlv(
    structure(Tag.RequestMessage, [
      structure(Tag.RequestHeader, [
        structure(Tag.ProtocolVersion, [integer(Tag.ProtocolVersionMajor, maj), integer(Tag.ProtocolVersionMinor, min)]),
        integer(Tag.BatchCount, params.items.length),
      ]),
      ...params.items.map((i) =>
        structure(Tag.BatchItem, [
          enumeration(Tag.Operation, i.operation),
          ...(i.batchId ? [bytes(Tag.UniqueBatchItemID, i.batchId)] : []),
          structure(Tag.RequestPayload, i.payload),
        ]),
      ),
    ]),
  );
}

/** Build creation attributes in the right encoding for the protocol version. */
export function symmetricKeyAttributes(v2: boolean, opts: { length?: number; usageMask?: number; name?: string; activationDate?: Date }): TtlvItem {
  const list: TtlvItem[] = [
    attrItem(v2, "Cryptographic Algorithm", Tag.CryptographicAlgorithm, enumeration(0, CryptographicAlgorithm.AES)),
    attrItem(v2, "Cryptographic Length", Tag.CryptographicLength, integer(0, opts.length ?? 256)),
    attrItem(v2, "Cryptographic Usage Mask", Tag.CryptographicUsageMask, integer(0, opts.usageMask ?? UsageMask.Encrypt | UsageMask.Decrypt)),
  ];
  if (opts.name) list.push(attrItem(v2, "Name", Tag.Name, structure(0, [text(Tag.NameValue, opts.name), enumeration(Tag.NameType, NameType.UninterpretedTextString)])));
  if (opts.activationDate) list.push(attrItem(v2, "Activation Date", Tag.ActivationDate, dateTime(0, opts.activationDate)));
  return structure(v2 ? Tag.Attributes : Tag.TemplateAttribute, list);
}

/** Name filter attribute for Locate. */
export function nameAttribute(v2: boolean, name: string): TtlvItem {
  return attrItem(v2, "Name", Tag.Name, structure(0, [text(Tag.NameValue, name), enumeration(Tag.NameType, NameType.UninterpretedTextString)]));
}
