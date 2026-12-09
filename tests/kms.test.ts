import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  KMS_ALGORITHMS,
  KmsError,
  decrypt,
  encrypt,
  encryptWithPublicKey,
  generateKey,
  getPublicKey,
  kmip,
  mac,
  parseCiphertext,
  sign,
  signingAlgorithmsFor,
  verify,
  verifyMac,
  type KmsAlgorithm,
} from "@/lib/kms";

const hasOpenssl = (() => {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "keysquid-kms-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

const keys = Object.fromEntries(KMS_ALGORITHMS.map((a) => [a, generateKey(a)])) as Record<KmsAlgorithm, ReturnType<typeof generateKey>>;

describe("generateKey", () => {
  it("produces documented material formats", () => {
    expect(Buffer.from(keys["aes-256-gcm"].material, "base64")).toHaveLength(32);
    expect(Buffer.from(keys["hmac-sha256"].material, "base64")).toHaveLength(32);
    expect(Buffer.from(keys["hmac-sha512"].material, "base64")).toHaveLength(64);
    for (const a of ["rsa-4096", "ecc-p256", "ecc-p384", "ed25519"] as const) {
      const k = crypto.createPrivateKey({ key: Buffer.from(keys[a].material, "base64"), format: "der", type: "pkcs8" });
      expect(keys[a].publicKeyPem).toContain("BEGIN PUBLIC KEY");
      expect(getPublicKey(keys[a].material)).toBe(keys[a].publicKeyPem);
      if (a === "rsa-4096") expect(k.asymmetricKeyDetails?.modulusLength).toBe(4096);
    }
    expect(keys["aes-256-gcm"].publicKeyPem).toBeUndefined();
    expect(() => getPublicKey(keys["aes-256-gcm"])).toThrow(KmsError);
  });
});

describe("encrypt / decrypt", () => {
  it("AES-256-GCM round trip with AAD and versioned format", () => {
    const k = { ...keys["aes-256-gcm"], version: 3 };
    const ct = encrypt(k, "top secret", "ctx:db-password");
    expect(ct).toMatch(/^kwkms:v3:[A-Za-z0-9+/]+={0,2}$/);
    expect(parseCiphertext(ct)).toMatchObject({ version: 3, scheme: "aes-256-gcm" });
    expect(decrypt({ 3: k }, ct, "ctx:db-password").toString()).toBe("top secret");
    expect(() => decrypt({ 3: k }, ct, "ctx:other")).toThrow(/decryption failed/);
    expect(() => decrypt({ 3: k }, ct)).toThrow(/decryption failed/);
    // randomised IVs
    expect(encrypt(k, "x")).not.toBe(encrypt(k, "x"));
  });

  it("still decrypts r8kms: ciphertexts written before the rename", () => {
    // The AAD label stayed "r8kms", so only the visible prefix differs.
    const k = { ...keys["aes-256-gcm"], version: 2 };
    const legacy = encrypt(k, "old data", "ctx").replace(/^kwkms:/, "r8kms:");
    expect(decrypt({ 2: k }, legacy, "ctx").toString()).toBe("old data");
    const rsaLegacy = encrypt(keys["rsa-4096"], "old rsa").replace(/^kwkms:/, "r8kms:");
    expect(decrypt(keys["rsa-4096"], rsaLegacy).toString()).toBe("old rsa");
    expect(() => decrypt(keys["aes-256-gcm"], "xxkms:v1:AQ==")).toThrow(KmsError);
  });

  it("picks the key by version from a key ring and binds the version", () => {
    const v1 = generateKey("aes-256-gcm");
    const v2 = generateKey("aes-256-gcm");
    const ring = { 1: v1, 2: v2 };
    const c1 = encrypt({ ...v1, version: 1 }, "one");
    const c2 = encrypt({ ...v2, version: 2 }, "two");
    expect(decrypt(ring, c1).toString()).toBe("one");
    expect(decrypt((v) => (v === 2 ? v2.material : undefined), c2).toString()).toBe("two");
    expect(() => decrypt({ 1: v1 }, c2)).toThrow(/no key material for version 2/);
    // swapping the version prefix breaks authentication even with the right key
    const swapped = c1.replace("kwkms:v1:", "kwkms:v2:");
    expect(() => decrypt({ 2: v1 }, swapped)).toThrow(/decryption failed/);
  });

  it("detects tampering", () => {
    const ct = encrypt(keys["aes-256-gcm"], Buffer.alloc(100, 7));
    const p = parseCiphertext(ct);
    p.payload[20]! ^= 1;
    const t = `kwkms:v1:${p.payload.toString("base64")}`;
    expect(() => decrypt(keys["aes-256-gcm"], t)).toThrow(KmsError);
    for (const bad of ["", "kwkms:v0:AAAA", "kwkms:v1:", "kms:v1:AAAA", "kwkms:v1:AQ==", "kwkms:v1:Bw=="]) expect(() => decrypt(keys["aes-256-gcm"], bad)).toThrow(KmsError);
  });

  it("RSA-OAEP-256 round trip, size limit, public-key-only encryption", () => {
    const k = keys["rsa-4096"];
    const ct = encrypt(k, "hello rsa", "aad");
    expect(parseCiphertext(ct).scheme).toBe("rsa-oaep-256");
    expect(decrypt(k, ct, "aad").toString()).toBe("hello rsa");
    expect(() => decrypt(k, ct, "nope")).toThrow(/decryption failed/);
    expect(() => encrypt(k, Buffer.alloc(447))).toThrow(/too large/);
    expect(decrypt(k, encrypt(k, Buffer.alloc(446, 1))).length).toBe(446);
    const pubOnly = encryptWithPublicKey(k.publicKeyPem!, "from public", { version: 1 });
    expect(decrypt(k, pubOnly).toString()).toBe("from public");
    if (hasOpenssl) {
      // raw OAEP blob (no label) is standard RSAES-OAEP-SHA256 — check with openssl using a label-free blob
      const raw = crypto.publicEncrypt({ key: k.publicKeyPem!, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, Buffer.from("interop"));
      const kp = path.join(tmp, "rsa.key");
      fs.writeFileSync(kp, crypto.createPrivateKey({ key: Buffer.from(k.material, "base64"), format: "der", type: "pkcs8" }).export({ type: "pkcs8", format: "pem" }));
      const inP = path.join(tmp, "oaep.bin");
      fs.writeFileSync(inP, raw);
      const out = execFileSync("openssl", ["pkeyutl", "-decrypt", "-inkey", kp, "-in", inP, "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256"]);
      expect(out.toString()).toBe("interop");
    }
  });

  it("enforces key separation when the algorithm is declared", () => {
    const h = keys["hmac-sha256"];
    expect(() => encrypt(h, "x")).toThrow(/cannot encrypt/);
    expect(() => encrypt(keys["ecc-p256"], "x")).toThrow(/cannot encrypt/);
    expect(() => mac(keys["aes-256-gcm"], "x")).toThrow(/cannot compute MACs/);
    expect(() => encrypt({ algorithm: "aes-256-gcm", material: keys["hmac-sha512"].material }, "x")).toThrow(/32 bytes/);
    expect(() => encrypt({ algorithm: "rsa-4096", material: keys["ecc-p256"].material }, "x")).toThrow(/not rsa-4096/);
  });
});

describe("sign / verify", () => {
  const msg = Buffer.from("the quick brown fox");
  const cases = (["rsa-4096", "ecc-p256", "ecc-p384", "ed25519"] as const).flatMap((k) => signingAlgorithmsFor(k).map((s) => [k, s] as const));

  it.each(cases)("%s with %s (message mode)", (keyAlg, sigAlg) => {
    const k = keys[keyAlg];
    const sig = sign(k, sigAlg, msg);
    expect(verify(k, sigAlg, msg, sig)).toBe(true);
    expect(verify({ publicKeyPem: k.publicKeyPem! }, sigAlg, msg, sig)).toBe(true);
    expect(verify({ publicKeyPem: k.publicKeyPem! }, sigAlg, Buffer.from("tampered"), sig)).toBe(false);
    expect(verify({ publicKeyPem: k.publicKeyPem! }, sigAlg, msg, Buffer.alloc(8))).toBe(false);
    if (hasOpenssl && sigAlg !== "ED25519") {
      // cross-verify with openssl dgst
      const pub = path.join(tmp, `${keyAlg}.pub`);
      fs.writeFileSync(pub, k.publicKeyPem!);
      const sigP = path.join(tmp, `${sigAlg}.sig`);
      fs.writeFileSync(sigP, Buffer.from(sig, "base64"));
      const dataP = path.join(tmp, "msg.bin");
      fs.writeFileSync(dataP, msg);
      const hash = `-${sigAlg.match(/SHA_(\d+)/)![1] === "256" ? "sha256" : sigAlg.match(/SHA_(\d+)/)![1] === "384" ? "sha384" : "sha512"}`;
      const extra = sigAlg.startsWith("RSASSA_PSS") ? ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"] : [];
      const out = execFileSync("openssl", ["dgst", hash, "-verify", pub, ...extra, "-signature", sigP, dataP]).toString();
      expect(out).toContain("Verified OK");
    }
  });

  it.each(["RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_512", "RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384"] as const)("RSA digest mode %s interoperates with message mode", (sigAlg) => {
    const k = keys["rsa-4096"];
    const h = sigAlg.endsWith("512") ? "sha512" : sigAlg.endsWith("384") ? "sha384" : "sha256";
    const digest = crypto.createHash(h).update(msg).digest();
    const fromDigest = sign(k, sigAlg, digest, { isDigest: true });
    // a digest-mode signature verifies in message mode and vice versa
    expect(verify(k, sigAlg, msg, fromDigest)).toBe(true);
    expect(verify(k, sigAlg, digest, sign(k, sigAlg, msg), { isDigest: true })).toBe(true);
    expect(verify(k, sigAlg, digest, fromDigest, { isDigest: true })).toBe(true);
    const wrong = Buffer.from(digest);
    wrong[0]! ^= 1;
    expect(verify(k, sigAlg, wrong, fromDigest, { isDigest: true })).toBe(false);
    expect(() => sign(k, sigAlg, Buffer.alloc(5), { isDigest: true })).toThrow(/digest must be/);
  });

  it("rejects incompatible key/algorithm pairs and unsupported digest modes", () => {
    expect(() => sign(keys["ecc-p256"], "ECDSA_SHA_384", msg)).toThrow(/cannot be used/);
    expect(() => sign(keys["rsa-4096"], "ED25519", msg)).toThrow(/cannot be used/);
    expect(() => sign(keys["aes-256-gcm"], "ECDSA_SHA_256", msg)).toThrow();
    expect(() => sign(keys["ed25519"], "ED25519", Buffer.alloc(32), { isDigest: true })).toThrow(/digest/);
    expect(() => sign(keys["ecc-p256"], "ECDSA_SHA_256", Buffer.alloc(32), { isDigest: true })).toThrow(/digest-mode ECDSA/);
  });
});

describe("MAC", () => {
  it.each(["hmac-sha256", "hmac-sha512"] as const)("%s compute + constant-time verify", (a) => {
    const k = keys[a];
    const m = mac(k, "payload");
    expect(Buffer.from(m, "base64")).toHaveLength(a === "hmac-sha256" ? 32 : 64);
    expect(m).toBe(crypto.createHmac(a === "hmac-sha256" ? "sha256" : "sha512", Buffer.from(k.material, "base64")).update("payload").digest("base64"));
    expect(verifyMac(k, "payload", m)).toBe(true);
    expect(verifyMac(k, "payload!", m)).toBe(false);
    expect(verifyMac(k, "payload", m.slice(0, 10))).toBe(false);
    // bare 64-byte material is inferred as hmac-sha512
    if (a === "hmac-sha512") expect(mac(k.material, "payload")).toBe(m);
  });
});

// ---------------------------------------------------------------- KMIP
const { Tag, ItemType } = kmip;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex").toUpperCase();

describe("KMIP TTLV codec (spec §9.1.2 examples)", () => {
  it.each([
    ["Integer 8", kmip.integer(0x420020, 8), "42002002000000040000000800000000"],
    ["Long 123456789000000000", kmip.longInteger(0x420020, 123456789000000000n), "420020030000000801B69B4BA5749200"],
    ["BigInteger", kmip.bigInteger(0x420020, 1234567890000000000000000000n), "42002004000000100000000003FD35EB6BC2DF4618080000"],
    ["Enumeration 255", kmip.enumeration(0x420020, 255), "4200200500000004000000FF00000000"],
    ["Boolean true", kmip.boolean(0x420020, true), "42002006000000080000000000000001"],
    ["Text 'Hello World'", kmip.text(0x420020, "Hello World"), "420020070000000B48656C6C6F20576F726C640000000000"],
    ["Bytes 010203", kmip.bytes(0x420020, Uint8Array.of(1, 2, 3)), "42002008000000030102030000000000"],
    ["DateTime 2008-03-14T11:56:40Z", kmip.dateTime(0x420020, new Date("2008-03-14T11:56:40Z")), "42002009000000080000000047DA67F8"],
    ["Interval 10 days", kmip.interval(0x420020, 864000), "4200200A00000004000D2F0000000000"],
    ["Structure", kmip.structure(0x420020, [kmip.enumeration(0x420004, 254), kmip.integer(0x420005, 255)]), "42002001000000204200040500000004000000FE000000004200050200000004000000FF00000000"],
  ])("%s", (_n, item, expected) => {
    const enc = kmip.encodeTtlv(item);
    expect(hex(enc)).toBe(expected);
    const dec = kmip.decodeTtlv(enc);
    expect(hex(kmip.encodeTtlv(dec))).toBe(expected);
  });

  it("round-trips negative big integers and rejects malformed input", () => {
    for (const n of [-1n, -(1n << 70n), (1n << 63n) - 1n, 1n << 63n]) {
      const d = kmip.decodeTtlv(kmip.encodeTtlv(kmip.bigInteger(0x420020, n)));
      expect(d.value).toBe(n);
    }
    const good = kmip.encodeTtlv(kmip.integer(0x420020, 8));
    const badPad = Uint8Array.from(good);
    badPad[15] = 1;
    expect(() => kmip.decodeTtlv(badPad)).toThrow(/padding/);
    const badLen = Uint8Array.from(good);
    badLen[7] = 8;
    expect(() => kmip.decodeTtlv(badLen)).toThrow();
    expect(() => kmip.decodeTtlv(good.subarray(0, 12))).toThrow(/truncated/);
    expect(() => kmip.decodeTtlv(Uint8Array.from([...good, 0]))).toThrow();
    const badType = Uint8Array.from(good);
    badType[3] = 0x0f;
    expect(() => kmip.decodeTtlv(badType)).toThrow(/length|type/);
    const badTag = Uint8Array.from(good);
    badTag[0] = 0x10;
    expect(() => kmip.decodeTtlv(badTag)).toThrow(/tag/);
    expect(kmip.ttlvMessageLength(good)).toBe(16);
  });
});

describe("KMIP server (beta)", () => {
  type V = [number, number];
  const setup = (opts: { requireExportBit?: boolean; deny?: number[] } = {}) => {
    const store = new kmip.MemoryKmipKeyStore();
    const server = new kmip.KmipServer({ store, requireExportBit: opts.requireExportBit, authorize: (_c, op) => !(opts.deny ?? []).includes(op) });
    const call = async (version: V, operation: number, payload: kmip.TtlvItem[]) => {
      const resp = kmip.decodeTtlv(await server.handle(kmip.buildRequest({ version, items: [{ operation, payload, batchId: Uint8Array.of(1) }] }), { identity: "client-a" }));
      expect(resp.tag).toBe(Tag.ResponseMessage);
      const header = kmip.find(resp, Tag.ResponseHeader);
      const pv = kmip.find(header, Tag.ProtocolVersion);
      expect([kmip.find(pv, Tag.ProtocolVersionMajor)?.value, kmip.find(pv, Tag.ProtocolVersionMinor)?.value]).toEqual(version);
      const item = kmip.find(resp, Tag.BatchItem)!;
      expect(hex(kmip.find(item, Tag.UniqueBatchItemID)!.value as Uint8Array)).toBe("01");
      return {
        status: kmip.find(item, Tag.ResultStatus)?.value as number,
        reason: kmip.find(item, Tag.ResultReason)?.value as number | undefined,
        message: kmip.find(item, Tag.ResultMessage)?.value as string | undefined,
        payload: kmip.find(item, Tag.ResponsePayload),
      };
    };
    const uid = (p: kmip.TtlvItem | undefined) => kmip.find(p, Tag.UniqueIdentifier)!.value as string;
    const uidP = (id: string) => [kmip.text(Tag.UniqueIdentifier, id)];
    return { store, server, call, uid, uidP };
  };

  it.each([[[1, 4]], [[2, 0]], [[1, 2]]] as [V][])("full lifecycle over protocol %j", async (version) => {
    const v2 = version[0] === 2;
    const { call, uid, uidP, store } = setup();
    const created = await call(version, kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, kmip.ObjectType.SymmetricKey), kmip.symmetricKeyAttributes(v2, { length: 256, name: "payments-key" })]);
    expect(created.status).toBe(0);
    const id = uid(created.payload);
    expect(store.objects.get(id)!.state).toBe(kmip.State.PreActive);

    // duplicate names rejected
    const dup = await call(version, kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, 2), kmip.symmetricKeyAttributes(v2, { name: "payments-key" })]);
    expect(dup.status).toBe(1);

    // Get returns raw material
    const got = await call(version, kmip.Operation.Get, uidP(id));
    const kb = kmip.find(kmip.find(got.payload, Tag.SymmetricKey), Tag.KeyBlock);
    const material = kmip.find(kmip.find(kb, Tag.KeyValue), Tag.KeyMaterial)!.value as Uint8Array;
    expect(material).toHaveLength(32);
    expect(kmip.find(kb, Tag.CryptographicLength)!.value).toBe(256);

    // Encrypt fails before activation
    expect((await call(version, kmip.Operation.Encrypt, [...uidP(id), kmip.bytes(Tag.Data, Buffer.from("hi"))])).reason).toBe(kmip.ResultReason.WrongKeyLifecycleState);
    expect((await call(version, kmip.Operation.Activate, uidP(id))).status).toBe(0);
    expect((await call(version, kmip.Operation.Activate, uidP(id))).status).toBe(1);

    // Encrypt / Decrypt (AES-GCM) and check against node crypto using the exported key
    const aad = Buffer.from("ctx");
    const enc = await call(version, kmip.Operation.Encrypt, [...uidP(id), kmip.structure(Tag.CryptographicParameters, [kmip.enumeration(Tag.BlockCipherMode, 9)]), kmip.bytes(Tag.Data, Buffer.from("hello kmip")), kmip.bytes(Tag.AuthenticatedEncryptionAdditionalData, aad)]);
    expect(enc.status).toBe(0);
    const ct = kmip.find(enc.payload, Tag.Data)!.value as Uint8Array;
    const iv = kmip.find(enc.payload, Tag.IVCounterNonce)!.value as Uint8Array;
    const tag = kmip.find(enc.payload, Tag.AuthenticatedEncryptionTag)!.value as Uint8Array;
    const d = crypto.createDecipheriv("aes-256-gcm", material, iv);
    d.setAAD(aad);
    d.setAuthTag(tag);
    expect(Buffer.concat([d.update(ct), d.final()]).toString()).toBe("hello kmip");
    const dec = await call(version, kmip.Operation.Decrypt, [...uidP(id), kmip.bytes(Tag.Data, ct), kmip.bytes(Tag.IVCounterNonce, iv), kmip.bytes(Tag.AuthenticatedEncryptionAdditionalData, aad), kmip.bytes(Tag.AuthenticatedEncryptionTag, tag)]);
    expect(Buffer.from(kmip.find(dec.payload, Tag.Data)!.value as Uint8Array).toString()).toBe("hello kmip");
    const badTag = Uint8Array.from(tag);
    badTag[0]! ^= 1;
    const decBad = await call(version, kmip.Operation.Decrypt, [...uidP(id), kmip.bytes(Tag.Data, ct), kmip.bytes(Tag.IVCounterNonce, iv), kmip.bytes(Tag.AuthenticatedEncryptionAdditionalData, aad), kmip.bytes(Tag.AuthenticatedEncryptionTag, badTag)]);
    expect(decBad.reason).toBe(kmip.ResultReason.CryptographicFailure);

    // Locate by name and by state
    const loc = await call(version, kmip.Operation.Locate, v2 ? [kmip.structure(Tag.Attributes, [{ ...kmip.nameAttribute(true, "payments-key") }])] : [kmip.nameAttribute(false, "payments-key")]);
    expect(kmip.findAll(loc.payload, Tag.UniqueIdentifier).map((x) => x.value)).toEqual([id]);

    // Destroy refused while Active; Revoke (superseded → Deactivated) then Destroy
    expect((await call(version, kmip.Operation.Destroy, uidP(id))).reason).toBe(kmip.ResultReason.WrongKeyLifecycleState);
    const rev = await call(version, kmip.Operation.Revoke, [...uidP(id), kmip.structure(Tag.RevocationReason, [kmip.enumeration(Tag.RevocationReasonCode, 5)])]);
    expect(rev.status).toBe(0);
    expect(store.objects.get(id)!.state).toBe(kmip.State.Deactivated);
    expect((await call(version, kmip.Operation.Destroy, uidP(id))).status).toBe(0);
    expect(store.objects.get(id)!.state).toBe(kmip.State.Destroyed);
    expect(store.objects.get(id)!.material).toHaveLength(0);
    expect((await call(version, kmip.Operation.Get, uidP(id))).status).toBe(1);
  });

  it("Revoke with key compromise → Compromised → DestroyedCompromised", async () => {
    const { call, uid, uidP, store } = setup();
    const id = uid((await call([1, 4], kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, 2), kmip.symmetricKeyAttributes(false, { length: 128, activationDate: new Date(Date.now() - 1000) })])).payload);
    expect(store.objects.get(id)!.state).toBe(kmip.State.Active);
    await call([1, 4], kmip.Operation.Revoke, [...uidP(id), kmip.structure(Tag.RevocationReason, [kmip.enumeration(Tag.RevocationReasonCode, 2)])]);
    expect(store.objects.get(id)!.state).toBe(kmip.State.Compromised);
    await call([1, 4], kmip.Operation.Destroy, uidP(id));
    expect(store.objects.get(id)!.state).toBe(kmip.State.DestroyedCompromised);
  });

  it("Query, DiscoverVersions, errors and authorization", async () => {
    const { call, server } = setup({ deny: [kmip.Operation.Destroy], requireExportBit: true });
    const q = await call([1, 4], kmip.Operation.Query, [kmip.enumeration(Tag.QueryFunction, 1), kmip.enumeration(Tag.QueryFunction, 3)]);
    expect(kmip.findAll(q.payload, Tag.Operation).map((o) => o.value)).toContain(kmip.Operation.Create);
    expect(kmip.find(q.payload, Tag.VendorIdentification)!.value).toMatch(/Keysquid/);
    const dv = await call([1, 4], kmip.Operation.DiscoverVersions, []);
    expect(kmip.findAll(dv.payload, Tag.ProtocolVersion)).toHaveLength(6);

    expect((await call([1, 4], 0x21 /* Sign */, [])).reason).toBe(kmip.ResultReason.OperationNotSupported);
    expect((await call([1, 4], kmip.Operation.Get, [kmip.text(Tag.UniqueIdentifier, "nope")])).reason).toBe(kmip.ResultReason.ItemNotFound);
    expect((await call([1, 4], kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, 3)])).reason).toBe(kmip.ResultReason.InvalidField);
    const rsaAttr = kmip.structure(Tag.TemplateAttribute, [kmip.structure(Tag.Attribute, [kmip.text(Tag.AttributeName, "Cryptographic Algorithm"), kmip.enumeration(Tag.AttributeValue, 4)])]);
    expect((await call([1, 4], kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, 2), rsaAttr])).reason).toBe(kmip.ResultReason.InvalidField);
    const created = await call([1, 4], kmip.Operation.Create, [kmip.enumeration(Tag.ObjectType, 2), kmip.symmetricKeyAttributes(false, {})]);
    const id = kmip.find(created.payload, Tag.UniqueIdentifier)!.value as string;
    expect((await call([1, 4], kmip.Operation.Get, [kmip.text(Tag.UniqueIdentifier, id)])).reason).toBe(kmip.ResultReason.PermissionDenied); // no Export bit
    expect((await call([1, 4], kmip.Operation.Destroy, [kmip.text(Tag.UniqueIdentifier, id)])).reason).toBe(kmip.ResultReason.PermissionDenied);

    // garbage / version mismatch / batch count mismatch → InvalidMessage
    const decodeReason = async (b: Uint8Array) => kmip.find(kmip.find(kmip.decodeTtlv(await server.handle(b)), Tag.BatchItem), Tag.ResultReason)?.value;
    expect(await decodeReason(Uint8Array.of(1, 2, 3))).toBe(kmip.ResultReason.InvalidMessage);
    expect(await decodeReason(kmip.buildRequest({ version: [3, 0], items: [{ operation: 0x18, payload: [] }] }))).toBe(kmip.ResultReason.InvalidMessage);
    const msg = kmip.decodeTtlv(kmip.buildRequest({ items: [{ operation: 0x18, payload: [] }] }));
    kmip.find(kmip.find(msg, Tag.RequestHeader), Tag.BatchCount)!.value = 2;
    expect(await decodeReason(kmip.encodeTtlv(msg))).toBe(kmip.ResultReason.InvalidMessage);
  });

  it("processes multi-item batches independently", async () => {
    const { server } = setup();
    const req = kmip.buildRequest({
      items: [
        { operation: kmip.Operation.Create, payload: [kmip.enumeration(Tag.ObjectType, 2), kmip.symmetricKeyAttributes(false, {})] },
        { operation: kmip.Operation.Get, payload: [kmip.text(Tag.UniqueIdentifier, "missing")] },
        { operation: kmip.Operation.Query, payload: [kmip.enumeration(Tag.QueryFunction, 2)] },
      ],
    });
    const resp = kmip.decodeTtlv(await server.handle(req));
    expect(kmip.find(kmip.find(resp, Tag.ResponseHeader), Tag.BatchCount)!.value).toBe(3);
    expect(kmip.findAll(resp, Tag.BatchItem).map((b) => kmip.find(b, Tag.ResultStatus)!.value)).toEqual([0, 1, 0]);
    expect(ItemType.Structure).toBe(1);
  });
});
