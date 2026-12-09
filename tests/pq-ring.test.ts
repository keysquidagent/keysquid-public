import { describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64uDecode, b64uEncode, randomBytes } from "@/lib/crypto/bytes";
import { agentHolderKeys } from "@/lib/crypto/keyring";
import { idOf } from "@/lib/crypto/keyset";
import { newRecoverySecret, recoveryKeys } from "@/lib/crypto/recovery-kit";
import { generateVaultKeypair } from "@/lib/crypto/vault";
import { kitKemSeed, signKitKem } from "@/lib/passwords/crypto";
import { addGeneration, decodePqRing, encodePqRing, holderKemOk, pqWrapHeader, ringKemPub, signHolderKem, unwrapPqRing, wrapPqRing } from "@/lib/crypto/pq-ring";
import { loadHolderKemSeed, type Wrapper } from "../agent/keystore";

const WS = "8a1c3e5f-7b9d-4f2a-8c4e-6a8b0c2d4e6f";

describe("post-quantum ring", () => {
  it("encodes, versions and keeps old generations when a new one is added", () => {
    const g1 = generateVaultKeypair().publicKey;
    const g2 = generateVaultKeypair().publicKey;
    const r1 = addGeneration(null, WS, 1, g1, [1]);
    const r2 = addGeneration(r1, WS, 2, g2, [1, 2]);
    expect(r2.version).toBe(2);
    expect(r2.entries.map((e) => e.gen)).toEqual([1, 2]);
    expect(b64uEncode(r2.entries[0]!.seed)).toBe(b64uEncode(r1.entries[0]!.seed));
    expect(b64uEncode(r2.entries[1]!.seed)).not.toBe(b64uEncode(r1.entries[0]!.seed));
    const back = decodePqRing(encodePqRing(r2));
    expect(back).toEqual(r2);
    expect(addGeneration(r2, WS, 3, generateVaultKeypair().publicKey, [2, 3]).entries.map((e) => e.gen)).toEqual([2, 3]);
  });

  it("wraps to an agent (X25519 + its own ML-KEM key) and to the recovery kit; wrong keys fail", async () => {
    const ring = addGeneration(null, WS, 1, generateVaultKeypair().publicKey, [1]);
    const kp = generateVaultKeypair();
    const hk = await agentHolderKeys(b64uDecode(kp.privateKey));
    const id = await idOf(kp.publicKey);
    const seed = randomBytes(64);
    const kemPub = ringKemPub(seed);
    const blob = await wrapPqRing(ring, { id, pub: kp.publicKey, kemPub });
    expect(pqWrapHeader(blob)).toEqual({ holderId: id, version: 1 });
    const got = await unwrapPqRing(blob, WS, { id, pub: kp.publicKey }, b64uDecode(kp.privateKey), seed);
    expect(b64uEncode(got.entries[0]!.seed)).toBe(b64uEncode(ring.entries[0]!.seed));
    // The X25519 private key alone (with any other ML-KEM seed) does not open it.
    await expect(unwrapPqRing(blob, WS, { id, pub: kp.publicKey }, b64uDecode(kp.privateKey), randomBytes(64))).rejects.toThrow();
    // Another workspace / tampering fails.
    await expect(unwrapPqRing(blob, "00000000-0000-4000-8000-000000000000", { id, pub: kp.publicKey }, b64uDecode(kp.privateKey), seed)).rejects.toThrow();
    // Holder ML-KEM key binding: signed by the agent's keyset signing key.
    const h = { id, kind: "agent", pub: kp.publicKey, spub: hk.spub };
    const kemSig = await signHolderKem(WS, h, hk.signSeed, kemPub);
    expect(await holderKemOk(WS, h, { kemPub, kemSig })).toBe(true);
    expect(await holderKemOk(WS, h, { kemPub: ringKemPub(randomBytes(64)), kemSig })).toBe(false);
    expect(await holderKemOk("00000000-0000-4000-8000-000000000000", h, { kemPub, kemSig })).toBe(false);

    // The kit: ML-KEM key from the kit secret, signed by the kit (same record Passwords uses).
    const S = newRecoverySecret();
    const rk = await recoveryKeys(S);
    const kseed = await kitKemSeed(S);
    const kit = { id: rk.holderId, kind: "recovery", pub: rk.pub, spub: rk.spub };
    const signed = await signKitKem(kit, { signSeed: rk.signSeed, kemSeed: kseed });
    expect(await holderKemOk(WS, kit, signed)).toBe(true);
    const kb = await wrapPqRing(ring, { id: kit.id, pub: kit.pub, kemPub: signed.kemPub });
    expect((await unwrapPqRing(kb, WS, kit, rk.x25519Priv, kseed)).version).toBe(1);
    // The kit's ML-KEM key is not computable from its X25519 private key: both are one-way derivations of S.
    expect(signed.kemPub).not.toBe(ringKemPub(new Uint8Array([...rk.x25519Priv, ...rk.x25519Priv])));
  });
});

describe("agent's own post-quantum seed storage", () => {
  it("is made once, kept 0600, reused, and can be wrapped by a KMS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kem-"));
    try {
      const keyFile = join(dir, "agent.key");
      const s1 = await loadHolderKemSeed({ keyFile, log: () => {} });
      expect(s1.length).toBe(64);
      expect(statSync(`${keyFile}.kem`).mode & 0o777).toBe(0o600);
      expect(b64uEncode(await loadHolderKemSeed({ keyFile, log: () => {} }))).toBe(b64uEncode(s1));
      // KMS: adopts the plaintext seed, wraps it, removes the plaintext.
      const fake: Wrapper = { name: "fake", wrap: async (p) => ({ ct: Buffer.from(p).reverse().toString("base64") }), unwrap: async (ct) => Buffer.from(ct, "base64").reverse() };
      const s2 = await loadHolderKemSeed({ keyFile, wrapSpec: "fake:x", makeWrapper: () => fake, log: () => {} });
      expect(b64uEncode(s2)).toBe(b64uEncode(s1));
      expect(() => readFileSync(`${keyFile}.kem`)).toThrow();
      expect(b64uEncode(await loadHolderKemSeed({ keyFile, wrapSpec: "fake:x", makeWrapper: () => fake, log: () => {} }))).toBe(b64uEncode(s1));
      await expect(loadHolderKemSeed({ keyFile, log: () => {} })).rejects.toThrow(/KEYSQUID_KEY_WRAP/);
      expect((await loadHolderKemSeed({ keyFile, envSeed: b64uEncode(randomBytes(64)), log: () => {} })).length).toBe(64);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
