/**
 * Keysquid passkeys: the registration and sign-in answers are checked the way a website's server checks them
 * (rp id hash, flags, origin and challenge in clientDataJSON, the COSE key, the signature over authData || hash).
 */
import { describe, expect, it } from "vitest";
import { b64u, cbor, createPasskey, derSignature, rpIdProblem, unb64u, usePasskey } from "../extension/chrome/src/passkey";
import { pageOf } from "../extension/chrome/src/match";
import { normaliseItem } from "@/lib/passwords/types";

const sha = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as unknown as BufferSource));
const enc = new TextEncoder();

/** Minimal CBOR reader for the test: maps, byte/text strings, small ints. */
function read(b: Uint8Array, o = 0): [unknown, number] {
  const ib = b[o]!;
  const major = ib >> 5;
  let n = ib & 31;
  o++;
  if (n === 24) n = b[o++]!;
  else if (n === 25) {
    n = (b[o]! << 8) | b[o + 1]!;
    o += 2;
  }
  if (major === 0) return [n, o];
  if (major === 1) return [-1 - n, o];
  if (major === 2) return [b.slice(o, o + n), o + n];
  if (major === 3) return [new TextDecoder().decode(b.slice(o, o + n)), o + n];
  if (major === 5) {
    const m = new Map<unknown, unknown>();
    for (let i = 0; i < n; i++) {
      const [k, o1] = read(b, o);
      const [v, o2] = read(b, o1);
      m.set(k, v);
      o = o2;
    }
    return [m, o];
  }
  throw new Error(`cbor major ${major}`);
}
function derToRaw(der: Uint8Array): Uint8Array {
  const out = new Uint8Array(64);
  let o = 2;
  for (let i = 0; i < 2; i++) {
    const len = der[o + 1]!;
    let v = der.slice(o + 2, o + 2 + len);
    while (v.length > 32) v = v.slice(1);
    out.set(v, i * 32 + (32 - v.length));
    o += 2 + len;
  }
  return out;
}

describe("relying party rules", () => {
  it("allows the page's own domain or a registrable parent, over https only", () => {
    expect(rpIdProblem(pageOf("https://github.com/login"), "github.com")).toBeNull();
    expect(rpIdProblem(pageOf("https://gist.github.com/"), "github.com")).toBeNull();
    expect(rpIdProblem(pageOf("http://localhost:3000/"), "localhost")).toBeNull();
    expect(rpIdProblem(pageOf("https://github.com/"), "gitlab.com")).not.toBeNull();
    expect(rpIdProblem(pageOf("https://evil-github.com/"), "github.com")).not.toBeNull();
    expect(rpIdProblem(pageOf("https://github.com.evil.io/"), "github.com")).not.toBeNull();
    expect(rpIdProblem(pageOf("https://shop.co.uk/"), "co.uk")).not.toBeNull();
    expect(rpIdProblem(pageOf("https://example.com/"), "com")).not.toBeNull();
    expect(rpIdProblem(pageOf("http://example.com/"), "example.com")).not.toBeNull();
  });
});

describe("registration and sign-in", () => {
  it("make answers a website's server accepts, and only for the right origin and challenge", async () => {
    const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
    const reg = await createPasskey({ rpId: "github.com", rpName: "GitHub", user: { id: b64u(enc.encode("user-123")), name: "alex" }, challenge }, "https://github.com");

    // clientDataJSON
    const cd = JSON.parse(new TextDecoder().decode(unb64u(reg.response.response.clientDataJSON)));
    expect(cd).toEqual({ type: "webauthn.create", challenge, origin: "https://github.com", crossOrigin: false });

    // attestation object: fmt none, and authData as documented
    const [att] = read(unb64u(reg.response.response.attestationObject)) as unknown as [Map<string, unknown>];
    expect(att.get("fmt")).toBe("none");
    const authData = att.get("authData") as Uint8Array;
    expect([...authData.slice(0, 32)]).toEqual([...(await sha(enc.encode("github.com")))]);
    expect(authData[32]! & 0x45).toBe(0x45); // UP, UV, AT
    const credLen = (authData[53]! << 8) | authData[54]!;
    expect(b64u(authData.slice(55, 55 + credLen))).toBe(reg.response.id);
    const [cose] = read(authData, 55 + credLen) as unknown as [Map<number, unknown>];
    expect(cose.get(1)).toBe(2);
    expect(cose.get(3)).toBe(-7);
    expect(cose.get(-1)).toBe(1);

    // sign in with it, and check the signature with the public key from registration
    const ch2 = b64u(crypto.getRandomValues(new Uint8Array(32)));
    const a = await usePasskey({ ...reg.passkey }, { rpId: "github.com", challenge: ch2 }, "https://github.com");
    const ad = unb64u(a.response.authenticatorData);
    const cdj = unb64u(a.response.clientDataJSON);
    expect(JSON.parse(new TextDecoder().decode(cdj))).toEqual({ type: "webauthn.get", challenge: ch2, origin: "https://github.com", crossOrigin: false });
    const pub = await crypto.subtle.importKey("spki", unb64u(reg.response.response.publicKey) as unknown as BufferSource, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const signed = new Uint8Array([...ad, ...(await sha(cdj))]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, derToRaw(unb64u(a.response.signature)) as unknown as BufferSource, signed as unknown as BufferSource)).toBe(true);
    expect(a.response.userHandle).toBe(b64u(enc.encode("user-123")));

    // the same key can't sign for another site
    await expect(usePasskey(reg.passkey, { rpId: "gitlab.com", challenge: ch2 }, "https://gitlab.com")).rejects.toThrow();
  });

  it("encodes DER signatures and CBOR like the standards say", () => {
    const raw = new Uint8Array(64).fill(0x80);
    const der = derSignature(raw);
    expect(der[0]).toBe(0x30);
    expect(der[2]).toBe(0x02);
    expect(der[3]).toBe(33); // leading zero added for a high first byte
    expect([...cbor({ a: 1 })]).toEqual([0xa1, 0x61, 0x61, 0x01]);
    expect([...cbor(-7)]).toEqual([0x26]);
  });
});

describe("vault items keep passkeys", () => {
  it("survives being opened and normalised, and drops malformed ones", () => {
    const pk = { credentialId: "AbC_-1", rpId: "GitHub.com", userHandle: "dXNlcg", userName: "alex", privateKey: "MIG_key", alg: -7, signCount: 0, createdAt: 1 };
    const item = normaliseItem({ type: "login", title: "GitHub", login: { username: "alex", password: "", urls: ["https://github.com"], passkeys: [pk, { ...pk, alg: -257 }, { ...pk, credentialId: "bad id!" }] } });
    expect(item.login!.passkeys).toEqual([{ ...pk, rpId: "github.com" }]);
  });
});
