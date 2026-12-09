/** Keysquid for Chrome, unlock with a PIN: the two boxes round-trip, and nothing opens with the wrong PIN or key. */
import { describe, expect, it } from "vitest";
import { openPin, openWithPin, pinProblem, sealPin, sealWithPin } from "../extension/chrome/src/pin";

const ROUNDS = 1000; // the real 600,000 is tested once below

describe("extension PIN", () => {
  it("accepts ordinary PINs and refuses the ones people guess first", () => {
    expect(pinProblem("4827")).toBeNull();
    expect(pinProblem("907154")).toBeNull();
    for (const bad of ["123", "1234", "4321", "0000", "777777", "abcd", "12 34", "1234567890123"]) expect(pinProblem(bad), bad).not.toBeNull();
  });
  it("opens with the right PIN only", async () => {
    const box = await sealWithPin("4827", '{"uk":"secret"}', ROUNDS);
    expect(await openWithPin("4827", box, ROUNDS)).toBe('{"uk":"secret"}');
    await expect(openWithPin("4828", box, ROUNDS)).rejects.toThrow();
    await expect(openWithPin("4827", { ...box, ct: box.ct.slice(0, -2) + "AA" }, ROUNDS)).rejects.toThrow();
    // A fresh salt and nonce each time: the same PIN and data never give the same box.
    expect((await sealWithPin("4827", "x", ROUNDS)).ct).not.toBe((await sealWithPin("4827", "x", ROUNDS)).ct);
  });
  it("uses the full work factor by default", async () => {
    const box = await sealWithPin("4827", "x");
    expect(await openWithPin("4827", box)).toBe("x");
    await expect(openWithPin("4827", box, ROUNDS)).rejects.toThrow();
  });
  it("keeps the PIN on disk under the user key only", async () => {
    const uk = crypto.getRandomValues(new Uint8Array(32));
    const disk = await sealPin(uk, "4827");
    expect(JSON.stringify(disk)).not.toContain("4827");
    expect(await openPin(uk, disk)).toBe("4827");
    await expect(openPin(crypto.getRandomValues(new Uint8Array(32)), disk)).rejects.toThrow();
  });
});
