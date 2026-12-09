import { randomBytes, wipe } from "./bytes";

/**
 * Shamir secret sharing over GF(2^8), reduction polynomial
 * x^8 + x^4 + x^3 + x + 1 (0x11B, the AES field; the same field HashiCorp
 * Vault's shamir package uses). Each secret byte is the constant term of its
 * own random polynomial of degree t-1, evaluated at x = 1..n.
 *
 * Multiplication uses log/exp tables (generator 3). Table lookups are
 * indexed by secret-dependent values; this runs once, in the owner's browser
 * or the offline CLI, on a 32-byte secret, so cache-timing exposure is not
 * a practical concern there.
 */

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // x *= 3 in GF(2^8): x ^ xtime(x)
    let x2 = x << 1;
    if (x2 & 0x100) x2 ^= 0x11b;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]!;
})();

export function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a]! + LOG[b]!]!;
}

export function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error("shamir: division by zero");
  if (a === 0) return 0;
  return EXP[(LOG[a]! + 255 - LOG[b]!) % 255]!;
}

/** Horner evaluation of coeffs[0] + coeffs[1]·x + … */
function evalPoly(coeffs: Uint8Array, x: number): number {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) y = gfMul(y, x) ^ coeffs[i]!;
  return y;
}

export type Share = { x: number; y: Uint8Array };

export function split(secret: Uint8Array, n: number, t: number, rng: (n: number) => Uint8Array = randomBytes): Share[] {
  if (!Number.isInteger(n) || !Number.isInteger(t) || t < 2 || n < t || n > 255) throw new Error("shamir: need 2 <= t <= n <= 255");
  if (!secret.length) throw new Error("shamir: empty secret");
  const shares: Share[] = Array.from({ length: n }, (_, i) => ({ x: i + 1, y: new Uint8Array(secret.length) }));
  const coeffs = new Uint8Array(t);
  for (let b = 0; b < secret.length; b++) {
    coeffs[0] = secret[b]!;
    // Coefficients are uniform over GF(256), zero included. Forcing the top one non-zero would
    // make y != secret for x = 1 when t = 2 and leak information; uniform coefficients make any
    // t-1 shares independent of the secret (perfect secrecy).
    const r = rng(t - 1);
    if (r.length !== t - 1) throw new Error("shamir: rng returned the wrong length");
    coeffs.set(r, 1);
    wipe(r);
    for (const s of shares) s.y[b] = evalPoly(coeffs, s.x);
  }
  wipe(coeffs);
  return shares;
}

/** Lagrange interpolation at x = 0 from at least t shares (all of them are used). */
export function combine(shares: Share[]): Uint8Array {
  if (shares.length < 2) throw new Error("shamir: need at least 2 shares");
  const len = shares[0]!.y.length;
  const xs = new Set<number>();
  for (const s of shares) {
    if (!Number.isInteger(s.x) || s.x < 1 || s.x > 255) throw new Error("shamir: bad share index");
    if (xs.has(s.x)) throw new Error("shamir: the same share was given twice");
    xs.add(s.x);
    if (s.y.length !== len) throw new Error("shamir: shares have different lengths");
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < shares.length; i++) {
    // l_i(0) = Π_{j≠i} x_j / (x_j - x_i); subtraction is XOR.
    let num = 1;
    let den = 1;
    for (let j = 0; j < shares.length; j++) {
      if (i === j) continue;
      num = gfMul(num, shares[j]!.x);
      den = gfMul(den, shares[j]!.x ^ shares[i]!.x);
    }
    const li = gfDiv(num, den);
    const yi = shares[i]!.y;
    for (let b = 0; b < len; b++) out[b] = out[b]! ^ gfMul(yi[b]!, li);
  }
  return out;
}
