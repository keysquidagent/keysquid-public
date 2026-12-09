import { EFF_SHORT_WORDS } from "../tools/wordlist";

/**
 * Password and passphrase generator (CSPRNG, rejection sampling: no modulo
 * bias) and a dependency-free strength estimate for the meter and Health.
 */

export type Rand = (n: number) => Uint8Array;
const webRand: Rand = (n) => crypto.getRandomValues(new Uint8Array(n));

/** Uniform integer in [0, max) by rejection sampling over 32-bit draws. */
export function randInt(max: number, rand: Rand = webRand): number {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new Error("randInt: bad range");
  const limit = Math.floor(2 ** 32 / max) * max;
  for (;;) {
    const b = rand(4);
    const x = ((b[0]! << 24) >>> 0) + (b[1]! << 16) + (b[2]! << 8) + b[3]!;
    if (x < limit) return x % max;
  }
}

export const SETS = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digits: "23456789",
  symbols: "!#$%&*+-=?@^_~",
  lowerAll: "abcdefghijklmnopqrstuvwxyz",
  upperAll: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digitsAll: "0123456789",
};

export type RandomOpts = { length: number; upper: boolean; digits: boolean; symbols: boolean; avoidAmbiguous: boolean };
export const DEFAULT_RANDOM: RandomOpts = { length: 20, upper: true, digits: true, symbols: true, avoidAmbiguous: true };

export function alphabetFor(o: RandomOpts): string[] {
  const a = o.avoidAmbiguous;
  const sets = [a ? SETS.lower : SETS.lowerAll];
  if (o.upper) sets.push(a ? SETS.upper : SETS.upperAll);
  if (o.digits) sets.push(a ? SETS.digits : SETS.digitsAll);
  if (o.symbols) sets.push(SETS.symbols);
  return sets;
}

/** Random password with at least one character from every chosen set. Returns its entropy in bits. */
export function randomPassword(o: RandomOpts = DEFAULT_RANDOM, rand: Rand = webRand): { value: string; bits: number } {
  const sets = alphabetFor(o);
  const length = Math.min(Math.max(Math.round(o.length), Math.max(8, sets.length)), 128);
  const all = sets.join("");
  for (;;) {
    const chars = Array.from({ length }, () => all[randInt(all.length, rand)]!);
    if (sets.every((s) => chars.some((c) => s.includes(c)))) {
      return { value: chars.join(""), bits: Math.floor(length * Math.log2(all.length)) };
    }
  }
}

export type PassphraseOpts = { words: number; separator: string; capitalise: boolean; number: boolean };
export const DEFAULT_PASSPHRASE: PassphraseOpts = { words: 5, separator: "-", capitalise: true, number: true };

export function passphrase(o: PassphraseOpts = DEFAULT_PASSPHRASE, rand: Rand = webRand, list: readonly string[] = EFF_SHORT_WORDS): { value: string; bits: number } {
  const n = Math.min(Math.max(Math.round(o.words), 3), 12);
  const words = Array.from({ length: n }, () => list[randInt(list.length, rand)]!);
  const out = words.map((w) => (o.capitalise ? w[0]!.toUpperCase() + w.slice(1) : w));
  let bits = n * Math.log2(list.length);
  if (o.number) {
    const at = randInt(n, rand);
    out[at] = out[at]! + String(randInt(10, rand));
    bits += Math.log2(10) + Math.log2(n);
  }
  return { value: out.join(o.separator), bits: Math.floor(bits) };
}

// ── Strength estimate ────────────────────────────────────────────────────────

const COMMON = new Set(
  "123456 123456789 12345678 password qwerty 12345 1234567 111111 123123 abc123 1234567890 password1 iloveyou 1q2w3e4r 000000 qwerty123 zaq12wsx dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx 123321 qwertyuiop superman asdfghjkl trustno1 welcome admin admin123 login passw0rd master hello freedom whatever football baseball shadow michael jennifer charlie starwars changeme secret root toor test test123 guest default p@ssw0rd p@ssword summer2024 winter2024 summer2025 winter2025 summer2026 winter2026 password123 qwerty1 abcd1234 welcome1".split(" "),
);
const SEQS = ["abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm", "01234567890", "azertyuiop"];

export type Strength = { score: 0 | 1 | 2 | 3 | 4; bits: number; label: "Very weak" | "Weak" | "Fair" | "Strong" | "Very strong"; warning?: string };

/**
 * Rough guessing entropy: character-pool bits per character, minus penalties
 * for common passwords, repeats, sequences, dictionary-ish words and years.
 * `knownBits` (from the generator) wins when it's given.
 */
export function strength(pw: string, knownBits?: number): Strength {
  let bits = knownBits ?? 0;
  let warning: string | undefined;
  if (knownBits === undefined) {
    if (!pw) return { score: 0, bits: 0, label: "Very weak" };
    const lower = pw.toLowerCase();
    if (COMMON.has(lower) || COMMON.has(lower.replace(/[0-9!@#$%^&*.]+$/, ""))) return { score: 0, bits: 0, label: "Very weak", warning: "This is one of the most common passwords." };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    let effective = 0;
    let prev = "";
    let run = 0;
    for (let i = 0; i < pw.length; i++) {
      const ch = pw[i]!;
      const lc = ch.toLowerCase();
      const isRepeat = ch === prev;
      const isSeq = i > 0 && SEQS.some((s) => s.includes(prev.toLowerCase() + lc));
      run = isRepeat || isSeq ? run + 1 : 0;
      effective += run ? 0.25 : 1;
      prev = ch;
    }
    if (/(19|20)\d\d/.test(pw)) {
      effective -= 2;
      warning = "Years are easy to guess.";
    }
    // Long runs of letters look like words: count each such run as ~one dictionary word (about 14 bits).
    let bitsWords = 0;
    const letterRuns = pw.match(/[A-Za-z]{4,}/g) ?? [];
    let coveredByWords = 0;
    for (const w of letterRuns) {
      if (!/[aeiouy]/i.test(w)) continue;
      coveredByWords += w.length;
      bitsWords += 14;
    }
    const rest = Math.max(effective - coveredByWords, 0);
    bits = Math.min(effective * Math.log2(Math.max(pool, 1)), bitsWords + rest * Math.log2(Math.max(pool, 1)) + (letterRuns.some((w) => /[A-Z]/.test(w[0]!)) ? 1 : 0));
    if (pw.length < 8) warning ??= "Too short.";
    else if (run > 2 && !warning) warning = "Repeats and sequences are easy to guess.";
  }
  bits = Math.max(0, Math.floor(bits));
  const score = (bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4) as Strength["score"];
  return { score, bits, label: (["Very weak", "Weak", "Fair", "Strong", "Very strong"] as const)[score], ...(warning ? { warning } : {}) };
}
