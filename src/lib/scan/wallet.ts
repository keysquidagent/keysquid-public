/**
 * Crypto wallet secrets for the scanners: EVM private keys, Solana keypairs,
 * Bitcoin private keys (WIF and extended keys) and BIP39 seed phrases.
 *
 * A leaked wallet key can't be rotated like an API key: bots sweep funded
 * wallets within minutes, and the only fix is moving the funds to a new
 * wallet. So these rules aim for precision: every match is validated
 * (checksums, key ranges, wordlist and BIP39 checksum) before it's reported.
 */
import { createHash } from "node:crypto";
import { BIP39_ENGLISH } from "./bip39-english";

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest();

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map([...B58].map((c, i) => [c, i]));

/** Base58 decode; null on a bad character. */
export function base58Decode(s: string): Uint8Array | null {
  let n = 0n;
  for (const c of s) {
    const v = B58_MAP.get(c);
    if (v === undefined) return null;
    n = n * 58n + BigInt(v);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const c of s) {
    if (c !== "1") break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

/** Base58Check: payload with a valid 4-byte double-SHA256 checksum, or null. */
export function base58Check(s: string): Uint8Array | null {
  const b = base58Decode(s);
  if (!b || b.length < 5) return null;
  const payload = b.subarray(0, b.length - 4);
  const sum = sha256(sha256(payload)).subarray(0, 4);
  for (let i = 0; i < 4; i++) if (sum[i] !== b[b.length - 4 + i]) return null;
  return payload;
}

// secp256k1 group order: a valid private key is 1 .. n-1.
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export function isSecp256k1Key(hex: string): boolean {
  const h = hex.replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(h)) return false;
  const n = BigInt("0x" + h);
  return n > 0n && n < SECP256K1_N;
}

/** The default accounts of Hardhat and Anvil: public test keys, never real funds. */
/** The 20 default Hardhat/Anvil accounts (from "test test … junk"): public test keys, shown as "review". */
const KNOWN_TEST_KEYS = new Set([
  "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  "7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
  "47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
  "8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
  "92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
  "dbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
  "2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
  "f214f2b2cd398c806f84e317254e0f0b801d0643303237d97a22a48e01628897",
  "701b615bbdfb9de65240bc28bd21bbc0d996645a3dd57e7b12bc2bdf6f192c82",
  "a267530f49f8280200edf313ee7af6b827f2a8bce2897751d06a843f644967b1",
  "47c99abed3324a2707c28affff1267e45918ec8c3f20b8aa892e8b065d2942dd",
  "c526ee95bf44d8fc405a158bb884d9d1238d99f0612e9f33d006bb0789009aaa",
  "8166f546bab6da521a8369cab06c5d2b9e46670292d85c875ee9ec20e84ffb61",
  "ea6c44ac03bff858b476bba40716402b03e41b8e97e276d1baec7c37d42484a0",
  "689af8efa8c651a91ad287602527f3af2fe9f6501a7ac4b061667b5a93e037fd",
  "de9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0",
  "df57089febbacf7ba0bc227dafbffa9fc08a93fdc68e1e42411a14efcf23656e",
]);
export const isKnownTestKey = (hex: string) => KNOWN_TEST_KEYS.has(hex.replace(/^0x/i, "").toLowerCase());

/** WIF: 0x80 (mainnet) or 0xef (testnet), 32-byte key, optional 0x01 compression flag. */
export function wifNetwork(s: string): "mainnet" | "testnet" | null {
  const p = base58Check(s);
  if (!p) return null;
  if (!(p.length === 33 || (p.length === 34 && p[33] === 1))) return null;
  if (p[0] === 0x80) return "mainnet";
  if (p[0] === 0xef) return "testnet";
  return null;
}

/** BIP32 extended private key (xprv/yprv/zprv and testnet tprv/uprv/vprv): 78-byte payload with a 0x00 key prefix. */
export function isExtendedPrivateKey(s: string): boolean {
  const p = base58Check(s);
  return !!p && p.length === 78 && p[45] === 0;
}

/** A Solana keypair as the CLI writes it: a JSON array of 64 bytes. */
export function isSolanaByteArray(s: string): boolean {
  const nums = s.replace(/[[\]\s]/g, "").split(",");
  if (nums.length !== 64) return false;
  const bytes = nums.map(Number);
  if (!bytes.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) return false;
  return new Set(bytes).size > 16; // not a zeroed or patterned test array
}

/** A base58 Solana secret key: decodes to 64 bytes. */
export function isSolanaBase58Secret(s: string): boolean {
  const b = base58Decode(s);
  return !!b && b.length === 64;
}

const WORD_INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i]));
const PHRASE_LENGTHS = [24, 21, 18, 15, 12];

/** True when the words form a valid BIP39 mnemonic: all in the list, and the checksum bits match. */
export function isBip39Mnemonic(words: string[]): boolean {
  if (!PHRASE_LENGTHS.includes(words.length)) return false;
  const idx = words.map((w) => WORD_INDEX.get(w));
  if (idx.some((i) => i === undefined)) return false;
  let bits = "";
  for (const i of idx as number[]) bits += i.toString(2).padStart(11, "0");
  const csLen = words.length / 3; // ENT/32
  const entBits = bits.slice(0, bits.length - csLen);
  const ent = new Uint8Array(entBits.length / 8);
  for (let i = 0; i < ent.length; i++) ent[i] = parseInt(entBits.slice(i * 8, i * 8 + 8), 2);
  const hashBits = [...sha256(ent)].map((b) => b.toString(2).padStart(8, "0")).join("");
  return hashBits.slice(0, csLen) === bits.slice(bits.length - csLen);
}

/** Public test mnemonics (the BIP39 test vector and Hardhat's default): known to everyone, never real funds. */
const KNOWN_TEST_MNEMONICS = new Set([
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "test test test test test test test test test test test junk",
]);
export const isKnownTestMnemonic = (v: string) => KNOWN_TEST_MNEMONICS.has(findMnemonic(v) ?? "");

/** Finds a valid mnemonic of 12 to 24 words inside a run of lowercase words. */
export function findMnemonic(text: string): string | null {
  const words = text.trim().split(/\s+/);
  for (const len of PHRASE_LENGTHS) {
    for (let i = 0; i + len <= words.length; i++) {
      const w = words.slice(i, i + len);
      if (isBip39Mnemonic(w)) return w.join(" ");
    }
  }
  return null;
}

export type WalletRule = {
  id: string;
  name: string;
  re: RegExp;
  group?: number;
  check: (value: string) => boolean;
};

/** Variable names developers use for wallet keys; required for the plain-hex formats so hashes don't match. */
const EVM_KEY_NAME = String.raw`(?:priv(?:ate)?[_-]?key|pk|deployer[_-]?key|signer[_-]?key|wallet[_-]?key|eth(?:ereum)?[_-]?key|evm[_-]?key|owner[_-]?key|account[_-]?key|secret[_-]?key|mnemonic)`;

export const WALLET_RULES: WalletRule[] = [
  {
    id: "seed-phrase",
    name: "Crypto seed phrase (BIP39)",
    re: /\b((?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})\b/,
    check: (v) => findMnemonic(v) !== null,
  },
  {
    id: "evm-private-key",
    name: "Ethereum / EVM private key",
    re: new RegExp(String.raw`${EVM_KEY_NAME}["']?\s*[:=]\s*["']?(?:0x)?([0-9a-fA-F]{64})\b`, "i"),
    check: isSecp256k1Key,
  },
  {
    id: "bitcoin-wif",
    name: "Bitcoin private key (WIF)",
    re: /\b([5KL9c][1-9A-HJ-NP-Za-km-z]{50,51})\b/,
    check: (v) => wifNetwork(v) !== null,
  },
  {
    id: "bitcoin-xprv",
    name: "Bitcoin extended private key",
    re: /\b([xtyzuv]prv[1-9A-HJ-NP-Za-km-z]{100,112})\b/,
    check: isExtendedPrivateKey,
  },
  {
    id: "solana-keypair",
    name: "Solana keypair",
    re: /(\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\])/,
    check: isSolanaByteArray,
  },
  {
    id: "solana-secret-key",
    name: "Solana private key",
    re: /(?:sol(?:ana)?[_-]?(?:priv(?:ate)?[_-]?|secret[_-]?)?key|secret[_-]?key|priv(?:ate)?[_-]?key|keypair)["']?\s*[:=]\s*["']?([1-9A-HJ-NP-Za-km-z]{86,88})\b/i,
    check: isSolanaBase58Secret,
  },
];

export const WALLET_RULE_IDS = new Set(WALLET_RULES.map((r) => r.id));

/** What to do, in plain English, shown with every wallet finding. */
export const WALLET_NOTE =
  "A wallet key can't be rotated. If this wallet holds or will hold funds, create a new wallet now and move everything to it, then remove the key from the code and its history. Bots watch public code and drain funded wallets within minutes.";
