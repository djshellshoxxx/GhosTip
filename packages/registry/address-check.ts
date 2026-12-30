import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { schnorr } from '@noble/curves/secp256k1.js';
import {
  base58,
  base58xmr,
  base58xrp,
  bech32,
  bech32m,
  createBase58check,
  hex,
} from '@scure/base';
import { SUPPORTED_PAIRS, getNetwork, getSupportedPair } from './networks.ts';
import {
  MAX_ADDRESS_INPUT_LENGTH,
  MAX_MEMO_INPUT_LENGTH,
  URI_TEXT_FORBIDDEN,
} from './text-safety.ts';
import type { ReceivingTarget, ValidationResult } from './types.ts';

const b58check = createBase58check(sha256);
const trimStr = (v: unknown) => (typeof v === 'string' ? v.trim() : '');
const isAllZero = (a: Uint8Array | number[]) => a.every((b) => b === 0);
const xbad = (error: string) => ({ valid: false as const, error });
const bad = (error: string, warnings: string[] = []): ValidationResult => ({ valid: false, error, warnings });
const good = (
  normalizedAddress: string,
  addressType: string,
  warnings: string[] = [],
  embeddedDestinationTag?: number
): ValidationResult =>
  embeddedDestinationTag === undefined
    ? { valid: true, normalizedAddress, addressType, warnings }
    : { valid: true, normalizedAddress, addressType, embeddedDestinationTag, warnings };

const SECRET_PATTERNS: ReadonlyArray<{ label: string; test: (s: string) => boolean }> = [
  {
    label: 'BIP39/Monero mnemonic seed phrase',
    test: (s) => {
      const words = s.split(/\s+/);
      return (
        (words.length === 12 || words.length === 15 || words.length === 18 || words.length === 24 || words.length === 25) &&
        words.every((w) => /^[a-zA-Z]{3,15}$/.test(w))
      );
    },
  },
  { label: 'Bitcoin/Dogecoin WIF private key', test: (s) => /^[5KLQ6][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(s) },
  { label: 'Extended private key (xprv/yprv/zprv/tprv)', test: (s) => /^(?:xprv|yprv|zprv|tprv|uprv|vprv)[1-9A-HJ-NP-Za-km-z]{90,}$/.test(s) },
  { label: 'Nostr nsec private key', test: (s) => /^nsec1[02-9ac-hj-np-z]{58}$/i.test(s) },
  { label: 'Solana JSON secret key array', test: (s) => /^\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]$/.test(s) },
  { label: 'XRPL family seed', test: (s) => /^s(?:Ed[1-9A-HJ-NP-Za-km-z]{26,28}|[1-9A-HJ-NP-Za-km-z]{28})$/.test(s) },
  {
    label: 'Ethereum V3 keystore JSON',
    // Two linear scans instead of one `[\s\S]*` pattern, which is quadratic on repeated "crypto": prefixes.
    test: (s) => {
      const m = /"crypto"\s*:/i.exec(s);
      return m !== null && /"ciphertext"\s*:/i.test(s.slice(m.index));
    },
  },
  { label: 'Raw 32-byte hex private key', test: (s) => /^(?:0x)?[0-9a-fA-F]{64}$/.test(s) },
  {
    label: 'PEM private key header',
    // Bounded repetition: every start position costs O(1), so the scan is linear (the old `\s+[A-Z0-9 ]*` form was quadratic).
    test: (s) => /BEGIN[ \t]{1,8}(?:[A-Z0-9]{1,16}[ \t]{1,8}){0,4}PRIVATE[ \t]{1,8}KEY/i.test(s),
  },
];

/** Only the first SECRET_SCAN_LIMIT characters are inspected: no real key, seed or keystore header is longer than this. */
const SECRET_SCAN_LIMIT = 4096;

export function detectSecretInput(raw: string): { detected: boolean; reason?: string } {
  const full = typeof raw === 'string' ? raw : String(raw ?? '');
  const value = (full.length > SECRET_SCAN_LIMIT ? full.slice(0, SECRET_SCAN_LIMIT) : full).trim();
  if (!value) return { detected: false };
  for (const rule of SECRET_PATTERNS) {
    if (rule.test(value)) {
      return { detected: true, reason: `Refused potential secret material (${rule.label}). Never paste private keys or seed phrases.` };
    }
  }
  return { detected: false };
}

export function toEip55Checksum(addressLowerHex40: string): string {
  const lower = addressLowerHex40.toLowerCase().replace(/^0x/, '');
  const hashHex = hex.encode(keccak_256(new TextEncoder().encode(lower)));
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const ch = lower[i]!;
    out += parseInt(hashHex[i]!, 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

/**
 * Human hint naming the chain an address most likely belongs to, so a wrong-network or
 * wrong-chain paste fails with an actionable error instead of a bare "invalid checksum".
 */
const FOREIGN_BASE58_VERSIONS: ReadonlyMap<number, string> = new Map([
  [0x00, 'Bitcoin mainnet P2PKH'],
  [0x05, 'Bitcoin mainnet P2SH'],
  [0x6f, 'Bitcoin testnet P2PKH'],
  [0xc4, 'Bitcoin testnet P2SH address (Dogecoin testnet shares this version byte)'],
  [0x1e, 'Dogecoin mainnet P2PKH'],
  [0x16, 'Dogecoin mainnet P2SH'],
  [0x71, 'Dogecoin testnet P2PKH'],
  [0x30, 'Litecoin P2PKH'],
  [0x32, 'Litecoin P2SH'],
  [0x3a, 'Litecoin testnet P2SH'],
  [0x4c, 'Dash P2PKH'],
  [0x10, 'Dash P2SH'],
  [0x41, 'TRON'],
]);

function describeForeignBase58(ver: number): string {
  const hint = FOREIGN_BASE58_VERSIONS.get(ver);
  if (!hint) return '';
  return ` (this looks like a ${hint}${hint.includes('address') ? '' : ' address'})`;
}

const FOREIGN_BECH32_HRPS: ReadonlyMap<string, string> = new Map([
  ['bc', 'Bitcoin mainnet SegWit'],
  ['tb', 'Bitcoin testnet SegWit'],
  ['bcrt', 'Bitcoin regtest SegWit'],
  ['ltc', 'Litecoin SegWit'],
  ['tltc', 'Litecoin testnet SegWit'],
  ['bnb', 'BNB Beacon Chain'],
  ['cosmos', 'Cosmos'],
]);

function describeForeignBech32(addr: string): string | undefined {
  const lower = addr.toLowerCase();
  // Bitcoin Cash CashAddr is written "bitcoincash:q..." (colon, not a Bech32 "1" separator).
  if (/^(?:bitcoincash|bchtest|ecash):[qpzr][02-9ac-hj-np-z]{10,}$/.test(lower)) return 'Bitcoin Cash CashAddr';
  if (addr !== lower && addr !== addr.toUpperCase()) return undefined;
  const sep = lower.lastIndexOf('1');
  if (sep <= 0) return undefined;
  const hrp = lower.slice(0, sep);
  if (!/^[a-z]{1,16}$/.test(hrp) || !/^[02-9ac-hj-np-z]{6,}$/.test(lower.slice(sep + 1))) return undefined;
  return FOREIGN_BECH32_HRPS.get(hrp);
}

const BITCOIN_EATER_ADDRESS = '1BitcoinEaterAddressDontSendf59kuE';
const UNSPENDABLE_ZERO_HASH_ERROR =
  'This is the unspendable null address (its key hash is all zeros); nobody can ever spend funds sent there.';

export function validateBtcAddress(address: string, testnet: boolean): ValidationResult {
  const addr = trimStr(address);

  // Bech32 / Bech32m (SegWit v0 / Taproot v1)
  const lower = addr.toLowerCase();
  if (lower.startsWith('bc1') || lower.startsWith('tb1') || lower.startsWith('bcrt1')) {
    if (addr !== lower && addr !== addr.toUpperCase()) return bad('Mixed-case Bech32 address is invalid.');
    const expectedHrp = testnet ? 'tb' : 'bc';
    try {
      let decoded: { prefix: string; words: number[] };
      let encoding: 'bech32' | 'bech32m';
      try {
        decoded = bech32.decode(lower as `${string}1${string}`);
        encoding = 'bech32';
      } catch {
        decoded = bech32m.decode(lower as `${string}1${string}`);
        encoding = 'bech32m';
      }
      if (decoded.prefix !== expectedHrp) {
        return bad(`Bitcoin network mismatch: expected ${expectedHrp}1... (${testnet ? 'testnet' : 'mainnet'}), got ${decoded.prefix}1...`);
      }
      const witnessVersion = decoded.words[0];
      if (witnessVersion === undefined || witnessVersion > 16) return bad('Invalid Bitcoin SegWit witness version.');
      if (witnessVersion > 1) return bad(`Unsupported Bitcoin witness version v${witnessVersion}; only SegWit v0 and Taproot v1 are supported.`);
      if (witnessVersion === 0 && encoding !== 'bech32') return bad('SegWit v0 addresses must use Bech32 (not Bech32m).');
      if (witnessVersion >= 1 && encoding !== 'bech32m') return bad('SegWit v1+ (Taproot) addresses must use Bech32m (BIP350).');
      const program = bech32.fromWords(decoded.words.slice(1));
      if (program.length < 2 || program.length > 40) return bad('Invalid witness program length.');
      if (isAllZero(program)) return bad(UNSPENDABLE_ZERO_HASH_ERROR);
      if (witnessVersion === 0 && program.length !== 20 && program.length !== 32) {
        return bad('SegWit v0 witness program must be 20 or 32 bytes.');
      }
      if (witnessVersion === 1) {
        if (program.length !== 32) return bad('Taproot v1 witness program must be 32 bytes.');
        // BIP-341: Taproot v1 output keys must be valid x-only secp256k1 points (0 < x < p and x^3 + 7 is a QR mod p);
        // off-curve 32-byte programs fail lift_x(q) and are provably unspendable.
        let x = 0n;
        for (const b of program) x = (x << 8n) | BigInt(b);
        try {
          schnorr.utils.lift_x(x).assertValidity();
        } catch {
          return bad('Invalid Taproot v1 address: witness program is not a valid x-only secp256k1 curve point and is provably unspendable.');
        }
      }
      return good(lower, witnessVersion === 0 ? (program.length === 20 ? 'p2wpkh' : 'p2wsh') : 'p2tr');
    } catch {
      return bad('Invalid Bitcoin Bech32/Bech32m checksum or encoding.');
    }
  }

  const foreignBech32 = describeForeignBech32(addr);
  if (foreignBech32) {
    return bad(`This is a ${foreignBech32} address, not a Bitcoin ${testnet ? 'testnet (tb1...)' : 'mainnet (bc1...)'} address.`);
  }

  // Base58Check (P2PKH / P2SH)
  try {
    const decoded = b58check.decode(addr);
    if (decoded.length !== 21) return bad('Invalid Bitcoin Base58Check payload length.');
    const ver = decoded[0]!;
    if (!(testnet ? [0x6f, 0xc4] : [0x00, 0x05]).includes(ver)) {
      return bad(`Bitcoin Base58 version byte 0x${ver.toString(16)}${describeForeignBase58(ver)} does not match ${testnet ? 'testnet' : 'mainnet'}.`);
    }
    if (addr === BITCOIN_EATER_ADDRESS) {
      return bad('This is the well-known Bitcoin Eater burn address; nobody holds its key and funds sent there are permanently lost.');
    }
    if (isAllZero(decoded.slice(1))) return bad(UNSPENDABLE_ZERO_HASH_ERROR);
    return good(addr, ver === 0x00 || ver === 0x6f ? 'p2pkh' : 'p2sh');
  } catch {
    return bad('Invalid Bitcoin address checksum or format.');
  }
}

export function validateDogeAddress(address: string, testnet: boolean): ValidationResult {
  const addr = trimStr(address);
  const foreignBech32 = describeForeignBech32(addr);
  if (foreignBech32) {
    return bad(`This is a ${foreignBech32} address, not a Dogecoin address (Dogecoin has no Bech32 format).`);
  }
  try {
    const decoded = b58check.decode(addr);
    if (decoded.length !== 21) return bad('Invalid Dogecoin Base58Check length.');
    const ver = decoded[0]!;
    if (!(testnet ? [0x71, 0xc4] : [0x1e, 0x16]).includes(ver)) {
      return bad(`Dogecoin address prefix byte 0x${ver.toString(16)}${describeForeignBase58(ver)} does not match ${testnet ? 'testnet' : 'mainnet'}.`);
    }
    if (isAllZero(decoded.slice(1))) return bad(UNSPENDABLE_ZERO_HASH_ERROR);
    return good(addr, ver === 0x1e || ver === 0x71 ? 'p2pkh' : 'p2sh');
  } catch {
    return bad('Invalid Dogecoin Base58Check checksum or format.');
  }
}

const EVM_PRECOMPILE_MAX = 0x11n;

export function validateEvmAddress(address: string): ValidationResult {
  const addr = trimStr(address);
  const warnings: string[] = [];
  if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) return bad('EVM address must be 0x followed by 40 hexadecimal characters.');
  const lower = addr.toLowerCase();
  if (lower === '0x0000000000000000000000000000000000000000' || lower === '0x000000000000000000000000000000000000dead') {
    return bad('Burn or zero EVM address is prohibited as a receiving destination.');
  }
  // 0x01..0x11 are protocol precompiles (ecrecover ... BLS12-381, EIP-2537): no key controls them, funds sent there are lost.
  const asNumber = BigInt(lower);
  if (asNumber >= 1n && asNumber <= EVM_PRECOMPILE_MAX) {
    return bad('This is a reserved EVM precompile address (0x01 to 0x11); no one controls it and funds sent there are lost.');
  }
  const checksummed = toEip55Checksum(lower);
  const isAllLower = addr === lower;
  const isAllUpper = addr === '0x' + lower.slice(2).toUpperCase();
  if (!isAllLower && !isAllUpper && addr !== checksummed) {
    return bad('Invalid EIP-55 mixed-case checksum. Verify every character of the address.');
  }
  if (isAllLower || isAllUpper) {
    warnings.push(`Address lacks EIP-55 mixed-case checksum; normalized to ${checksummed}.`);
  }
  return good(checksummed, 'evm-eoa-or-contract', warnings);
}

// Mainnet: 18 (0x12) standard, 19 (0x13) integrated, 42 (0x2a) subaddress
// Stagenet: 24 (0x18) standard, 25 (0x19) integrated, 36 (0x24) subaddress
// Testnet: 53 (0x35) standard, 54 (0x36) integrated, 63 (0x3f) subaddress (recognized only to give a precise error)
const XMR_TYPES = ['standard', 'integrated', 'subaddress'] as const;
const XMR_PREFIX_MAP: Readonly<Record<number, readonly [number, number, number]>> = {
  0x12: [0, 0, 69],
  0x13: [0, 1, 77],
  0x2a: [0, 2, 69],
  0x18: [1, 0, 69],
  0x19: [1, 1, 77],
  0x24: [1, 2, 69],
  0x35: [2, 0, 69],
  0x36: [2, 1, 77],
  0x3f: [2, 2, 69],
};

export function validateXmrAddress(address: string, testnet: boolean): ValidationResult {
  const addr = trimStr(address);
  const warnings: string[] = [];
  if (addr.length !== 95 && addr.length !== 106) {
    return bad('Monero address must be 95 characters (standard/subaddress) or 106 characters (integrated).');
  }
  try {
    const decoded = base58xmr.decode(addr);
    if (decoded.length !== 69 && decoded.length !== 77) return bad('Invalid Monero decoded payload length.');
    const payload = decoded.slice(0, -4);
    const checksum = decoded.slice(-4);
    const expectedChecksum = keccak_256(payload).slice(0, 4);
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== expectedChecksum[i]) return bad('Invalid Monero Keccak-256 address checksum.');
    }
    const prefix = payload[0]!;
    const meta = XMR_PREFIX_MAP[prefix];
    if (!meta || meta[2] !== decoded.length) {
      return bad(`Unsupported or malformed Monero prefix byte 0x${prefix.toString(16)}.`);
    }
    if (meta[0] === 2) {
      return bad('Monero testnet addresses are not supported; use a mainnet (4.../8...) or stagenet address.');
    }
    if ((testnet && meta[0] !== 1) || (!testnet && meta[0] !== 0)) {
      return bad(`Monero network mismatch: expected ${testnet ? 'stagenet' : 'mainnet'} address.`);
    }
    // Verify both 32-byte public spend & view keys are valid non-identity, torsion-free Ed25519 curve points
    try {
      const spendPt = ed25519.Point.fromBytes(payload.slice(1, 33));
      const viewPt = ed25519.Point.fromBytes(payload.slice(33, 65));
      if (
        spendPt.equals(ed25519.Point.ZERO) ||
        viewPt.equals(ed25519.Point.ZERO) ||
        !spendPt.isTorsionFree() ||
        !viewPt.isTorsionFree()
      ) {
        return bad('Monero spend or view public key failed Ed25519 prime-order subgroup check.');
      }
    } catch {
      return bad('Monero spend or view public key is not a valid Ed25519 curve point.');
    }
    const kind = XMR_TYPES[meta[1]]!;
    if (kind === 'standard') {
      warnings.push('Monero primary address detected; prefer a unique subaddress (8...) per campaign or storefront to limit address correlation.');
    } else if (kind === 'integrated') {
      warnings.push('Monero integrated address embeds an 8-byte payment ID shared by every donor; prefer a unique subaddress (8...) so payments stay unlinkable.');
    }
    return good(addr, kind, warnings);
  } catch {
    return bad('Invalid Monero Cryptonote Base58 encoding.');
  }
}

export function validateSolAddress(address: string): ValidationResult {
  const addr = trimStr(address);
  const warnings: string[] = [];
  if (addr.length < 32 || addr.length > 44) {
    return bad('Solana address must be a 32-byte Base58 public key (32–44 characters).');
  }
  try {
    const bytes = base58.decode(addr);
    if (bytes.length !== 32) return bad('Solana address must decode to exactly 32 bytes.');
    if (isAllZero(bytes)) return bad('Solana System Program (all-zero) address cannot be a donation destination.');
    let onCurve = true;
    try {
      ed25519.Point.fromBytes(bytes);
    } catch {
      onCurve = false;
      warnings.push('Solana public key is off-curve (PDA); verify this account can receive direct transfers.');
    }
    return good(addr, onCurve ? 'ed25519-account' : 'pda-offcurve', warnings);
  } catch {
    return bad('Invalid Solana Base58 encoding.');
  }
}

/**
 * Solana Pay `reference` values are "base58-encoded 32-byte arrays" that "may or may not be a valid Ed25519
 * public key" (https://docs.solanapay.com/spec#reference), so unlike a recipient they may be off-curve or
 * all-zero. Anything that is not exactly 32 decoded bytes is rejected.
 */
export function validateSolanaPayReference(value: string): { valid: boolean; error?: string } {
  if (typeof value !== 'string' || value.length < 32 || value.length > 44) {
    return xbad('Solana Pay reference must be a base58-encoded 32-byte array (32-44 characters).');
  }
  try {
    if (base58.decode(value).length !== 32) return xbad('Solana Pay reference must decode to exactly 32 bytes.');
  } catch {
    return xbad('Solana Pay reference is not valid base58.');
  }
  return { valid: true };
}

export function validateXrpDestinationTag(tagRaw: string | undefined): { valid: boolean; tag?: number; error?: string } {
  if (tagRaw === undefined || tagRaw === null) return { valid: true };
  if (typeof tagRaw !== 'string') return xbad('XRP destination tag must be a string of digits (0 to 4294967295).');
  const s = tagRaw.trim();
  if (s === '') return { valid: true };
  if (!/^(?:0|[1-9]\d{0,9})$/.test(s)) return xbad('XRP destination tag must be an unsigned 32-bit integer (0 to 4294967295).');
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) return xbad('XRP destination tag exceeds uint32 maximum (4294967295).');
  return { valid: true, tag: n };
}

export function decodeXrpCanonicalAccount(
  address: string,
  testnet: boolean
): {
  valid: boolean;
  accountIdHex?: string;
  embeddedDestinationTag?: number;
  addressType?: 'classic' | 'x-address';
  error?: string;
} {
  if (typeof address !== 'string') return xbad('XRP address must be a string.');
  try {
    const raw = base58xrp.decode(address.trim());
    if (raw.length !== 25 && raw.length !== 35) {
      return xbad('XRP address must be a Classic r-address (25 bytes) or X-Address (35 bytes).');
    }
    const payload = raw.slice(0, -4);
    const checksum = raw.slice(-4);
    const expected = sha256(sha256(payload)).slice(0, 4);
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== expected[i]) return xbad('Invalid XRP Ledger double-SHA256 address checksum.');
    }

    if (raw.length === 25) {
      if (payload[0] !== 0x00) return xbad('Invalid XRP Classic address version byte.');
      const accountId = payload.slice(1);
      if (isAllZero(accountId)) return xbad('XRP zero account cannot be used as a receiving address.');
      return { valid: true, accountIdHex: hex.encode(accountId), addressType: 'classic' };
    }

    // X-Address (35 bytes, XLS-5d): prefix 0x05 0x44 (mainnet, "X...") or 0x04 0x93 (testnet/devnet, "T...")
    const isXMain = payload[0] === 0x05 && payload[1] === 0x44;
    const isXTest = payload[0] === 0x04 && payload[1] === 0x93;
    if (!isXMain && !isXTest) return xbad('Invalid XRP X-Address prefix bytes.');
    if (isXTest !== testnet) {
      return xbad(`XRP X-Address network mismatch: expected ${testnet ? 'testnet (T...)' : 'mainnet (X...)'}.`);
    }
    const accountId = payload.slice(2, 22);
    if (isAllZero(accountId)) return xbad('XRP X-Address zero account cannot be used as a receiving address.');
    const flag = payload[22]!;
    if (flag !== 0x00 && flag !== 0x01) return xbad('Unsupported XRP X-Address tag flag.');
    if (flag === 0x00 && !isAllZero(payload.slice(23, 27))) {
      return xbad('Malformed XRP X-Address: non-zero tag bytes with flag 0x00.');
    }
    if (!isAllZero(payload.slice(27, 31))) {
      return xbad('Malformed XRP X-Address: non-zero reserved trailing bytes.');
    }
    const embeddedDestinationTag =
      flag === 0x01 ? (payload[23]! | (payload[24]! << 8) | (payload[25]! << 16) | (payload[26]! << 24)) >>> 0 : undefined;
    return { valid: true, accountIdHex: hex.encode(accountId), embeddedDestinationTag, addressType: 'x-address' };
  } catch {
    return xbad('Invalid XRP Base58 encoding or checksum.');
  }
}

/** The account a target pays, whatever its spelling: an XRP X-address and its classic r-address give the same value (tags are compared apart). */
export const accountOf = (t: { assetId: string; networkId: string; address: string }): string =>
  (t.assetId === 'XRP' && decodeXrpCanonicalAccount(t.address, getNetwork(t.networkId)?.testnet === true).accountIdHex) || t.address;

/**
 * XRPL special accounts (https://xrpl.org/docs/concepts/accounts/addresses): blackholes derived from no key, and the
 * genesis account whose secret is the public string "masterpassphrase". Decoded lazily to account-ID hex so an
 * X-address wrapping one of them is refused too.
 */
const XRPL_SPECIAL_R_ADDRESSES: ReadonlyArray<[string, string]> = [
  ['rrrrrrrrrrrrrrrrrrrrBZbvji', 'ACCOUNT_ONE blackhole'],
  ['rrrrrrrrrrrrrrrrrNAMEtxvNvQ', 'name-reservation blackhole'],
  ['rrrrrrrrrrrrrrrrrrrn5RM1rHd', 'NaN-address blackhole'],
  ['rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', 'genesis account (its secret is the publicly known "masterpassphrase")'],
];
let xrplSpecialCache: Map<string, string> | undefined;
function xrplSpecialAccounts(): Map<string, string> {
  if (!xrplSpecialCache) {
    const m = new Map<string, string>();
    for (const [rAddr, label] of XRPL_SPECIAL_R_ADDRESSES) {
      const d = decodeXrpCanonicalAccount(rAddr, false);
      if (d.valid && d.accountIdHex) m.set(d.accountIdHex, label);
    }
    xrplSpecialCache = m;
  }
  return xrplSpecialCache;
}

export function validateXrpAddress(target: ReceivingTarget, testnet: boolean): ValidationResult {
  const warnings: string[] = [];
  if (!target || typeof target !== 'object' || typeof target.address !== 'string') return bad('XRP address must be a string.');
  const addr = target.address.trim();
  const tagCheck = validateXrpDestinationTag(target.destinationTag);
  if (!tagCheck.valid) return bad(tagCheck.error!);
  const decoded = decodeXrpCanonicalAccount(addr, testnet);
  if (!decoded.valid) return bad(decoded.error!);
  const special = decoded.accountIdHex !== undefined ? xrplSpecialAccounts().get(decoded.accountIdHex) : undefined;
  if (special) return bad(`This is the XRP Ledger ${special}; funds sent there are lost or can be taken by anyone.`);
  const requireTag = target.requireDestinationTag === true;
  const reqTagLead = 'A destination tag is required for this XRP recipient (exchange/custodial deposit); ';
  const noTagWarning =
    'No destination tag is set. If this XRP address belongs to an exchange or custodial service, a destination tag is required; payments without it can be lost or credited to no one.';
  if (decoded.addressType === 'classic') {
    if (requireTag && tagCheck.tag === undefined) return bad(`${reqTagLead}none was provided.`);
    if (tagCheck.tag === undefined) warnings.push(noTagWarning);
    return good(addr, 'classic', warnings, tagCheck.tag);
  }

  const embeddedTag = decoded.embeddedDestinationTag;
  if (tagCheck.tag !== undefined && embeddedTag !== undefined && tagCheck.tag !== embeddedTag) {
    return bad(`Conflicting destination tag: X-Address encodes ${embeddedTag}, explicit tag is ${tagCheck.tag}.`);
  }
  if (tagCheck.tag !== undefined && embeddedTag === undefined) {
    return bad('X-Address encodes no destination tag; do not supply a separate destination tag with an X-Address.');
  }
  if (requireTag && embeddedTag === undefined) return bad(`${reqTagLead}this X-address embeds none.`);
  if (embeddedTag === undefined) warnings.push(noTagWarning);
  return good(addr, 'x-address', warnings, embeddedTag);
}

export function validateTrxAddress(address: string): ValidationResult {
  const addr = trimStr(address);
  if (!addr.startsWith('T') || addr.length !== 34) {
    return bad('TRON address must be a 34-character Base58Check string starting with T.');
  }
  try {
    const decoded = b58check.decode(addr);
    if (decoded.length !== 21 || decoded[0] !== 0x41) return bad('Invalid TRON address prefix byte (expected 0x41).');
    if (isAllZero(decoded.slice(1))) return bad('Zero TRON address is not allowed.');
    return good(addr, 'tron-base58check');
  } catch {
    return bad('Invalid TRON Base58Check checksum.');
  }
}

const XPUB_MAIN_VERSIONS = new Map<number, string>([[0x0488b21e, 'xpub'], [0x049d7cb2, 'ypub'], [0x04b24746, 'zpub']]);
const XPUB_TEST_VERSIONS = new Map<number, string>([[0x043587cf, 'tpub'], [0x044a5262, 'upub'], [0x045f1cf6, 'vpub']]);
const BIDI_OR_ZW = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

export function validateWatchOnlyExtendedPubKey(raw: string, testnet: boolean): ValidationResult {
  const key = String(raw ?? '').trim();
  if (!key) return bad('Extended public key is required.');
  const secretCheck = detectSecretInput(key);
  if (secretCheck.detected) return bad(secretCheck.reason!);
  if (BIDI_OR_ZW.test(key) || /[\s]|[^\x21-\x7e]/.test(key)) {
    return bad('Extended public key contains disallowed whitespace, BiDi, or non-ASCII characters.');
  }
  try {
    const decoded = b58check.decode(key);
    if (decoded.length !== 78) return bad('Invalid BIP32 extended public key length (expected 78 bytes).');
    const ver = ((decoded[0]! << 24) | (decoded[1]! << 16) | (decoded[2]! << 8) | decoded[3]!) >>> 0;
    const kind = (testnet ? XPUB_TEST_VERSIONS : XPUB_MAIN_VERSIONS).get(ver);
    if (!kind) {
      return bad(
        `Extended key version 0x${ver.toString(16).padStart(8, '0')} does not match ${testnet ? 'testnet (tpub/upub/vpub)' : 'mainnet (xpub/ypub/zpub)'}.`
      );
    }
    const pubPrefix = decoded[45]!;
    if ((pubPrefix !== 0x02 && pubPrefix !== 0x03) || isAllZero(decoded.slice(46, 78))) {
      return bad('Invalid compressed public key inside extended public key.');
    }
    if (isAllZero(decoded.slice(13, 45))) return bad('Invalid zero chain code inside extended public key.');
    try {
      schnorr.Point.fromBytes(decoded.slice(45, 78)).assertValidity();
    } catch {
      return bad('Extended public key contains invalid secp256k1 curve point.');
    }
    return good(key, `watch-only-${kind}`, [
      'Watch-only extended public key: derive fresh addresses locally or on your own self-hosted node; never expose xpub publicly if privacy matters.',
    ]);
  } catch {
    return bad('Invalid Base58Check encoding for extended public key.');
  }
}

const MEMO_EDGE_PUNCT = /^[\p{P}\p{S}]+|[\p{P}\p{S}]+$/gu;
const LOWER_MNEMONIC_WORD = /^[a-z]{3,15}$/;
const EMBEDDED_RUN_START = /^(?:[a-zA-Z0-9_-]{1,24}[:=][\p{P}\p{S}]{0,4}|[\p{P}\p{S}]{1,4})([a-z]{3,15})$/u;
const EMBEDDED_RUN_END = /^([a-z]{3,15})[\p{P}\p{S}]{1,4}$/u;

/**
 * Detects 12/15/18/24/25-word (any >=12-word contiguous) BIP39/Monero-shaped lowercase word sequences
 * embedded inside a longer memo (e.g. "tip: <12 words>" or "backup (<12 words>) ok"), while avoiding
 * false positives on ordinary prose with capitalization, 1-2-letter words, digits, or punctuation.
 */
function hasEmbeddedMnemonicSequence(tokens: string[]): boolean {
  if (tokens.length < 12) return false;
  let run = 0;
  for (const token of tokens) {
    if (LOWER_MNEMONIC_WORD.test(token)) {
      if (++run >= 12) return true;
      continue;
    }
    if (run > 0 && EMBEDDED_RUN_END.test(token)) {
      if (++run >= 12) return true;
      run = 0;
      continue;
    }
    run = EMBEDDED_RUN_START.test(token) ? 1 : 0;
  }
  return false;
}

/** Memo rule shared by every chain: strings only, bounded, no control/BiDi/invisible characters, no secrets. */
export function checkMemoField(memo: unknown): string | undefined {
  if (memo === undefined || memo === null) return undefined;
  if (typeof memo !== 'string') return 'Memo must be a string.';
  if (memo.length > MAX_MEMO_INPUT_LENGTH) return `Memo is too long (at most ${MAX_MEMO_INPUT_LENGTH} characters).`;
  if (URI_TEXT_FORBIDDEN.test(memo)) {
    return 'Memo contains disallowed control, BiDi, zero-width, or malformed Unicode characters.';
  }
  let secret = detectSecretInput(memo);
  if (!secret.detected) {
    const tokens = memo.trim().split(/\s+/);
    if (tokens.length > 1) {
      for (const token of tokens) {
        if (token.length < 29) continue;
        secret = detectSecretInput(token.replace(MEMO_EDGE_PUNCT, ''));
        if (secret.detected) break;
      }
      if (!secret.detected && hasEmbeddedMnemonicSequence(tokens)) {
        secret = {
          detected: true,
          reason: 'Refused potential secret material (embedded BIP39/Monero mnemonic seed phrase). Never paste private keys or seed phrases.',
        };
      }
    }
  }
  return secret.detected ? `Memo rejected: ${secret.reason}` : undefined;
}

/**
 * Destinations that are syntactically valid but cannot (or must not) receive donations: the allowlisted token
 * contracts/mints themselves (tokens sent to a token contract are locked forever), Solana programs and the
 * incinerator, TRON low-range precompile-style accounts. Kept out of validateEvmAddress/validateSolAddress because
 * wallet hand-off legitimately validates a token contract as a transaction `to`.
 */
const SOLANA_RESERVED_ADDRESSES: ReadonlyMap<string, string> = new Map([
  ['TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 'the SPL Token program'],
  ['TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb', 'the SPL Token-2022 program'],
  ['ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL', 'the Associated Token Account program'],
  ['1nc1nerator11111111111111111111111111111111', 'the Solana incinerator (burn) address'],
]);

const RESERVED_CONTRACTS: Record<'evm' | 'solana' | 'tron', Map<string, string>> = {
  evm: new Map(),
  solana: new Map(),
  tron: new Map(),
};
for (const p of SUPPORTED_PAIRS) {
  if (!p.contractOrMint) continue;
  if (p.namespace === 'erc20') RESERVED_CONTRACTS.evm.set(p.contractOrMint.toLowerCase(), p.assetId);
  else if (p.namespace === 'spl') RESERVED_CONTRACTS.solana.set(p.contractOrMint, p.assetId);
  else if (p.namespace === 'trc20') RESERVED_CONTRACTS.tron.set(p.contractOrMint, p.assetId);
}
const TOKEN_CONTRACT_TAIL = 'token contract itself; funds sent to a token contract are locked forever. Use your own wallet address.';

function reservedDestinationError(family: string, rawAddr: string, result: ValidationResult): string | undefined {
  const normalized = result.normalizedAddress ?? rawAddr;
  if (family === 'evm') {
    const token = RESERVED_CONTRACTS.evm.get(normalized.toLowerCase());
    return token ? `This is the ${token} ${TOKEN_CONTRACT_TAIL}` : undefined;
  }
  if (family === 'solana') {
    const token = RESERVED_CONTRACTS.solana.get(normalized);
    if (token) return `This is the ${token} token mint, not a wallet; funds sent to a mint are lost. Use your own wallet address.`;
    const reserved = SOLANA_RESERVED_ADDRESSES.get(normalized);
    return reserved ? `This is ${reserved}, not a wallet; funds sent there are lost.` : undefined;
  }
  if (family === 'tron') {
    const token = RESERVED_CONTRACTS.tron.get(normalized);
    if (token) return `This is the ${token} ${TOKEN_CONTRACT_TAIL}`;
    try {
      if (isAllZero(b58check.decode(normalized).slice(1, 20))) {
        return 'This TRON address is in the reserved low range (precompile-style accounts); no one controls it and funds sent there are lost.';
      }
    } catch {
      /* syntax already validated */
    }
  }
  return undefined;
}

export function validateAddressForPair(
  assetId: string,
  networkId: string,
  target: ReceivingTarget
): ValidationResult {
  if (target === null || typeof target !== 'object' || target.address === undefined || target.address === null || target.address === '') {
    return bad('Public receiving address is required.');
  }
  if (typeof target.address !== 'string') return bad('Receiving address must be a string.');
  if (target.address.length > MAX_ADDRESS_INPUT_LENGTH) {
    return bad(`Address is too long (at most ${MAX_ADDRESS_INPUT_LENGTH} characters).`);
  }
  const rawAddr = target.address.trim();
  if (!rawAddr) return bad('Public receiving address is required.');
  const memoError = checkMemoField(target.memo);
  if (memoError) return bad(memoError);
  const secretCheck = detectSecretInput(rawAddr);
  if (secretCheck.detected) return bad(secretCheck.reason!);
  if (BIDI_OR_ZW.test(rawAddr)) {
    return bad('Address contains disallowed Unicode BiDi override or zero-width spoofing characters.');
  }
  if (/[\s<>\u0000-\u001f\u007f]|[^\x21-\x7e]/.test(rawAddr)) {
    return bad('Address contains disallowed whitespace, control/HTML, or non-ASCII characters.');
  }

  const pair = getSupportedPair(assetId, networkId);
  if (!pair) return bad(`Asset ${assetId} is not allowlisted on network ${networkId}.`);
  const net = getNetwork(networkId);
  if (!net) return bad(`Unknown network ${networkId}.`);

  // Destination tags exist only on XRPL. Accepting one elsewhere would persist a value no verifier can ever match.
  if (net.family !== 'xrpl') {
    const tagTail = `is only valid for XRP Ledger recipients; ${net.name} does not use destination tags.`;
    if (target.destinationTag !== undefined && target.destinationTag !== null && (typeof target.destinationTag !== 'string' || target.destinationTag.trim() !== '')) {
      return bad(`A destination tag ${tagTail}`);
    }
    if (target.requireDestinationTag === true) return bad(`requireDestinationTag ${tagTail}`);
  }

  let result: ValidationResult;
  switch (net.family) {
    case 'utxo':
      result = net.nativeAsset === 'DOGE' ? validateDogeAddress(rawAddr, net.testnet) : validateBtcAddress(rawAddr, net.testnet);
      break;
    case 'evm':
      result = validateEvmAddress(rawAddr);
      break;
    case 'xmr':
      result = validateXmrAddress(rawAddr, net.testnet);
      break;
    case 'solana':
      result = validateSolAddress(rawAddr);
      break;
    case 'xrpl':
      result = validateXrpAddress(target, net.testnet);
      break;
    case 'tron':
      result = validateTrxAddress(rawAddr);
      break;
  }

  if (result.valid) {
    const reserved = reservedDestinationError(net.family, rawAddr, result);
    if (reserved) return bad(reserved);
    if (pair.issuerFreezeRisk) {
      result.warnings.push(`${pair.assetId} on ${net.name} is an issuer-controlled stablecoin subject to contract freeze/blacklist policy.`);
    }
    if (pair.nonStandardVoidReturn) {
      result.warnings.push(`${pair.assetId} on ${net.name} uses a non-standard ERC-20 transfer (no boolean return value); GhosTip uses direct transfer calldata only.`);
    }
  }
  return result;
}

