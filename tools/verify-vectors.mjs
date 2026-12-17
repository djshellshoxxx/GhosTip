#!/usr/bin/env node
/**
 * Deterministic verifier for fixtures/vectors/*.json (the portable contract vectors).
 *
 * Offline mode (default, no network, ~0.3 s; also run by tests/contract/verify-vectors.test.mjs):
 *   1. structure: schema ids, kinds, unique ids, provenance fields, pinned-source table well-formed
 *      (40-hex commit in the URL, 64-hex sha256, retrieval date, licence note, no unused entries);
 *   2. independent recomputation: every non-policy address vector is re-decided by a second implementation
 *      written here from the upstream specs, using @scure/base and @noble/hashes directly (NOT
 *      packages/registry): Base58Check, Bech32/Bech32m (BIP-173/350), EIP-55 keccak, Monero Base58 + keccak
 *      checksum, XRPL classic and X-address (prefix, flag, embedded tag), TRON 0x41 Base58Check, Solana
 *      32-byte keys. Amount vectors are recomputed with plain BigInt/string arithmetic and payment-request
 *      vectors have their amount fields and recipient recomputed;
 *   3. policy vectors are NOT recomputed (they encode GhosTip rules, not a standard).
 *
 * Online mode (`--online`, optional, needs network): re-fetches every pinned upstream source from
 * raw.githubusercontent.com at its pinned commit, checks its sha256 against `pinnedSources`, and checks that every
 * `kind: "spec"` vector's input string (or its `source.quote`, for vectors whose input is not a string, such as the
 * empty string or a constant) appears verbatim in its source file. `--cache DIR` stores/reads files
 * (named by sha256, re-hashed on every read) so a second run is offline.
 *
 * Limits, stated honestly: the verbatim check is a substring test, so short numeric amount strings
 * (for example "0.01") match trivially; for those only the arithmetic recomputation carries weight.
 * The independent address model covers address-only validity, network prefixes and X-address tags; it does
 * not model destination-tag range vectors, secret-input detection, or GhosTip allowlists (policy).
 *
 * Usage: node tools/verify-vectors.mjs [--root DIR] [--online] [--cache DIR] [--json]
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { base58, base58check, base58xmr, base58xrp, bech32, bech32m } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const LISTS = ['vectors', 'generate', 'parse', 'parseAmounts', 'formatAmounts', 'registryDecimals'];
const KINDS = new Set(['spec', 'derived', 'policy']);
const EXPECTED_FILES = ['address-validation.json', 'amount-conversion.json', 'eip55-checksum.json', 'payment-uri.json'];

const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
const dsha = (b) => sha256(sha256(b));
const eqBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------------------
// Independent address model (spec-level; network facts from the cited upstream sources)
// ---------------------------------------------------------------------------

const UTXO = {
  'bip122:000000000019d6689c085ae165831e93': { base58: [0x00, 0x05], hrp: 'bc' }, // Bitcoin Core chainparams (main)
  'bip122:000000000933ea01ad0ee984209779ba': { base58: [0x6f, 0xc4], hrp: 'tb' }, // Bitcoin Core chainparams (test)
  'bip122:1a91e3dace36e2be3bf030a65679fe82': { base58: [0x1e, 0x16], hrp: null }, // Dogecoin main: 30 / 22
  'bip122:bb0a78264637406b6360aad926284d54': { base58: [0x71, 0xc4], hrp: null }, // Dogecoin test: 113 / 196
};
const XMR = {
  'monero:mainnet': { std: 18, integrated: 19, sub: 42 },
  'monero:stagenet': { std: 24, integrated: 25, sub: 36 },
};
const XRPL_PREFIX = { 'xrpl:mainnet': [0x05, 0x44], 'xrpl:testnet': [0x04, 0x93] };

const tryDo = (fn) => {
  try {
    return fn();
  } catch {
    return null;
  }
};

function eip55(addr40lower) {
  const hash = hexOf(keccak_256(new TextEncoder().encode(addr40lower)));
  return [...addr40lower].map((c, i) => (parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}

function xrplChecksum(body) {
  return dsha(body).slice(0, 4);
}

function decodeXrpl(address) {
  const raw = tryDo(() => base58xrp.decode(address));
  if (!raw) return null;
  if (raw.length === 25 && raw[0] === 0x00 && eqBytes(raw.slice(21), xrplChecksum(raw.slice(0, 21)))) {
    return { type: 'classic', account: raw.slice(1, 21) };
  }
  if (raw.length === 35 && eqBytes(raw.slice(31), xrplChecksum(raw.slice(0, 31)))) {
    const flag = raw[22];
    const tagBytes = raw.slice(23, 31);
    if (flag > 1) return null;
    if (flag === 0 && tagBytes.some((b) => b !== 0)) return null;
    if (flag === 1 && tagBytes.slice(4).some((b) => b !== 0)) return null;
    const tag = flag === 1 ? tagBytes[0] + tagBytes[1] * 256 + tagBytes[2] * 65536 + tagBytes[3] * 16777216 : undefined;
    return { type: 'x-address', prefix: [raw[0], raw[1]], account: raw.slice(2, 22), tag };
  }
  return null;
}

function encodeXrplClassic(account) {
  const body = new Uint8Array([0x00, ...account]);
  return base58xrp.encode(new Uint8Array([...body, ...xrplChecksum(body)]));
}

/**
 * Independent verdict for (network, address). Returns { valid: boolean, ...facts } or null when this model does
 * not cover the pair. Only the address string is judged: no destination tag, no policy allowlists.
 */
export function independentAddressVerdict(network, address) {
  if (typeof address !== 'string') return null;
  const ns = network.split(':')[0];

  if (ns === 'bip122') {
    const cfg = UTXO[network];
    if (!cfg) return null;
    const b58 = tryDo(() => base58check(sha256).decode(address));
    if (b58) return { valid: b58.length === 21 && cfg.base58.includes(b58[0]) };
    if (cfg.hrp) {
      const lowered = address.toLowerCase();
      for (const [codec, isM] of [[bech32, false], [bech32m, true]]) {
        const d = tryDo(() => codec.decode(lowered, 90));
        if (!d || d.prefix !== cfg.hrp || (address !== lowered && address !== address.toUpperCase())) continue;
        const ver = d.words[0];
        const program = tryDo(() => codec.fromWords(d.words.slice(1)));
        if (!program || ver > 16 || program.length < 2 || program.length > 40) continue;
        if (ver === 0 && (isM || (program.length !== 20 && program.length !== 32))) continue;
        if (ver !== 0 && !isM) continue;
        return { valid: true, witnessVersion: ver };
      }
    }
    return { valid: false };
  }

  if (ns === 'eip155') {
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) return { valid: false };
    const body = address.slice(2);
    const mixed = body !== body.toLowerCase() && body !== body.toUpperCase();
    if (!mixed) return { valid: true };
    return { valid: eip55(body.toLowerCase()) === body };
  }

  if (ns === 'monero') {
    const cfg = XMR[network];
    if (!cfg) return null;
    const raw = tryDo(() => base58xmr.decode(address));
    if (!raw) return { valid: false };
    const okLen = raw.length === 69 || raw.length === 77;
    if (!okLen) return { valid: false };
    const body = raw.slice(0, raw.length - 4);
    if (!eqBytes(raw.slice(-4), keccak_256(body).slice(0, 4))) return { valid: false };
    const net = raw[0];
    const valid = (raw.length === 69 && (net === cfg.std || net === cfg.sub)) || (raw.length === 77 && net === cfg.integrated);
    return { valid };
  }

  if (ns === 'solana') {
    const raw = tryDo(() => base58.decode(address));
    return { valid: Boolean(raw) && raw.length === 32 };
  }

  if (ns === 'tron') {
    const raw = tryDo(() => base58check(sha256).decode(address));
    return { valid: Boolean(raw) && raw.length === 21 && raw[0] === 0x41 };
  }

  if (ns === 'xrpl') {
    const prefix = XRPL_PREFIX[network];
    if (!prefix) return null;
    const d = decodeXrpl(address);
    if (!d) return { valid: false };
    if (d.type === 'classic') return { valid: true, addressType: 'classic' };
    if (!eqBytes(d.prefix, prefix)) return { valid: false };
    return { valid: true, addressType: 'x-address', normalizedAddress: encodeXrplClassic(d.account), embeddedDestinationTag: d.tag };
  }
  return null;
}

/** Recipient normalisation expected in a payment request: EIP-55 for EVM, lower case for Bech32, otherwise unchanged. */
export function independentNormalizedRecipient(network, address) {
  const ns = network.split(':')[0];
  if (ns === 'eip155' && /^0x[0-9a-fA-F]{40}$/.test(address)) return `0x${eip55(address.slice(2).toLowerCase())}`;
  const hrp = UTXO[network]?.hrp;
  if (hrp && address.toLowerCase().startsWith(`${hrp}1`)) return address.toLowerCase();
  return address;
}

// ---------------------------------------------------------------------------
// Independent amount arithmetic (plain strings and BigInt)
// ---------------------------------------------------------------------------

const ASCII_DECIMAL = /^(0|[1-9][0-9]*)(?:\.([0-9]+))?$/;

/** Returns the atomic units for a plain decimal, or null when the string is not a plain positive ASCII decimal. */
export function independentParseDecimal(input, decimals) {
  if (typeof input !== 'string') return null;
  const m = ASCII_DECIMAL.exec(input);
  if (!m) return null;
  const whole = m[1];
  const frac = m[2] ?? '';
  if (frac.length > decimals) return null;
  const atomic = BigInt(whole + frac.padEnd(decimals, '0'));
  return atomic;
}

export function independentFormatAtomic(atomic, decimals) {
  const s = BigInt(atomic).toString().padStart(decimals + 1, '0');
  const whole = s.slice(0, s.length - decimals);
  const frac = decimals === 0 ? '' : s.slice(s.length - decimals).replace(/0+$/, '');
  return frac ? `${whole}.${frac}` : whole;
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

export function blobToRaw(url) {
  const m = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)\/blob\/([0-9a-f]{40})\/(.+)$/.exec(url);
  return m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}/${m[4]}` : null;
}

const variants = (s) => {
  const j = JSON.stringify(s).slice(1, -1);
  return [...new Set([s, j, s.replace(/"/g, '\\"'), s.replace(/&/g, '&amp;')])];
};
export const appearsVerbatim = (haystack, needle) => variants(needle).some((v) => haystack.includes(v));

function loadDocs(vectorsDir, add) {
  const files = readdirSync(vectorsDir).filter((f) => f.endsWith('.json')).sort();
  if (JSON.stringify(files) !== JSON.stringify(EXPECTED_FILES)) add('VECTOR_STRUCTURE', '', `fixtures/vectors must contain exactly ${EXPECTED_FILES.join(', ')} (found ${files.join(', ')}).`);
  const docs = [];
  for (const file of files) {
    let doc;
    try {
      doc = JSON.parse(readFileSync(join(vectorsDir, file), 'utf8'));
    } catch (cause) {
      add('VECTOR_STRUCTURE', file, `not valid JSON: ${cause.message}`);
      continue;
    }
    docs.push({ file, doc });
  }
  return docs;
}

function structural(docs, add, root) {
  const seen = new Set();
  const noticesPath = join(root, 'THIRD_PARTY_NOTICES.md');
  const notices = existsSync(noticesPath) ? readFileSync(noticesPath, 'utf8') : null;
  for (const { file, doc } of docs) {
    if (!String(doc.thirdPartyNotices ?? '').startsWith('THIRD_PARTY_NOTICES.md')) add('NOTICES', file, 'missing "thirdPartyNotices" pointer to THIRD_PARTY_NOTICES.md');
    if (notices === null) add('NOTICES', file, 'THIRD_PARTY_NOTICES.md does not exist at the repository root');
    else {
      for (const url of Object.keys(doc.pinnedSources ?? {})) {
        const m = /^https:\/\/github\.com\/([^/]+\/[^/]+)\/blob\//.exec(url);
        if (m && !notices.toLowerCase().includes(m[1].toLowerCase())) add('NOTICES', file, `THIRD_PARTY_NOTICES.md does not mention upstream ${m[1]}`);
      }
    }
    if (!/^ghostip\.vectors\/[a-z0-9-]+\/\d+$/.test(doc.$schema ?? '')) add('VECTOR_STRUCTURE', file, `bad $schema ${JSON.stringify(doc.$schema)}`);
    const pins = doc.pinnedSources ?? {};
    const used = new Set();
    for (const list of LISTS) {
      for (const v of doc[list] ?? []) {
        if (typeof v.id !== 'string' || seen.has(v.id)) add('VECTOR_STRUCTURE', file, `missing or duplicate id ${v.id}`);
        seen.add(v.id);
        if (!KINDS.has(v.kind)) add('VECTOR_STRUCTURE', file, `${v.id}: bad kind ${v.kind}`);
        const s = v.source;
        if (!s || typeof s.url !== 'string' || typeof s.license !== 'string' || typeof s.locator !== 'string') {
          add('VECTOR_STRUCTURE', file, `${v.id}: source needs url, license, locator`);
          continue;
        }
        if (v.kind === 'derived' && !(typeof s.derivation === 'string' && s.derivation.length > 0)) add('VECTOR_STRUCTURE', file, `${v.id}: derived vector without source.derivation`);
        if (s.quote !== undefined && !(typeof s.quote === 'string' && s.quote.length > 0 && s.url.startsWith('https://'))) add('VECTOR_STRUCTURE', file, `${v.id}: source.quote must be a non-empty string and the source an upstream https URL`);
        if (v.kind === 'spec' && !s.url.startsWith('https://')) add('VECTOR_STRUCTURE', file, `${v.id}: spec vector must cite an https upstream URL`);
        if (v.kind === 'spec' && s.derivation) add('VECTOR_STRUCTURE', file, `${v.id}: a spec vector is verbatim and must not carry a derivation (relabel it derived)`);
        if (s.url.startsWith('https://')) {
          used.add(s.url);
          if (!blobToRaw(s.url)) add('VECTOR_STRUCTURE', file, `${v.id}: ${s.url} is not a github.com blob URL pinned to a 40-hex commit`);
          const pin = pins[s.url];
          if (!pin) add('VECTOR_STRUCTURE', file, `${v.id}: no pinnedSources entry for ${s.url}`);
          else {
            if (!/^[0-9a-f]{64}$/.test(pin.sha256 ?? '')) add('VECTOR_STRUCTURE', file, `${s.url}: sha256 is not 64 hex`);
            if (!/^\d{4}-\d{2}-\d{2}$/.test(pin.retrieved ?? '')) add('VECTOR_STRUCTURE', file, `${s.url}: retrieved is not YYYY-MM-DD`);
            if (!pin.licenseNote) add('VECTOR_STRUCTURE', file, `${s.url}: licenseNote missing`);
          }
        }
      }
    }
    for (const url of Object.keys(pins)) if (!used.has(url)) add('VECTOR_STRUCTURE', file, `unused pinned source ${url}`);
  }
}

function independentRecompute(docs, add, stats) {
  const byFile = Object.fromEntries(docs.map((d) => [d.file, d.doc]));
  const decimalsOf = Object.fromEntries((byFile['amount-conversion.json']?.registryDecimals ?? []).map((r) => [r.asset, r.decimals]));
  stats.address = { checked: 0, skippedPolicy: 0, notModelled: 0 };
  stats.amount = { checked: 0, skippedPolicy: 0 };
  stats.uri = { checked: 0, skippedPolicy: 0 };

  for (const v of byFile['address-validation.json']?.vectors ?? []) {
    if (v.kind === 'policy') {
      stats.address.skippedPolicy++;
      continue;
    }
    if (v.id.startsWith('addr.dest-tag.')) {
      stats.address.notModelled++;
      continue;
    }
    for (const p of v.pairs) {
      const got = independentAddressVerdict(p.network, v.input.address);
      if (got === null) {
        stats.address.notModelled++;
        continue;
      }
      stats.address.checked++;
      if (got.valid !== v.expect.valid) add('INDEPENDENT_MISMATCH', 'address-validation.json', `${v.id} ${p.asset}@${p.network}: fixture says valid=${v.expect.valid}, independent decode says valid=${got.valid}`);
      if (got.valid && v.expect.valid) {
        for (const key of ['addressType', 'normalizedAddress', 'embeddedDestinationTag']) {
          if (v.expect[key] !== undefined && got[key] !== undefined && got[key] !== v.expect[key]) add('INDEPENDENT_MISMATCH', 'address-validation.json', `${v.id}: ${key} fixture ${JSON.stringify(v.expect[key])} vs independent ${JSON.stringify(got[key])}`);
        }
      }
    }
  }

  for (const v of byFile['eip55-checksum.json']?.vectors ?? []) {
    stats.address.checked++;
    if (v.kind === 'policy') continue;
    const lower = String(v.input).replace(/^0x/, '').toLowerCase();
    if (`0x${eip55(lower)}` !== v.expect) add('INDEPENDENT_MISMATCH', 'eip55-checksum.json', `${v.id}: independent keccak checksum differs from fixture`);
  }

  const amt = byFile['amount-conversion.json'];
  for (const v of amt?.parseAmounts ?? []) {
    if (v.kind === 'policy') {
      stats.amount.skippedPolicy++;
      continue;
    }
    stats.amount.checked++;
    const atomic = independentParseDecimal(v.input, v.decimals);
    if (v.expect.error) {
      if (atomic !== null && atomic !== 0n) add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: fixture expects an error but ${JSON.stringify(v.input)} is a plain decimal (${atomic})`);
    } else if (atomic === null || atomic.toString() !== v.expect.atomic) {
      add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: independent atomic ${atomic} differs from fixture ${v.expect.atomic}`);
    } else if (independentFormatAtomic(atomic, v.decimals) !== v.expect.canonical) {
      add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: independent canonical ${independentFormatAtomic(atomic, v.decimals)} differs from fixture ${v.expect.canonical}`);
    }
    if (decimalsOf[v.asset] !== undefined && decimalsOf[v.asset] !== v.decimals) add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: decimals ${v.decimals} disagree with registryDecimals ${decimalsOf[v.asset]} for ${v.asset}`);
  }
  for (const v of amt?.formatAmounts ?? []) {
    if (v.kind === 'policy') {
      stats.amount.skippedPolicy++;
      continue;
    }
    stats.amount.checked++;
    if (v.expect.error) {
      if (/^(0|[1-9][0-9]*)$/.test(String(v.atomic))) add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: fixture expects an error for canonical atomic ${JSON.stringify(v.atomic)}`);
    } else if (independentFormatAtomic(v.atomic, v.decimals) !== v.expect.decimal) {
      add('INDEPENDENT_MISMATCH', 'amount-conversion.json', `${v.id}: independent format ${independentFormatAtomic(v.atomic, v.decimals)} differs from fixture ${v.expect.decimal}`);
    }
  }

  for (const v of byFile['payment-uri.json']?.generate ?? []) {
    if (v.kind === 'policy' || v.expect.throws) {
      stats.uri.skippedPolicy++;
      continue;
    }
    const d = decimalsOf[v.request.assetId];
    if (d === undefined) continue;
    stats.uri.checked++;
    const want = independentFormatAtomic(v.request.amountAtomic, d);
    if (v.expect.amountDecimal !== undefined && v.expect.amountDecimal !== want) add('INDEPENDENT_MISMATCH', 'payment-uri.json', `${v.id}: amountDecimal fixture ${v.expect.amountDecimal} vs independent ${want}`);
    const wantRecipient = independentNormalizedRecipient(v.request.networkId, v.request.target.address);
    if (v.expect.recipient !== undefined && v.expect.recipient !== wantRecipient) add('INDEPENDENT_MISMATCH', 'payment-uri.json', `${v.id}: recipient ${v.expect.recipient} vs independent normalisation ${wantRecipient}`);
    if (typeof v.expect.uri === 'string') {
      const q = new URLSearchParams(v.expect.uri.split('?')[1] ?? '');
      const scheme = v.expect.uri.split(':')[0];
      const amountParam = scheme === 'ethereum' ? q.get('value') : scheme === 'monero' ? q.get('tx_amount') : q.get('amount');
      const uriAmount = scheme === 'ethereum' && v.request.assetId === 'ETH' ? v.request.amountAtomic : want;
      if (scheme === 'ethereum' && v.request.assetId !== 'ETH') continue; // token transfers carry the amount in the data fields; not recomputed here
      if (amountParam !== null && amountParam !== uriAmount) add('INDEPENDENT_MISMATCH', 'payment-uri.json', `${v.id}: URI amount ${amountParam} vs independent ${uriAmount}`);
    }
  }
}

function specStrings(file, list, v) {
  const out = [];
  if (file === 'address-validation.json' && typeof v.input?.address === 'string' && v.input.address) out.push(v.input.address);
  if (file === 'eip55-checksum.json') out.push(v.input, v.expect);
  if (file === 'payment-uri.json' && list === 'parse') out.push(v.uri);
  if (file === 'payment-uri.json' && list === 'generate') {
    if (typeof v.expect.uri === 'string') out.push(v.expect.uri);
    out.push(v.request.target.address);
  }
  if (file === 'amount-conversion.json' && list === 'parseAmounts') out.push(v.input);
  if (file === 'amount-conversion.json' && list === 'formatAmounts') out.push(String(v.atomic));
  return out.filter((s) => typeof s === 'string' && s.length > 0);
}

async function onlineChecks(docs, add, stats, { fetchBytes, cacheDir }) {
  stats.online = { sources: 0, hashesOk: 0, specChecked: 0, shortStringChecks: 0 };
  const texts = new Map();
  const urls = new Set();
  for (const { doc } of docs) for (const url of Object.keys(doc.pinnedSources ?? {})) urls.add(url);
  for (const url of [...urls].sort()) {
    const raw = blobToRaw(url);
    const pin = docs.map((d) => d.doc.pinnedSources?.[url]).find(Boolean);
    stats.online.sources++;
    if (!raw) {
      add('ONLINE_FETCH', url, 'cannot map to a raw.githubusercontent.com URL (only pinned github.com blob URLs are fetched)');
      continue;
    }
    let bytes = null;
    const cacheFile = cacheDir ? join(cacheDir, `${pin.sha256}.bin`) : null;
    if (cacheFile && existsSync(cacheFile)) bytes = new Uint8Array(readFileSync(cacheFile));
    if (!bytes || sha256Hex(bytes) !== pin.sha256) {
      try {
        bytes = await fetchBytes(raw);
      } catch (cause) {
        add('ONLINE_FETCH', url, `fetch failed: ${cause.message}`);
        continue;
      }
      if (cacheFile && sha256Hex(bytes) === pin.sha256) {
        mkdirSync(cacheDir, { recursive: true });
        writeFileSync(cacheFile, bytes);
      }
    }
    const got = sha256Hex(bytes);
    if (got !== pin.sha256) {
      add('ONLINE_SHA_MISMATCH', url, `sha256 of the pinned file is ${got}, fixtures pin ${pin.sha256}`);
      continue;
    }
    stats.online.hashesOk++;
    texts.set(url, new TextDecoder().decode(bytes));
  }
  for (const { file, doc } of docs) {
    for (const list of LISTS) {
      for (const v of doc[list] ?? []) {
        if (v.kind !== 'spec') continue;
        const text = texts.get(v.source.url);
        if (text === undefined) continue;
        const strings = specStrings(file, list, v);
        if (typeof v.source.quote === 'string' && v.source.quote.length > 0) strings.push(v.source.quote);
        if (strings.length === 0) add('SPEC_NOT_CHECKABLE', file, `${v.id}: no input string and no source.quote to look for in ${v.source.url}`);
        for (const s of strings) {
          stats.online.specChecked++;
          if (s.length < 6) stats.online.shortStringChecks++;
          if (!appearsVerbatim(text, s)) add('SPEC_NOT_VERBATIM', file, `${v.id}: ${JSON.stringify(s.length > 90 ? `${s.slice(0, 80)}...` : s)} does not appear in ${v.source.url} (relabel the vector derived/policy or fix the source)`);
        }
      }
    }
  }
}

async function defaultFetchBytes(url) {
  if (!url.startsWith('https://raw.githubusercontent.com/')) throw new Error(`refusing to fetch ${url}`);
  const res = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.length > 8 * 1024 * 1024) throw new Error('file larger than 8 MiB');
  return buf;
}

export async function verifyVectors({ root, online = false, cacheDir, fetchBytes = defaultFetchBytes } = {}) {
  const ROOT = resolve(root ?? fileURLToPath(new URL('..', import.meta.url)));
  const errors = [];
  const add = (code, where, message) => errors.push({ code, where, message });
  const stats = {};
  const vectorsDir = join(ROOT, 'fixtures', 'vectors');
  const docs = loadDocs(vectorsDir, add);
  structural(docs, add, ROOT);
  independentRecompute(docs, add, stats);
  if (online) await onlineChecks(docs, add, stats, { fetchBytes, cacheDir });
  stats.vectors = docs.reduce((a, { doc }) => a + LISTS.reduce((b, l) => b + (doc[l]?.length ?? 0), 0), 0);
  return { errors, stats };
}

async function main(argv) {
  const args = argv.slice(2);
  const arg = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
  const t0 = performance.now();
  const res = await verifyVectors({ root: arg('--root'), online: args.includes('--online'), cacheDir: arg('--cache') });
  if (args.includes('--json')) {
    console.log(JSON.stringify(res, null, 2));
    return res.errors.length ? 1 : 0;
  }
  for (const e of res.errors) console.error(`FAIL: [${e.code}] ${e.where}\n    ${e.message}`);
  const s = res.stats;
  const ms = Math.round(performance.now() - t0);
  if (res.errors.length) {
    console.error(`\n[verify-vectors] FAILED: ${res.errors.length} error(s) over ${s.vectors} vectors.`);
    return 1;
  }
  const on = s.online ? `; online: ${s.online.hashesOk}/${s.online.sources} sources match their pinned sha256, ${s.online.specChecked} spec strings found verbatim` : '; offline (no source re-fetch)';
  console.log(`PASS: Vectors — ${s.vectors} vectors well-formed; independent recompute: ${s.address.checked} address checks (${s.address.notModelled} not modelled, ${s.address.skippedPolicy} policy skipped), ${s.amount.checked} amount, ${s.uri.checked} payment-request${on} (${ms} ms)`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await main(process.argv);
}
