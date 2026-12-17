// W1 adversarial review: the stablecoin allowlist is pinned byte-for-byte against issuer-published values
// (citations and verification dates in docs/W1_NOTES.md). Any drift in a contract/mint/decimals field,
// or any new asset/pair/network, must fail here and force a human re-verification.
import test from 'node:test';
import assert from 'node:assert/strict';

import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58, createBase58check } from '@scure/base';

import {
  ASSETS,
  NETWORKS,
  SUPPORTED_PAIRS,
  getSupportedPair,
  listSupportedPairs,
  validateAddressForPair,
} from '../../.build/esm/packages/registry/index.js';

const b58check = createBase58check(sha256);

// Issuer-published values (see docs/W1_NOTES.md for URLs and the date each was checked).
const EXPECTED_STABLE = {
  'USDC@eip155:1': { contract: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6, namespace: 'erc20' },
  'USDC@eip155:8453': { contract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', decimals: 6, namespace: 'erc20' },
  'USDC@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': { contract: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', decimals: 6, namespace: 'spl' },
  'USDT@eip155:1': { contract: '0xdAC17F958D2ee523a2206206994597C13D831ec7', decimals: 6, namespace: 'erc20' },
  'USDT@tron:0x2b6653dc': { contract: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', decimals: 6, namespace: 'trc20' },
  'USDT@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': { contract: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', decimals: 6, namespace: 'spl' },
  'DAI@eip155:1': { contract: '0x6B175474E89094C44Da98b954EedeAC495271d0F', decimals: 18, namespace: 'erc20' },
};

const EXPECTED_NATIVE_KEYS = [
  'BTC@bip122:000000000019d6689c085ae165831e93',
  'BTC@bip122:000000000933ea01ad0ee984209779ba',
  'ETH@eip155:1',
  'ETH@eip155:8453',
  'ETH@eip155:11155111',
  'XMR@monero:mainnet',
  'XMR@monero:stagenet',
  'BNB@eip155:56',
  'SOL@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
  'SOL@solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
  'XRP@xrpl:mainnet',
  'XRP@xrpl:testnet',
  'TRX@tron:0x2b6653dc',
  'TRX@tron:0x94a9059e',
  'DOGE@bip122:1a91e3dace36e2be3bf030a65679fe82',
  'DOGE@bip122:bb0a78264637406b6360aad926284d54',
];

function eip55(addr) {
  const lower = addr.slice(2).toLowerCase();
  const hash = keccak_256(new TextEncoder().encode(lower));
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    const nibble = (hash[i >> 1] >> (i % 2 === 0 ? 4 : 0)) & 0xf;
    out += nibble >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

test('allowlist is exactly 16 native + 7 stablecoin pairs; no extra asset, pair or network can appear unreviewed', () => {
  assert.deepEqual(SUPPORTED_PAIRS.filter((p) => p.namespace === 'native').map((p) => p.key).sort(), [...EXPECTED_NATIVE_KEYS].sort());
  assert.deepEqual(SUPPORTED_PAIRS.filter((p) => p.namespace !== 'native').map((p) => p.key).sort(), Object.keys(EXPECTED_STABLE).sort());
  assert.equal(SUPPORTED_PAIRS.length, 23);
  assert.deepEqual(Object.keys(ASSETS).sort(), ['BNB', 'BTC', 'DAI', 'DOGE', 'ETH', 'SOL', 'TRX', 'USDC', 'USDT', 'XMR', 'XRP']);
  assert.equal(new Set(SUPPORTED_PAIRS.map((p) => p.key)).size, SUPPORTED_PAIRS.length, 'no duplicate keys');
  // every pair references a defined network/asset and key is canonical
  for (const p of SUPPORTED_PAIRS) {
    assert.ok(NETWORKS[p.networkId], p.key);
    assert.ok(ASSETS[p.assetId], p.key);
    assert.equal(p.key, `${p.assetId}@${p.networkId}`);
    assert.equal(p.decimals, ASSETS[p.assetId].decimals, `${p.key}: pair decimals must equal asset decimals`);
    assert.ok(p.sourceEvidence.length > 10, `${p.key}: evidence string present`);
  }
  // registry containers are immutable at runtime
  assert.equal(Object.isFrozen(SUPPORTED_PAIRS), true);
  assert.equal(Object.isFrozen(NETWORKS), true);
  assert.equal(Object.isFrozen(ASSETS), true);
});

test('each stablecoin contract/mint/decimals/namespace equals the issuer-published value (pinned)', () => {
  for (const [key, exp] of Object.entries(EXPECTED_STABLE)) {
    const p = SUPPORTED_PAIRS.find((x) => x.key === key);
    assert.ok(p, key);
    assert.equal(p.contractOrMint, exp.contract, `${key} contract`);
    assert.equal(p.decimals, exp.decimals, `${key} decimals`);
    assert.equal(p.namespace, exp.namespace, `${key} namespace`);
    assert.equal(ASSETS[p.assetId].isStablecoin, true);
  }
});

test('stablecoin allowlist structure: only USDC/USDT/DAI, only mainnets, no duplicate contracts, native pairs carry no contract', () => {
  const stables = SUPPORTED_PAIRS.filter((p) => ASSETS[p.assetId].isStablecoin);
  assert.deepEqual([...new Set(stables.map((p) => p.assetId))].sort(), ['DAI', 'USDC', 'USDT']);
  for (const p of stables) {
    assert.equal(NETWORKS[p.networkId].testnet, false, `${p.key}: no stablecoin on a testnet (testnet contracts are unverified)`);
    assert.ok(p.contractOrMint);
  }
  const contracts = stables.map((p) => `${p.networkId}|${p.contractOrMint.toLowerCase()}`);
  assert.equal(new Set(contracts).size, contracts.length);
  // the same contract string must not appear on two different networks (a copy-paste hazard)
  const bare = stables.map((p) => p.contractOrMint.toLowerCase());
  assert.equal(new Set(bare).size, bare.length);
  for (const p of SUPPORTED_PAIRS.filter((x) => x.namespace === 'native')) {
    assert.equal(p.contractOrMint, undefined, p.key);
    assert.equal(ASSETS[p.assetId].isStablecoin, false, p.key);
    assert.equal(NETWORKS[p.networkId].nativeAsset, p.assetId, `${p.key}: native pair must be the network's native asset`);
  }
  // the only decimals-6 stable assets are USDC/USDT; DAI is 18; never a mixed-decimals asset across networks
  for (const id of ['USDC', 'USDT']) assert.equal(new Set(stables.filter((p) => p.assetId === id).map((p) => p.decimals)).size, 1);
});

test('EVM stablecoin contracts are valid EIP-55 checksums and re-derive from lowercase', () => {
  for (const p of SUPPORTED_PAIRS.filter((x) => x.namespace === 'erc20')) {
    assert.match(p.contractOrMint, /^0x[0-9a-fA-F]{40}$/, p.key);
    assert.equal(eip55(p.contractOrMint.toLowerCase()), p.contractOrMint, `${p.key} is not the canonical EIP-55 form`);
    // a token contract is a valid EVM address on the wire but is refused as a RECEIVING address (funds would be locked)
    const v = validateAddressForPair(p.assetId, p.networkId, { address: p.contractOrMint });
    assert.equal(v.valid, false, p.key);
    assert.match(v.error, /token contract/i, p.key);
  }
});

test('Solana mints decode to 32 bytes; TRON contract is Base58Check with 0x41 prefix and 21 bytes', () => {
  for (const p of SUPPORTED_PAIRS.filter((x) => x.namespace === 'spl')) {
    assert.equal(base58.decode(p.contractOrMint).length, 32, p.key);
  }
  for (const p of SUPPORTED_PAIRS.filter((x) => x.namespace === 'trc20')) {
    const raw = b58check.decode(p.contractOrMint);
    assert.equal(raw.length, 21, p.key);
    assert.equal(raw[0], 0x41, p.key);
    assert.equal(p.contractOrMint[0], 'T');
  }
  // well-known mint/contract identities, decoded (pins against base58 look-alike substitution)
  const hex = (s) => Buffer.from(base58.decode(s)).toString('hex');
  assert.equal(hex('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'), 'c6fa7af3bedbad3a3d65f36aabc97431b1bbe4c2d2f6e0e47ca60203452f5d61');
  assert.equal(hex('Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'), 'ce010e60afedb22717bd63192f54145a3f965a33bb82d2c7029eb2ce1e208264');
  assert.equal(Buffer.from(b58check.decode('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t')).toString('hex'), '41a614f803b6fd780986a42c78ec9c7f77e6ded13c');
});

test('freeze/void-return flags are disclosed accurately', () => {
  for (const p of SUPPORTED_PAIRS.filter((x) => x.assetId === 'USDC' || x.assetId === 'USDT')) {
    assert.equal(p.issuerFreezeRisk, true, `${p.key}: issuer can blacklist`);
    const v = validateAddressForPair(p.assetId, p.networkId, {
      address: p.networkId === 'eip155:1' || p.networkId === 'eip155:8453' ? '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed'
        : p.networkId.startsWith('tron') ? 'TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7'
        : 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg',
    });
    assert.ok(v.warnings.some((w) => /freeze|blacklist/i.test(w)), `${p.key}: freeze warning surfaced`);
  }
  const dai = getSupportedPair('DAI', 'eip155:1');
  assert.equal(dai.issuerFreezeRisk, false);
  assert.equal(getSupportedPair('USDT', 'eip155:1').nonStandardVoidReturn, true);
  for (const p of SUPPORTED_PAIRS) {
    if (p.key !== 'USDT@eip155:1') assert.notEqual(p.nonStandardVoidReturn, true, p.key);
  }
});

test('lookups are exact: wrong network for a stablecoin, case variants, prototype keys and look-alike networks all miss', () => {
  const misses = [
    ['USDC', 'eip155:56'], ['USDC', 'eip155:137'], ['USDC', 'eip155:42161'], ['USDC', 'tron:0x2b6653dc'],
    ['USDT', 'eip155:8453'], ['USDT', 'eip155:56'], ['USDT', 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1'],
    ['DAI', 'eip155:8453'], ['DAI', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'],
    ['USDC', 'eip155:11155111'], ['USDC', 'EIP155:1'], ['usdc', 'eip155:1'], ['USDC', 'eip155:01'],
    ['USDC', 'eip155:1 '], ['__proto__', 'eip155:1'], ['ETH', '__proto__'], ['PYUSD', 'eip155:1'], ['EURC', 'eip155:1'],
    ['WBTC', 'eip155:1'], ['LTC', 'bip122:12a765e31ffd4059bada1e25190f6e98'], ['BCH', 'bip122:000000000000000000651ef99cb9fcbe'],
  ];
  for (const [a, n] of misses) assert.equal(getSupportedPair(a, n), undefined, `${a}@${n}`);
  assert.equal(listSupportedPairs('USDC').length, 3);
  assert.equal(listSupportedPairs('USDT').length, 3);
  assert.equal(listSupportedPairs('DAI').length, 1);
});

test('a stablecoin contract or mint pasted as a recipient is refused (tokens sent to a token contract are locked forever)', () => {
  assert.equal(validateAddressForPair('ETH', 'eip155:1', { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' }).valid, false);
  assert.equal(validateAddressForPair('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', { address: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' }).valid, false);
  assert.equal(validateAddressForPair('TRX', 'tron:0x2b6653dc', { address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t' }).valid, false);
});

test('network IDs are pinned to the genesis/chain identifiers they claim', () => {
  const eip = { 'eip155:1': 1, 'eip155:8453': 8453, 'eip155:11155111': 11155111, 'eip155:56': 56 };
  for (const [id, chainId] of Object.entries(eip)) {
    assert.equal(NETWORKS[id].chainId, chainId, id);
    assert.equal(NETWORKS[id].family, 'evm');
  }
  // genesis block hashes (first 32 hex = CAIP-2 bip122 reference)
  const genesis = {
    'bip122:000000000019d6689c085ae165831e93': '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
    'bip122:000000000933ea01ad0ee984209779ba': '000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943',
    'bip122:1a91e3dace36e2be3bf030a65679fe82': '1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691',
    'bip122:bb0a78264637406b6360aad926284d54': 'bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e',
  };
  for (const [id, hash] of Object.entries(genesis)) {
    assert.equal(id.split(':')[1], hash.slice(0, 32), id);
    assert.equal(NETWORKS[id].family, 'utxo');
  }
  assert.equal(NETWORKS['bip122:000000000019d6689c085ae165831e93'].testnet, false);
  assert.equal(NETWORKS['bip122:000000000933ea01ad0ee984209779ba'].testnet, true);
  assert.equal(NETWORKS['bip122:1a91e3dace36e2be3bf030a65679fe82'].nativeAsset, 'DOGE');
  assert.equal(NETWORKS['bip122:bb0a78264637406b6360aad926284d54'].testnet, true);
  // Solana: CAIP-2 reference = first 32 chars of the genesis hash
  assert.equal('5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'.length, 32);
  assert.equal('EtWTRABZaYq6iMfeYKouRu166VU2xqa1'.length, 32);
  // TRON: last 4 bytes of genesis block id; 0x2b6653dc == 728126428 (mainnet), 0x94a9059e == 2494104990 (Shasta)
  assert.equal(parseInt('2b6653dc', 16), 728126428);
  assert.equal(parseInt('94a9059e', 16), 2494104990);
  assert.equal(NETWORKS['tron:0x2b6653dc'].testnet, false);
  assert.equal(NETWORKS['tron:0x94a9059e'].testnet, true);
  // testnet flags are consistent for every network
  for (const id of ['eip155:11155111', 'monero:stagenet', 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1', 'xrpl:testnet']) {
    assert.equal(NETWORKS[id].testnet, true, id);
  }
  for (const id of ['eip155:1', 'eip155:8453', 'eip155:56', 'monero:mainnet', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 'xrpl:mainnet']) {
    assert.equal(NETWORKS[id].testnet, false, id);
  }
  // finality is monotonic: confirmedThreshold <= finalityConfirmations, both positive integers
  for (const n of Object.values(NETWORKS)) {
    assert.ok(Number.isSafeInteger(n.finalityConfirmations) && n.finalityConfirmations >= 1, n.id);
    assert.ok(Number.isSafeInteger(n.confirmedThreshold) && n.confirmedThreshold >= 1 && n.confirmedThreshold <= n.finalityConfirmations, n.id);
  }
});
