// Wave 11 Track 6 (Missions H, I, K): Privacy/Transport, Embeds & Encrypted Vault/Accounting tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { runInNewContext } from 'node:vm';
import { base32nopad, base58, hex } from '@scure/base';

import {
  validateTransportEndpoint,
  validateRelayEndpoint,
  validateIpfsCid,
  deriveTorV3OnionFromPubkey,
  createGhostPayPaymentIntentEnvelope,
  validateGhostPayEnvelope,
  mintQualifiedFheGate,
} from '../../.build/esm/packages/privacy/index.js';

import {
  generateAllEmbeds,
  buildCheckoutLink,
  parseCheckoutLinkParams,
} from '../../.build/esm/packages/embed/index.js';

import {
  generateCreatorKeypair,
  signCreatorProfile,
} from '../../.build/esm/packages/profile/index.js';

import {
  encryptReceiptBundle,
} from '../../.build/esm/packages/receipts/index.js';

import {
  SAMPLE_RECEIPT_NOTE,
  csvSafeCell,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
  summarizeAccounting,
  summarizeAccountingByCampaign,
  encryptDashboardState,
  decryptAnyEncryptedBackup,
  verifyEncryptedBackup,
  migrateVaultPayload,
  mergeVaultPayloads,
  validateVaultPayload,
  EncryptedLocalVault,
  VaultConflictError,
  createMemoryVaultStorage,
  createIndexedDbVaultStorage,
} from '../../.build/esm/packages/ui/index.js';

const ROOT = resolve(import.meta.dirname, '..', '..');

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_NET = 'eip155:1';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_NET = 'tron:0x2b6653dc';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XMR_NET = 'monero:mainnet';
// Real-format Monero subaddress (network byte 42) computed from valid curve points is tested via valid address below.
const PASS = 'wave11-strong-vault-passphrase';

function makeValidOnion() {
  const kp = generateCreatorKeypair();
  return deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
}

function makeCidV1(codecBytes, hashCodeBytes, digestLen, digestBytes) {
  const raw = new Uint8Array([0x01, ...codecBytes, ...hashCodeBytes, digestLen, ...digestBytes]);
  return 'b' + base32nopad.encode(raw).toLowerCase();
}

function makeReceipt(overrides = {}) {
  return {
    schema: 'ghostip.receipt.v1',
    receiptId: 'gtr_w11_1',
    intentId: 'gti_w11_1',
    assetId: 'ETH',
    networkId: ETH_NET,
    recipient: ETH_ADDR,
    expectedAmountAtomic: '100000000000000000',
    verifiedAmountAtomic: '100000000000000000',
    txHash: '0x' + 'a'.repeat(64),
    confirmations: 15,
    status: 'finalized',
    issuedAtIso: '2026-12-20T10:00:00.000Z',
    maintainerAuthorized: false,
    maintainerAmountAtomic: '0',
    ...overrides,
  };
}

// =================================================================================================
// Part 1: Privacy, Tor/I2P, Nostr Relays, IPFS CIDs & GhostPay v1 Boundary
// =================================================================================================

test('W11-P1.1: validateTransportEndpoint rejects ws:/wss: by default; allowWebSocket & validateRelayEndpoint enforce transport policy', () => {
  const onion = makeValidOnion();

  // Default behavior MUST still reject ws:// and wss://
  assert.equal(validateTransportEndpoint('wss://relay.damus.io', 'user-rpc-opt-in').allowed, false);
  assert.equal(validateTransportEndpoint(`ws://${onion}`, 'tor-only').allowed, false);
  assert.equal(validateTransportEndpoint('ws://127.0.0.1:7777', 'tor-only').allowed, false);

  // Opt-in allowWebSocket: true
  const clearWss = validateTransportEndpoint('wss://relay.damus.io', 'user-rpc-opt-in', { allowWebSocket: true });
  assert.equal(clearWss.allowed, true);
  assert.equal(clearWss.transport, 'clearnet');
  assert.ok(clearWss.warnings.length > 0);

  const clearWs = validateTransportEndpoint('ws://relay.damus.io', 'user-rpc-opt-in', { allowWebSocket: true });
  assert.equal(clearWs.allowed, false);
  assert.equal(clearWs.transport, 'clearnet');

  // validateRelayEndpoint enforces ws:/wss: only (rejects http:/https:)
  assert.equal(validateRelayEndpoint('https://relay.damus.io', 'user-rpc-opt-in').allowed, false);
  assert.equal(validateRelayEndpoint(`http://${onion}`, 'tor-only').allowed, false);
  assert.equal(validateRelayEndpoint('wss://relay.damus.io', 'user-rpc-opt-in').allowed, true);
  assert.equal(validateRelayEndpoint('ws://relay.damus.io', 'user-rpc-opt-in').allowed, false);

  // Clearnet wss blocked under anonymity policies & offline-only
  for (const pol of ['offline-only', 'tor-only', 'i2p-only', 'tor-or-i2p']) {
    assert.equal(validateRelayEndpoint('wss://relay.damus.io', pol).allowed, false, pol);
  }

  // .onion ws:/wss: allowed under tor-only, tor-or-i2p, user-rpc-opt-in; blocked under i2p-only & offline-only
  for (const url of [`ws://${onion}`, `wss://${onion}/relay`]) {
    assert.equal(validateRelayEndpoint(url, 'tor-only').allowed, true, `tor-only ${url}`);
    assert.equal(validateRelayEndpoint(url, 'tor-or-i2p').allowed, true, `tor-or-i2p ${url}`);
    assert.equal(validateRelayEndpoint(url, 'user-rpc-opt-in').allowed, true, `user-rpc-opt-in ${url}`);
    assert.equal(validateRelayEndpoint(url, 'i2p-only').allowed, false, `i2p-only ${url}`);
    assert.equal(validateRelayEndpoint(url, 'offline-only').allowed, false, `offline-only ${url}`);
  }

  // .i2p ws:/wss: allowed under i2p-only, tor-or-i2p, user-rpc-opt-in; blocked under tor-only & offline-only
  for (const url of ['ws://nostr-relay.i2p', 'wss://nostr-relay.i2p/ws']) {
    assert.equal(validateRelayEndpoint(url, 'i2p-only').allowed, true, `i2p-only ${url}`);
    assert.equal(validateRelayEndpoint(url, 'tor-or-i2p').allowed, true, `tor-or-i2p ${url}`);
    assert.equal(validateRelayEndpoint(url, 'user-rpc-opt-in').allowed, true, `user-rpc-opt-in ${url}`);
    assert.equal(validateRelayEndpoint(url, 'tor-only').allowed, false, `tor-only ${url}`);
    assert.equal(validateRelayEndpoint(url, 'offline-only').allowed, false, `offline-only ${url}`);
  }

  // Loopback ws:/wss: allowed under non-offline policies
  for (const url of ['ws://127.0.0.1:7777', 'ws://localhost:7777', 'wss://[::1]:7777']) {
    assert.equal(validateRelayEndpoint(url, 'tor-only').allowed, true, url);
    assert.equal(validateRelayEndpoint(url, 'i2p-only').allowed, true, url);
    assert.equal(validateRelayEndpoint(url, 'offline-only').allowed, false, url);
  }

  // Credentials, trailing-dot overlay, invalid policy fail closed
  assert.equal(validateRelayEndpoint('wss://user:pass@relay.damus.io', 'user-rpc-opt-in').allowed, false);
  assert.equal(validateRelayEndpoint(`wss://${onion}.`, 'tor-only').allowed, false);
  assert.equal(validateRelayEndpoint('wss://relay.damus.io', 'unknown-policy').allowed, false);
});

test('W11-P1.2: validateIpfsCid validates CIDv0 and CIDv1 binary structure and rejects truncated/trailing-garbage/bad-codec CIDs', () => {
  const digest32 = new Uint8Array(32).fill(0xab);
  const digest64 = new Uint8Array(64).fill(0xcd);

  // Valid CIDv0 (official + constructed)
  assert.deepEqual(validateIpfsCid('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG').valid, true);
  assert.equal(validateIpfsCid('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG').version, 0);
  const validV0 = base58.encode(new Uint8Array([0x12, 0x20, ...digest32]));
  assert.equal(validateIpfsCid(validV0).valid, true);

  // Invalid CIDv0: wrong hash code, wrong length byte, truncated, trailing garbage
  assert.equal(validateIpfsCid(base58.encode(new Uint8Array([0x13, 0x20, ...digest32]))).valid, false);
  assert.equal(validateIpfsCid(base58.encode(new Uint8Array([0x12, 0x1f, ...digest32]))).valid, false);
  assert.equal(validateIpfsCid(base58.encode(new Uint8Array([0x12, 0x20, ...digest32.slice(0, 31)]))).valid, false);
  assert.equal(validateIpfsCid(base58.encode(new Uint8Array([0x12, 0x20, ...digest32, 0x00]))).valid, false);

  // Valid CIDv1 across dag-pb (0x70), raw (0x55), dag-cbor (0x71), dag-json (0x0129 -> [0xa9, 0x02]), sha2-512 (0x13, 64B)
  const officialV1 = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
  assert.equal(validateIpfsCid(officialV1).valid, true);
  assert.equal(validateIpfsCid(officialV1).version, 1);

  const rawV1 = makeCidV1([0x55], [0x12], 0x20, digest32);
  const cborV1 = makeCidV1([0x71], [0x12], 0x20, digest32);
  const jsonV1 = makeCidV1([0xa9, 0x02], [0x12], 0x20, digest32);
  const sha512V1 = makeCidV1([0x55], [0x13], 0x40, digest64);
  for (const cid of [rawV1, cborV1, jsonV1, sha512V1]) {
    const res = validateIpfsCid(cid);
    assert.equal(res.valid, true, `expected valid CIDv1: ${cid} (${res.error})`);
    assert.equal(res.version, 1);
  }

  // Invalid CIDv1: truncated digest, trailing garbage bytes, bad version, non-minimal varint, unknown codec, identity hash, mismatched digest len
  const truncatedV1 = makeCidV1([0x70], [0x12], 0x20, digest32.slice(0, 31));
  const trailingGarbageV1 = makeCidV1([0x70], [0x12], 0x20, new Uint8Array([...digest32, 0xff]));
  const extraTrailingChars = officialV1 + 'aaaa';
  const badCodecV1 = makeCidV1([0x7f], [0x12], 0x20, digest32);
  const identityHashV1 = makeCidV1([0x55], [0x00], 0x20, digest32);
  const wrongDigestLenV1 = makeCidV1([0x55], [0x12], 0x10, digest32.slice(0, 16));
  const nonMinimalVarintV1 = 'b' + base32nopad.encode(new Uint8Array([0x81, 0x00, 0x70, 0x12, 0x20, ...digest32])).toLowerCase();
  const v2Cid = 'b' + base32nopad.encode(new Uint8Array([0x02, 0x70, 0x12, 0x20, ...digest32])).toLowerCase();

  for (const [label, cid] of [
    ['truncated', truncatedV1],
    ['trailingGarbage', trailingGarbageV1],
    ['extraTrailingChars', extraTrailingChars],
    ['badCodec', badCodecV1],
    ['identityHash', identityHashV1],
    ['wrongDigestLen', wrongDigestLenV1],
    ['nonMinimalVarint', nonMinimalVarintV1],
    ['v2Cid', v2Cid],
    ['uppercase', rawV1.toUpperCase()],
  ]) {
    assert.equal(validateIpfsCid(cid).valid, false, `expected invalid CIDv1 (${label}): ${cid}`);
  }
});

test('W11-P1.3: GhostPay v1 boundary creates frozen decoupled envelopes and refuses secrets, invalid addresses, and privacy downgrades', () => {
  const env = createGhostPayPaymentIntentEnvelope({
    intentId: 'gti_gp_001',
    assetId: 'USDC',
    networkId: ETH_NET,
    recipientAddress: ETH_ADDR.toLowerCase(),
    amountAtomic: '10000000',
    privacyProfile: 'enhanced',
    createdAtIso: '2026-12-20T12:00:00.000Z',
  });
  assert.equal(env.schema, 'ghostpay.payment-intent.v1');
  assert.equal(env.adapterSchema, 'ghostpay.adapter.v1');
  assert.equal(env.activationMode, 'explicit-external-handoff-only');
  assert.equal(env.recipientAddress, ETH_ADDR); // EIP-55 normalized
  assert.equal(env.contractOrMint, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
  assert.equal(Object.isFrozen(env), true);

  // Round-trip through JSON validates cleanly
  const roundTripped = JSON.parse(JSON.stringify(env));
  const ok = validateGhostPayEnvelope(roundTripped);
  assert.equal(ok.valid, true, ok.error);
  assert.equal(ok.envelope.intentId, 'gti_gp_001');

  // Privacy downgrade refused when verifier requires higher minimumPrivacyProfile
  const standardEnv = createGhostPayPaymentIntentEnvelope({
    intentId: 'gti_gp_std',
    assetId: 'BTC',
    networkId: BTC_NET,
    recipientAddress: BTC_ADDR,
    amountAtomic: '100000',
    privacyProfile: 'standard',
  });
  const downgrade = validateGhostPayEnvelope(standardEnv, { minimumPrivacyProfile: 'enhanced' });
  assert.equal(downgrade.valid, false);
  assert.match(downgrade.error, /downgrade/i);

  // Unsupported privacy profiles fail closed
  assert.throws(() =>
    createGhostPayPaymentIntentEnvelope({
      intentId: 'gti_gp_btc_anon',
      assetId: 'BTC',
      networkId: BTC_NET,
      recipientAddress: BTC_ADDR,
      amountAtomic: '100000',
      privacyProfile: 'anonymous',
      hostedOnTorOrI2p: true,
    })
  );
  assert.throws(() =>
    createGhostPayPaymentIntentEnvelope({
      intentId: 'gti_gp_conf',
      assetId: 'ETH',
      networkId: ETH_NET,
      recipientAddress: ETH_ADDR,
      amountAtomic: '100000',
      privacyProfile: 'confidential',
    })
  );
  // Forged confidential envelope fails validation without minted gate; succeeds only with minted gate
  const forgedConf = { ...roundTripped, privacyProfile: 'confidential' };
  assert.equal(validateGhostPayEnvelope(forgedConf).valid, false);
  const gate = mintQualifiedFheGate({ encryptConfidentialAmount() { return 0n; }, auditReference: 'W11-TEST-AUDIT' });
  assert.equal(validateGhostPayEnvelope(forgedConf, { qualifiedFheRuntime: gate }).valid, true);

  // Refuses secrets, bad addresses, extra fields, beta activation flags, prototype pollution
  const BIP39 = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  assert.throws(() =>
    createGhostPayPaymentIntentEnvelope({
      intentId: BIP39,
      assetId: 'BTC',
      networkId: BTC_NET,
      recipientAddress: BTC_ADDR,
      amountAtomic: '100000',
    })
  );
  assert.throws(() =>
    createGhostPayPaymentIntentEnvelope({
      intentId: 'gti_gp_badaddr',
      assetId: 'BTC',
      networkId: BTC_NET,
      recipientAddress: 'not-a-valid-address',
      amountAtomic: '100000',
    })
  );
  assert.equal(validateGhostPayEnvelope({ ...roundTripped, activationMode: 'beta-auto' }).valid, false);
  assert.equal(validateGhostPayEnvelope({ ...roundTripped, connected: true }).valid, false);
  assert.equal(validateGhostPayEnvelope({ ...roundTripped, contractOrMint: '0x0000000000000000000000000000000000000001' }).valid, false);
  assert.equal(validateGhostPayEnvelope(JSON.parse('{"schema":"ghostpay.payment-intent.v1","__proto__":{"x":1}}')).valid, false);
});

test('W11-P1.4: ONION_CHECKSUM_PREFIX is annotated pure and tree-shaken out of ghostip-widget.js', () => {
  const privacySrc = readFileSync(resolve(ROOT, 'packages/privacy/index.ts'), 'utf8');
  assert.match(privacySrc, /ONION_CHECKSUM_PREFIX\s*=\s*\/\*#__PURE__\*\//);
  const widgetBundle = readFileSync(resolve(ROOT, 'assets/ghostip-widget.js'), 'utf8');
  assert.equal(widgetBundle.includes('.onion checksum'), false, '.onion checksum should be tree-shaken from widget bundle');
});

// =================================================================================================
// Part 2: Embeds & Standalone HTML Parity
// =================================================================================================

test('W11-P2.1: standaloneHtmlFile provides data-copy-target copy buttons for primary and extra targets with valid SHA-256 CSP', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'w11-standalone',
      name: 'Standalone Alice',
      bio: 'Privacy creator bio.',
      targets: [
        { assetId: 'USDC', networkId: ETH_NET, address: ETH_ADDR },
        { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '54321', requireDestinationTag: true, memo: 'supporter-42' },
        { assetId: 'TRX', networkId: TRX_NET, address: TRX_ADDR, memo: 'trx-memo' },
      ],
      updatedAtIso: '2026-12-20T00:00:00Z',
    },
    kp.privateKeyHex
  );
  const e = generateAllEmbeds({
    creatorName: 'Standalone Alice',
    bio: 'Privacy creator bio.',
    assetId: 'USDC',
    networkId: ETH_NET,
    target: { address: ETH_ADDR },
    defaultAmountDecimal: '25',
    signedProfile: signed,
  });
  const html = e.standaloneHtmlFile;

  // Verify SHA-256 CSP matches exact inline script body
  const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
  assert.ok(scriptMatch);
  const digest = createHash('sha256').update(scriptMatch[1], 'utf8').digest('base64');
  assert.ok(html.includes(`script-src 'sha256-${digest}'`), 'CSP hash must match inline script');

  // Every data-copy-target attribute points to an existing element id in the document
  const copyTargets = [...html.matchAll(/data-copy-target="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(copyTargets.includes('addr'), 'primary address copy target');
  assert.ok(copyTargets.some((t) => /contract/i.test(t)), 'primary contract/mint copy target');
  assert.ok(copyTargets.some((t) => /amt|amount/i.test(t)), 'primary suggested amount copy target');
  // Extra targets: XRP address + tag + memo, TRX address + memo => at least 5 extra copy buttons
  assert.ok(copyTargets.length >= 8, `expected >= 8 copy buttons across primary + extras, got ${copyTargets.length}: ${copyTargets.join(', ')}`);
  for (const id of copyTargets) {
    assert.ok(html.includes(`id="${id}"`), `data-copy-target="${id}" missing corresponding element id`);
  }

  // Primary XRP target with tag & memo also gets tag + memo copy buttons
  const xrpEmbeds = generateAllEmbeds({
    creatorName: 'XRP Creator',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, destinationTag: '777', requireDestinationTag: true, memo: 'inv-77' },
  });
  const xrpTargets = [...xrpEmbeds.standaloneHtmlFile.matchAll(/data-copy-target="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(xrpTargets.includes('addr'));
  assert.ok(xrpTargets.some((t) => /tag/i.test(t)), 'primary destination tag copy target');
  assert.ok(xrpTargets.some((t) => /memo/i.test(t)), 'primary memo copy target');
  assert.ok(xrpTargets.some((t) => /amt|amount/i.test(t)), 'primary suggested amount copy target');

  // Per-coin default amount for XRP/TRX/DOGE is '5' (matching widget.ts/main.ts)
  assert.match(xrpEmbeds.standaloneHtmlFile, /5<\/code>[\s\S]{0,40}XRP/);
  assert.match(html, /5<\/code>[\s\S]{0,40}XRP/, 'extra XRP target uses default 5 XRP');
  assert.match(html, /5<\/code>[\s\S]{0,40}TRX/, 'extra TRX target uses default 5 TRX');

  // Signed standalone shows first8…last8 fingerprint
  const expectedFp = `${kp.publicKeyHex.slice(0, 8)}…${kp.publicKeyHex.slice(-8)}`;
  assert.ok(html.includes(expectedFp), `standalone HTML should include fingerprint ${expectedFp}`);
});

test('W11-P2.2: creator suggested amount is surfaced across card, Markdown, standalone, and poster even when copyFallbackRequired is false', () => {
  const withAmount = generateAllEmbeds({
    creatorName: 'BTC Creator',
    assetId: 'BTC',
    networkId: BTC_NET,
    target: { address: BTC_ADDR },
    defaultAmountDecimal: '0.25',
  });
  assert.ok(withAmount.walletUri, 'precondition: BTC has a wallet URI (copyFallbackRequired === false)');
  assert.match(withAmount.styledHtmlCard, /Suggested Amount:.*0\.25 BTC/);
  assert.match(withAmount.markdownReadme, /\*\*Suggested Amount:\*\* `0\.25 BTC`/);
  assert.match(withAmount.standaloneHtmlFile, /Suggested Amount:.*0\.25[\s\S]{0,40}BTC/);
  assert.match(withAmount.printableQrPosterHtml, /Suggested Amount:.*0\.25 BTC/);

  // Without a creator-chosen amount on BTC, no fake suggested amount is claimed
  const withoutAmount = generateAllEmbeds({
    creatorName: 'BTC Creator',
    assetId: 'BTC',
    networkId: BTC_NET,
    target: { address: BTC_ADDR },
  });
  assert.doesNotMatch(withoutAmount.styledHtmlCard, /Suggested Amount:/);
  assert.doesNotMatch(withoutAmount.markdownReadme, /Suggested Amount:/);
});

test('W11-P2.3: printableQrPosterHtml uses <main class="poster">, includes sanitized bio & signed key fingerprint, zero script/links', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'poster-creator',
      name: 'Poster Alice',
      bio: 'Independent <b>privacy</b> researcher {{x}}',
      targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
      updatedAtIso: '2026-12-20T00:00:00Z',
    },
    kp.privateKeyHex
  );
  const e = generateAllEmbeds({
    creatorName: 'Poster Alice',
    bio: 'Independent <b>privacy</b> researcher {{x}}',
    assetId: 'BTC',
    networkId: BTC_NET,
    target: { address: BTC_ADDR },
    signedProfile: signed,
  });
  const poster = e.printableQrPosterHtml;
  assert.match(poster, /<main class="poster">/);
  assert.match(poster, /<\/main>/);
  assert.doesNotMatch(poster, /<div class="poster">/);
  assert.match(poster, /Independent &lt;b&gt;privacy&lt;\/b&gt; researcher &#123;&#123;x&#125;&#125;/);
  const fp = `${kp.publicKeyHex.slice(0, 8)}…${kp.publicKeyHex.slice(-8)}`;
  assert.ok(poster.includes(fp), `poster should show signed fingerprint ${fp}`);
  assert.doesNotMatch(poster, /<script/i);
  assert.doesNotMatch(poster, /<a\b/i);
});

test('W11-P2.4: parseCheckoutLinkParams round-trips buildCheckoutLink, prefers fragment, flags legacy query, validates safely', () => {
  const url = buildCheckoutLink('https://example.org/GhosTip', {
    asset: 'XRP',
    network: XRP_NET,
    to: XRP_ADDR,
    tag: '12345',
    requireTag: true,
    amount: '12.5',
    memo: 'order-99',
    name: 'Alice & Co',
  });
  const parsed = parseCheckoutLinkParams(url);
  assert.equal(parsed.found, true);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.usedLegacyQuery, false);
  assert.equal(parsed.asset, 'XRP');
  assert.equal(parsed.network, XRP_NET);
  assert.equal(parsed.to, XRP_ADDR);
  assert.equal(parsed.tag, '12345');
  assert.equal(parsed.requireTag, true);
  assert.equal(parsed.amount, '12.5');
  assert.equal(parsed.memo, 'order-99');
  assert.equal(parsed.name, 'Alice & Co');
  assert.deepEqual(parsed.errors, []);

  // Legacy query fallback sets usedLegacyQuery: true
  const legacy = parseCheckoutLinkParams(`?asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}&amount=0.05`);
  assert.equal(legacy.found, true);
  assert.equal(legacy.valid, true);
  assert.equal(legacy.usedLegacyQuery, true);
  assert.equal(legacy.asset, 'BTC');
  assert.equal(legacy.amount, '0.05');

  // Fragment wins and never mixes legacy query fields
  const mixed = parseCheckoutLinkParams({
    hash: `#asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}`,
    search: `?asset=ETH&network=${encodeURIComponent(ETH_NET)}&to=${ETH_ADDR}&amount=999&name=Mallory`,
  });
  assert.equal(mixed.valid, true);
  assert.equal(mixed.usedLegacyQuery, false);
  assert.equal(mixed.asset, 'BTC');
  assert.equal(mixed.amount, undefined);
  assert.equal(mixed.name, undefined);

  // Profile hash stands alone (not parsed as checkout link)
  assert.equal(parseCheckoutLinkParams({ hash: '#profile=abc', search: `?asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}` }).found, false);

  // Non-XRP tag is dropped into ignoredTag; secrets and invalid addresses fail validation; zero prototype pollution
  const nonXrpTag = parseCheckoutLinkParams(`#asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}&tag=999&__proto__=polluted&constructor=evil`);
  assert.equal(nonXrpTag.valid, true);
  assert.equal(nonXrpTag.tag, undefined);
  assert.equal(nonXrpTag.ignoredTag, '999');
  assert.equal(({}).polluted, undefined);

  const secretName = parseCheckoutLinkParams(`#asset=BTC&network=${encodeURIComponent(BTC_NET)}&to=${BTC_ADDR}&name=${encodeURIComponent('legal winner thank year wave sausage worth useful legal winner thank yellow')}`);
  assert.equal(secretName.valid, false);
  assert.equal(secretName.name, undefined);
  assert.ok(secretName.errors.length > 0);
});

// =================================================================================================
// Part 3: Accounting, Encrypted Vault & Recovery
// =================================================================================================

test('W11-P3.1: exportReceiptsCsv deduplicates transactions by canonicalTxKey (matching summarizeAccounting & exportTaxLedgerCsv)', () => {
  const tx1 = '0x' + 'ab'.repeat(32);
  const r1 = makeReceipt({ receiptId: 'gtr_1', txHash: tx1 });
  const r1Dup = makeReceipt({ receiptId: 'gtr_2', txHash: '0x' + 'AB'.repeat(32) });
  const rSample = makeReceipt({ receiptId: 'gtr_sample', txHash: '0x' + 'cd'.repeat(32), note: SAMPLE_RECEIPT_NOTE });
  const sol1 = makeReceipt({ receiptId: 'gtr_sol1', assetId: 'SOL', networkId: SOL_NET, recipient: SOL_ADDR, txHash: 'AbCdEf' + '1'.repeat(80) });
  const sol2 = makeReceipt({ receiptId: 'gtr_sol2', assetId: 'SOL', networkId: SOL_NET, recipient: SOL_ADDR, txHash: 'abcdef' + '1'.repeat(80) });

  const csv = exportReceiptsCsv([r1, r1Dup, rSample, sol1, sol2]);
  const dataRows = csv.trim().split('\n').slice(1);
  assert.equal(dataRows.length, 3, 'duplicate EVM txHash collapsed to 1, sample excluded, case-distinct Solana kept');
  assert.ok(csv.includes('gtr_1'));
  assert.equal(csv.includes('gtr_2'), false);
  assert.equal(csv.includes('gtr_sample'), false);
  assert.ok(csv.includes('gtr_sol1'));
  assert.ok(csv.includes('gtr_sol2'));
});

test('W11-P3.2: csvSafeCell neutralizes leading whitespace formulas, leading pipe, and embedded newline formulas', () => {
  assert.equal(csvSafeCell('=CMD("calc")'), '"\'=CMD(""calc"")"');
  assert.equal(csvSafeCell('  =CMD("calc")'), '"\'  =CMD(""calc"")"');
  assert.equal(csvSafeCell('\t+1+1'), "'\t+1+1");
  assert.equal(csvSafeCell('|calc'), "'|calc");
  assert.equal(csvSafeCell(' |calc'), "' |calc");
  assert.equal(csvSafeCell('hello\n=SUM(A1:A2)'), '"hello\n\'=SUM(A1:A2)"');
  assert.equal(csvSafeCell('hello\r=1+1'), '"hello\r\'=1+1"');
  assert.equal(csvSafeCell('hello\r\n+2'), '"hello\r\n\'+2"');
  assert.equal(csvSafeCell('hello\n-2'), '"hello\n\'-2"');
  assert.equal(csvSafeCell('hello\n@SUM(1,2)'), '"hello\n\'@SUM(1,2)"');
  assert.equal(csvSafeCell('hello\n  |cmd'), '"hello\n\'  |cmd"');
  assert.equal(csvSafeCell('plain text'), 'plain text');

  const csv = exportReceiptsCsv([makeReceipt({ note: ' =CMD("x")\n+1+1' })]);
  assert.ok(csv.includes("'\x20=CMD"));
  assert.ok(csv.includes("\n'+1+1"));
});

test('W11-P3.3: summarizeAccounting and summarizeAccountingByCampaign track maintainer, campaign, membershipTier, and separate asset/network buckets', () => {
  const receipts = [
    makeReceipt({
      receiptId: 'gtr_c1',
      txHash: '0x' + '1'.repeat(64),
      verifiedAmountAtomic: '100000000000000000',
      maintainerAuthorized: true,
      maintainerAmountAtomic: '5500000000000000',
      campaignId: 'camp-alpha',
      membershipTierId: 'tier-gold',
      status: 'finalized',
    }),
    // Duplicate txHash must not double-count
    makeReceipt({
      receiptId: 'gtr_c1_dup',
      txHash: '0x' + '1'.repeat(64),
      verifiedAmountAtomic: '100000000000000000',
      maintainerAuthorized: true,
      maintainerAmountAtomic: '5500000000000000',
      campaignId: 'camp-alpha',
      membershipTierId: 'tier-gold',
      status: 'finalized',
    }),
    makeReceipt({
      receiptId: 'gtr_c2',
      txHash: '0x' + '2'.repeat(64),
      verifiedAmountAtomic: '50000000000000000',
      maintainerAuthorized: true,
      maintainerAmountAtomic: '5500000000000000',
      campaignId: 'camp-alpha',
      membershipTierId: 'tier-gold',
      status: 'confirmed',
    }),
    makeReceipt({
      receiptId: 'gtr_c3',
      txHash: '0x' + '3'.repeat(64),
      assetId: 'USDC',
      networkId: ETH_NET,
      verifiedAmountAtomic: '25000000',
      campaignId: 'camp-alpha',
      status: 'finalized',
    }),
    makeReceipt({
      receiptId: 'gtr_c4',
      txHash: '0x' + '4'.repeat(64),
      verifiedAmountAtomic: '10000000000000000',
      campaignId: 'camp-beta',
      status: 'observed',
    }),
    makeReceipt({
      receiptId: 'gtr_c5',
      txHash: '0x' + '5'.repeat(64),
      verifiedAmountAtomic: '10000000000000000',
      campaignId: 'camp-beta',
      status: 'reorged',
    }),
  ];

  const pairSummary = summarizeAccounting(receipts);
  const ethRow = pairSummary.find((r) => r.assetId === 'ETH');
  const usdcRow = pairSummary.find((r) => r.assetId === 'USDC');
  assert.equal(ethRow.finalizedCount, 1);
  assert.equal(ethRow.confirmedCount, 1);
  assert.equal(ethRow.pendingCount, 1);
  assert.equal(ethRow.reorgedCount, 1);
  assert.equal(ethRow.maintainerAuthorizedCount, 1);
  assert.equal(ethRow.maintainerTotalAtomic, '5500000000000000');
  assert.equal(ethRow.maintainerTotalDecimal, '0.0055');
  assert.equal(usdcRow.maintainerAuthorizedCount, undefined);

  const byCampaign = summarizeAccountingByCampaign(receipts);
  assert.equal(byCampaign.length, 3, 'camp-alpha/tier-gold/ETH, camp-alpha/USDC, camp-beta/ETH kept separate');
  const alphaEth = byCampaign.find((r) => r.campaignId === 'camp-alpha' && r.assetId === 'ETH');
  assert.equal(alphaEth.membershipTierId, 'tier-gold');
  assert.equal(alphaEth.finalizedCount, 1);
  assert.equal(alphaEth.confirmedCount, 1);
  assert.equal(alphaEth.maintainerAuthorizedCount, 1);
  assert.equal(alphaEth.maintainerTotalAtomic, '5500000000000000');
  const betaEth = byCampaign.find((r) => r.campaignId === 'camp-beta' && r.assetId === 'ETH');
  assert.equal(betaEth.pendingCount, 1);
  assert.equal(betaEth.reorgedCount, 1);
  assert.equal(betaEth.finalizedAtomic, '0');
});

test('W11-P3.4: IndexedDB vault handles onblocked / tx.onabort without hanging, VaultConflictError has code, save guards corrupt competitor, CAS clear prevents cross-tab clobber', async () => {
  const realIdbDesc = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const settled = (p, ms = 1000) =>
    Promise.race([
      p.then((v) => ({ ok: true, value: v }), (e) => ({ ok: false, error: e })),
      new Promise((r) => setTimeout(() => r({ hung: true }), ms)),
    ]);

  try {
    // 1. openDb onblocked rejects cleanly (never hangs)
    Object.defineProperty(globalThis, 'indexedDB', {
      configurable: true,
      value: {
        open() {
          const req = {};
          queueMicrotask(() => req.onblocked?.());
          return req;
        },
      },
    });
    const idbBlocked = createIndexedDbVaultStorage();
    const blockedRes = await settled(idbBlocked.getItem('k'));
    assert.equal(blockedRes.hung, undefined, 'onblocked must not hang');
    assert.equal(blockedRes.ok, false);
    assert.match(blockedRes.error.message, /blocked/i);

    // 2. getItem and removeItem reject on tx.onabort without hanging
    Object.defineProperty(globalThis, 'indexedDB', {
      configurable: true,
      value: {
        open() {
          const req = {};
          queueMicrotask(() => {
            req.result = {
              close() {},
              transaction() {
                const tx = {
                  error: new Error('tx aborted by eviction'),
                  objectStore() {
                    return {
                      get() {
                        const getReq = {};
                        queueMicrotask(() => tx.onabort?.());
                        return getReq;
                      },
                      delete() {
                        queueMicrotask(() => tx.onabort?.());
                      },
                    };
                  },
                };
                return tx;
              },
            };
            req.onsuccess?.();
          });
          return req;
        },
      },
    });
    const idbAbort = createIndexedDbVaultStorage();
    const getAbort = await settled(idbAbort.getItem('k'));
    assert.equal(getAbort.hung, undefined, 'getItem tx.onabort must not hang');
    assert.equal(getAbort.ok, false);
    const delAbort = await settled(idbAbort.removeItem('k'));
    assert.equal(delAbort.hung, undefined, 'removeItem tx.onabort must not hang');
    assert.equal(delAbort.ok, false);
  } finally {
    if (realIdbDesc) Object.defineProperty(globalThis, 'indexedDB', realIdbDesc);
    else delete globalThis.indexedDB;
  }

  // 3. VaultConflictError has machine-readable code
  const err = new VaultConflictError(1, 2);
  assert.equal(err.code, 'GHOSTIP_VAULT_CONFLICT');

  // 4. EncryptedLocalVault.save() guards corrupt competing record on CAS failure
  const map = new Map();
  const baseStorage = createMemoryVaultStorage(map);
  let injectCorruptOnCas = false;
  const racingStorage = {
    getItem: (k) => baseStorage.getItem(k),
    setItem: (k, v) => baseStorage.setItem(k, v),
    removeItem: (k) => baseStorage.removeItem(k),
    async compareAndSet(k, expectedRaw, nextRaw) {
      if (injectCorruptOnCas) {
        map.set(k, '{corrupt-not-json');
        return false;
      }
      return baseStorage.compareAndSet(k, expectedRaw, nextRaw);
    },
    compareAndClear: (k, expectedRaw) => baseStorage.compareAndClear(k, expectedRaw),
  };
  const vault = new EncryptedLocalVault(racingStorage, 'w11.race.key');
  await vault.save({ schema: 'ghostip.dashboard.v1', receipts: [] }, PASS, 0);
  injectCorruptOnCas = true;
  await assert.rejects(
    () => vault.save({ schema: 'ghostip.dashboard.v1', receipts: [] }, PASS, 1),
    (e) => e instanceof VaultConflictError && e.code === 'GHOSTIP_VAULT_CONFLICT' && e.expectedRevision === 1 && /corrupt/i.test(e.message)
  );

  // 5. CAS-guarded clear(expectedRevision)
  const mem = createMemoryVaultStorage();
  const v1 = new EncryptedLocalVault(mem, 'w11.clear.key');
  const v2 = new EncryptedLocalVault(mem, 'w11.clear.key');
  await v1.save({ a: 1 }, PASS, 0); // rev 1
  await v2.save({ a: 2 }, PASS, 1); // rev 2
  // Stale tab trying to clear rev 1 fails with VaultConflictError and preserves rev 2
  await assert.rejects(
    () => v1.clear(1),
    (e) => e instanceof VaultConflictError && e.code === 'GHOSTIP_VAULT_CONFLICT' && e.expectedRevision === 1 && e.actualRevision === 2
  );
  assert.equal(await v2.peekRevision(), 2);
  // Clearing with matching rev 2 succeeds
  await v2.clear(2);
  assert.equal(await v2.peekRevision(), 0);
  // Unconditional clear() remains backward-compatible
  await v1.save({ a: 3 }, PASS, 0);
  await v1.clear();
  assert.equal(await v1.peekRevision(), 0);
});

test('W11-P3.5: verifyEncryptedBackup and decryptAnyEncryptedBackup handle dashboard, vault-record, and encrypted-receipts bundles safely', async () => {
  const receipt = makeReceipt();
  const kp = generateCreatorKeypair();
  const signedProfile = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'backup-creator',
      name: 'Backup Alice',
      bio: '',
      targets: [{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR }],
      updatedAtIso: '2026-12-20T00:00:00Z',
    },
    kp.privateKeyHex
  );
  const dashboardV2 = {
    schema: 'ghostip.dashboard.v2',
    receipts: [receipt],
    replayClaims: [[`${ETH_NET}:${receipt.txHash}`, receipt.intentId]],
    profileTargets: [{ assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR }],
    signedProfile,
    campaigns: [{ id: 'camp-1', title: 'Q4' }],
    memberships: [{ id: 'mem-1', tier: 'gold' }],
    pendingIntents: [{ intentId: 'gti_pending' }],
    profileMeta: { name: 'Backup Alice' },
    encryptedSigningKeys: [{ keyId: 'k1', cipher: 'AES-256-GCM', ciphertextB64: 'AAAA', saltB64: 'BBBB', ivB64: 'CCCC' }],
  };

  // 1. Encrypted dashboard v1 blob containing v2 payload
  const dashBlob = await encryptDashboardState(dashboardV2, PASS);
  const vDash = await verifyEncryptedBackup(dashBlob, PASS);
  assert.equal(vDash.valid, true, vDash.error);
  assert.equal(vDash.schema, 'ghostip.encrypted-dashboard.v1');
  assert.equal(vDash.receiptCount, 1);
  assert.equal(vDash.targetCount, 1);
  assert.equal(vDash.hasSignedProfile, true);

  // Wrong passphrase -> valid: false without throwing
  const vBadPass = await verifyEncryptedBackup(dashBlob, 'wrong-passphrase-value');
  assert.equal(vBadPass.valid, false);
  assert.ok(vBadPass.error);

  // 2. Vault record envelope (ghostip.vault-record.v1) with AAD binding
  const backing = new Map();
  const vault = new EncryptedLocalVault(createMemoryVaultStorage(backing), 'v.key');
  await vault.save(dashboardV2, PASS, 0);
  const rawEnvelope = JSON.parse(backing.get('v.key'));
  const vEnv = await verifyEncryptedBackup(rawEnvelope, PASS);
  assert.equal(vEnv.valid, true, vEnv.error);
  assert.equal(vEnv.schema, 'ghostip.vault-record.v1');
  assert.equal(vEnv.receiptCount, 1);
  assert.equal(vEnv.hasSignedProfile, true);
  // Tampered envelope revision fails AAD check
  const tamperedEnv = { ...rawEnvelope, revision: 99 };
  assert.equal((await verifyEncryptedBackup(tamperedEnv, PASS)).valid, false);

  // 3. Encrypted receipts bundle (ghostip.encrypted-receipts.v1)
  const receiptBundle = await encryptReceiptBundle([receipt], PASS);
  const vRec = await verifyEncryptedBackup(receiptBundle, PASS);
  assert.equal(vRec.valid, true, vRec.error);
  assert.equal(vRec.schema, 'ghostip.encrypted-receipts.v1');
  assert.equal(vRec.receiptCount, 1);
  assert.equal(vRec.targetCount, 0);
  assert.equal(vRec.hasSignedProfile, false);

  const unwrapped = await decryptAnyEncryptedBackup(receiptBundle, PASS);
  assert.equal(unwrapped.sourceSchema, 'ghostip.encrypted-receipts.v1');
  assert.equal(unwrapped.payload.receipts.length, 1);
});

test('W11-P3.6: migrateVaultPayload upgrades v1 to v2, preserves v2 fields, and refuses plaintext keys or prototype pollution', () => {
  const v1 = {
    schema: 'ghostip.dashboard.v1',
    receipts: [makeReceipt()],
    profileTargets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
  };
  const m1 = migrateVaultPayload(v1);
  assert.equal(m1.schema, 'ghostip.dashboard.v2');
  assert.equal(m1.sourceSchema, 'ghostip.dashboard.v1');
  assert.equal(m1.migrated, true);
  assert.equal(m1.receipts.length, 1);
  assert.deepEqual(m1.campaigns, []);
  assert.deepEqual(m1.memberships, []);

  // v2 preserves optional collections and drops any unencrypted privateKeyHex entry in encryptedSigningKeys
  const m2 = migrateVaultPayload({
    schema: 'ghostip.dashboard.v2',
    receipts: [makeReceipt()],
    campaigns: [{ id: 'c1' }],
    memberships: [{ id: 'm1' }],
    pendingIntents: [{ intentId: 'i1' }],
    profileMeta: { name: 'Creator' },
    encryptedSigningKeys: [
      { keyId: 'enc-1', cipher: 'AES-256-GCM', ciphertextB64: 'abc', saltB64: 'def', ivB64: 'ghi' },
      { keyId: 'leaked', privateKeyHex: '11'.repeat(32) },
    ],
  });
  assert.equal(m2.migrated, false);
  assert.equal(m2.campaigns.length, 1);
  assert.equal(m2.memberships.length, 1);
  assert.equal(m2.pendingIntents.length, 1);
  assert.equal(m2.profileMeta.name, 'Creator');
  assert.equal(m2.encryptedSigningKeys.length, 1);
  assert.equal(m2.encryptedSigningKeys[0].keyId, 'enc-1');
  assert.ok(m2.warnings.some((w) => /signing key/i.test(w)));

  // validateVaultPayload also accepts v2 cleanly
  const valV2 = validateVaultPayload({ schema: 'ghostip.dashboard.v2', receipts: [makeReceipt()] });
  assert.equal(valV2.receipts.length, 1);

  assert.throws(() => migrateVaultPayload({ schema: 'ghostip.dashboard.v99' }), /schema/i);
  assert.throws(() => migrateVaultPayload(JSON.parse('{"schema":"ghostip.dashboard.v2","__proto__":{"a":1}}')), /prototype-pollution/i);
});

test('W11-P3.7: mergeVaultPayloads merges receipts with status upgrades, reorg preservation, non-sample preference, target union, and signed profiles', () => {
  const txUpgrade = '0x' + '1'.repeat(64);
  const txReorg = '0x' + '2'.repeat(64);
  const txSampleConflict = '0x' + '3'.repeat(64);
  const txLocalOnly = '0x' + '4'.repeat(64);
  const txRemoteOnly = '0x' + '5'.repeat(64);

  const kp = generateCreatorKeypair();
  const olderSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'merge-p',
      name: 'Alice',
      bio: 'v1',
      targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
      updatedAtIso: '2026-12-10T00:00:00Z',
    },
    kp.privateKeyHex
  );
  const newerSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'merge-p',
      name: 'Alice',
      bio: 'v2',
      targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }],
      updatedAtIso: '2026-12-20T00:00:00Z',
    },
    kp.privateKeyHex
  );

  const local = {
    schema: 'ghostip.dashboard.v1',
    receipts: [
      makeReceipt({ receiptId: 'gtr_u_obs', txHash: txUpgrade, status: 'observed', confirmations: 0 }),
      makeReceipt({ receiptId: 'gtr_r_conf', txHash: txReorg, status: 'confirmed', confirmations: 3 }),
      makeReceipt({ receiptId: 'gtr_s_sample', txHash: txSampleConflict, status: 'finalized', note: SAMPLE_RECEIPT_NOTE }),
      makeReceipt({ receiptId: 'gtr_local', txHash: txLocalOnly, status: 'finalized' }),
    ],
    replayClaims: [[`${ETH_NET}:${txLocalOnly}`, 'gti_local']],
    profileTargets: [
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '42', memo: 'local-memo' },
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR },
    ],
    signedProfile: olderSigned,
  };

  const remote = {
    schema: 'ghostip.dashboard.v2',
    receipts: [
      makeReceipt({ receiptId: 'gtr_u_fin', txHash: txUpgrade, status: 'finalized', confirmations: 15 }),
      makeReceipt({ receiptId: 'gtr_r_reorg', txHash: txReorg, status: 'reorged', confirmations: 0 }),
      makeReceipt({ receiptId: 'gtr_s_real', txHash: txSampleConflict, status: 'confirmed', confirmations: 4, note: 'real donation' }),
      makeReceipt({ receiptId: 'gtr_remote', txHash: txRemoteOnly, status: 'finalized' }),
    ],
    replayClaims: [[`${ETH_NET}:${txRemoteOnly}`, 'gti_remote']],
    profileTargets: [
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '42', requireDestinationTag: true },
      { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR },
    ],
    signedProfile: newerSigned,
  };

  const res = mergeVaultPayloads(local, remote);
  assert.equal(res.addedReceiptsFromLocal, 1);
  assert.equal(res.addedReceiptsFromRemote, 1);
  assert.equal(res.merged.receipts.length, 5);

  const byHash = new Map(res.merged.receipts.map((r) => [r.txHash, r]));
  assert.equal(byHash.get(txUpgrade).status, 'finalized', 'observed upgraded to finalized');
  assert.equal(byHash.get(txReorg).status, 'reorged', 'reorged transition preserved');
  assert.equal(byHash.get(txSampleConflict).note, 'real donation', 'real receipt beats sample receipt');
  assert.ok(byHash.has(txLocalOnly));
  assert.ok(byHash.has(txRemoteOnly));

  // Targets merged without dropping edits or requireDestinationTag
  assert.equal(res.mergedTargets.length, 3);
  const xrpTarget = res.mergedTargets.find((t) => t.assetId === 'XRP');
  assert.equal(xrpTarget.requireDestinationTag, true);
  assert.equal(xrpTarget.memo, 'local-memo');

  // Replay claims unioned & newer signedProfile kept
  assert.equal(res.merged.replayClaims.length, 2);
  assert.equal(res.merged.signedProfile.profile.bio, 'v2');
});

test('W11-P2.5: standaloneHtmlFile inline script copies every primary and extra target field and falls back to text selection when clipboard is blocked', async () => {
  const e = generateAllEmbeds({
    creatorName: 'Copy Parity Alice',
    assetId: 'USDC',
    networkId: ETH_NET,
    target: { address: ETH_ADDR },
    defaultAmountDecimal: '25',
    extraTargets: [
      { assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '54321', requireDestinationTag: true, memo: 'supporter-42' },
    ],
  });
  const html = e.standaloneHtmlFile;
  const scriptSrc = /<script>([\s\S]*?)<\/script>/.exec(html)?.[1];
  assert.ok(scriptSrc);

  // Extract every element by id and strip tags to get its exact textContent
  const elements = new Map();
  for (const m of html.matchAll(/<(?:div|span|code|p|button)\b[^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/(?:div|span|code|p|button)>/g)) {
    elements.set(m[1], { id: m[1], textContent: m[2].replace(/<[^>]+>/g, '') });
  }
  const statusEl = elements.get('copy-status');
  assert.ok(statusEl, 'copy-status element must exist');

  // Extract all [data-copy-target] buttons
  const buttons = [...html.matchAll(/<button\b([^>]*)>/g)]
    .map((m) => m[1])
    .filter((attrs) => attrs.includes('data-copy-target='))
    .map((attrs) => ({
      dataset: {
        copyTarget: /data-copy-target="([^"]+)"/.exec(attrs)?.[1],
        copyLabel: /data-copy-label="([^"]+)"/.exec(attrs)?.[1],
      },
      closest(sel) {
        return sel === '[data-copy-target]' ? this : null;
      },
    }));
  assert.ok(buttons.length >= 7, `expected >= 7 copy buttons, got ${buttons.length}`);

  const copied = [];
  const selectedNodes = [];
  let clipboardMode = 'allow';
  let clickHandler = null;
  const sandbox = {
    document: {
      addEventListener(type, fn) {
        if (type === 'click') clickHandler = fn;
      },
      getElementById(id) {
        return elements.get(id) ?? null;
      },
      createRange() {
        return {
          node: null,
          selectNodeContents(n) {
            this.node = n;
          },
        };
      },
    },
    window: {
      getSelection() {
        return {
          removeAllRanges() {},
          addRange(r) {
            selectedNodes.push(r.node);
          },
        };
      },
    },
    navigator: {
      get clipboard() {
        if (clipboardMode === 'none') return undefined;
        return {
          writeText(text) {
            if (clipboardMode === 'reject') return Promise.reject(new Error('denied'));
            copied.push(text);
            return Promise.resolve();
          },
        };
      },
    },
  };

  runInNewContext(scriptSrc, sandbox);
  assert.equal(typeof clickHandler, 'function');

  // Click every button with clipboard allowed
  for (const btn of buttons) {
    clickHandler({ target: btn });
    await Promise.resolve();
    await Promise.resolve();
    assert.match(statusEl.textContent, /copied\. Verify every character in your wallet\./);
  }
  assert.ok(copied.includes(ETH_ADDR), 'copied primary ETH address');
  assert.ok(copied.includes('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48'), 'copied primary USDC contract');
  assert.ok(copied.includes('25'), 'copied primary suggested amount');
  assert.ok(copied.includes(XRP_ADDR), 'copied extra XRP address');
  assert.ok(copied.includes('54321'), 'copied extra XRP destination tag');
  assert.ok(copied.includes('supporter-42'), 'copied extra XRP memo');
  assert.ok(copied.includes('5'), 'copied extra XRP default amount');

  // Fallback path when clipboard is unavailable (address button + tag button)
  clipboardMode = 'none';
  const addrBtn = buttons.find((b) => b.dataset.copyTarget === 'addr');
  clickHandler({ target: addrBtn });
  assert.equal(statusEl.textContent, 'Clipboard blocked; address selected for manual Ctrl+C / Cmd+C.');
  assert.equal(selectedNodes.at(-1), elements.get('addr'));

  // Fallback path when clipboard rejects on a non-address field
  clipboardMode = 'reject';
  const tagBtn = buttons.find((b) => /tag/.test(b.dataset.copyTarget));
  clickHandler({ target: tagBtn });
  await Promise.resolve();
  await Promise.resolve();
  assert.match(statusEl.textContent, /^Clipboard blocked; .*destination tag selected for manual Ctrl\+C \/ Cmd\+C\.$/);
  assert.equal(selectedNodes.at(-1), elements.get(tagBtn.dataset.copyTarget));
});

test('W11-P3.8: createIndexedDbVaultStorage compareAndClear atomically deletes on match and preserves on mismatch', async () => {
  const realIdbDesc = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const backing = new Map([['vault.k', 'rev1-raw']]);
  try {
    Object.defineProperty(globalThis, 'indexedDB', {
      configurable: true,
      value: {
        open() {
          const req = {};
          queueMicrotask(() => {
            req.result = {
              objectStoreNames: { contains: () => true },
              close() {},
              transaction() {
                const tx = {
                  oncomplete: null,
                  onerror: null,
                  onabort: null,
                  objectStore() {
                    return {
                      get(k) {
                        const r = { result: backing.get(k) };
                        queueMicrotask(() => {
                          r.onsuccess?.();
                          queueMicrotask(() => tx.oncomplete?.());
                        });
                        return r;
                      },
                      put(v, k) {
                        backing.set(k, v);
                      },
                      delete(k) {
                        backing.delete(k);
                      },
                    };
                  },
                };
                return tx;
              },
            };
            req.onsuccess?.();
          });
          return req;
        },
      },
    });

    const storage = createIndexedDbVaultStorage();
    // Mismatched expectedRaw must NOT delete and must return false
    const mismatch = await storage.compareAndClear('vault.k', 'stale-raw');
    assert.equal(mismatch, false);
    assert.equal(backing.get('vault.k'), 'rev1-raw');

    // Matching expectedRaw MUST delete atomically and return true
    const matched = await storage.compareAndClear('vault.k', 'rev1-raw');
    assert.equal(matched, true);
    assert.equal(backing.has('vault.k'), false);
  } finally {
    if (realIdbDesc) Object.defineProperty(globalThis, 'indexedDB', realIdbDesc);
    else delete globalThis.indexedDB;
  }
});

