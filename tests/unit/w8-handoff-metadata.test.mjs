// Wave 8 Worker 2: Metadata closure & honest Copy-and-Verify / wallet handoff tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, base58xrp, createBase58check } from '@scure/base';

import {
  DEFAULT_MAINTAINER_CONFIG,
  NETWORKS,
  SUPPORTED_PAIRS,
} from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  createPaymentRequest,
  describeCopyAndVerify,
  detectWalletCapabilities,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
} from '../../.build/esm/packages/adapters/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { encodeProfileToHash } from '../../.build/esm/packages/profile/index.js';
import { createEscrowPolicy } from '../../.build/esm/packages/campaigns/index.js';
import { createFheCapabilityGate } from '../../.build/esm/packages/zk/index.js';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const b58check = createBase58check(sha256);

const BTC_MAIN = 'bip122:000000000019d6689c085ae165831e93';
const BTC_TEST = 'bip122:000000000933ea01ad0ee984209779ba';
const DOGE_MAIN = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
const DOGE_TEST = 'bip122:bb0a78264637406b6360aad926284d54';
const SOL_MAIN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_DEV = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const TRX_MAIN = 'tron:0x2b6653dc';
const TRX_SHASTA = 'tron:0x94a9059e';

const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const BTC_MAIN_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const BTC_TEST_ADDR = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

function makeDogeAddr(versionByte, fillByte) {
  const payload = new Uint8Array(21);
  payload[0] = versionByte;
  payload.fill(fillByte, 1);
  return b58check.encode(payload);
}

function makeXmrAddr(prefixByte, sSeed, vSeed) {
  const spendPub = ed25519.getPublicKey(new Uint8Array(32).fill(sSeed));
  const viewPub = ed25519.getPublicKey(new Uint8Array(32).fill(vSeed));
  const body = new Uint8Array(65);
  body[0] = prefixByte;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  const csum = keccak_256(body).slice(0, 4);
  const full = new Uint8Array(69);
  full.set(body);
  full.set(csum, 65);
  return base58xmr.encode(full);
}

const VALID_TARGET_BY_PAIR = {
  [`BTC@${BTC_MAIN}`]: { address: BTC_MAIN_ADDR },
  [`BTC@${BTC_TEST}`]: { address: BTC_TEST_ADDR },
  'ETH@eip155:1': { address: ETH_ADDR },
  'ETH@eip155:8453': { address: ETH_ADDR },
  'ETH@eip155:11155111': { address: ETH_ADDR },
  'XMR@monero:mainnet': { address: makeXmrAddr(0x12, 11, 22) },
  'XMR@monero:stagenet': { address: makeXmrAddr(0x18, 33, 44) },
  'BNB@eip155:56': { address: ETH_ADDR },
  [`SOL@${SOL_MAIN}`]: { address: SOL_ADDR },
  [`SOL@${SOL_DEV}`]: { address: SOL_ADDR },
  'XRP@xrpl:mainnet': { address: XRP_ADDR, destinationTag: '12345' },
  'XRP@xrpl:testnet': { address: XRP_ADDR, destinationTag: '777' },
  [`TRX@${TRX_MAIN}`]: { address: TRX_ADDR },
  [`TRX@${TRX_SHASTA}`]: { address: TRX_ADDR },
  [`DOGE@${DOGE_MAIN}`]: { address: makeDogeAddr(0x1e, 0x2a) },
  [`DOGE@${DOGE_TEST}`]: { address: makeDogeAddr(0x71, 0x2a) },
  'USDC@eip155:1': { address: ETH_ADDR },
  'USDC@eip155:8453': { address: ETH_ADDR },
  [`USDC@${SOL_MAIN}`]: { address: SOL_ADDR },
  'USDT@eip155:1': { address: ETH_ADDR },
  [`USDT@${TRX_MAIN}`]: { address: TRX_ADDR },
  [`USDT@${SOL_MAIN}`]: { address: SOL_ADDR },
  'DAI@eip155:1': { address: ETH_ADDR },
};

function createAppHarness(bundleRel, { hash = '', search = '', hostname = 'example.com', globals = {} } = {}) {
  const elements = new Map();
  const listeners = new Map();
  const copied = [];
  const errors = [];

  const makeEl = (id) => {
    const attrs = new Map();
    const classes = new Set();
    const dataset = {};
    const children = [];
    const obj = {
      id,
      value: '',
      checked: false,
      disabled: false,
      textContent: '',
      innerText: '',
      className: '',
      tabIndex: 0,
      scrollHeight: 0,
      dataset,
      children,
      childNodes: children,
      options: [],
      files: [],
      style: {},
      parentElement: null,
      parentNode: null,
      get classList() {
        return {
          add(...cls) { cls.forEach((c) => classes.add(c)); },
          remove(...cls) { cls.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c); else classes.add(c);
            } else if (force) classes.add(c);
            else classes.delete(c);
          },
          contains(c) { return classes.has(c) || obj.className.split(/\s+/).includes(c); },
        };
      },
      setAttribute(k, v) { attrs.set(String(k), String(v)); },
      getAttribute(k) { return attrs.has(String(k)) ? attrs.get(String(k)) : null; },
      removeAttribute(k) { attrs.delete(String(k)); },
      hasAttribute(k) { return attrs.has(String(k)); },
      addEventListener(type, fn) {
        const key = `${id}:${type}`;
        if (!listeners.has(key)) listeners.set(key, []);
        listeners.get(key).push(fn);
      },
      focus() {},
      select() {},
      closest() { return null; },
      matches() { return false; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      appendChild(child) {
        children.push(child);
        if (child && typeof child === 'object' && 'textContent' in child) {
          obj.textContent += child.textContent ?? '';
        }
        return child;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        obj.textContent = '';
        for (const n of nodes) obj.appendChild(n);
      },
      remove() {},
    };
    return obj;
  };

  const el = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };

  // Pre-hide elements that start hidden in index.html / widget.html
  for (const hiddenId of [
    'checkout-handoff-note',
    'open-wallet-uri-link',
    'eip1193-send-btn',
    'solana-send-btn',
    'tronlink-send-btn',
    'copy-checkout-tag-btn',
    'copy-checkout-amount-btn',
    'copy-checkout-contract-btn',
    'copy-checkout-memo-btn',
    'checkout-uri-box',
    'w-wallet-link',
  ]) {
    el(hiddenId).classList.add('hidden');
  }

  el('studio-name').value = 'Independent Creator';
  el('studio-bio').value = 'Building open-source, privacy-respecting technology.';
  el('studio-default-amount').value = '0.01';
  el('studio-accent').value = '#88ebbf';
  el('theme-select').value = 'midnight-cipher';
  el('donate-amount').value = '0.01';
  el('locale-select').value = 'en';

  let anonSeq = 0;
  const document = {
    getElementById: (id) => el(id),
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeEl(`<${tag}:${++anonSeq}>`),
    createTextNode: (t) => ({ textContent: String(t) }),
    createElementNS: () => makeEl(`<ns:${++anonSeq}>`),
    importNode: (n) => n,
    addEventListener() {},
    removeEventListener() {},
    documentElement: makeEl('html'),
    body: makeEl('body'),
    head: makeEl('head'),
    readyState: 'complete',
    title: '',
  };

  const location = {
    hash,
    search,
    hostname,
    host: hostname,
    origin: `https://${hostname}`,
    protocol: 'https:',
    href: `https://${hostname}/${search}${hash}`,
    pathname: '/',
  };

  const sandbox = {
    document,
    location,
    navigator: {
      clipboard: {
        writeText: async (text) => { copied.push(text); },
      },
    },
    crypto: webcrypto,
    console: { log() {}, warn() {}, error: (...a) => errors.push(a.join(' ')) },
    DOMParser: class {
      parseFromString() {
        return { documentElement: { nodeName: 'svg', removeAttribute() {}, querySelectorAll: () => [], attributes: [] } };
      }
    },
    URL,
    URLSearchParams,
    TextEncoder,
    TextDecoder,
    setTimeout,
    clearTimeout,
    setInterval() {},
    clearInterval() {},
    queueMicrotask,
    atob,
    btoa,
    structuredClone,
    addEventListener() {},
    removeEventListener() {},
    getSelection: () => null,
    indexedDB: undefined,
    postMessage() {},
    requestAnimationFrame: (f) => f(),
    isSecureContext: true,
    HTMLInputElement: class {},
    HTMLTextAreaElement: class {},
    ...globals,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.parent = sandbox;

  vm.createContext(sandbox);
  vm.runInContext(readFileSync(`${ROOT}/${bundleRel}`, 'utf8'), sandbox, { filename: bundleRel });

  return {
    el,
    copied,
    errors,
    sandbox,
    dispatch(id, type) {
      const target = el(id);
      for (const fn of listeners.get(`${id}:${type}`) ?? []) {
        fn({ preventDefault() {}, stopPropagation() {}, target });
      }
    },
    click(id) {
      const target = el(id);
      const list = listeners.get(`${id}:click`) ?? [];
      if (list.length === 0) throw new Error(`no click listener registered on #${id}`);
      return Promise.all(list.map((fn) => fn({ preventDefault() {}, stopPropagation() {}, target })));
    },
  };
}

// -----------------------------------------------------------------------------------------------
// 1. Captured Solana Mainnet USDT SPL Mint binary decode (slot 483705126)
// -----------------------------------------------------------------------------------------------

test('W8-1: Captured 82-byte Solana mainnet USDT SPL Mint base64 decodes to decimals=6, initialized=1, freezeAuthority=1 matching SUPPORTED_PAIRS', () => {
  const b64 =
    'AQAAAAXqnPFs5BGY8aSZN8iMNwqU1K//ibW6y470XmMku3j3pVeh916kDQAGAQEAAAAF6pzxbOQRmPGkmTfIjDcKlNSv/4m1usuO9F5jJLt49w==';
  const raw = Buffer.from(b64, 'base64');
  assert.equal(raw.length, 82, 'SPL Token Mint layout is exactly 82 bytes');

  const mintAuthorityOption = raw.readUInt32LE(0);
  const mintAuthority = base58.encode(raw.subarray(4, 36));
  const decimals = raw.readUInt8(44);
  const isInitialized = raw.readUInt8(45);
  const freezeAuthorityOption = raw.readUInt32LE(46);
  const freezeAuthority = base58.encode(raw.subarray(50, 82));

  assert.equal(mintAuthorityOption, 1);
  assert.equal(mintAuthority, 'Q6XprfkF8RQQKoQVG33xT88H7wi8Uk1B1CC7YAs69Gi');
  assert.equal(decimals, 6);
  assert.equal(isInitialized, 1);
  assert.equal(freezeAuthorityOption, 1);
  assert.equal(freezeAuthority, 'Q6XprfkF8RQQKoQVG33xT88H7wi8Uk1B1CC7YAs69Gi');

  const pair = SUPPORTED_PAIRS.find((p) => p.key === `USDT@${SOL_MAIN}`);
  assert.ok(pair);
  assert.equal(pair.decimals, decimals);
  assert.equal(pair.issuerFreezeRisk, true);
  assert.equal(pair.contractOrMint, 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB');
  assert.match(pair.sourceEvidence, /483704887\/483705126/);
});

// -----------------------------------------------------------------------------------------------
// 2. Full 23-pair supported handoff matrix
// -----------------------------------------------------------------------------------------------

test('W8-2: All 23 allowlisted pairs complete intent -> request -> embeds -> describeCopyAndVerify with strict mainnet/testnet separation', () => {
  assert.equal(SUPPORTED_PAIRS.length, 23);

  for (const pair of SUPPORTED_PAIRS) {
    const target = VALID_TARGET_BY_PAIR[pair.key];
    assert.ok(target, `missing fixture target for ${pair.key}`);
    const net = NETWORKS[pair.networkId];
    assert.ok(net, `missing network ${pair.networkId}`);

    const amountDec = pair.assetId === 'BTC' || pair.assetId === 'ETH' ? '0.05' : '10';
    const intent = createDonationIntent({
      assetId: pair.assetId,
      networkId: pair.networkId,
      creatorRecipient: target,
      creatorAmountDecimal: amountDec,
    });
    const req = createPaymentRequest({
      assetId: pair.assetId,
      networkId: pair.networkId,
      target: intent.creatorRecipient,
      amountAtomic: BigInt(intent.creatorAmountAtomic),
      label: 'Creator',
    });
    const embeds = generateAllEmbeds({
      creatorName: 'Creator',
      assetId: pair.assetId,
      networkId: pair.networkId,
      target,
      defaultAmountDecimal: amountDec,
    });
    const caps = detectWalletCapabilities(pair.assetId, pair.networkId, {});
    const summary = describeCopyAndVerify(req, caps);

    assert.equal(req.networkId, pair.networkId);
    assert.equal(req.assetId, pair.assetId);
    assert.equal(req.amountAtomic, intent.creatorAmountAtomic);
    assert.equal(req.contractOrMint, pair.contractOrMint);

    // Lossless Copy-and-Verify summary
    assert.ok(summary.summaryLine.includes(net.name), `${pair.key}: summaryLine has networkName`);
    assert.ok(summary.summaryLine.includes(pair.networkId), `${pair.key}: summaryLine has networkId`);
    assert.ok(summary.summaryLine.includes(req.recipient), `${pair.key}: summaryLine has recipient`);
    assert.ok(summary.summaryLine.includes(`${req.amountDecimal} ${pair.assetId}`), `${pair.key}: summaryLine has amountDecimal`);
    assert.ok(summary.summaryLine.includes(`(${req.amountAtomic} atomic units)`), `${pair.key}: summaryLine has amountAtomic`);
    if (pair.contractOrMint) {
      assert.ok(summary.summaryLine.includes(pair.contractOrMint), `${pair.key}: summaryLine has contractOrMint`);
    }
    if (req.destinationTag !== undefined) {
      assert.ok(summary.summaryLine.includes(`Destination Tag: ${req.destinationTag}`), `${pair.key}: summaryLine has tag`);
    }

    // No URI & no QR on Solana Devnet, XRP Testnet, TRON Shasta
    if ([SOL_DEV, 'xrpl:testnet', TRX_SHASTA].includes(pair.networkId)) {
      assert.equal(req.uri, undefined, `${pair.key}: must not emit URI`);
      assert.equal(req.copyFallbackRequired, true, `${pair.key}: copyFallbackRequired must be true`);
      assert.equal(embeds.qrPlan.kind, 'none', `${pair.key}: qrPlan.kind must be none`);
      assert.equal(embeds.qrSvg, '', `${pair.key}: qrSvg must be empty`);
      assert.equal(summary.mode, 'copy-verify');
      assert.equal(summary.copyRequired, true);
      assert.match(summary.handoffNotice, /Nothing has been sent/);
    }
  }
});

// -----------------------------------------------------------------------------------------------
// 3. detectWalletCapabilities across networks and providers
// -----------------------------------------------------------------------------------------------

test('W8-3: detectWalletCapabilities routes networkId and classifies bridgeMode/handoffMode honestly', () => {
  const phantomStandard = {
    solana: {
      async connect() { return { publicKey: SOL_ADDR }; },
      async signAndSendTransaction() { return {}; },
    },
  };

  const devCaps = detectWalletCapabilities('SOL', SOL_DEV, phantomStandard);
  assert.equal(devCaps.supportsDirectSend, false);
  assert.equal(devCaps.supportsUriDeepLink, false);
  assert.equal(devCaps.handoffMode, 'copy-verify');
  assert.equal(devCaps.bridgeMode, 'none');

  const mainCaps = detectWalletCapabilities('SOL', SOL_MAIN, phantomStandard);
  assert.equal(mainCaps.supportsDirectSend, false);
  assert.equal(mainCaps.supportsUriDeepLink, true);
  assert.equal(mainCaps.bridgeMode, 'none');
  assert.equal(mainCaps.handoffMode, 'uri-qr');
  assert.match(mainCaps.providerName, /Solana Pay URI/i);

  const tronStandard = detectWalletCapabilities('USDT', TRX_MAIN, {
    tronLink: { request: async () => ({}) },
    tronWeb: { defaultAddress: { base58: TRX_ADDR } },
  });
  assert.equal(tronStandard.supportsDirectSend, false);
  assert.equal(tronStandard.supportsUriDeepLink, false);
  assert.equal(tronStandard.handoffMode, 'copy-verify');
  assert.equal(tronStandard.bridgeMode, 'none');

  const evmInjected = detectWalletCapabilities('ETH', 'eip155:1', { ethereum: { request: async () => '0x1' } });
  assert.equal(evmInjected.bridgeMode, 'standard-eip1193');
  assert.equal(evmInjected.handoffMode, 'eip1193');
});

// -----------------------------------------------------------------------------------------------
// 4. Unsupported providers fail closed BEFORE connect()/request(); placeholder returns rejected
// -----------------------------------------------------------------------------------------------

test('W8-4: Unsupported Solana/TRON providers fail closed before connect()/request() and placeholder returns fail with NOT confirmed', async () => {
  let solConnectCalls = 0;
  await assert.rejects(
    () =>
      executeSolanaWalletPayment(
        {
          async connect() { solConnectCalls++; return { publicKey: SOL_ADDR }; },
          async signAndSendTransaction() { return 'unused'; },
        },
        { kind: 'solana-wallet-standard', cluster: 'mainnet-beta', recipient: SOL_ADDR, amountAtomic: '1000' }
      ),
    /Unsupported Solana wallet provider.*mock\/custom bridge only.*Nothing was sent/i
  );
  assert.equal(solConnectCalls, 0, 'must fail closed before calling provider.connect()');

  let tronRequestCalls = 0;
  await assert.rejects(
    () =>
      executeTronLinkPayment(
        {
          async request() { tronRequestCalls++; return {}; },
        },
        { kind: 'tronlink', network: 'mainnet', recipient: TRX_ADDR, amountAtomic: '1000' }
      ),
    /Unsupported TRON wallet provider.*mock\/custom bridge only.*Nothing was sent/i
  );
  assert.equal(tronRequestCalls, 0, 'must fail closed before calling provider.request()');

  // Placeholder / malformed Solana returns
  for (const badRet of ['1'.repeat(64), '1'.repeat(88), 'short', { status: 'completed' }]) {
    await assert.rejects(
      () =>
        executeSolanaWalletPayment(
          {
            async connect() { return { publicKey: SOL_ADDR }; },
            async signAndSendTransfer() { return badRet; },
          },
          { kind: 'solana-wallet-standard', cluster: 'mainnet-beta', recipient: SOL_ADDR, amountAtomic: '1000' }
        ),
      /NOT confirmed/i
    );
  }

  // Placeholder / malformed TRON returns
  for (const badRet of ['0'.repeat(64), 'not-hex', { status: 'completed' }]) {
    await assert.rejects(
      () =>
        executeTronLinkPayment(
          {
            async sendTransfer() { return badRet; },
          },
          { kind: 'tronlink', network: 'mainnet', recipient: TRX_ADDR, amountAtomic: '1000' }
        ),
      /NOT confirmed/i
    );
  }

  // Placeholder / malformed EVM returns
  for (const badHash of ['0x' + '0'.repeat(64), 'not-hex', { status: 'completed' }]) {
    await assert.rejects(
      () =>
        executeEip1193Payment(
          {
            async request({ method }) {
              if (method === 'eth_requestAccounts') return [ETH_ADDR];
              if (method === 'eth_chainId') return '0x1';
              if (method === 'eth_sendTransaction') return badHash;
              return null;
            },
          },
          { kind: 'eip1193', chainId: 1, chainIdHex: '0x1', tx: { to: ETH_ADDR, value: '0x1', data: '0x' }, recipient: ETH_ADDR }
        ),
      /NOT confirmed/i
    );
  }
});

// -----------------------------------------------------------------------------------------------
// 5. Built bundle vm harness tests: Phantom/TronLink UX, custom/mock bridges, and XRPL/TRON memos
// -----------------------------------------------------------------------------------------------

test('W8-5a: Built app bundle hides Solana/TRON direct-send buttons for standard extensions, discloses mock-only + Nothing has been sent, wires copy buttons, and clears on switch', async () => {
  const h = createAppHarness('assets/ghostip-app.js', {
    globals: {
      solana: { async connect() {}, async signAndSendTransaction() {} },
      tronLink: { async request() {} },
      tronWeb: { defaultAddress: { base58: TRX_ADDR } },
    },
  });

  // Solana Mainnet USDC with standard Phantom injected
  h.el('studio-asset').value = 'USDC';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = SOL_MAIN;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = SOL_ADDR;
  await h.click('apply-checkout-btn');

  assert.equal(h.el('solana-send-btn').classList.contains('hidden'), true, 'standard Phantom must not expose #solana-send-btn');
  assert.equal(h.el('checkout-handoff-note').classList.contains('hidden'), false);
  assert.match(h.el('checkout-handoff-note').textContent, /mock\/custom-bridge-only/i);
  assert.match(h.el('checkout-handoff-note').textContent, /Nothing has been sent/);
  assert.equal(h.el('copy-checkout-amount-btn').classList.contains('hidden'), false);
  assert.equal(h.el('copy-checkout-contract-btn').classList.contains('hidden'), false);

  await h.click('copy-checkout-amount-btn');
  await h.click('copy-checkout-contract-btn');
  assert.deepEqual(h.copied, ['0.01', 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v']);

  // Solana Devnet SOL
  h.el('studio-asset').value = 'SOL';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = SOL_DEV;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = SOL_ADDR;
  await h.click('apply-checkout-btn');

  assert.equal(h.el('solana-send-btn').classList.contains('hidden'), true);
  assert.equal(h.el('open-wallet-uri-link').classList.contains('hidden'), true);
  assert.match(h.el('checkout-handoff-note').textContent, /Nothing has been sent/);
  assert.match(h.el('checkout-uri-box').textContent, /Network: Solana Devnet \(solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1\)/);
  assert.match(h.el('checkout-uri-box').textContent, /Amount: 0\.01 SOL \(10000000 atomic units\)/);

  // TRON Mainnet USDT with standard tronLink/tronWeb
  h.el('studio-asset').value = 'USDT';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = TRX_MAIN;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = TRX_ADDR;
  await h.click('apply-checkout-btn');

  assert.equal(h.el('tronlink-send-btn').classList.contains('hidden'), true, 'standard TronLink must not expose #tronlink-send-btn');
  assert.match(h.el('checkout-handoff-note').textContent, /mock\/custom-bridge-only/i);
  assert.match(h.el('checkout-handoff-note').textContent, /Nothing has been sent/);
  assert.match(h.el('checkout-uri-box').textContent, /TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t/);

  // Switching asset clears note and Copy-and-Verify buttons cleanly
  h.el('donate-asset').value = 'XMR';
  h.dispatch('donate-asset', 'change');
  assert.equal(h.el('checkout-handoff-note').classList.contains('hidden'), true);
  assert.equal(h.el('checkout-handoff-note').textContent, '');
  assert.equal(h.el('copy-checkout-amount-btn').classList.contains('hidden'), true);
  assert.equal(h.el('copy-checkout-contract-btn').classList.contains('hidden'), true);
  assert.equal(h.el('copy-checkout-memo-btn').classList.contains('hidden'), true);
});

test('W8-5b: Custom/Mock Solana and TRON bridges show Test Bridge Only status with unconfirmed NOT confirmed on-chain notice', async () => {
  const validSig = base58.encode(new Uint8Array(64).fill(9));
  const h = createAppHarness('assets/ghostip-app.js', {
    globals: {
      solana: {
        async connect() { return { publicKey: SOL_ADDR }; },
        async signAndSendTransfer() { return { signature: validSig }; },
      },
      tronLink: {
        async sendTransfer() { return { txid: 'b'.repeat(64) }; },
      },
    },
  });

  h.el('studio-asset').value = 'SOL';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = SOL_MAIN;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = SOL_ADDR;
  await h.click('apply-checkout-btn');

  assert.equal(h.el('solana-send-btn').classList.contains('hidden'), false);
  await h.click('solana-send-btn');
  assert.match(h.el('checkout-status').textContent, /Custom\/Mock Solana bridge/i);
  assert.match(h.el('checkout-status').textContent, /unconfirmed bridge return — NOT confirmed on-chain/i);

  h.el('studio-asset').value = 'USDT';
  h.dispatch('studio-asset', 'change');
  h.el('studio-network').value = TRX_MAIN;
  h.dispatch('studio-network', 'change');
  h.el('studio-address').value = TRX_ADDR;
  await h.click('apply-checkout-btn');

  assert.equal(h.el('tronlink-send-btn').classList.contains('hidden'), false);
  await h.click('tronlink-send-btn');
  assert.match(h.el('checkout-status').textContent, /Custom\/Mock TRON bridge/i);
  assert.match(h.el('checkout-status').textContent, /unconfirmed bridge return — NOT confirmed on-chain/i);
});

test('W8-5c: XRPL and TRON memos render in embeds, Checkout review/Copy-and-Verify box, and Widget review while QR remains suppressed', async () => {
  for (const [assetId, networkId, address, memo] of [
    ['XRP', 'xrpl:mainnet', XRP_ADDR, 'invoice-88'],
    ['USDT', TRX_MAIN, TRX_ADDR, 'order-99'],
  ]) {
    const embeds = generateAllEmbeds({
      creatorName: 'Memo Creator',
      assetId,
      networkId,
      target: { address, memo },
      defaultAmountDecimal: '10',
    });
    assert.equal(embeds.qrPlan.kind, 'none');
    assert.equal(embeds.qrSvg, '');
    assert.match(embeds.styledHtmlCard, new RegExp(`Memo:.*${memo}`));
    assert.match(embeds.styledHtmlCard, /Suggested Amount:.*10/);
    assert.match(embeds.standaloneHtmlFile, new RegExp(`Memo:.*${memo}`));
    assert.match(embeds.markdownReadme, new RegExp(`\\*\\*Memo:\\*\\* ${memo}`));
    assert.match(embeds.markdownReadme, /\*\*Suggested Amount:\*\* `10/);

    const hash = encodeProfileToHash({
      schema: 'ghostip.profile.v1',
      name: 'Memo Creator',
      bio: '',
      targets: [{ assetId, networkId, address, memo }],
    });

    // App Checkout via #profile=
    const hApp = createAppHarness('assets/ghostip-app.js', { hash: `#profile=${hash}` });
    await hApp.click('build-request-btn');
    assert.match(hApp.el('checkout-review-list').textContent, new RegExp(memo));
    assert.match(hApp.el('checkout-uri-box').textContent, new RegExp(`Memo: ${memo}`));
    assert.equal(hApp.el('copy-checkout-memo-btn').classList.contains('hidden'), false);
    await hApp.click('copy-checkout-memo-btn');
    assert.ok(hApp.copied.includes(memo));
    assert.equal(hApp.el('checkout-qr-box').children.some((c) => c.id?.startsWith('<svg')), false);

    // Widget via #profile=
    const hWidget = createAppHarness('assets/ghostip-widget.js', { hash: `#profile=${hash}` });
    assert.match(hWidget.el('w-review-list').textContent, new RegExp(memo));
    assert.match(hWidget.el('w-review-list').textContent, /Copy-and-Verify/);
    assert.equal(hWidget.el('w-qr').children.some((c) => c.id?.startsWith('<svg')), false);
  }
});

// -----------------------------------------------------------------------------------------------
// 6. Guardrails preserved
// -----------------------------------------------------------------------------------------------

test('W8-6: Maintainer disabled/empty/frozen, smart-contract escrow non-deployable, FHE unqualified, and no root LICENSE', () => {
  assert.equal(DEFAULT_MAINTAINER_CONFIG.enabled, false);
  assert.deepEqual(DEFAULT_MAINTAINER_CONFIG.recipients, {});
  assert.equal(Object.isFrozen(DEFAULT_MAINTAINER_CONFIG), true);
  assert.equal(Object.isFrozen(DEFAULT_MAINTAINER_CONFIG.recipients), true);

  assert.equal(createFheCapabilityGate().qualified, false);
  assert.equal(createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' }).deployable, false);
  assert.equal(existsSync(`${ROOT}/LICENSE`), false);
});
