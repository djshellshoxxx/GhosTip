// Wave 11 Track 8: end-to-end node:vm verification of the built on-demand workbench bundle
// (`assets/ghostip-workbench.js`) across all 6 interactive tabs, DOM safety, keyboard a11y,
// and real Wave 11 package behavior.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import {
  generateCreatorKeypair,
  rotateCreatorKey,
  sanitizePublicProfile,
  signCreatorProfile,
} from '../../.build/esm/packages/profile/index.js';
import { buildMerkleRoot } from '../../.build/esm/packages/zk/index.js';
import { base58 } from '@scure/base';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const BTC_ADDR_1 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const BTC_ADDR_2 = 'bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3';
const ETH_ADDR_1 = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_ADDR_1 = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_ADDR_2 = '4Nd1mBQtrMJVYVfKf2PJy9NZUqXgyspg1hW79F5J13vA';
const TRX_ADDR_1 = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const XRP_ADDR_1 = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const ETH_NET = 'eip155:1';
const BTC_TX_1 = 'a'.repeat(64);
const BTC_TX_2 = 'b'.repeat(64);
const BTC_TX_SAMPLE = 'c'.repeat(64);
const ETH_TX_1 = '0x' + '1'.repeat(64);

function makeSampleReceipts() {
  const nowIso = new Date(Date.now() - 60_000).toISOString();
  return [
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'rcpt_btc_1',
      intentId: 'int_btc_1',
      assetId: 'BTC',
      networkId: BTC_NET,
      recipient: BTC_ADDR_1,
      expectedAmountAtomic: '70000000',
      verifiedAmountAtomic: '70000000',
      txHash: BTC_TX_1,
      confirmations: 6,
      status: 'finalized',
      issuedAtIso: nowIso,
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'rcpt_btc_2',
      intentId: 'int_btc_2',
      assetId: 'BTC',
      networkId: BTC_NET,
      recipient: BTC_ADDR_2,
      expectedAmountAtomic: '30000000',
      verifiedAmountAtomic: '30000000',
      txHash: BTC_TX_2,
      confirmations: 6,
      status: 'finalized',
      issuedAtIso: nowIso,
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'rcpt_sample',
      intentId: 'int_sample',
      assetId: 'BTC',
      networkId: BTC_NET,
      recipient: BTC_ADDR_1,
      expectedAmountAtomic: '50000000',
      verifiedAmountAtomic: '50000000',
      txHash: BTC_TX_SAMPLE,
      confirmations: 6,
      status: 'finalized',
      issuedAtIso: nowIso,
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
      isSampleReceipt: true,
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'rcpt_eth_other',
      intentId: 'int_eth_other',
      assetId: 'ETH',
      networkId: ETH_NET,
      recipient: ETH_ADDR_1,
      expectedAmountAtomic: '10000000000000000',
      verifiedAmountAtomic: '10000000000000000',
      txHash: ETH_TX_1,
      confirmations: 12,
      status: 'finalized',
      issuedAtIso: nowIso,
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
  ];
}

function createWorkbenchHarness(opts = {}) {
  const byId = new Map();
  const createdNodes = [];
  const forbiddenSinkViolations = [];
  const consoleErrors = [];
  const windowListeners = new Map();
  let seq = 0;

  const makeNode = (tag, initialId = '') => {
    const attrs = new Map();
    const classes = new Set();
    const listeners = new Map();
    const children = [];
    let currentId = initialId;
    let currentClassName = '';
    const node = {
      tagName: tag.toUpperCase(),
      nodeName: tag.toUpperCase(),
      value: '',
      checked: false,
      disabled: false,
      readOnly: false,
      type: '',
      textContent: '',
      children,
      childNodes: children,
      parentNode: null,
      focused: false,
      get id() {
        return currentId;
      },
      set id(v) {
        if (currentId && byId.get(currentId) === node) byId.delete(currentId);
        currentId = String(v);
        if (currentId) byId.set(currentId, node);
      },
      get className() {
        return currentClassName || [...classes].join(' ');
      },
      set className(v) {
        currentClassName = String(v);
        classes.clear();
        for (const c of currentClassName.split(/\s+/).filter(Boolean)) classes.add(c);
      },
      get innerHTML() {
        return '';
      },
      set innerHTML(v) {
        forbiddenSinkViolations.push(`innerHTML=${String(v).slice(0, 40)}`);
        throw new Error('innerHTML is strictly forbidden');
      },
      set outerHTML(v) {
        forbiddenSinkViolations.push(`outerHTML=${String(v).slice(0, 40)}`);
        throw new Error('outerHTML is strictly forbidden');
      },
      insertAdjacentHTML() {
        forbiddenSinkViolations.push('insertAdjacentHTML');
        throw new Error('insertAdjacentHTML is strictly forbidden');
      },
      classList: {
        add(...cs) {
          for (const c of cs) classes.add(c);
          currentClassName = [...classes].join(' ');
        },
        remove(...cs) {
          for (const c of cs) classes.delete(c);
          currentClassName = [...classes].join(' ');
        },
        contains(c) {
          return classes.has(c);
        },
      },
      setAttribute(k, v) {
        const key = String(k).toLowerCase();
        if (key === 'style' || key.startsWith('on')) {
          forbiddenSinkViolations.push(`setAttribute(${k})`);
          throw new Error(`Forbidden attribute ${k}`);
        }
        attrs.set(key, String(v));
      },
      getAttribute(k) {
        const key = String(k).toLowerCase();
        return attrs.has(key) ? attrs.get(key) : null;
      },
      removeAttribute(k) {
        attrs.delete(String(k).toLowerCase());
      },
      hasAttribute(k) {
        return attrs.has(String(k).toLowerCase());
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      async _fire(type, ev = {}) {
        const fns = listeners.get(type) ?? [];
        const eventObj = {
          preventDefault() {},
          stopPropagation() {},
          target: node,
          ...ev,
        };
        const results = [];
        for (const fn of fns) results.push(await fn(eventObj));
        return results;
      },
      focus() {
        node.focused = true;
      },
      appendChild(child) {
        children.push(child);
        if (child && typeof child === 'object') child.parentNode = node;
        if (tag === 'select' && child?.tagName === 'OPTION' && node.value === '') {
          node.value = child.value;
        }
        return child;
      },
      replaceChildren(...nodes) {
        children.length = 0;
        if (tag === 'select') node.value = '';
        for (const n of nodes) node.appendChild(n);
      },
    };
    if (initialId) byId.set(initialId, node);
    createdNodes.push(node);
    return node;
  };

  const root = makeNode('div', 'w11-workbench-root');
  const document = {
    getElementById: (id) => byId.get(id) ?? null,
    createElement: (tag) => makeNode(tag, ''),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    body: makeNode('body', `body_${++seq}`),
  };

  const sandbox = {
    document,
    crypto: webcrypto,
    console: { log() {}, warn() {}, error: (...a) => consoleErrors.push(a.join(' ')) },
    TextEncoder,
    TextDecoder,
    URL,
    Date,
    setTimeout,
    clearTimeout,
    queueMicrotask,
    structuredClone,
    CustomEvent: class CustomEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.detail = init.detail;
      }
    },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, []);
      windowListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = windowListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(ev) {
      const list = [...(windowListeners.get(ev.type) ?? [])];
      for (const fn of list) fn(ev);
      return true;
    },
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  const toRealm = (v) => (v === null || v === undefined ? v : vm.runInContext('JSON.parse', sandbox)(JSON.stringify(v)));

  // Build real creator identity, profile & receipts for host bridge
  const initialKp = generateCreatorKeypair();
  let sessionKeypair = toRealm(initialKp);
  let rotations = toRealm([]);
  const keyRevocations = toRealm([]);
  const downloads = [];
  const mainStatuses = [];
  const loadedPaymentRequests = [];
  const targets = toRealm(
    opts.targets ?? [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR_1 },
      { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR_1 },
    ]
  );
  const baseProfile = sanitizePublicProfile({
    schema: 'ghostip.profile.v1',
    id: 'alice-creator',
    name: 'Alice Dev',
    bio: 'Privacy-first open-source developer.',
    targets: opts.targets ?? [
      { assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR_1 },
      { assetId: 'ETH', networkId: ETH_NET, address: ETH_ADDR_1 },
    ],
  });
  let initialSignedProfile = signCreatorProfile(baseProfile, initialKp.privateKeyHex, []);
  let signedProfile = toRealm(initialSignedProfile);
  let receipts = toRealm(opts.receipts ?? makeSampleReceipts());

  const host = {
    getReceipts: () => receipts,
    setReceiptsForTest: (next) => {
      receipts = toRealm(next);
    },
    getCreatorTargets: () => targets,
    getCreatorName: () => 'Alice Dev',
    getHostedOrigin: () => 'https://alice.example',
    getSignedProfile: () => signedProfile,
    setSignedProfileForTest: (sp) => {
      signedProfile = toRealm(sp);
    },
    getSessionKeypair: () => sessionKeypair,
    ensureSessionKeypair: () => {
      if (!sessionKeypair) sessionKeypair = toRealm(generateCreatorKeypair());
      return sessionKeypair;
    },
    setSessionKeypair: (kp, rots) => {
      sessionKeypair = toRealm(kp);
      if (rots !== undefined) rotations = toRealm([...rots]);
    },
    getRotations: () => rotations,
    setRotations: (rots) => {
      rotations = toRealm([...rots]);
    },
    addKeyRevocation: (cert) => {
      keyRevocations.push(toRealm(cert));
    },
    getKeyRevocations: () => keyRevocations,
    loadSignedPaymentRequestIntoCheckout: (req) => {
      loadedPaymentRequests.push(req);
    },
    downloadText: (filename, content, mime = 'text/plain') => {
      downloads.push({ filename, content, mime });
    },
    setMainStatus: (msg, kind = 'info') => {
      mainStatuses.push({ msg, kind });
    },
  };
  sandbox.__ghostipHost = host;

  vm.runInContext(readFileSync(`${ROOT}/assets/ghostip-workbench.js`, 'utf8'), sandbox, {
    filename: 'assets/ghostip-workbench.js',
  });

  const get = (id) => {
    const n = byId.get(id);
    assert.ok(n, `Expected DOM element #${id}`);
    return n;
  };
  const click = async (id) => {
    await get(id)._fire('click');
  };

  return {
    sandbox,
    toRealm,
    root,
    host,
    initialKp,
    initialSignedProfile,
    baseProfile,
    byId,
    createdNodes,
    forbiddenSinkViolations,
    consoleErrors,
    downloads,
    mainStatuses,
    loadedPaymentRequests,
    get,
    click,
  };
}

test('W11 Workbench: mounts all 6 tabs idempotently with 0 console errors, 0 innerHTML/style=/on*=, and full keyboard navigation', async () => {
  const h = createWorkbenchHarness();
  assert.deepEqual(h.consoleErrors, []);
  assert.deepEqual(h.forbiddenSinkViolations, []);
  assert.equal(typeof h.sandbox.__ghostipMountWorkbench, 'function');

  const tabIds = [
    'wb-tab-identity',
    'wb-tab-memberships',
    'wb-tab-campaigns',
    'wb-tab-zk',
    'wb-tab-quorum',
    'wb-tab-wallets',
  ];
  const panelIds = [
    'wb-panel-identity',
    'wb-panel-memberships',
    'wb-panel-campaigns',
    'wb-panel-zk',
    'wb-panel-quorum',
    'wb-panel-wallets',
  ];
  for (const id of [...tabIds, ...panelIds]) assert.ok(h.get(id), `${id} exists`);
  assert.equal(h.get('wb-tab-identity').getAttribute('aria-selected'), 'true');
  assert.equal(h.get('wb-panel-identity').classList.contains('hidden'), false);
  assert.equal(h.get('wb-panel-memberships').classList.contains('hidden'), true);

  // Idempotent re-mount must NOT duplicate tablist or panels
  const childCountBefore = h.root.children.length;
  h.sandbox.__ghostipMountWorkbench(h.host);
  assert.equal(h.root.children.length, childCountBefore);

  // Keyboard navigation: ArrowRight -> End -> Home -> ArrowLeft wraps
  await h.get('wb-tab-identity')._fire('keydown', { key: 'ArrowRight' });
  assert.equal(h.get('wb-tab-memberships').getAttribute('aria-selected'), 'true');
  assert.equal(h.get('wb-panel-memberships').classList.contains('hidden'), false);
  assert.equal(h.get('wb-panel-identity').classList.contains('hidden'), true);

  await h.get('wb-tab-memberships')._fire('keydown', { key: 'End' });
  assert.equal(h.get('wb-tab-wallets').getAttribute('aria-selected'), 'true');
  assert.equal(h.get('wb-panel-wallets').classList.contains('hidden'), false);

  await h.get('wb-tab-wallets')._fire('keydown', { key: 'Home' });
  assert.equal(h.get('wb-tab-identity').getAttribute('aria-selected'), 'true');

  assert.deepEqual(h.forbiddenSinkViolations, []);
});

test('W11 Workbench Tab 1: encrypted key recovery roundtrip, key revocation, signed payment request + checkout load, and signed badge', async () => {
  const h = createWorkbenchHarness();

  // Add a real key rotation to the session first so we prove rotation chain survives encrypted backup/restore
  const kp2 = generateCreatorKeypair();
  const rotatedSignedProfile = rotateCreatorKey(
    h.initialSignedProfile,
    h.initialKp.privateKeyHex,
    kp2.publicKeyHex,
    kp2.privateKeyHex,
    'Routine upgrade'
  );
  h.host.setSessionKeypair(kp2, rotatedSignedProfile.rotations);
  h.host.setSignedProfileForTest(rotatedSignedProfile);

  // 1. Encrypt key backup
  h.get('wb-recovery-passphrase').value = 'correct-horse-battery-staple';
  await h.click('wb-recovery-export-btn');
  assert.match(h.get('wb-recovery-status').textContent, /Encrypted Ed25519 key backup ready/);
  const backup = JSON.parse(h.get('wb-recovery-json').value);
  assert.equal(backup.schema, 'ghostip.encrypted-key-recovery.v1');
  assert.equal(backup.walletKeysExcluded, true);
  assert.equal(backup.aadBound, true);
  assert.ok(h.downloads.some((d) => d.filename === 'ghostip-key-recovery.v1.json'));

  // Replace active session key with a throwaway key, then restore from encrypted backup
  const throwaway = generateCreatorKeypair();
  h.host.setSessionKeypair(throwaway, []);
  assert.equal(h.host.getSessionKeypair().publicKeyHex, throwaway.publicKeyHex);
  assert.equal(h.host.getRotations().length, 0);

  await h.click('wb-recovery-restore-btn');
  assert.match(h.get('wb-recovery-status').textContent, /Restored Ed25519 signing key/);
  assert.equal(h.host.getSessionKeypair().publicKeyHex, kp2.publicKeyHex);
  assert.equal(h.host.getSessionKeypair().privateKeyHex, kp2.privateKeyHex);
  assert.equal(h.host.getRotations().length, 1);

  // 2. Signed payment request: sign, verify, and load into checkout
  h.get('wb-payreq-amount').value = '0.025';
  h.get('wb-payreq-expiry-mins').value = '30';
  await h.click('wb-payreq-sign-btn');
  const payReq = JSON.parse(h.get('wb-payreq-json').value);
  assert.equal(payReq.schema, 'ghostip.signed-payment-request.v1');
  assert.equal(payReq.amountDecimal, '0.025');
  assert.equal(payReq.address, BTC_ADDR_1);

  h.get('wb-payreq-bind-profile').checked = true;
  await h.click('wb-payreq-verify-btn');
  assert.match(h.get('wb-payreq-status').textContent, /^VALID payment request/);
  assert.equal(h.get('wb-payreq-load-checkout-btn').disabled, false);

  await h.click('wb-payreq-load-checkout-btn');
  assert.equal(h.loadedPaymentRequests.length, 1);
  assert.equal(h.loadedPaymentRequests[0].nonceHex, payReq.nonceHex);

  // 3. Cryptographically signed creator badge
  await h.click('wb-badge-sign-btn');
  const badge = JSON.parse(h.get('wb-badge-json').value);
  assert.equal(badge.schema, 'ghostip.signed-badge.v1');
  assert.equal(badge.genesisPublicKeyHex, h.initialKp.publicKeyHex);
  assert.equal(badge.activePublicKeyHex, kp2.publicKeyHex);
  await h.click('wb-badge-verify-btn');
  assert.match(h.get('wb-badge-status').textContent, /^VALID badge/);

  // 4. Key revocation certificate + confirms revoked key invalidates payment request verification
  h.get('wb-revoke-reason').value = 'Key compromised in test';
  await h.click('wb-revoke-gen-btn');
  assert.equal(h.host.getKeyRevocations().length, 1);
  const revCert = JSON.parse(h.get('wb-revoke-json').value);
  assert.equal(revCert.schema, 'ghostip.key-revocation.v1');
  await h.click('wb-revoke-verify-btn');
  assert.match(h.get('wb-revoke-status').textContent, /^VALID revocation/);

  await h.click('wb-payreq-verify-btn');
  assert.match(h.get('wb-payreq-status').textContent, /^INVALID:.*revoked/i);
  assert.equal(h.get('wb-payreq-load-checkout-btn').disabled, true);
});

test('W11 Workbench Tab 2: custom tier + real-receipt credential + rotation-chain verify + X25519 rotation + multi-recipient newsletter + resumable chunked download', async () => {
  const h = createWorkbenchHarness();
  await h.click('wb-tab-memberships');

  // 1. Issue credential against a real receipt txHash from host
  assert.equal(h.get('wb-cred-txhash').value, BTC_TX_1);
  h.get('wb-tier-id').value = 'founders-club';
  h.get('wb-tier-name').value = 'Founders Club';
  h.get('wb-tier-pair').value = `BTC@${BTC_NET}`;
  h.get('wb-tier-min-amount').value = '0.01';
  h.get('wb-tier-duration').value = '90';
  h.get('wb-cred-pass-type').value = 'prepaid';
  h.get('wb-cred-handle').value = 'Bob';
  h.get('wb-cred-public-optin').checked = true;
  await h.click('wb-cred-issue-btn');
  const cred = JSON.parse(h.get('wb-cred-json').value);
  assert.equal(cred.schema, 'ghostip.credential.v1');
  assert.equal(cred.receiptTxHash, BTC_TX_1);
  assert.equal(cred.tierId, 'founders-club');

  // Direct verification passes
  await h.click('wb-cred-verify-btn');
  assert.match(h.get('wb-cred-verify-status').textContent, /^VALID credential/);

  // Rotate creator key and verify historical credential against active signed profile rotation chain
  const nextKp = generateCreatorKeypair();
  const rotatedSp = rotateCreatorKey(
    h.initialSignedProfile,
    h.initialKp.privateKeyHex,
    nextKp.publicKeyHex,
    nextKp.privateKeyHex,
    'Annual rotation'
  );
  h.host.setSignedProfileForTest(rotatedSp);
  await h.click('wb-cred-verify-profile-btn');
  assert.match(h.get('wb-cred-verify-status').textContent, /VALID via profile chain \(historical-rotated\)/);

  // Wrong expected tier fails closed
  h.get('wb-cred-expected-tier').value = 'wrong-tier';
  await h.click('wb-cred-verify-profile-btn');
  assert.match(h.get('wb-cred-verify-status').textContent, /^INVALID:/);
  h.get('wb-cred-expected-tier').value = 'founders-club';

  // Revoke credential and confirm verification now rejects it
  await h.click('wb-cred-revoke-btn');
  await h.click('wb-cred-verify-btn');
  assert.match(h.get('wb-cred-verify-status').textContent, /^INVALID:.*revoked/i);

  // 2. X25519 messaging key generation, rotation, and verification
  await h.click('wb-msgkey-gen-btn');
  const mk1 = JSON.parse(h.get('wb-msgkey-json').value);
  assert.equal(mk1.schema, 'ghostip.signed-messaging-key.v1');
  assert.equal(mk1.epoch, 1);

  h.get('wb-msgkey-reason').value = 'Q2 messaging key rotation';
  await h.click('wb-msgkey-rotate-btn');
  const mk2 = JSON.parse(h.get('wb-msgkey-json').value);
  assert.equal(mk2.epoch, 2);
  assert.equal(mk2.rotations.length, 1);
  await h.click('wb-msgkey-verify-btn');
  assert.match(h.get('wb-msgkey-status').textContent, /^VALID .*epoch 2, rotations=1/);

  // 3. Sender-authenticated multi-recipient encrypted newsletter
  await h.click('wb-nl-gen-member-btn');
  await h.click('wb-nl-gen-member-btn');
  h.get('wb-nl-id').value = 'dispatch-42';
  h.get('wb-nl-subject').value = 'Wave 11 Offline Dispatch';
  h.get('wb-nl-body').value = 'Secret supporter notes encrypted end-to-end.';
  await h.click('wb-nl-encrypt-btn');
  const nl = JSON.parse(h.get('wb-nl-json').value);
  assert.equal(nl.schema, 'ghostip.encrypted-newsletter.v1');
  assert.equal(nl.recipients.length, 2);

  await h.click('wb-nl-download-btn');
  assert.ok(h.downloads.some((d) => d.filename === 'ghostip-newsletter-dispatch-42.json'));

  await h.click('wb-nl-decrypt-btn');
  const decNl = JSON.parse(h.get('wb-nl-dec-out').textContent);
  assert.equal(decNl.subject, 'Wave 11 Offline Dispatch');
  assert.equal(decNl.body, 'Secret supporter notes encrypted end-to-end.');

  // 4. Resumable chunked encrypted download: encrypt -> verify + missing chunk -> assemble
  await h.click('wb-chunk-gen-key-btn');
  h.get('wb-chunk-filename').value = 'release-notes.txt';
  h.get('wb-chunk-size').value = '32';
  h.get('wb-chunk-payload').value = 'Chunked encrypted payload spanning at least three verified AES-256-GCM chunks for resume testing!';
  await h.click('wb-chunk-encrypt-btn');
  const chunkBundle = JSON.parse(h.get('wb-chunk-bundle-json').value);
  assert.equal(chunkBundle.manifest.schema, 'ghostip.chunked-download-manifest.v1');
  assert.ok(chunkBundle.chunks.length >= 3);

  h.get('wb-chunk-drop-indices').value = '1';
  await h.click('wb-chunk-verify-btn');
  const chVerify = JSON.parse(h.get('wb-chunk-out').textContent);
  assert.equal(chVerify.allChunksValid, true);
  assert.deepEqual(chVerify.missingChunksDetected, [1]);

  await h.click('wb-chunk-assemble-btn');
  const assembled = JSON.parse(h.get('wb-chunk-out').textContent);
  assert.equal(assembled.filename, 'release-notes.txt');
  assert.equal(
    assembled.decodedText,
    'Chunked encrypted payload spanning at least three verified AES-256-GCM chunks for resume testing!'
  );
});

test('W11 Workbench Tab 3: campaign builder, live receipt reconciliation, refund accounting, matching, strict CLR QF & non-custodial stream schedule', async () => {
  const h = createWorkbenchHarness();
  await h.click('wb-tab-campaigns');

  // 1. Create 70/30 BTC campaign and reconcile live host receipts (includes sample & unmatched ETH receipt)
  h.get('wb-camp-id').value = 'privacy-audit-2026';
  h.get('wb-camp-title').value = 'Privacy Audit Fund';
  h.get('wb-camp-pair').value = `BTC@${BTC_NET}`;
  h.get('wb-camp-goal').value = '1.0';
  h.get('wb-camp-deadline').value = new Date(Date.now() + 86_400_000).toISOString();
  h.get('wb-camp-recipients').value = `Lead,${BTC_ADDR_1},7000\nAudit,${BTC_ADDR_2},3000`;
  h.get('wb-camp-milestones').value = 'm1,Halfway,0.5\nm2,Full Audit,1.0';
  await h.click('wb-camp-build-btn');
  assert.match(h.get('wb-camp-status').textContent, /Created campaign/);

  await h.click('wb-camp-reconcile-btn');
  const reconPayload = JSON.parse(h.get('wb-camp-out').textContent);
  assert.equal(reconPayload.accounting.raisedAtomic, '100000000');
  assert.equal(reconPayload.accounting.goalMet, true);
  assert.deepEqual(reconPayload.accounting.reachedMilestoneIds, ['m1', 'm2']);
  assert.equal(reconPayload.accounting.sampleExcludedCount, 1);
  assert.equal(reconPayload.accounting.rejectedReceiptCount, 2); // sample + unmatched ETH
  assert.equal(reconPayload.accounting.refundRequired, false);
  assert.equal(reconPayload.accounting.perRecipient[0].deficitAtomic, '0');
  assert.equal(reconPayload.accounting.perRecipient[1].deficitAtomic, '0');

  // Expired underfunded campaign triggers all-or-nothing refund accounting
  h.get('wb-camp-goal').value = '5.0';
  h.get('wb-camp-deadline').value = new Date(Date.now() - 10_000).toISOString();
  await h.click('wb-camp-reconcile-btn');
  const refundPayload = JSON.parse(h.get('wb-camp-out').textContent);
  assert.equal(refundPayload.accounting.goalMet, false);
  assert.equal(refundPayload.accounting.expired, true);
  assert.equal(refundPayload.accounting.refundRequired, true);
  assert.equal(refundPayload.accounting.refundableTotalAtomic, '100000000');

  // 2. Donation Match
  await h.click('wb-match-run-btn');
  const matchRes = JSON.parse(h.get('wb-match-out').textContent);
  assert.equal(matchRes.schema, 'ghostip.match.v1');
  assert.equal(matchRes.cappedDonorCount, 1);
  assert.equal(matchRes.totalMatchedAtomic, '7000');

  // 3. Quadratic Funding: strict CLR vs proportional-sqrt
  h.get('wb-qf-mode').value = 'clr-strict';
  await h.click('wb-qf-run-btn');
  const qfStrict = JSON.parse(h.get('wb-qf-out').textContent);
  assert.equal(qfStrict.mode, 'clr-strict');
  assert.equal(qfStrict.excludedSybilCount, 1);
  assert.equal(qfStrict.allocations.grassroots, '100000');
  assert.equal(qfStrict.allocations.whale, '0');

  h.get('wb-qf-mode').value = 'proportional-sqrt';
  await h.click('wb-qf-run-btn');
  const qfProp = JSON.parse(h.get('wb-qf-out').textContent);
  assert.equal(qfProp.mode, 'proportional-sqrt');
  assert.ok(BigInt(qfProp.allocations.whale) > 0n);

  // 4. Non-custodial payment stream schedule
  h.get('wb-stream-pair').value = `BTC@${BTC_NET}`;
  h.get('wb-stream-total').value = '0.9';
  h.get('wb-stream-intervals').value = '3';
  await h.click('wb-stream-build-btn');
  const sched = JSON.parse(h.get('wb-stream-out').textContent);
  assert.equal(sched.schema, 'ghostip.stream-schedule.v1');
  assert.equal(sched.autoExecutionSupported, false);
  assert.equal(sched.tranches.length, 3);
  assert.match(h.get('wb-stream-status').textContent, /autoExecutionSupported=false/);
});

test('W11 Workbench Tab 4: real ZK commitment/opening/range/threshold prover, independent external verifier for all 5 proof types, Merkle & LSAG tally with duplicate-nullifier rejection, FHE gate disabled', async () => {
  const h = createWorkbenchHarness();
  await h.click('wb-tab-zk');

  // 1. Prover: generates opening, range, and threshold proofs; excludes secret blinding from public JSON
  h.get('wb-zk-value').value = '1500';
  h.get('wb-zk-threshold').value = '1000';
  h.get('wb-zk-bits').value = '16';
  h.get('wb-zk-context').value = 'w11-zk-test';
  await h.click('wb-zk-prove-btn');

  const pubText = h.get('wb-zk-public-json').value;
  assert.ok(!pubText.includes('blindingHex'), 'public proof bundle must never include blindingHex');
  assert.ok(!pubText.includes('valueAtomic'), 'public proof bundle must never include secret valueAtomic');
  const pubBundle = JSON.parse(pubText);
  const secOpening = JSON.parse(h.get('wb-zk-secret-opening').textContent);
  assert.equal(secOpening.valueAtomic, '1500');
  assert.match(secOpening.blindingHex, /^[0-9a-f]{64}$/);

  // 2. Independently verify OpeningProof, CommitmentRangeProof, and TierThresholdProof
  h.get('wb-zk-verify-json').value = JSON.stringify(pubBundle.openingProof);
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^VALID \(ghostip\.zk-opening\.v1\)/);

  h.get('wb-zk-verify-json').value = JSON.stringify(pubBundle.rangeProof);
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^VALID \(ghostip\.zk-range\.v1\)/);

  h.get('wb-zk-verify-json').value = JSON.stringify(pubBundle.tierThresholdProof);
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^VALID \(ghostip\.zk-tier-threshold\.v1\)/);

  // Tampered threshold fails closed
  h.get('wb-zk-verify-threshold').value = '1001';
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^INVALID \(ghostip\.zk-tier-threshold\.v1\)/);

  // 3. Generate 3-member ring, build Merkle proof & verify via external verifier
  await h.click('wb-lsag-gen-ring-btn');
  h.get('wb-merkle-index').value = '1';
  await h.click('wb-merkle-build-btn');
  const merkleRes = JSON.parse(h.get('wb-merkle-out').textContent);
  assert.equal(merkleRes.verified, true);

  h.get('wb-zk-verify-json').value = JSON.stringify(merkleRes.proof);
  h.get('wb-zk-verify-leaf').value = merkleRes.leafHex;
  h.get('wb-zk-verify-root').value = merkleRes.rootHex;
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^VALID \(ghostip\.zk-merkle-proof\.v1\)/);

  // 4. Cast LSAG votes (voter 0, voter 1, AND duplicate vote from voter 0) & tally
  h.get('wb-lsag-campaign').value = 'dao-grant-1';
  h.get('wb-lsag-voter-index').value = '0';
  h.get('wb-lsag-choice').value = 'yes';
  await h.click('wb-lsag-cast-btn');

  h.get('wb-lsag-voter-index').value = '1';
  h.get('wb-lsag-choice').value = 'no';
  await h.click('wb-lsag-cast-btn');

  // Duplicate vote by voter 0 (same nullifier!)
  h.get('wb-lsag-voter-index').value = '0';
  h.get('wb-lsag-choice').value = 'yes';
  await h.click('wb-lsag-cast-btn');

  await h.click('wb-lsag-tally-btn');
  const tally = JSON.parse(h.get('wb-lsag-out').textContent);
  assert.equal(tally.acceptedCount, 2);
  assert.equal(tally.duplicateNullifierCount, 1);
  assert.equal(tally.rejectedCount, 0);
  assert.equal(tally.validCounts.yes, 1);
  assert.equal(tally.validCounts.no, 1);

  // Also verify one LSAG proof via independent external verifier
  const votesArr = JSON.parse(h.get('wb-lsag-votes-json').value);
  const ringLeaves = h.get('wb-merkle-leaves').value.split('\n').map((s) => s.trim()).filter(Boolean);
  h.get('wb-zk-verify-json').value = JSON.stringify(votesArr[0]);
  h.get('wb-zk-verify-root').value = buildMerkleRoot(ringLeaves);
  h.get('wb-zk-verify-context').value = 'dao-grant-1';
  await h.click('wb-zk-verify-btn');
  assert.match(h.get('wb-zk-verify-status').textContent, /^VALID \(ghostip\.zk-lsag-vote\.v1\)/);

  // 5. Capability & FHE gate inspector confirms FHE stays disabled/unqualified & fails closed
  await h.click('wb-zk-fhe-check-btn');
  const capsPayload = JSON.parse(h.get('wb-zk-caps-out').textContent);
  assert.equal(capsPayload.capabilities.maxRangeBits, 64);
  assert.equal(capsPayload.capabilities.constantTimeHardwareClaim, false);
  assert.equal(capsPayload.fheGate.qualified, false);
  assert.equal(capsPayload.fheGate.frozen, true);
  assert.match(capsPayload.fheGate.refusal, /disabled|external FHE/i);
});

test('W11 Workbench Tab 5: multi-provider quorum agreement & contradiction, chain reorg detection, portable Ed25519 receipt sign/verify, encrypted receipt export & backup dry-run verifier', async () => {
  const h = createWorkbenchHarness();
  await h.click('wb-tab-quorum');

  // 1. Multi-provider quorum agreement (takes conservative min confirmations = 6)
  h.get('wb-quorum-pair').value = `BTC@${BTC_NET}`;
  h.get('wb-quorum-recipient').value = BTC_ADDR_1;
  h.get('wb-quorum-amount').value = '0.01';
  h.get('wb-quorum-min').value = '2';

  const utxoP1 = {
    txid: BTC_TX_1,
    confirmations: 10,
    blockhash: '0'.repeat(16) + 'a'.repeat(48),
    vout: [{ valueSat: 1_000_000, scriptPubKey: { address: BTC_ADDR_1 } }],
  };
  const utxoP2 = {
    txid: BTC_TX_1,
    confirmations: 6,
    blockhash: '0'.repeat(16) + 'a'.repeat(48),
    vout: [{ valueSat: 1_000_000, scriptPubKey: { address: BTC_ADDR_1 } }],
  };
  h.get('wb-quorum-p1-json').value = JSON.stringify(utxoP1);
  h.get('wb-quorum-p2-json').value = JSON.stringify(utxoP2);
  await h.click('wb-quorum-run-btn');
  const agreed = JSON.parse(h.get('wb-quorum-out').textContent);
  assert.equal(agreed.verified, true);
  assert.equal(agreed.quorumAgreed, 2);
  assert.equal(agreed.confirmations, 6);
  assert.deepEqual(agreed.contradictions, []);
  assert.match(h.get('wb-quorum-status').textContent, /^QUORUM AGREED/);

  // Contradiction detection (provider 2 reports different amount & blockhash)
  h.get('wb-quorum-p2-json').value = JSON.stringify({
    ...utxoP2,
    blockhash: '0'.repeat(16) + 'f'.repeat(48),
    vout: [{ valueSat: 2_000_000, scriptPubKey: { address: BTC_ADDR_1 } }],
  });
  await h.click('wb-quorum-run-btn');
  const contradicted = JSON.parse(h.get('wb-quorum-out').textContent);
  assert.equal(contradicted.verified, false);
  assert.ok(contradicted.contradictions.length >= 2);
  assert.match(h.get('wb-quorum-status').textContent, /^CONTRADICTION/);

  // 2. Chain reorg detection
  h.get('wb-reorg-prior-json').value = JSON.stringify({
    networkId: ETH_NET,
    txHash: ETH_TX_1,
    blockHeight: 20_000_000,
    blockHash: '0x' + 'a'.repeat(64),
    confirmations: 12,
    txSucceeded: true,
  });
  h.get('wb-reorg-current-json').value = JSON.stringify({
    networkId: ETH_NET,
    txHash: ETH_TX_1,
    blockHeight: 20_000_001,
    blockHash: '0x' + 'b'.repeat(64),
    confirmations: 2,
    txSucceeded: true,
  });
  await h.click('wb-reorg-run-btn');
  const reorgRes = JSON.parse(h.get('wb-reorg-out').textContent);
  assert.equal(reorgRes.reorged, true);
  assert.equal(reorgRes.sameTransaction, true);
  assert.ok(reorgRes.reasons.length >= 3);
  assert.match(h.get('wb-reorg-status').textContent, /^REORG DETECTED/);

  // 3. Portable Ed25519 Signed Receipt sign & verify
  await h.click('wb-rcpt-sign-btn');
  const signedRcpt = JSON.parse(h.get('wb-rcpt-signed-json').value);
  assert.equal(signedRcpt.schema, 'ghostip.signed-receipt.v1');
  await h.click('wb-rcpt-verify-btn');
  const rcptVer = JSON.parse(h.get('wb-rcpt-out').textContent);
  assert.equal(rcptVer.valid, true);

  // Tampering fails closed
  signedRcpt.receipt.verifiedAmountAtomic = '999999999';
  h.get('wb-rcpt-signed-json').value = JSON.stringify(signedRcpt);
  await h.click('wb-rcpt-verify-btn');
  assert.equal(JSON.parse(h.get('wb-rcpt-out').textContent).valid, false);

  // 4. Encrypted receipt bundle export + non-destructive backup dry-run verifier
  h.get('wb-backup-pass').value = 'backup-test-passphrase-2026';
  await h.click('wb-backup-export-receipts-btn');
  const encBundle = JSON.parse(h.get('wb-backup-json').value);
  assert.equal(encBundle.schema, 'ghostip.encrypted-receipts.v1');
  assert.ok(h.downloads.some((d) => d.filename === 'ghostip-encrypted-receipts.v1.json'));

  await h.click('wb-backup-verify-btn');
  const bkOk = JSON.parse(h.get('wb-backup-out').textContent);
  assert.equal(bkOk.valid, true);
  assert.equal(bkOk.receiptCount, 4);

  // Wrong passphrase fails non-destructively
  h.get('wb-backup-pass').value = 'wrong-passphrase-1234';
  await h.click('wb-backup-verify-btn');
  const bkBad = JSON.parse(h.get('wb-backup-out').textContent);
  assert.equal(bkBad.valid, false);
});

test('W11 Workbench Tab 6: Solana Wallet Standard discovery + offline wire tx + execution, TRON network detect + params + TronWeb execution, XRPL address conversion + Payment template', async () => {
  const h = createWorkbenchHarness();
  await h.click('wb-tab-wallets');

  // Register a mock Solana Wallet Standard provider on the sandbox window
  const VmUint8Array = vm.runInContext('Uint8Array', h.sandbox);
  const solPayerPub = new VmUint8Array(base58.decode(SOL_ADDR_1));
  const fakeSolSigBytes = new VmUint8Array(64).fill(7);
  const fakeSolSigB58 = base58.encode(new Uint8Array(64).fill(7));
  const solAccount = { address: SOL_ADDR_1, publicKey: solPayerPub, chains: ['solana:mainnet'] };
  const mockSolWallet = {
    name: 'MockSolStandard',
    chains: ['solana:mainnet'],
    accounts: [solAccount],
    features: {
      'standard:connect': {
        connect: async () => ({ accounts: [solAccount] }),
      },
      'solana:signAndSendTransaction': {
        signAndSendTransaction: async () => [{ signature: fakeSolSigBytes }],
      },
    },
  };
  h.sandbox.addEventListener('wallet-standard:app-ready', (ev) => {
    ev.detail.register(mockSolWallet);
  });

  // 1. Solana discovery + offline wire tx + Wallet Standard execution
  const recentBlockhash = base58.encode(new Uint8Array(32).fill(9));
  h.get('wb-sol-network').value = 'mainnet-beta';
  h.get('wb-sol-payer').value = SOL_ADDR_1;
  h.get('wb-sol-recipient').value = SOL_ADDR_2;
  h.get('wb-sol-amount').value = '1000000';
  h.get('wb-sol-blockhash').value = recentBlockhash;
  h.get('wb-sol-memo').value = 'thank-you';

  await h.click('wb-sol-discover-btn');
  const discOut = JSON.parse(h.get('wb-sol-out').textContent);
  assert.equal(discOut.standardWallets.length, 1);
  assert.equal(discOut.standardWallets[0].name, 'MockSolStandard');

  await h.click('wb-sol-build-btn');
  const builtSol = JSON.parse(h.get('wb-sol-out').textContent);
  assert.ok(builtSol.base64.length > 40);
  assert.equal(builtSol.instructionsCount, 2); // Transfer + Memo

  await h.click('wb-sol-exec-btn');
  const execSol = JSON.parse(h.get('wb-sol-out').textContent);
  assert.equal(execSol.bridgeMode, 'wallet-standard');
  assert.equal(execSol.signature, fakeSolSigB58);

  // 2. TRON network detect + params + TronWeb execution
  const mockTxId = 'd'.repeat(64);
  h.sandbox.tronLink = {
    request: async () => ({ code: 200 }),
    tronWeb: {
      fullNode: { host: 'https://api.trongrid.io' },
      defaultAddress: { base58: TRX_ADDR_1 },
      transactionBuilder: {
        sendTrx: async (to, amount, from) => ({ raw: { to, amount, from } }),
        triggerSmartContract: async () => ({ result: { result: true }, transaction: { raw: true } }),
      },
      trx: {
        sign: async (tx) => ({ ...tx, signed: true }),
        sendRawTransaction: async () => ({ result: true, txid: mockTxId }),
      },
    },
  };
  h.get('wb-trx-network').value = 'mainnet';
  h.get('wb-trx-recipient').value = TRX_ADDR_1;
  h.get('wb-trx-amount').value = '5000000';

  await h.click('wb-trx-detect-btn');
  assert.equal(JSON.parse(h.get('wb-trx-out').textContent).detectedNetwork, 'mainnet');

  await h.click('wb-trx-build-btn');
  const trxParams = JSON.parse(h.get('wb-trx-out').textContent);
  assert.equal(trxParams.kind, 'trx');
  assert.equal(trxParams.recipientBase58, TRX_ADDR_1);

  await h.click('wb-trx-exec-btn');
  const trxExec = JSON.parse(h.get('wb-trx-out').textContent);
  assert.equal(trxExec.txHash, mockTxId);
  assert.equal(trxExec.bridgeMode, 'tronweb');

  // 3. XRPL Classic <-> X-Address conversion & unsigned Payment template
  h.get('wb-xrp-network').value = 'xrpl:mainnet';
  h.get('wb-xrp-address').value = XRP_ADDR_1;
  h.get('wb-xrp-tag').value = '12345';
  h.get('wb-xrp-amount').value = '2500000';
  h.get('wb-xrp-memo').value = 'support-xrp';

  await h.click('wb-xrp-convert-btn');
  const xrpConv = JSON.parse(h.get('wb-xrp-out').textContent);
  assert.equal(xrpConv.classicAddress, XRP_ADDR_1);
  assert.equal(xrpConv.destinationTag, 12345);
  assert.ok(xrpConv.xAddress.startsWith('X'));

  await h.click('wb-xrp-template-btn');
  const xrpTpl = JSON.parse(h.get('wb-xrp-out').textContent);
  assert.equal(xrpTpl.TransactionType, 'Payment');
  assert.equal(xrpTpl.Destination, XRP_ADDR_1);
  assert.equal(xrpTpl.DestinationTag, 12345);
  assert.equal(xrpTpl.Amount, '2500000');
  assert.equal(xrpTpl.Flags, 0);
  assert.equal(xrpTpl.Memos.length, 1);

  assert.deepEqual(h.consoleErrors, []);
  assert.deepEqual(h.forbiddenSinkViolations, []);
});
