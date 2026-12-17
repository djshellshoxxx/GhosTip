import test from 'node:test';
import assert from 'node:assert/strict';
import { checkMemoField, validateAddressForPair } from '../../.build/esm/packages/registry/index.js';
import { createPaymentRequest } from '../../.build/esm/packages/adapters/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  sanitizePublicProfile,
  encodeProfileToHash,
  generateCreatorKeypair,
} from '../../.build/esm/packages/profile/index.js';
import {
  createMembershipTier,
  createRevocationEntry,
  decryptBySupporter,
  decryptDigitalDownload,
  encryptDigitalDownload,
  encryptForSupporter,
  generateMessagingKeypair,
  issueSupporterCredential,
} from '../../.build/esm/packages/memberships/index.js';
import { parseEvmReceiptEvidence, verifyChainEvidence } from '../../.build/esm/packages/receipts/index.js';
import { WebCryptoUnavailableError } from '../../.build/esm/packages/privacy/index.js';
import { runBrowserBundle } from '../security/w5-dom-harness.mjs';

const XRP_CLASSIC = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_RECIPIENT = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const ETH_MAIN = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const FAKE_WIF = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ';
const FAKE_HEX64 = '0x' + 'a'.repeat(64);
const FAKE_NSEC = 'nsec1' + 'q'.repeat(58);
const FAKE_SEED =
  'abandon ability able about above absent absorb abstract absurd abuse access accident';

test('F-1: checkMemoField rejects token-embedded WIF, 64-hex, and wrapped nsec secrets', () => {
  for (const hostile of [
    `backup ${FAKE_WIF}`,
    `key ${FAKE_HEX64}`,
    `note (${FAKE_NSEC})`,
    `prefix [${FAKE_WIF}], suffix`,
  ]) {
    const err = checkMemoField(hostile);
    assert.ok(
      err && /Memo rejected:.*Refused potential secret material/i.test(err),
      `expected rejection for ${hostile}, got ${String(err)}`
    );
    const val = validateAddressForPair('XRP', 'xrpl:mainnet', { address: XRP_CLASSIC, memo: hostile });
    assert.equal(val.valid, false, `validateAddressForPair must reject embedded secret memo: ${hostile}`);
  }
  assert.equal(checkMemoField('invoice-2026-q4 thanks for the stream'), undefined);
});

test('F-1: packages/memberships refuses secret material in tier, credential handle, and revocation reason', () => {
  const kp = generateCreatorKeypair();
  assert.throws(
    () =>
      createMembershipTier({
        id: 'tier-1',
        name: `VIP ${FAKE_WIF}`,
        assetId: 'ETH',
        networkId: 'eip155:1',
        minAmountDecimal: '0.01',
        durationDays: 30,
        perks: ['Early access'],
      }),
    /Refused potential secret material/i
  );
  assert.throws(
    () =>
      createMembershipTier({
        id: 'tier-2',
        name: 'Gold Tier',
        assetId: 'ETH',
        networkId: 'eip155:1',
        minAmountDecimal: '0.01',
        durationDays: 30,
        perks: [FAKE_SEED],
      }),
    /Refused potential secret material/i
  );

  const validTier = createMembershipTier({
    id: 'tier-ok',
    name: 'Gold Tier',
    assetId: 'ETH',
    networkId: 'eip155:1',
    minAmountDecimal: '0.01',
    durationDays: 30,
    perks: ['Early access'],
  });
  assert.throws(
    () =>
      issueSupporterCredential({
        tier: validTier,
        passType: 'prepaid',
        supporterHandle: `alice ${FAKE_NSEC}`,
        publicBadgeOptIn: true,
        receiptTxHash: '0x' + '1'.repeat(64),
        creatorPrivateKeyHex: kp.privateKeyHex,
      }),
    /Refused potential secret material/i
  );
  assert.throws(
    () => createRevocationEntry('gtc_001122334455', `leaked ${FAKE_HEX64}`, kp.privateKeyHex),
    /Refused potential secret material/i
  );
});

test('F-2: XRPL and TRON adapters preserve validated memo on PaymentRequest', () => {
  const xrpReq = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_CLASSIC, memo: 'invoice-42' },
    amountAtomic: 5_000_000n,
  });
  assert.equal(xrpReq.memo, 'invoice-42');
  assert.equal(xrpReq.walletAction.kind, 'copy-verify');
  assert.equal(xrpReq.walletAction.memo, 'invoice-42');

  const trxReq = createPaymentRequest({
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    target: { address: TRX_RECIPIENT, memo: 'order-99' },
    amountAtomic: 2_000_000n,
  });
  assert.equal(trxReq.memo, 'order-99');
});

test('F-2: live widget and checkout suppress address-only QR when XRPL or TRON target carries a memo', () => {
  const xrpProfile = sanitizePublicProfile({
    name: 'Memo Creator',
    bio: 'Testing memo QR safety',
    targets: [{ assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_CLASSIC, memo: 'invoice-42' }],
  });
  const xrpHash = `#profile=${encodeProfileToHash(xrpProfile)}`;

  const wXrp = runBrowserBundle('assets/ghostip-widget.js', { hash: xrpHash });
  assert.equal(wXrp.thrown, undefined);
  const wXrpSvgMount = wXrp.writes.some(
    (w) => w.id === 'w-qr' && w.prop === 'innerHTML' && typeof w.value === 'string' && w.value.includes('<svg')
  ) || wXrp.calls.some((c) => c.id === 'w-qr' && c.args.some((a) => a.includes('<svg')));
  assert.equal(wXrpSvgMount, false, 'widget must not render SVG QR when XRP target has a memo');
  assert.match(wXrp.texts().join('\n'), /No QR code is shown.*memo/i);

  const trxProfile = sanitizePublicProfile({
    name: 'Memo Creator TRON',
    bio: 'Testing TRON memo QR safety',
    targets: [{ assetId: 'TRX', networkId: 'tron:0x2b6653dc', address: TRX_RECIPIENT, memo: 'order-99' }],
  });
  const wTrx = runBrowserBundle('assets/ghostip-widget.js', { hash: `#profile=${encodeProfileToHash(trxProfile)}` });
  assert.equal(wTrx.thrown, undefined);
  const wTrxSvgMount = wTrx.writes.some(
    (w) => w.id === 'w-qr' && w.prop === 'innerHTML' && typeof w.value === 'string' && w.value.includes('<svg')
  ) || wTrx.calls.some((c) => c.id === 'w-qr' && c.args.some((a) => a.includes('<svg')));
  assert.equal(wTrxSvgMount, false, 'widget must not render SVG QR when TRON target has a memo');
  assert.match(wTrx.texts().join('\n'), /No QR code is shown.*memo/i);

  const appRun = runBrowserBundle('assets/ghostip-app.js', { hash: xrpHash });
  assert.equal(appRun.thrown, undefined);
  appRun.el('donate-amount').value = '5';
  appRun.click('build-request-btn');
  const appSvgMount = appRun.calls.some(
    (c) => c.id === 'checkout-qr-box' && c.args.some((a) => a.includes('<svg'))
  ) || appRun.writes.some(
    (w) => w.id === 'checkout-qr-box' && w.prop === 'innerHTML' && typeof w.value === 'string' && w.value.includes('<svg')
  );
  assert.equal(appSvgMount, false, 'checkout must not render SVG QR when XRP target has a memo');
  assert.match(appRun.texts().join('\n'), /No QR code is shown.*memo/i);
});

test('F-3: packages/memberships throws typed WebCryptoUnavailableError when crypto.subtle is absent', async () => {
  const kp = generateMessagingKeypair();
  const realCrypto = globalThis.crypto;
  const fakeCrypto = { getRandomValues: (arr) => realCrypto.getRandomValues(arr) };
  const prevDesc = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', { value: fakeCrypto, configurable: true });
  try {
    await assert.rejects(
      () => encryptForSupporter('hello member', kp.publicKeyHex, 'ctx'),
      (err) => err instanceof WebCryptoUnavailableError && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
    await assert.rejects(
      () =>
        decryptBySupporter(
          {
            schema: 'ghostip.encrypted-message.v1',
            cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
            ephemeralPublicKeyHex: kp.publicKeyHex,
            recipientPublicKeyHex: kp.publicKeyHex,
            context: 'ctx',
            ivB64: 'AAAAAAAAAAAAAAAA',
            ciphertextB64: 'AAAAAAAAAAAAAAAAAAAAAA==',
          },
          kp.privateKeyHex
        ),
      (err) => err instanceof WebCryptoUnavailableError && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
    await assert.rejects(
      () =>
        encryptDigitalDownload({
          filename: 'note.txt',
          mimeType: 'text/plain',
          contentBase64: 'AQID',
          recipientPublicKeyHex: kp.publicKeyHex,
        }),
      (err) => err instanceof WebCryptoUnavailableError && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
    await assert.rejects(
      () =>
        decryptDigitalDownload(
          {
            schema: 'ghostip.encrypted-download.v1',
            filename: 'note.txt',
            mimeType: 'text/plain',
            sha256Hex: '0'.repeat(64),
            byteLength: 3,
            envelope: {
              schema: 'ghostip.encrypted-message.v1',
              cipher: 'X25519-HKDF-SHA256-AES-256-GCM',
              ephemeralPublicKeyHex: kp.publicKeyHex,
              recipientPublicKeyHex: kp.publicKeyHex,
              context: 'download:note.txt:text/plain:' + '0'.repeat(64) + ':3',
              ivB64: 'AAAAAAAAAAAAAAAA',
              ciphertextB64: 'AAAAAAAAAAAAAAAAAAAAAA==',
            },
          },
          kp.privateKeyHex
        ),
      (err) => err instanceof WebCryptoUnavailableError && err.code === 'GHOSTIP_WEBCRYPTO_UNAVAILABLE'
    );
  } finally {
    if (prevDesc) Object.defineProperty(globalThis, 'crypto', prevDesc);
  }
});

test('F-6: verifyChainEvidence preserves unverifiableReason even when txHash is empty/unbound', () => {
  const intent = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_MAIN },
    creatorAmountDecimal: '0.1',
  });
  const unbound = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    latestBlockNumber: 20_000_020n,
    receipt: {
      transactionHash: '0x' + 'a'.repeat(64),
      blockNumber: '0x1312d00',
      status: '0x1',
      logs: [],
    },
    tx: {
      to: ETH_MAIN,
      value: '0x16345785d8a0000',
    },
  });
  assert.ok(unbound.unverifiableReason, 'parseEvmReceiptEvidence should produce unverifiableReason');
  const verdict = verifyChainEvidence(intent, unbound);
  assert.equal(verdict.verified, false);
  assert.equal(verdict.status, 'unverified');
  assert.equal(verdict.reason, unbound.unverifiableReason);

  // When a parser fails closed with an empty/malformed txHash AND an explicit unverifiableReason,
  // verifyChainEvidence must preserve that specific unverifiableReason rather than masking it.
  const emptyHashUnverifiable = verifyChainEvidence(intent, {
    txHash: '',
    unverifiableReason: 'Unverifiable UTXO output: floating-point value exceeds exact satoshi precision.',
  });
  assert.equal(emptyHashUnverifiable.verified, false);
  assert.equal(emptyHashUnverifiable.status, 'unverified');
  assert.equal(
    emptyHashUnverifiable.reason,
    'Unverifiable UTXO output: floating-point value exceeds exact satoshi precision.'
  );

  const blank = verifyChainEvidence(intent, { txHash: '' });
  assert.equal(blank.verified, false);
  assert.equal(blank.status, 'unverified');
  assert.match(blank.reason, /Missing or malformed transaction hash/i);
});
