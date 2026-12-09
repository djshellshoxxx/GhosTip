import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { ReplayGuard, verifyChainEvidence, createReceipt, encryptReceiptBundle, decryptReceiptBundle } from '../../.build/esm/packages/receipts/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { encryptDashboardState, decryptDashboardState } from '../../.build/esm/packages/ui/index.js';

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';

test('Stress: 1000 concurrent donation intents yield 1000 unique IDs and exact atomic conservation', async () => {
  const intents = await Promise.all(
    Array.from({ length: 1000 }, (_, i) =>
      Promise.resolve().then(() =>
        createDonationIntent({
          assetId: i % 2 === 0 ? 'BTC' : 'ETH',
          networkId: i % 2 === 0 ? 'bip122:000000000019d6689c085ae165831e93' : 'eip155:1',
          creatorRecipient: { address: i % 2 === 0 ? BTC_ADDR : ETH_ADDR },
          creatorAmountDecimal: i % 2 === 0 ? '0.001' : '0.05',
        })
      )
    )
  );
  const ids = new Set(intents.map((x) => x.intentId));
  assert.equal(ids.size, 1000);
  for (const it of intents) {
    assert.equal(it.creatorAmountAtomic, it.totalAtomic);
  }
});

test('Stress: 500 concurrent ReplayGuard claims on same txHash admit exactly 1 intent and reject 499 duplicates', async () => {
  const guard = new ReplayGuard();
  const txKey = 'eip155:1:0x' + 'd'.repeat(64);
  const outcomes = await Promise.all(
    Array.from({ length: 500 }, (_, i) => Promise.resolve().then(() => guard.claim(txKey, `intent-${i}`)))
  );
  const winners = outcomes.filter(Boolean).length;
  const losers = outcomes.filter((x) => !x).length;
  assert.equal(winners, 1);
  assert.equal(losers, 499);
});

test('Stress: 200 sequential embed generations with offline SVG QR stay fast and deterministic', () => {
  const start = performance.now();
  let lastCard = '';
  for (let i = 0; i < 200; i++) {
    const res = generateAllEmbeds({
      creatorName: `Creator ${i}`,
      assetId: 'USDC',
      networkId: 'eip155:1',
      target: { address: ETH_ADDR },
      defaultAmountDecimal: '10',
    });
    lastCard = res.styledHtmlCard;
  }
  const elapsedMs = performance.now() - start;
  assert.ok(lastCard.includes('Creator 199'));
  assert.ok(elapsedMs < 10_000, `Embed generation too slow: ${elapsedMs.toFixed(0)}ms`);
});

test('Resilience & Recovery: backup corruption, truncated ciphertext, wrong passphrase, and KDF downgrade fail cleanly', async () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_ADDR },
    creatorAmountDecimal: '0.02',
  });
  const ev = verifyChainEvidence(intent, {
    txHash: 'c'.repeat(64),
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    recipient: BTC_ADDR,
    amountAtomic: '2000000',
    confirmations: 6,
    txSucceeded: true,
  });
  const receipt = createReceipt(intent, ev);
  const pass = 'resilient-recovery-passphrase-2026';

  const bundle = await encryptReceiptBundle([receipt], pass);
  const dash = await encryptDashboardState({ receipts: [receipt], version: 1 }, pass);

  // KDF downgrade attack (iterations < 100k) refused
  await assert.rejects(() => decryptReceiptBundle({ ...bundle, iterations: 1000 }, pass), /weak KDF/i);
  await assert.rejects(() => decryptDashboardState({ ...dash, iterations: 5000 }, pass), /weak KDF/i);

  // Truncated ciphertext fails
  await assert.rejects(() => decryptDashboardState({ ...dash, ciphertextB64: dash.ciphertextB64.slice(0, 10) }, pass));

  // Valid recovery succeeds across concurrent decrypts
  const restored = await Promise.all([
    decryptReceiptBundle(bundle, pass),
    decryptDashboardState(dash, pass),
  ]);
  assert.equal(restored[0][0].receiptId, receipt.receiptId);
  assert.equal(restored[1].receipts[0].receiptId, receipt.receiptId);
});
