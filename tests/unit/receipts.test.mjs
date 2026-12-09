import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import {
  verifyChainEvidence,
  createReceipt,
  encryptReceiptBundle,
  decryptReceiptBundle,
  ReplayGuard,
} from '../../.build/esm/packages/receipts/index.js';

const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const OTHER_ADDR = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';

test('verifyChainEvidence never trusts bare tx hash without recipient, network, contract, amount, and finality verification', () => {
  const intent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '25',
  });

  // Bare tx hash with missing observed fields -> rejected
  const bare = verifyChainEvidence(intent, { txHash: '0x' + 'a'.repeat(64) });
  assert.equal(bare.verified, false);
  assert.equal(bare.status, 'unverified');

  // Wrong recipient -> rejected
  const wrongTo = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: OTHER_ADDR,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    amountAtomic: '25000000',
    confirmations: 12,
    txSucceeded: true,
  });
  assert.equal(wrongTo.verified, false);
  assert.match(wrongTo.reason, /recipient/i);

  // Wrong contract (fake USDC token substitution attack!) -> rejected
  const fakeToken = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    contractOrMint: '0x1111111111111111111111111111111111111111',
    amountAtomic: '25000000',
    confirmations: 12,
    txSucceeded: true,
  });
  assert.equal(fakeToken.verified, false);
  assert.match(fakeToken.reason, /contract|token/i);

  // Underpayment (partial payment) -> rejected
  const partial = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    amountAtomic: '24999999',
    confirmations: 12,
    txSucceeded: true,
  });
  assert.equal(partial.verified, false);
  assert.match(partial.reason, /underpaid|amount/i);

  // Reorged transaction -> marked reorged, not verified
  const reorg = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    amountAtomic: '25000000',
    confirmations: 0,
    reorged: true,
    txSucceeded: true,
  });
  assert.equal(reorg.verified, false);
  assert.equal(reorg.status, 'reorged');

  // Pending confirmations below finality threshold -> observed, not finalized
  const pending = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    amountAtomic: '25000000',
    confirmations: 2,
    txSucceeded: true,
  });
  assert.equal(pending.verified, false);
  assert.equal(pending.status, 'confirmed');

  // Full finality -> verified & finalized!
  const good = verifyChainEvidence(intent, {
    txHash: '0x' + 'a'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
    amountAtomic: '25000000',
    confirmations: 12,
    txSucceeded: true,
  });
  assert.equal(good.verified, true);
  assert.equal(good.status, 'finalized');
});

test('ReplayGuard prevents reusing the same txHash across different donation intents', () => {
  const guard = new ReplayGuard();
  const txKey = 'eip155:1:0x' + 'b'.repeat(64);
  assert.equal(guard.claim(txKey, 'intent-1'), true);
  assert.equal(guard.claim(txKey, 'intent-2'), false);
  // Idempotent re-check for same intent is allowed
  assert.equal(guard.isClaimedByOther(txKey, 'intent-1'), false);
  assert.equal(guard.isClaimedByOther(txKey, 'intent-2'), true);
});

test('receipt creation and AES-256-GCM local encrypted receipt bundle roundtrip and tamper rejection', async () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    creatorAmountDecimal: '0.01',
  });
  const verification = verifyChainEvidence(intent, {
    txHash: 'f'.repeat(64),
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    recipient: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    amountAtomic: '1000000',
    confirmations: 6,
    txSucceeded: true,
  });
  assert.equal(verification.verified, true);
  const receipt = createReceipt(intent, verification);
  assert.equal(receipt.schema, 'ghostip.receipt.v1');
  assert.equal(receipt.status, 'finalized');

  const encrypted = await encryptReceiptBundle([receipt], 'correct-horse-battery-staple');
  assert.equal(encrypted.cipher, 'AES-256-GCM');
  assert.ok(!JSON.stringify(encrypted).includes(receipt.intentId));

  const decrypted = await decryptReceiptBundle(encrypted, 'correct-horse-battery-staple');
  assert.equal(decrypted.length, 1);
  assert.equal(decrypted[0].intentId, receipt.intentId);

  // Wrong passphrase fails
  await assert.rejects(() => decryptReceiptBundle(encrypted, 'wrong-passphrase'));
  // Tampered ciphertext fails
  const tampered = { ...encrypted, ciphertextB64: encrypted.ciphertextB64.slice(0, -4) + 'AAAA' };
  await assert.rejects(() => decryptReceiptBundle(tampered, 'correct-horse-battery-staple'));
});
