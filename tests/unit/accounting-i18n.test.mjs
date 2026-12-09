import test from 'node:test';
import assert from 'node:assert/strict';

import {
  SUPPORTED_LOCALES,
  t,
  THEMES,
  summarizeAccounting,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
  encryptDashboardState,
  decryptDashboardState,
} from '../../.build/esm/packages/ui/index.js';

test('i18n supports 5 locales with fallback to English and no missing keys', () => {
  assert.deepEqual([...SUPPORTED_LOCALES].sort(), ['de', 'en', 'es', 'fr', 'ja']);
  for (const loc of SUPPORTED_LOCALES) {
    assert.ok(t(loc, 'tagline').length > 0);
    assert.ok(t(loc, 'generateWidget').length > 0);
    assert.ok(t(loc, 'copyCode').length > 0);
    assert.ok(t(loc, 'maintainerNote').includes('0.0055'));
  }
  assert.equal(t('unknown', 'tagline'), t('en', 'tagline'));
  assert.ok(Object.keys(THEMES).length >= 4);
});

test('accounting computes exact BigInt coin-level totals per asset/network and neutralizes CSV formula injection', () => {
  const receipts = [
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_1',
      intentId: 'gti_1',
      assetId: 'ETH',
      networkId: 'eip155:1',
      recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      expectedAmountAtomic: '100000000000000000',
      verifiedAmountAtomic: '100000000000000000',
      txHash: '0x' + '1'.repeat(64),
      confirmations: 12,
      status: 'finalized',
      issuedAtIso: '2026-12-09T10:00:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
      note: '=CMD("calc")',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_2',
      intentId: 'gti_2',
      assetId: 'ETH',
      networkId: 'eip155:1',
      recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      expectedAmountAtomic: '50000000000000000',
      verifiedAmountAtomic: '50000000000000000',
      txHash: '0x' + '2'.repeat(64),
      confirmations: 20,
      status: 'finalized',
      issuedAtIso: '2026-12-09T11:00:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_3',
      intentId: 'gti_3',
      assetId: 'ETH',
      networkId: 'eip155:1',
      recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      expectedAmountAtomic: '999000000000000000',
      verifiedAmountAtomic: '999000000000000000',
      txHash: '0x' + '3'.repeat(64),
      confirmations: 0,
      status: 'reorged',
      issuedAtIso: '2026-12-09T11:30:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
  ];

  const summary = summarizeAccounting(receipts);
  const ethRow = summary.find((r) => r.assetId === 'ETH' && r.networkId === 'eip155:1');
  assert.equal(ethRow.finalizedAtomic, '150000000000000000');
  assert.equal(ethRow.finalizedDecimal, '0.15');
  assert.equal(ethRow.reorgedCount, 1);

  const csv = exportReceiptsCsv(receipts);
  assert.match(csv, /^receiptId,intentId,assetId/);
  // Formula injection cell must be neutralized with leading single quote
  assert.ok(!csv.includes(',=CMD('));
  assert.ok(csv.includes("'=CMD("));

  const taxCsv = exportTaxLedgerCsv(receipts);
  assert.match(taxCsv, /Informational coin-level ledger/);
  assert.match(taxCsv, /0\.15|0\.1/);
});

test('local dashboard AES-256-GCM state encryption roundtrips and rejects wrong passphrase', async () => {
  const state = {
    schema: 'ghostip.dashboard.v1',
    profiles: [{ id: 'p1', name: 'Creator' }],
    receipts: [],
    campaigns: [],
  };
  const enc = await encryptDashboardState(state, 'strong-local-passphrase-123');
  const dec = await decryptDashboardState(enc, 'strong-local-passphrase-123');
  assert.deepEqual(dec, state);
  await assert.rejects(() => decryptDashboardState(enc, 'bad-passphrase'));
});
