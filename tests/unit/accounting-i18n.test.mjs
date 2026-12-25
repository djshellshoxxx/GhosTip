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
  EncryptedLocalVault,
  VaultConflictError,
  createMemoryVaultStorage,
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

test('EncryptedLocalVault manages revisions, CAS conflicts, wrong passphrase rejection, and clear lifecycle', async () => {
  const storage = createMemoryVaultStorage();
  const vault = new EncryptedLocalVault(storage, 'test.vault.v1');
  assert.equal(await vault.peekRevision(), 0);
  assert.equal(await vault.load('long-passphrase-123'), null);

  const s1 = await vault.save({ count: 1 }, 'long-passphrase-123', 0);
  assert.equal(s1.revision, 1);

  const loaded = await vault.load('long-passphrase-123');
  assert.equal(loaded.revision, 1);
  assert.deepEqual(loaded.data, { count: 1 });

  // Stale expectedRevision throws VaultConflictError
  await assert.rejects(
    () => vault.save({ count: 2 }, 'long-passphrase-123', 0),
    (err) => err instanceof VaultConflictError && err.expectedRevision === 0 && err.actualRevision === 1
  );

  // Wrong passphrase rejected
  await assert.rejects(() => vault.load('wrong-passphrase-999'));

  await vault.clear();
  assert.equal(await vault.peekRevision(), 0);
  assert.equal(await vault.load('long-passphrase-123'), null);
});

test('summarizeAccounting and CSV exporters respect network-specific decimals across mixed-decimal assets and all 5 locales expose every UI string', () => {
  const receipts = [
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_usdc',
      intentId: 'gti_usdc',
      assetId: 'USDC',
      networkId: 'eip155:1', // 6 decimals
      recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      expectedAmountAtomic: '10000000',
      verifiedAmountAtomic: '10000000',
      txHash: '0x' + '1'.repeat(64),
      confirmations: 15,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:00:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_dai',
      intentId: 'gti_dai',
      assetId: 'DAI',
      networkId: 'eip155:1', // 18 decimals
      recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
      expectedAmountAtomic: '10000000000000000000',
      verifiedAmountAtomic: '10000000000000000000',
      txHash: '0x' + '2'.repeat(64),
      confirmations: 20,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:01:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
    {
      schema: 'ghostip.receipt.v1',
      receiptId: 'gtr_sol',
      intentId: 'gti_sol',
      assetId: 'SOL',
      networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', // 9 decimals
      recipient: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp',
      expectedAmountAtomic: '10000000000',
      verifiedAmountAtomic: '10000000000',
      txHash: '5'.repeat(88),
      confirmations: 32,
      status: 'finalized',
      issuedAtIso: '2026-12-10T00:02:00Z',
      maintainerAuthorized: false,
      maintainerAmountAtomic: '0',
    },
  ];
  const summary = summarizeAccounting(receipts);
  const usdcRow = summary.find((r) => r.assetId === 'USDC' && r.networkId === 'eip155:1');
  const daiRow = summary.find((r) => r.assetId === 'DAI' && r.networkId === 'eip155:1');
  const solRow = summary.find((r) => r.assetId === 'SOL');
  assert.equal(usdcRow.finalizedDecimal, '10');
  assert.equal(daiRow.finalizedDecimal, '10');
  assert.equal(solRow.finalizedDecimal, '10');
  assert.match(exportReceiptsCsv(receipts), /,10,/);
  assert.match(exportTaxLedgerCsv(receipts), /DAI,eip155:1,10/);
  assert.match(exportTaxLedgerCsv(receipts), /SOL,solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp,10/);

  const requiredKeys = [
    'tagline', 'heroDesc', 'studioHeading', 'donateHeading',
    'dashboardHeading', 'ecosysHeading', 'privacyHeading',
    'generateWidget', 'copyCode', 'downloadStandalone',
    'maintainerNote', 'nonCustodialNotice', 'verifyWalletWarning',
    'supportCreator', 'addressValid', 'addressInvalid',
  ];
  for (const loc of SUPPORTED_LOCALES) {
    for (const k of requiredKeys) {
      assert.ok(t(loc, k).length > 0, `Missing translation ${loc}.${k}`);
    }
  }
});

test('summarizeAccounting and CSV exporters safely default malformed verifiedAmountAtomic to 0 without crashing', () => {
  const baseReceipt = {
    schema: 'ghostip.receipt.v1',
    receiptId: 'gtr_bad',
    intentId: 'gti_bad',
    assetId: 'ETH',
    networkId: 'eip155:1',
    recipient: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    expectedAmountAtomic: '100',
    txHash: '0x' + '4'.repeat(64),
    confirmations: 15,
    issuedAtIso: '2026-12-10T00:00:00Z',
    maintainerAuthorized: false,
    maintainerAmountAtomic: '0',
  };
  const malformedReceipts = [
    { ...baseReceipt, receiptId: 'gtr_nan', txHash: '0x' + '4'.repeat(64), status: 'finalized', verifiedAmountAtomic: 'not-a-number' },
    { ...baseReceipt, receiptId: 'gtr_neg', txHash: '0x' + '5'.repeat(64), status: 'confirmed', verifiedAmountAtomic: '-500' },
    { ...baseReceipt, receiptId: 'gtr_dec', txHash: '0x' + '6'.repeat(64), status: 'finalized', verifiedAmountAtomic: '12.34' },
    { ...baseReceipt, receiptId: 'gtr_undef', txHash: '0x' + '7'.repeat(64), status: 'finalized', verifiedAmountAtomic: undefined },
  ];

  const summary = summarizeAccounting(malformedReceipts);
  assert.equal(summary.length, 1);
  assert.equal(summary[0].finalizedAtomic, '0');
  assert.equal(summary[0].finalizedDecimal, '0');
  assert.equal(summary[0].confirmedAtomic, '0');
  assert.equal(summary[0].confirmedDecimal, '0');

  const csv = exportReceiptsCsv(malformedReceipts);
  assert.match(csv, /,0,0,finalized,/);
  assert.match(csv, /,0,0,confirmed,/);

  const taxCsv = exportTaxLedgerCsv(malformedReceipts);
  assert.match(taxCsv, /,ETH,eip155:1,0,0,/);
});

