import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { base58xrp, hex } from '@scure/base';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';
import { deriveTorV3OnionFromPubkey } from '../../.build/esm/packages/privacy/index.js';
import {
  verifyChainEvidence,
  createReceipt,
  encryptReceiptBundle,
  decryptReceiptBundle,
  ReplayGuard,
  canonicalTxHash,
  canonicalTxKey,
  parseEvmReceiptEvidence,
  parseUtxoTxEvidence,
  parseSolanaTxEvidence,
  parseXrplTxEvidence,
  parseTronTxEvidence,
  parseMoneroTxProofEvidence,
  createGuardedRpcProvider,
  verifyViaProvider,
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

test('all 6 read-only RPC evidence parsers normalize valid receipts and fail closed on partial/spoofed payloads', () => {
  const erc20Topic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const toTopic = '0x' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase();
  const evmTokenEv = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: {
      transactionHash: '0x' + 'a'.repeat(64),
      status: '0x1',
      blockNumber: '0x100',
      logs: [
        { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', topics: [erc20Topic, toTopic, toTopic], data: '0x' + (25_000_000n).toString(16).padStart(64, '0') },
        // ERC-721 4-topic Transfer must be ignored
        { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', topics: [erc20Topic, toTopic, toTopic, '0x' + '1'.padStart(64, '0')], data: '0x' },
      ],
    },
    currentBlockNumber: 270,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  });
  assert.equal(evmTokenEv.amountAtomic, '25000000');
  assert.equal(evmTokenEv.confirmations, 15);

  const utxoEv = parseUtxoTxEvidence({
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    expectedRecipient: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    tx: {
      txid: 'b'.repeat(64),
      confirmations: 6,
      vout: [
        { value: '0.00500000', scriptPubKey: { address: 'BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4' } },
        { valueSat: 500000, scriptPubKey: { addresses: ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'] } },
      ],
    },
  });
  assert.equal(utxoEv.amountAtomic, '1000000');

  const solRecip = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
  const solEv = parseSolanaTxEvidence({
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    expectedRecipient: solRecip,
    expectedMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    txResponse: {
      transaction: { signatures: ['5'.repeat(88)] },
      confirmationStatus: 'finalized',
      meta: {
        err: null,
        preTokenBalances: [{ owner: solRecip, mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', uiTokenAmount: { amount: '1000000' } }],
        postTokenBalances: [
          { owner: solRecip, mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', uiTokenAmount: { amount: '5000000' } },
          { owner: solRecip, mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', uiTokenAmount: { amount: '2000000' } },
        ],
      },
    },
  });
  assert.equal(solEv.amountAtomic, '6000000');
  assert.equal(solEv.confirmations, 32);

  // XRPL partial payment protection: never trust inflated tx.Amount when meta.delivered_amount is unavailable/partial
  const xrpPartial = parseXrplTxEvidence({
    networkId: 'xrpl:0',
    currentValidatedLedger: 105,
    tx: {
      hash: 'c'.repeat(64),
      Destination: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
      Amount: '50000000',
      validated: true,
      ledger_index: 100,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1' },
    },
  });
  assert.equal(xrpPartial.amountAtomic, '1');
  const xrpMissingDeliv = parseXrplTxEvidence({
    networkId: 'xrpl:0',
    tx: { hash: 'c'.repeat(64), Destination: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', Amount: '50000000', validated: true, meta: { TransactionResult: 'tesSUCCESS' } },
  });
  assert.equal(xrpMissingDeliv.amountAtomic, '0');

  const tronNativeMissingRecip = parseTronTxEvidence({
    networkId: 'tron:0x2b6653dc',
    expectedRecipient: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
    txInfo: { id: 'd'.repeat(64), confirmations: 20, receipt: { result: 'SUCCESS' }, amount: '10000000' },
  });
  assert.equal(tronNativeMissingRecip.recipient, undefined);

  const xmrEv = parseMoneroTxProofEvidence({
    networkId: 'monero:mainnet',
    txHash: 'e'.repeat(64),
    expectedRecipient: '888tNkZrPN6JsEgekjMnABU4TBzc2Dt29EPAvkRdkANsAnmmt1dZ45uT2V1k2M7kM7w6pT4kT6F5z3yS9H3t7V2H5h1H2w2',
    proofResult: { good: true, in_pool: false, confirmations: 10, received: '1000000000000' },
  });
  assert.equal(xmrEv.amountAtomic, '1000000000000');
  assert.equal(xmrEv.txSucceeded, true);
});

test('createGuardedRpcProvider, verifyViaProvider, canonical ReplayGuard, and overpayment verifiedAmountAtomic work end-to-end', async () => {
  assert.throws(() =>
    createGuardedRpcProvider({
      networkId: 'eip155:1',
      endpointUrl: 'https://eth.llamarpc.com',
      transportPolicy: 'tor-only',
      fetcher: async () => ({}),
    })
  );

  const kp = generateCreatorKeypair();
  const realOnion = deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
  const intent = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '0.1',
  });

  // Spoofed mismatched txHash from RPC provider must be rejected
  const spoofingRpc = createGuardedRpcProvider({
    networkId: 'eip155:1',
    endpointUrl: `http://${realOnion}/rpc`,
    transportPolicy: 'tor-only',
    fetcher: async () => ({
      txHash: '0x' + '9'.repeat(64),
      networkId: 'eip155:1',
      recipient: ETH_ADDR,
      amountAtomic: '100000000000000000',
      confirmations: 15,
      txSucceeded: true,
    }),
  });
  const spoofCheck = await verifyViaProvider(intent, '0x' + 'a'.repeat(64), spoofingRpc);
  assert.equal(spoofCheck.verified, false);

  // Overpayment records exact observedAmountAtomic and canonical ReplayGuard prevents hex-case replay
  const honestRpc = createGuardedRpcProvider({
    networkId: 'eip155:1',
    endpointUrl: `http://${realOnion}/rpc`,
    transportPolicy: 'tor-only',
    fetcher: async () => ({
      txHash: '0x' + 'AB'.repeat(32),
      networkId: 'eip155:1',
      recipient: ETH_ADDR,
      amountAtomic: '250000000000000000',
      confirmations: 15,
      txSucceeded: true,
    }),
  });
  const guard = new ReplayGuard();
  const res = await verifyViaProvider(intent, '0x' + 'ab'.repeat(32), honestRpc, guard);
  assert.equal(res.verified, true);
  assert.equal(res.observedAmountAtomic, '250000000000000000');

  const receipt = createReceipt(intent, res);
  assert.equal(receipt.expectedAmountAtomic, '100000000000000000');
  assert.equal(receipt.verifiedAmountAtomic, '250000000000000000');

  // Case-normalized replay protection + export/import roundtrip
  const keyLower = canonicalTxKey('eip155:1', '0x' + 'ab'.repeat(32));
  assert.equal(canonicalTxHash('evm', '0x' + 'AB'.repeat(32)), '0x' + 'ab'.repeat(32));
  assert.equal(guard.claim(keyLower, 'other-intent-id'), false);
  const guard2 = new ReplayGuard();
  guard2.importEntries(guard.exportEntries());
  assert.equal(guard2.isClaimedByOther(keyLower, 'other-intent-id'), true);
});

function makeValidXrpClassic(hash20) {
  const payload = new Uint8Array(21);
  payload[0] = 0x00;
  payload.set(hash20, 1);
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(payload);
  full.set(checksum, 21);
  return base58xrp.encode(full);
}

function makeValidXrpXAddress(hash20, tag = null, testnet = false) {
  const payload = new Uint8Array(31);
  // XLS-5d prefixes: mainnet 0x05 0x44 ("X..."), testnet 0x04 0x93 ("T...")
  payload[0] = testnet ? 0x04 : 0x05;
  payload[1] = testnet ? 0x93 : 0x44;
  payload.set(hash20, 2);
  if (tag !== null) {
    payload[22] = 0x01;
    payload[23] = tag & 0xff;
    payload[24] = (tag >>> 8) & 0xff;
    payload[25] = (tag >>> 16) & 0xff;
    payload[26] = (tag >>> 24) & 0xff;
  }
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(35);
  full.set(payload);
  full.set(checksum, 31);
  return base58xrp.encode(full);
}

test('XRPL X-Address intent verifies against Classic r... tx.Destination + DestinationTag and rejects non-Payment tx', () => {
  const acct20 = new Uint8Array(20).fill(0x3b);
  const classicAddr = makeValidXrpClassic(acct20);
  const xAddr = makeValidXrpXAddress(acct20, 12345, false);
  const otherClassic = makeValidXrpClassic(new Uint8Array(20).fill(0x4c));

  const intent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: xAddr },
    creatorAmountDecimal: '10',
  });
  assert.equal(intent.creatorRecipient.destinationTag, '12345');

  const validEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    tx: {
      hash: 'a'.repeat(64),
      TransactionType: 'Payment',
      Destination: classicAddr,
      DestinationTag: 12345,
      validated: true,
      ledger_index: 200,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '10000000' },
    },
  });
  const okRes = verifyChainEvidence(intent, validEv);
  assert.equal(okRes.verified, true, okRes.reason);
  assert.equal(okRes.status, 'finalized');

  // Wrong classic account rejected
  const wrongAcctRes = verifyChainEvidence(intent, { ...validEv, recipient: otherClassic });
  assert.equal(wrongAcctRes.verified, false);

  // Wrong destination tag rejected
  const wrongTagRes = verifyChainEvidence(intent, { ...validEv, destinationTag: 99999 });
  assert.equal(wrongTagRes.verified, false);

  // Non-Payment XRPL transaction (e.g. OfferCreate) fails closed
  const nonPaymentEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    tx: {
      hash: 'b'.repeat(64),
      TransactionType: 'OfferCreate',
      Destination: classicAddr,
      DestinationTag: 12345,
      validated: true,
      ledger_index: 200,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '10000000' },
    },
  });
  assert.equal(nonPaymentEv.txSucceeded, false);
  assert.equal(nonPaymentEv.amountAtomic, '0');
  assert.equal(verifyChainEvidence(intent, nonPaymentEv).verified, false);
});

test('Solana v0 loadedAddresses, TRON native ret[0].contractRet, and EVM tx.hash mismatch enforcement', () => {
  // 1. Solana v0 ALT loadedAddresses (writable + readonly)
  const solRecip = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
  const solWritableEv = parseSolanaTxEvidence({
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    expectedRecipient: solRecip,
    txResponse: {
      transaction: {
        signatures: ['5'.repeat(88)],
        message: { accountKeys: ['FeePayer111111111111111111111111111111111111'] },
      },
      confirmationStatus: 'finalized',
      meta: {
        err: null,
        loadedAddresses: {
          writable: [solRecip],
          readonly: ['SysvarRent111111111111111111111111111111111'],
        },
        preBalances: [5_000_000_000, 1_000_000_000, 100],
        postBalances: [4_499_995_000, 1_500_000_000, 100],
      },
    },
  });
  assert.equal(solWritableEv.recipient, solRecip);
  assert.equal(solWritableEv.amountAtomic, '500000000');
  assert.equal(solWritableEv.txSucceeded, true);

  const solIntent = createDonationIntent({
    assetId: 'SOL',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    creatorRecipient: { address: solRecip },
    creatorAmountDecimal: '0.5',
  });
  assert.equal(verifyChainEvidence(solIntent, solWritableEv).verified, true);

  const solReadonlyEv = parseSolanaTxEvidence({
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    expectedRecipient: solRecip,
    txResponse: {
      transaction: {
        signatures: ['6'.repeat(88)],
        message: { accountKeys: ['FeePayer111111111111111111111111111111111111'] },
      },
      confirmationStatus: 'finalized',
      meta: {
        err: null,
        loadedAddresses: {
          writable: ['Writable11111111111111111111111111111111111'],
          readonly: [solRecip],
        },
        preBalances: [5_000_000_000, 200, 100_000_000],
        postBalances: [4_499_995_000, 200, 600_000_000],
      },
    },
  });
  assert.equal(solReadonlyEv.amountAtomic, '500000000');

  // 2. TRON native ret[0].contractRet === 'SUCCESS'
  const trxAddr = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
  const trxIntent = createDonationIntent({
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    creatorRecipient: { address: trxAddr },
    creatorAmountDecimal: '10',
  });
  const trxNativeRetEv = parseTronTxEvidence({
    networkId: 'tron:0x2b6653dc',
    expectedRecipient: trxAddr,
    txInfo: {
      id: 'd'.repeat(64),
      confirmations: 20,
      ret: [{ contractRet: 'SUCCESS' }],
      to_address: trxAddr,
      amount: '10000000',
    },
  });
  assert.equal(trxNativeRetEv.txSucceeded, true);
  assert.equal(verifyChainEvidence(trxIntent, trxNativeRetEv).verified, true);

  // Explicit receipt failure overrides ret[0].contractRet
  const trxFailedReceipt = parseTronTxEvidence({
    networkId: 'tron:0x2b6653dc',
    expectedRecipient: trxAddr,
    txInfo: {
      id: 'd'.repeat(64),
      confirmations: 20,
      receipt: { result: 'FAILED' },
      ret: [{ contractRet: 'SUCCESS' }],
      to_address: trxAddr,
      amount: '10000000',
    },
  });
  assert.equal(trxFailedReceipt.txSucceeded, false);

  // TRC-20 still strictly requires receipt.result === 'SUCCESS'
  const trc20NoReceipt = parseTronTxEvidence({
    networkId: 'tron:0x2b6653dc',
    expectedRecipient: trxAddr,
    expectedContractOrMint: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    txInfo: {
      id: 'd'.repeat(64),
      confirmations: 20,
      ret: [{ contractRet: 'SUCCESS' }],
      trc20TransferInfo: [
        { contract_address: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', to_address: trxAddr, amount_str: '10000000' },
      ],
    },
  });
  assert.equal(trc20NoReceipt.txSucceeded, false);

  // 3. EVM tx.hash mismatch rejected
  const evmMismatch = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: {
      transactionHash: '0x' + 'a'.repeat(64),
      status: '0x1',
      blockNumber: '0x100',
    },
    tx: {
      hash: '0x' + 'b'.repeat(64),
      to: ETH_ADDR,
      value: '0xde0b6b3a7640000',
    },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
  });
  assert.equal(evmMismatch.txSucceeded, false);
  assert.equal(evmMismatch.amountAtomic, '0');
});


