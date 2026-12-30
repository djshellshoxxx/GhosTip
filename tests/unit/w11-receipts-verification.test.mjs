// Wave 11 (Mission C / Track 3): Independent Payment Verification & Receipt Integrity Tests
// Strict TDD: written before implementation changes in packages/receipts/index.ts.
// Synthetic fixtures only; zero network calls.
import test from 'node:test';
import assert from 'node:assert/strict';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, base64, createBase58check, hex, utf8 } from '@scure/base';

import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';
import * as receipts from '../../.build/esm/packages/receipts/index.js';

const b58check = createBase58check(sha256);

const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const OTHER_ETH = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const USDC_ETH = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const MEMO_V2 = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
const MEMO_V1 = 'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_NET = 'tron:0x2b6653dc';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const TRX_USDT = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

const XMR_BODY = new Uint8Array([
  42,
  ...ed25519.getPublicKey(new Uint8Array(32).fill(0x31)),
  ...ed25519.getPublicKey(new Uint8Array(32).fill(0x32)),
]);
const XMR_ADDR = base58xmr.encode(new Uint8Array([...XMR_BODY, ...keccak_256(XMR_BODY).slice(0, 4)]));

const H_EVM = '0x' + 'a1'.repeat(32);
const H_EVM_2 = '0x' + 'b2'.repeat(32);
const H_BLK_1 = '0x' + '11'.repeat(32);
const H_BLK_2 = '0x' + '22'.repeat(32);
const H_HEX = 'c3'.repeat(32);
const H_SOL = base58.encode(new Uint8Array(64).fill(0x42));

const padEvmAddr = (a) => '0x' + '0'.repeat(24) + a.slice(2).toLowerCase();
const padU256 = (n) => '0x' + n.toString(16).padStart(64, '0');
const tronAddrToHex20 = (tAddr) => hex.encode(b58check.decode(tAddr).slice(1));
const tronAddrTo41Hex = (tAddr) => '41' + tronAddrToHex20(tAddr);

// ---------------------------------------------------------------------------
// 1. EVM ERC-20 tx.hash chain-binding bypass, blockHash/blockHeight, removed:true reorged
// ---------------------------------------------------------------------------
test('W11-1 EVM: ERC-20 tx.hash binding runs BEFORE bindEvmChain (missing or mismatched tx.hash fails closed and never trusts tx.chainId)', () => {
  const usdcIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '10',
  });
  const goodLog = {
    address: USDC_ETH,
    topics: [TRANSFER_TOPIC, padEvmAddr(OTHER_ETH), padEvmAddr(ETH_ADDR)],
    data: padU256(10_000_000n),
  };

  // Attack: attacker pastes ERC-20 receipt + spoofed tx object carrying chainId: '0x1' WITHOUT tx.hash
  const noHashTx = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H_EVM, blockHash: H_BLK_1, status: '0x1', blockNumber: '0x100', logs: [goodLog] },
    tx: { chainId: '0x1' },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC_ETH,
  });
  assert.ok(noHashTx.unverifiableReason, 'ERC-20 with tx missing tx.hash must fail closed with unverifiableReason');
  assert.match(noHashTx.unverifiableReason, /hash/i);
  assert.equal(noHashTx.amountAtomic, '0');
  assert.equal(noHashTx.recipient, undefined);
  assert.equal(noHashTx.blockHash, H_BLK_1);
  assert.equal(noHashTx.blockHeight, 0x100);
  const vNoHash = receipts.verifyChainEvidence(usdcIntent, noHashTx);
  assert.equal(vNoHash.verified, false);
  assert.equal(vNoHash.status, 'unverified');

  // Attack: ERC-20 receipt + tx with DIFFERENT tx.hash carrying chainId: '0x1'
  const wrongHashTx = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H_EVM, blockHash: H_BLK_1, status: '0x1', blockNumber: '0x100', logs: [goodLog] },
    tx: { hash: H_EVM_2, chainId: '0x1' },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC_ETH,
  });
  assert.ok(wrongHashTx.unverifiableReason, 'ERC-20 with mismatched tx.hash must set unverifiableReason');
  assert.equal(wrongHashTx.amountAtomic, '0');
  assert.equal(receipts.verifyChainEvidence(usdcIntent, wrongHashTx).status, 'unverified');

  // Attack: native receipt + tx with mismatched tx.hash carrying wrong or right chainId must fail closed BEFORE bindEvmChain
  const nativeWrongHash = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H_EVM, blockHash: H_BLK_1, status: '0x1', blockNumber: '0x100' },
    tx: { hash: H_EVM_2, to: ETH_ADDR, value: '0xde0b6b3a7640000', chainId: '0x1' },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
  });
  assert.ok(nativeWrongHash.unverifiableReason, 'native tx.hash mismatch must set unverifiableReason');
  assert.equal(nativeWrongHash.txSucceeded, false);
  assert.equal(nativeWrongHash.amountAtomic, '0');

  // Legitimate ERC-20 with case-insensitive matching tx.hash + chainId: '0x1' verifies without caveat and carries blockHash/blockHeight
  const validBound = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H_EVM, blockHash: H_BLK_1.toUpperCase().replace('0X', '0x'), status: '0x1', blockNumber: '0x100', logs: [goodLog] },
    tx: { hash: '0x' + H_EVM.slice(2).toUpperCase(), chainId: '0x1' },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC_ETH,
  });
  assert.equal(validBound.unverifiableReason, undefined);
  assert.equal(validBound.caveat, undefined);
  assert.equal(validBound.blockHash, H_BLK_1);
  assert.equal(validBound.blockHeight, 0x100);
  const vValid = receipts.verifyChainEvidence(usdcIntent, validBound);
  assert.equal(vValid.verified, true);
  assert.equal(vValid.status, 'finalized');
  assert.equal(vValid.blockHash, H_BLK_1);
  assert.equal(vValid.blockHeight, 0x100);

  // Matching ERC-20 Transfer log with removed: true marks reorged: true (not silently dropped as 'unverified')
  const removedLogEv = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: { transactionHash: H_EVM, blockHash: H_BLK_1, status: '0x1', blockNumber: '0x100', logs: [{ ...goodLog, removed: true }] },
    currentBlockNumber: 280,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: USDC_ETH,
  });
  assert.equal(removedLogEv.reorged, true);
  assert.equal(removedLogEv.amountAtomic, '0');
  const vRemoved = receipts.verifyChainEvidence(usdcIntent, removedLogEv);
  assert.equal(vRemoved.verified, false);
  assert.equal(vRemoved.status, 'reorged');
});

// ---------------------------------------------------------------------------
// 2. isPlausibleTxHash: reject all-zero / all-1 / non-64-byte Solana signatures
// ---------------------------------------------------------------------------
test('W11-2 isPlausibleTxHash: rejects all-zero hashes, all-1 Solana hashes, and non-64-byte Base58 Solana signatures', () => {
  assert.equal(typeof receipts.isPlausibleTxHash, 'function');
  assert.equal(receipts.isPlausibleTxHash('evm', '0x' + '0'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('utxo', '0'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('xrpl', '0'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('tron', '0'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('xmr', '0'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('solana', '1'.repeat(64)), false);
  assert.equal(receipts.isPlausibleTxHash('solana', '1'.repeat(88)), false);
  // Base58 strings within 64..90 chars that do NOT decode to 64 bytes
  assert.equal(receipts.isPlausibleTxHash('solana', 'z'.repeat(88)), false, '65-byte overflow base58 rejected');
  assert.equal(receipts.isPlausibleTxHash('solana', '2'.repeat(64)), false, '47-byte underflow base58 rejected');
  assert.equal(receipts.isPlausibleTxHash('solana', base58.encode(new Uint8Array(63).fill(9))), false);
  assert.equal(receipts.isPlausibleTxHash('solana', base58.encode(new Uint8Array(65).fill(9))), false);
  // Valid hashes pass
  assert.equal(receipts.isPlausibleTxHash('evm', H_EVM), true);
  assert.equal(receipts.isPlausibleTxHash('utxo', H_HEX), true);
  assert.equal(receipts.isPlausibleTxHash('solana', H_SOL), true);
  assert.equal(receipts.isPlausibleTxHash('solana', '5'.repeat(88)), true);

  // Also enforced inside verifyChainEvidence
  const ethIntent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.1' });
  const zeroEv = receipts.verifyChainEvidence(ethIntent, {
    txHash: '0x' + '0'.repeat(64),
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    amountAtomic: '100000000000000000',
    confirmations: 20,
    txSucceeded: true,
  });
  assert.equal(zeroEv.verified, false);
  assert.equal(zeroEv.status, 'unverified');
});

// ---------------------------------------------------------------------------
// 3. Solana verification fixes: finality clamping, absent status fail-closed,
//    corrupt token balances, accountIndex & decimals, v0 ALT & array lengths, slot & SPL Memo
// ---------------------------------------------------------------------------
test('W11-3 Solana: finality status never promotes processed/confirmed to finalized and fails closed when status+confirmations absent', () => {
  const solIntent = createDonationIntent({ assetId: 'SOL', networkId: SOL_NET, creatorRecipient: { address: SOL_ADDR }, creatorAmountDecimal: '0.5' });
  const baseResp = {
    slot: 300_123_456,
    transaction: { signatures: [H_SOL], message: { accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR] } },
    meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_499_995_000, 500_000_000] },
  };

  // processed with confirmations: 50 -> forced to confirmations: 0, pending: true -> observed
  const processed = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: { ...baseResp, confirmationStatus: 'processed', confirmations: 50 },
  });
  assert.equal(processed.confirmations, 0);
  assert.equal(processed.pending, true);
  assert.equal(processed.blockHeight, 300_123_456);
  const vProc = receipts.verifyChainEvidence(solIntent, processed);
  assert.equal(vProc.verified, false);
  assert.equal(vProc.status, 'observed');

  // confirmed with confirmations: 50 -> capped at 31 -> confirmed, NEVER finalized
  const confirmed = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: { ...baseResp, confirmationStatus: 'confirmed', confirmations: 50 },
  });
  assert.equal(confirmed.confirmations, 31);
  const vConf = receipts.verifyChainEvidence(solIntent, confirmed);
  assert.equal(vConf.verified, false);
  assert.equal(vConf.status, 'confirmed');

  // absent confirmationStatus with confirmations: 32 -> finalized
  const numFinal = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: { ...baseResp, confirmations: 32 },
  });
  assert.equal(receipts.verifyChainEvidence(solIntent, numFinal).status, 'finalized');

  // BOTH confirmationStatus and confirmations absent -> fail closed inside parser
  const missingBoth = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: baseResp,
  });
  assert.ok(missingBoth.unverifiableReason, 'absent confirmationStatus + confirmations must set unverifiableReason inside parser');
  assert.equal(receipts.verifyChainEvidence(solIntent, missingBoth).status, 'unverified');
});

test('W11-3 Solana: corrupt preTokenBalances rejected, accountIndex paired accurately, decimals verified, v0 ALT & length invariants, SPL Memo extracted', () => {
  const usdcSolIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: SOL_NET,
    creatorRecipient: { address: SOL_ADDR, memo: 'sol-order-77' },
    creatorAmountDecimal: '5',
  });

  // Corrupt preTokenBalances amount must fail closed (NOT coerce to 0n!)
  const corruptPre = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_USDC,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL] },
      meta: {
        err: null,
        preTokenBalances: [{ accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: 'corrupt', decimals: 6 } }],
        postTokenBalances: [{ accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 6 } }],
      },
    },
  });
  assert.ok(corruptPre.unverifiableReason, 'corrupt preTokenBalances must set unverifiableReason');
  assert.equal(corruptPre.amountAtomic, '0');

  // Decimals mismatch vs SUPPORTED_PAIRS (USDC is 6 decimals, not 9) -> fail closed
  const badDecimals = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_USDC,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL] },
      meta: {
        err: null,
        preTokenBalances: [{ accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '0', decimals: 9 } }],
        postTokenBalances: [{ accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 9 } }],
      },
    },
  });
  assert.ok(badDecimals.unverifiableReason, 'mismatched SPL decimals must fail closed');

  // Self-transfer between two ATAs of the same recipient yields net delta 0
  const selfTransfer = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_USDC,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL] },
      meta: {
        err: null,
        preTokenBalances: [
          { accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 6 } },
          { accountIndex: 3, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '0', decimals: 6 } },
        ],
        postTokenBalances: [
          { accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '0', decimals: 6 } },
          { accountIndex: 3, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 6 } },
        ],
      },
    },
  });
  assert.equal(selfTransfer.amountAtomic, '0');

  // v0 ALT without meta.loadedAddresses -> fail closed
  const missingLoaded = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: {
        signatures: [H_SOL],
        message: {
          accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR],
          addressTableLookups: [{ accountKey: 'Lookup1111111111111111111111111111111111111', writableIndexes: [0], readonlyIndexes: [] }],
        },
      },
      meta: { err: null, preBalances: [1_000_000_000, 0], postBalances: [499_995_000, 500_000_000] },
    },
  });
  assert.ok(missingLoaded.unverifiableReason, 'v0 addressTableLookups without meta.loadedAddresses must fail closed');

  // Mismatched keys vs preBalances/postBalances length -> fail closed
  const badLen = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL], message: { accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR] } },
      meta: { err: null, preBalances: [1_000_000_000, 0, 50], postBalances: [499_995_000, 500_000_000] },
    },
  });
  assert.ok(badLen.unverifiableReason, 'keys/preBalances/postBalances length mismatch must fail closed');

  // SPL Memo extraction (jsonParsed v2 AND raw base58 v1) + end-to-end memo verification
  const parsedMemoEv = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_USDC,
    txResponse: {
      slot: 300_200_000,
      confirmationStatus: 'finalized',
      transaction: {
        signatures: [H_SOL],
        message: {
          accountKeys: [SOL_ADDR, MEMO_V2],
          instructions: [{ programId: MEMO_V2, parsed: 'sol-order-77' }],
        },
      },
      meta: {
        err: null,
        preTokenBalances: [{ accountIndex: 0, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '1000000', decimals: 6 } }],
        postTokenBalances: [{ accountIndex: 0, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '6000000', decimals: 6 } }],
      },
    },
  });
  assert.equal(parsedMemoEv.memo, 'sol-order-77');
  assert.equal(parsedMemoEv.blockHeight, 300_200_000);
  const vMemoOk = receipts.verifyChainEvidence(usdcSolIntent, parsedMemoEv);
  assert.equal(vMemoOk.verified, true, vMemoOk.reason);
  assert.equal(vMemoOk.memo, 'sol-order-77');

  const rawMemoEv = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: {
      slot: 300_200_001,
      confirmationStatus: 'finalized',
      transaction: {
        signatures: [H_SOL],
        message: {
          accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR, MEMO_V1],
          instructions: [{ programIdIndex: 2, accounts: [], data: base58.encode(utf8.decode('sol-order-77')) }],
        },
      },
      meta: { err: null, preBalances: [2_000_000_000, 0, 1], postBalances: [1_499_995_000, 500_000_000, 1] },
    },
  });
  assert.equal(rawMemoEv.memo, 'sol-order-77');
});

// ---------------------------------------------------------------------------
// 4. TRON Full Node / TronGrid JSON support + failure checks + memo + confirmations fail-closed
// ---------------------------------------------------------------------------
test('W11-4 TRON: parses TronGrid log[] TRC-20, raw_data.contract[] native TRX, raw_data.data memo, top-level FAILED, ret cross-check, missing confirmations', () => {
  const usdtIntent = createDonationIntent({
    assetId: 'USDT',
    networkId: TRX_NET,
    creatorRecipient: { address: TRX_ADDR, memo: 'tron-inv-9' },
    creatorAmountDecimal: '15',
  });
  const trxIntent = createDonationIntent({
    assetId: 'TRX',
    networkId: TRX_NET,
    creatorRecipient: { address: TRX_ADDR, memo: 'tron-inv-9' },
    creatorAmountDecimal: '10',
  });

  const contractHex20 = tronAddrToHex20(TRX_USDT);
  const recipHex20 = tronAddrToHex20(TRX_ADDR);
  const memoHex = hex.encode(utf8.decode('tron-inv-9'));
  const validLog = {
    address: contractHex20,
    topics: [
      'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
      '0'.repeat(24) + '11'.repeat(20),
      '0'.repeat(24) + recipHex20,
    ],
    data: (15_000_000n).toString(16).padStart(64, '0'),
  };

  // Standard TronGrid gettransactioninfobyid + gettransactionbyid TRC-20
  const tgTrc20 = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRX_USDT,
    txInfo: {
      id: H_HEX,
      blockNumber: 60_000_100,
      blockHash: 'aa'.repeat(32),
      confirmations: 25,
      receipt: { result: 'SUCCESS' },
      log: [validLog],
      raw_data: { data: memoHex },
    },
  });
  assert.equal(tgTrc20.amountAtomic, '15000000');
  assert.equal(tgTrc20.blockHeight, 60_000_100);
  assert.equal(tgTrc20.blockHash, 'aa'.repeat(32));
  assert.equal(tgTrc20.memo, 'tron-inv-9');
  assert.match(tgTrc20.caveat ?? '', /does not name its network/, 'TronGrid log[] TRC-20 carries unnamed network caveat');
  const vTgTrc20 = receipts.verifyChainEvidence(usdtIntent, tgTrc20);
  assert.equal(vTgTrc20.verified, true, vTgTrc20.reason);

  // Also works when contract address in log is 41-hex or Base58Check T...
  for (const addrForm of [tronAddrTo41Hex(TRX_USDT), TRX_USDT]) {
    const ev = receipts.parseTronTxEvidence({
      networkId: TRX_NET,
      expectedRecipient: TRX_ADDR,
      expectedContractOrMint: TRX_USDT,
      txInfo: {
        id: H_HEX,
        confirmations: 25,
        receipt: { result: 'SUCCESS' },
        log: [{ ...validLog, address: addrForm }],
      },
    });
    assert.equal(ev.amountAtomic, '15000000', addrForm);
  }

  // Standard TronGrid native TransferContract with 41-hex to_address + raw_data.data memo
  const tgNative = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    txInfo: {
      id: H_HEX,
      blockNumber: 60_000_101,
      confirmations: 22,
      ret: [{ contractRet: 'SUCCESS' }],
      raw_data: {
        data: memoHex,
        contract: [
          {
            type: 'TransferContract',
            parameter: { value: { to_address: tronAddrTo41Hex(TRX_ADDR), amount: 10_000_000 } },
          },
        ],
      },
    },
  });
  assert.equal(tgNative.recipient, TRX_ADDR);
  assert.equal(tgNative.amountAtomic, '10000000');
  assert.equal(tgNative.memo, 'tron-inv-9');
  assert.equal(receipts.verifyChainEvidence(trxIntent, tgNative).verified, true);

  // Top-level info.result === 'FAILED' fails BOTH TRC-20 and native TRX even if receipt.result === 'SUCCESS'
  const topFailedTrc20 = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRX_USDT,
    txInfo: { id: H_HEX, confirmations: 25, result: 'FAILED', receipt: { result: 'SUCCESS' }, log: [validLog] },
  });
  assert.equal(topFailedTrc20.txSucceeded, false);

  // ret[0].contractRet === 'REVERT' fails TRC-20 even if receipt.result === 'SUCCESS'
  const retFailedTrc20 = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    expectedContractOrMint: TRX_USDT,
    txInfo: {
      id: H_HEX,
      confirmations: 25,
      receipt: { result: 'SUCCESS' },
      ret: [{ contractRet: 'REVERT' }],
      trc20TransferInfo: [{ contract_address: TRX_USDT, to_address: TRX_ADDR, amount_str: '15000000' }],
    },
  });
  assert.equal(retFailedTrc20.txSucceeded, false);

  // Missing confirmations fails closed with unverifiableReason
  const noConf = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    txInfo: { id: H_HEX, receipt: { result: 'SUCCESS' }, to_address: TRX_ADDR, amount: '10000000' },
  });
  assert.ok(noConf.unverifiableReason, 'missing TRON confirmations must fail closed');
  assert.match(noConf.unverifiableReason, /confirmations/i);
});

// ---------------------------------------------------------------------------
// 5. XRPL verification fixes: unavailable / IOU / TransactionType / ledger regression / blockHeight / blockHash / Memos
// ---------------------------------------------------------------------------
test('W11-5 XRPL: fails closed on unavailable/IOU delivered_amount, non-Payment or strict missing TransactionType, ledger regression; extracts height/hash/memo', () => {
  const xrpIntent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: XRP_ADDR, destinationTag: '7', memo: 'xrp-tip-55' },
    creatorAmountDecimal: '5',
  });

  // delivered_amount: 'unavailable' -> unverifiableReason
  const unavail = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    tx: {
      hash: H_HEX,
      TransactionType: 'Payment',
      Destination: XRP_ADDR,
      DestinationTag: 7,
      validated: true,
      ledger_index: 190,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: 'unavailable' },
    },
  });
  assert.ok(unavail.unverifiableReason);
  assert.equal(receipts.verifyChainEvidence(xrpIntent, unavail).status, 'unverified');

  // delivered_amount: IOU object -> unverifiableReason
  const iou = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    tx: {
      hash: H_HEX,
      TransactionType: 'Payment',
      Destination: XRP_ADDR,
      DestinationTag: 7,
      validated: true,
      ledger_index: 190,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: { currency: 'USD', value: '5', issuer: XRP_ADDR } },
    },
  });
  assert.ok(iou.unverifiableReason);
  assert.equal(receipts.verifyChainEvidence(xrpIntent, iou).status, 'unverified');

  // Non-Payment TransactionType -> unverifiableReason
  const nonPay = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    tx: {
      hash: H_HEX,
      TransactionType: 'EscrowCreate',
      Destination: XRP_ADDR,
      validated: true,
      ledger_index: 190,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
    },
  });
  assert.ok(nonPay.unverifiableReason);

  // Strict missing TransactionType -> unverifiableReason
  const strictMissing = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 200,
    strictTransactionType: true,
    tx: {
      hash: H_HEX,
      Destination: XRP_ADDR,
      validated: true,
      ledger_index: 190,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
    },
  });
  assert.ok(strictMissing.unverifiableReason);

  // currentValidatedLedger < ledger_index when validated: true -> unverifiableReason
  const regressedLedger = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 180,
    tx: {
      hash: H_HEX,
      TransactionType: 'Payment',
      Destination: XRP_ADDR,
      DestinationTag: 7,
      validated: true,
      ledger_index: 190,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
    },
  });
  assert.ok(regressedLedger.unverifiableReason);

  // Valid XRPL Payment with ledger_index, ledger_hash, and hex Memos[].Memo.MemoData
  const ledgerHash = 'de'.repeat(32);
  const memoHex = hex.encode(utf8.decode('xrp-tip-55')).toUpperCase();
  const validXrp = receipts.parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    currentValidatedLedger: 205,
    tx: {
      hash: H_HEX,
      TransactionType: 'Payment',
      Destination: XRP_ADDR,
      DestinationTag: 7,
      validated: true,
      ledger_index: 200,
      ledger_hash: ledgerHash.toUpperCase(),
      Memos: [{ Memo: { MemoData: memoHex } }],
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
    },
  });
  assert.equal(validXrp.blockHeight, 200);
  assert.equal(validXrp.blockHash, ledgerHash);
  assert.equal(validXrp.memo, 'xrp-tip-55');
  assert.equal(validXrp.confirmations, 6);
  const vXrp = receipts.verifyChainEvidence(xrpIntent, validXrp);
  assert.equal(vXrp.verified, true, vXrp.reason);
  assert.equal(vXrp.memo, 'xrp-tip-55');
  assert.equal(vXrp.blockHash, ledgerHash);
  assert.equal(vXrp.blockHeight, 200);
});

// ---------------------------------------------------------------------------
// 6. UTXO fixes: negative confirmations => reorged, Esplora/Mempool.space JSON, blockHash/blockHeight
// ---------------------------------------------------------------------------
test('W11-6 UTXO: negative confirmations marks reorged:true, Esplora/Mempool.space JSON supported, blockHash/blockHeight extracted', () => {
  const btcIntent = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.01' });

  // Bitcoin Core conflicted/reorged tx (confirmations: -1) -> reorged: true, NOT 0 observed
  const conflicted = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    tx: {
      txid: H_HEX,
      confirmations: -1,
      vout: [{ valueSat: 1_000_000, scriptPubKey: { address: BTC_ADDR } }],
    },
  });
  assert.equal(conflicted.reorged, true);
  assert.equal(conflicted.confirmations, 0);
  const vConf = receipts.verifyChainEvidence(btcIntent, conflicted);
  assert.equal(vConf.verified, false);
  assert.equal(vConf.status, 'reorged');

  // Bitcoin Core blockhash + blockheight extraction
  const coreBlockHash = '0000000000000000000123456789abcdef0123456789abcdef0123456789abcd';
  const coreEv = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    tx: {
      txid: H_HEX,
      confirmations: 6,
      blockhash: coreBlockHash,
      blockheight: 850_000,
      vout: [{ value: '0.01', scriptPubKey: { address: BTC_ADDR } }],
    },
  });
  assert.equal(coreEv.blockHash, coreBlockHash);
  assert.equal(coreEv.blockHeight, 850_000);

  // Esplora / Mempool.space JSON confirmed with currentTipHeight -> finalized
  const esploraEv = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    currentTipHeight: 850_005,
    tx: {
      txid: H_HEX,
      status: { confirmed: true, block_height: 850_000, block_hash: coreBlockHash },
      vout: [{ scriptpubkey_address: BTC_ADDR, value: 1_000_000 }],
    },
  });
  assert.equal(esploraEv.amountAtomic, '1000000');
  assert.equal(esploraEv.confirmations, 6);
  assert.equal(esploraEv.blockHeight, 850_000);
  assert.equal(esploraEv.blockHash, coreBlockHash);
  assert.equal(receipts.verifyChainEvidence(btcIntent, esploraEv).status, 'finalized');

  // Esplora unconfirmed (status.confirmed === false) -> pending: true, observed
  const esploraMempool = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    tx: {
      txid: H_HEX,
      status: { confirmed: false },
      vout: [{ scriptpubkey_address: BTC_ADDR, value: 1_000_000 }],
    },
  });
  assert.equal(esploraMempool.pending, true);
  assert.equal(esploraMempool.confirmations, 0);
  assert.equal(receipts.verifyChainEvidence(btcIntent, esploraMempool).status, 'observed');

  // Esplora currentTipHeight < block_height -> unverifiableReason
  const esploraBadTip = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    currentTipHeight: 849_999,
    tx: {
      txid: H_HEX,
      status: { confirmed: true, block_height: 850_000, block_hash: coreBlockHash },
      vout: [{ scriptpubkey_address: BTC_ADDR, value: 1_000_000 }],
    },
  });
  assert.ok(esploraBadTip.unverifiableReason);
});

// ---------------------------------------------------------------------------
// 7. Monero proof trust boundary & secret-key refusal
// ---------------------------------------------------------------------------
test('W11-7 Monero: never fabricates recipient without address, in_pool sets pending:true, refuses secret keys, always attaches trust-boundary caveat', () => {
  const xmrIntent = createDonationIntent({ assetId: 'XMR', networkId: 'monero:mainnet', creatorRecipient: { address: XMR_ADDR }, creatorAmountDecimal: '0.5' });

  // Omitting proofResult.address MUST NOT silently fabricate recipient and MUST fail closed in verifyChainEvidence
  const noAddr = receipts.parseMoneroTxProofEvidence({
    networkId: 'monero:mainnet',
    txHash: H_HEX,
    expectedRecipient: XMR_ADDR,
    proofResult: { good: true, in_pool: false, confirmations: 10, received: '500000000000' },
  });
  assert.equal(noAddr.recipient, undefined);
  assert.ok(noAddr.unverifiableReason, 'omitted proofResult.address must fail closed');
  assert.ok(noAddr.caveat, 'Monero proof always carries trust-boundary caveat');
  assert.equal(receipts.verifyChainEvidence(xmrIntent, noAddr).verified, false);

  // Explicit proofResult.address + in_pool: true -> pending: true, confirmations: 0
  const inPool = receipts.parseMoneroTxProofEvidence({
    networkId: 'monero:mainnet',
    txHash: H_HEX,
    expectedRecipient: XMR_ADDR,
    proofResult: { good: true, in_pool: true, confirmations: 10, received: '500000000000', address: XMR_ADDR },
  });
  assert.equal(inPool.pending, true);
  assert.equal(inPool.confirmations, 0);
  assert.equal(receipts.verifyChainEvidence(xmrIntent, inPool).status, 'observed');

  // Explicit proofResult.address confirmed -> carries trust-boundary caveat
  const bound = receipts.parseMoneroTxProofEvidence({
    networkId: 'monero:mainnet',
    txHash: H_HEX,
    expectedRecipient: XMR_ADDR,
    proofResult: { good: true, in_pool: false, confirmations: 10, received: '500000000000', address: XMR_ADDR },
  });
  assert.match(bound.caveat ?? '', /external.*wallet|daemon|RingCT|CLSAG/i);
  const vBound = receipts.verifyChainEvidence(xmrIntent, bound);
  assert.equal(vBound.verified, true);
  assert.match(vBound.caveat ?? '', /external.*wallet|daemon|RingCT|CLSAG/i);

  // Secret key fields or secret-shaped values are strictly refused
  const secretCases = [
    { viewKey: 'ab'.repeat(32) },
    { privateViewKey: 'ab'.repeat(32) },
    { spendKey: 'cd'.repeat(32) },
    { privateSpendKey: 'cd'.repeat(32) },
    { txKey: 'ef'.repeat(32) },
    { txSecretKey: 'ef'.repeat(32) },
    { extra: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about' },
  ];
  for (const extra of secretCases) {
    const refused = receipts.parseMoneroTxProofEvidence({
      networkId: 'monero:mainnet',
      txHash: H_HEX,
      expectedRecipient: XMR_ADDR,
      proofResult: { good: true, in_pool: false, confirmations: 10, received: '500000000000', address: XMR_ADDR, ...extra },
    });
    assert.ok(refused.unverifiableReason, `secret input ${Object.keys(extra)[0]} must be refused`);
    assert.equal(refused.amountAtomic, '0');
    assert.equal(receipts.verifyChainEvidence(xmrIntent, refused).verified, false);
  }
});

// ---------------------------------------------------------------------------
// 8. Memo binding in verifyChainEvidence & propagation into DonationReceipt
// ---------------------------------------------------------------------------
test('W11-8 Memo binding: intent with memo rejects missing or mismatched evidence.memo and propagates exact match to receipt', () => {
  const intent = createDonationIntent({
    assetId: 'SOL',
    networkId: SOL_NET,
    creatorRecipient: { address: SOL_ADDR, memo: 'campaign-42' },
    creatorAmountDecimal: '1',
  });
  const baseEv = {
    txHash: H_SOL,
    networkId: SOL_NET,
    recipient: SOL_ADDR,
    amountAtomic: '1000000000',
    confirmations: 32,
    txSucceeded: true,
  };

  const missingMemo = receipts.verifyChainEvidence(intent, baseEv);
  assert.equal(missingMemo.verified, false);
  assert.equal(missingMemo.status, 'unverified');
  assert.match(missingMemo.reason, /memo/i);

  const wrongMemo = receipts.verifyChainEvidence(intent, { ...baseEv, memo: 'campaign-99' });
  assert.equal(wrongMemo.verified, false);
  assert.equal(wrongMemo.status, 'unverified');
  assert.match(wrongMemo.reason, /memo/i);

  const okMemo = receipts.verifyChainEvidence(intent, { ...baseEv, memo: '  campaign-42  ', blockHash: H_HEX, blockHeight: 12345 });
  assert.equal(okMemo.verified, true);
  assert.equal(okMemo.memo, 'campaign-42');
  assert.equal(okMemo.blockHash, H_HEX);
  assert.equal(okMemo.blockHeight, 12345);

  const receipt = receipts.createReceipt(intent, okMemo);
  assert.equal(receipt.memo, 'campaign-42');
  assert.equal(receipt.blockHash, H_HEX);
  assert.equal(receipt.blockHeight, 12345);
});

// ---------------------------------------------------------------------------
// 9. Chain Reorg Detection & Receipt Lifecycle Reconciliation
// ---------------------------------------------------------------------------
test('W11-9 Reorg detection & lifecycle reconciliation: detectChainReorg, createTrackedReceipt, reconcileReceiptUpdate', () => {
  const intent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.1' });

  // Normal monotonic progression is NOT a reorg
  const normal = receipts.detectChainReorg(
    { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, blockHash: H_BLK_1, confirmations: 2, txSucceeded: true },
    { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, blockHash: H_BLK_1, confirmations: 12, txSucceeded: true }
  );
  assert.equal(normal.reorged, false);
  assert.deepEqual(normal.reasons, []);

  // Reorg indicators: blockHash change, blockHeight shift, confirmation regression, txSucceeded flip, reorged:true
  assert.equal(
    receipts.detectChainReorg(
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, blockHash: H_BLK_1, confirmations: 6, txSucceeded: true },
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, blockHash: H_BLK_2, confirmations: 6, txSucceeded: true }
    ).reorged,
    true
  );
  assert.equal(
    receipts.detectChainReorg(
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, confirmations: 6, txSucceeded: true },
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 101, confirmations: 6, txSucceeded: true }
    ).reorged,
    true
  );
  assert.equal(
    receipts.detectChainReorg(
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, confirmations: 6, txSucceeded: true },
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, confirmations: 2, txSucceeded: true }
    ).reorged,
    true
  );
  assert.equal(
    receipts.detectChainReorg(
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, confirmations: 6, txSucceeded: true },
      { networkId: 'eip155:1', txHash: H_EVM, blockHeight: 100, confirmations: 6, txSucceeded: false }
    ).reorged,
    true
  );
  assert.equal(
    receipts.detectChainReorg(
      { networkId: 'eip155:1', txHash: H_EVM, confirmations: 6, txSucceeded: true },
      { networkId: 'eip155:1', txHash: H_EVM, confirmations: 6, reorged: true }
    ).reorged,
    true
  );

  // Lifecycle: observed -> confirmed -> finalized -> reorged without duplicating receiptId
  const vObs = receipts.verifyChainEvidence(intent, {
    txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '100000000000000000', confirmations: 1, blockHeight: 100, blockHash: H_BLK_1, txSucceeded: true,
  });
  assert.equal(vObs.status, 'observed');
  assert.throws(() => receipts.createReceipt(intent, vObs), /unverified|Cannot issue/i);

  const tracked = receipts.createTrackedReceipt(intent, vObs);
  assert.equal(tracked.status, 'observed');
  assert.equal(tracked.confirmations, 1);

  const vConf = receipts.verifyChainEvidence(intent, {
    txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '100000000000000000', confirmations: 5, blockHeight: 100, blockHash: H_BLK_1, txSucceeded: true,
  });
  const step2 = receipts.reconcileReceiptUpdate(tracked, intent, vConf);
  assert.equal(step2.reorged, false);
  assert.equal(step2.changed, true);
  assert.equal(step2.receipt.receiptId, tracked.receiptId);
  assert.equal(step2.receipt.status, 'confirmed');
  assert.equal(step2.receipt.confirmations, 5);

  const vFin = receipts.verifyChainEvidence(intent, {
    txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '100000000000000000', confirmations: 12, blockHeight: 100, blockHash: H_BLK_1, txSucceeded: true,
  });
  const step3 = receipts.reconcileReceiptUpdate(step2.receipt, intent, vFin);
  assert.equal(step3.reorged, false);
  assert.equal(step3.receipt.receiptId, tracked.receiptId);
  assert.equal(step3.receipt.status, 'finalized');

  // Deep reorg: blockHash changes at height 100
  const vReorged = receipts.verifyChainEvidence(intent, {
    txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '100000000000000000', confirmations: 12, blockHeight: 100, blockHash: H_BLK_2, txSucceeded: true,
  });
  const step4 = receipts.reconcileReceiptUpdate(step3.receipt, intent, vReorged);
  assert.equal(step4.reorged, true);
  assert.equal(step4.receipt.receiptId, tracked.receiptId);
  assert.equal(step4.receipt.status, 'reorged');
  assert.ok(step4.reorgReasons.length > 0);
});

// ---------------------------------------------------------------------------
// 10. Multi-Provider Quorum & Contradictory RPC Evidence Reconciliation
// ---------------------------------------------------------------------------
test('W11-10 Multi-provider quorum: reconcileChainEvidence & verifyViaProviders enforce quorum, catch contradictions, and take conservative min confirmations', async () => {
  const intent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.1' });
  const goodEv = {
    txHash: H_EVM,
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    amountAtomic: '100000000000000000',
    confirmations: 15,
    blockHeight: 1000,
    blockHash: H_BLK_1,
    txSucceeded: true,
  };

  // Single provider fails default quorum (minQuorum = 2)
  const single = receipts.reconcileChainEvidence(intent, [{ providerId: 'node-a', evidence: goodEv }]);
  assert.equal(single.verified, false);
  assert.equal(single.status, 'unverified');

  // Duplicate providerId cannot spoof a 2-of-2 quorum
  const dupId = receipts.reconcileChainEvidence(intent, [
    { providerId: 'node-a', evidence: goodEv },
    { providerId: 'node-a', evidence: goodEv },
  ]);
  assert.equal(dupId.verified, false);
  assert.equal(dupId.status, 'unverified');
  assert.ok(dupId.contradictions.length > 0);

  // Conservative min(confirmations): one RPC claims 15, honest RPC says 3 -> confirmed (NOT finalized!)
  const conservative = receipts.reconcileChainEvidence(intent, [
    { providerId: 'node-a', evidence: { ...goodEv, confirmations: 15 } },
    { providerId: 'node-b', evidence: { ...goodEv, confirmations: 3 } },
  ]);
  assert.equal(conservative.verified, false);
  assert.equal(conservative.status, 'confirmed');
  assert.equal(conservative.confirmations, 3);
  assert.equal(conservative.quorumAgreed, 2);

  // Contradictions: differing amountAtomic, recipient, blockHash, txSucceeded, reorged, memo, unverifiableReason
  const contradictions = [
    { ...goodEv, amountAtomic: '200000000000000000' },
    { ...goodEv, recipient: OTHER_ETH },
    { ...goodEv, blockHash: H_BLK_2 },
    { ...goodEv, txSucceeded: false },
    { ...goodEv, reorged: true },
    { ...goodEv, memo: 'different-memo' },
    { ...goodEv, unverifiableReason: 'RPC parse error' },
  ];
  for (const mutated of contradictions) {
    const res = receipts.reconcileChainEvidence(intent, [
      { providerId: 'node-a', evidence: goodEv },
      { providerId: 'node-b', evidence: mutated },
    ]);
    assert.equal(res.verified, false);
    assert.equal(res.status, 'unverified');
    assert.ok(res.contradictions.length > 0, `expected contradiction for ${JSON.stringify(mutated)}`);
  }

  // End-to-end verifyViaProviders with ReplayGuard
  const p1 = receipts.createGuardedRpcProvider({
    networkId: 'eip155:1',
    endpointUrl: 'http://127.0.0.1:8545',
    transportPolicy: 'tor-only',
    fetcher: async () => goodEv,
  });
  const p2 = receipts.createGuardedRpcProvider({
    networkId: 'eip155:1',
    endpointUrl: 'http://127.0.0.1:8546',
    transportPolicy: 'tor-only',
    fetcher: async () => ({ ...goodEv, confirmations: 12 }),
  });
  const guard = new receipts.ReplayGuard();
  const ok = await receipts.verifyViaProviders([p1, p2], intent, H_EVM, guard);
  assert.equal(ok.verified, true);
  assert.equal(ok.status, 'finalized');
  assert.equal(ok.confirmations, 12);
  assert.equal(ok.quorumAgreed, 2);

  // Replay by another intent is blocked
  const intent2 = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.1' });
  const replay = await receipts.verifyViaProviders([p1, p2], intent2, H_EVM, guard);
  assert.equal(replay.verified, false);
  assert.equal(replay.status, 'failed');
  assert.match(replay.reason, /replay/i);
});

// ---------------------------------------------------------------------------
// 11. Portable Ed25519-Signed Receipts & Hardened decryptReceiptBundle
// ---------------------------------------------------------------------------
test('W11-11 Portable Ed25519 receipts: computeReceiptDigest, signPortableReceipt, verifyPortableReceipt & hardened decryptReceiptBundle', async () => {
  const intent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.25' });
  const verified = receipts.verifyChainEvidence(intent, {
    txHash: H_EVM,
    networkId: 'eip155:1',
    recipient: ETH_ADDR,
    amountAtomic: '250000000000000000',
    confirmations: 15,
    blockHeight: 20_000_000,
    blockHash: H_BLK_1,
    txSucceeded: true,
  });
  const receipt = receipts.createReceipt(intent, verified);
  const kp = generateCreatorKeypair();
  const kp2 = generateCreatorKeypair();

  const digest = receipts.computeReceiptDigest(receipt);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(receipts.computeReceiptDigest({ ...receipt }), digest);

  const signed = receipts.signPortableReceipt(receipt, kp.privateKeyHex);
  assert.equal(signed.schema, 'ghostip.signed-receipt.v1');
  assert.equal(signed.receiptDigestHex, digest);
  assert.equal(signed.issuerPublicKeyHex, kp.publicKeyHex);

  const ok = receipts.verifyPortableReceipt(signed, kp.publicKeyHex);
  assert.equal(ok.valid, true, ok.error);
  assert.equal(ok.receiptDigestHex, digest);

  // Wrong expected issuer key fails without throwing
  assert.equal(receipts.verifyPortableReceipt(signed, kp2.publicKeyHex).valid, false);
  // Tampered receipt field fails
  assert.equal(receipts.verifyPortableReceipt({ ...signed, receipt: { ...signed.receipt, verifiedAmountAtomic: '999999999999999999' } }).valid, false);
  // Extra unauthenticated outer field fails
  assert.equal(receipts.verifyPortableReceipt({ ...signed, forgedNote: 'tamper' }).valid, false);
  // Weak Ed25519 identity/small-order public keys (all canonical small-order points) fail
  const weakKeys = [
    '01' + '00'.repeat(31), // identity
    '00'.repeat(32), // order 4
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f', // order 2
  ];
  for (const wk of weakKeys) {
    assert.equal(receipts.verifyPortableReceipt({ ...signed, issuerPublicKeyHex: wk }).valid, false, wk);
  }
  // Uppercase hex signature/key malleability and non-object inputs fail without throwing
  assert.equal(receipts.verifyPortableReceipt({ ...signed, signatureHex: signed.signatureHex.toUpperCase() }).valid, false);
  assert.equal(receipts.verifyPortableReceipt(null).valid, false);
  assert.equal(receipts.verifyPortableReceipt([]).valid, false);
  // All-zero private key refused by signer
  assert.throws(() => receipts.signPortableReceipt(receipt, '00'.repeat(32)));

  // Hardened decryptReceiptBundle rejects tampered full receipts with invalid domain fields
  const pass = 'correct-horse-battery-staple-w11';
  const badReceipts = [
    { ...receipt, networkId: 'eip155:9999999' },
    { ...receipt, assetId: 'USD' },
    { ...receipt, recipient: '' },
    { ...receipt, status: 'bogus' },
    { ...receipt, confirmations: -5 },
    { ...receipt, verifiedAmountAtomic: '-100' },
    { ...receipt, txHash: 'not-a-hex-hash' },
  ];
  for (const bad of badReceipts) {
    const bundle = await receipts.encryptReceiptBundle([bad], pass);
    await assert.rejects(() => receipts.decryptReceiptBundle(bundle, pass), /Corrupt/i);
  }
  // Strict mode also refuses all-zero hashes in restored bundles
  const zeroBundle = await receipts.encryptReceiptBundle([{ ...receipt, txHash: '0x' + '0'.repeat(64) }], pass);
  await assert.rejects(() => receipts.decryptReceiptBundle(zeroBundle, pass, { strict: true }), /Corrupt/i);
});

// ---------------------------------------------------------------------------
// 12. Reusable Multi-Chain Evidence Sniffer & ReplayGuard improvements
// ---------------------------------------------------------------------------
test('W11-12 sniffAndParseEvidence & ReplayGuard strict import / status / reorg-safe release', () => {
  const btcIntent = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.01' });
  const ethIntent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.01' });
  const xrpIntent = createDonationIntent({ assetId: 'XRP', networkId: 'xrpl:mainnet', creatorRecipient: { address: XRP_ADDR }, creatorAmountDecimal: '5' });
  const solIntent = createDonationIntent({ assetId: 'SOL', networkId: SOL_NET, creatorRecipient: { address: SOL_ADDR }, creatorAmountDecimal: '0.5' });
  const trxIntent = createDonationIntent({ assetId: 'TRX', networkId: TRX_NET, creatorRecipient: { address: TRX_ADDR }, creatorAmountDecimal: '10' });
  const xmrIntent = createDonationIntent({ assetId: 'XMR', networkId: 'monero:mainnet', creatorRecipient: { address: XMR_ADDR }, creatorAmountDecimal: '0.5' });

  // Esplora BTC JSON auto-sniffed
  const btcEv = receipts.sniffAndParseEvidence(
    {
      txid: H_HEX,
      status: { confirmed: true, block_height: 850_000, block_hash: 'aa'.repeat(32) },
      currentTipHeight: 850_005,
      vout: [{ scriptpubkey_address: BTC_ADDR, value: 1_000_000 }],
    },
    btcIntent
  );
  assert.equal(receipts.verifyChainEvidence(btcIntent, btcEv).status, 'finalized');

  // Wrapped Solana JSON-RPC { result: ... } auto-sniffed
  const solEv = receipts.sniffAndParseEvidence(
    {
      confirmationStatus: 'finalized',
      result: {
        slot: 300_500_000,
        transaction: { signatures: [H_SOL], message: { accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR] } },
        meta: { err: null, preBalances: [2_000_000_000, 0], postBalances: [1_499_995_000, 500_000_000] },
      },
    },
    solIntent
  );
  assert.equal(receipts.verifyChainEvidence(solIntent, solEv).status, 'finalized');

  // Wrapped TRON { txInfo, tx } auto-sniffed
  const trxEv = receipts.sniffAndParseEvidence(
    {
      txInfo: { id: H_HEX, blockNumber: 60_000_200, receipt: { result: 'SUCCESS' } },
      tx: {
        txID: H_HEX,
        ret: [{ contractRet: 'SUCCESS' }],
        raw_data: {
          contract: [{ type: 'TransferContract', parameter: { value: { to_address: tronAddrTo41Hex(TRX_ADDR), amount: 10_000_000 } } }],
        },
      },
      currentBlockNumber: 60_000_230,
    },
    trxIntent
  );
  assert.equal(receipts.verifyChainEvidence(trxIntent, trxEv).status, 'finalized');

  // Monero check_tx_proof auto-sniffed
  const xmrEv = receipts.sniffAndParseEvidence(
    { txHash: H_HEX, proofResult: { good: true, in_pool: false, confirmations: 10, received: '500000000000', address: XMR_ADDR } },
    xmrIntent
  );
  assert.equal(receipts.verifyChainEvidence(xmrIntent, xmrEv).status, 'finalized');

  // Cross-family mismatch fails closed (EVM receipt pasted for BTC intent)
  const cross = receipts.sniffAndParseEvidence(
    { receipt: { transactionHash: H_EVM, status: '0x1', blockNumber: '0x10' }, currentBlockNumber: 40 },
    btcIntent
  );
  assert.ok(cross.unverifiableReason);
  assert.equal(receipts.verifyChainEvidence(btcIntent, cross).status, 'unverified');

  // Prototype pollution key refused by sniffer
  const protoBad = receipts.sniffAndParseEvidence(JSON.parse('{"__proto__":{"pwn":true},"vout":[]}'), btcIntent);
  assert.ok(protoBad.unverifiableReason);

  // Hand-written ChainEvidence strips untrusted caller-supplied caveat
  const hand = receipts.sniffAndParseEvidence(
    { txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '10000000000000000', confirmations: 12, txSucceeded: true, caveat: 'spoofed' },
    ethIntent
  );
  assert.equal(hand.caveat, undefined);

  // XRPL via sniffer strictly requires TransactionType: 'Payment'
  const xrpNoType = receipts.sniffAndParseEvidence(
    { hash: H_HEX, Destination: XRP_ADDR, validated: true, ledger_index: 100, meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' } },
    xrpIntent
  );
  assert.ok(xrpNoType.unverifiableReason);

  // ReplayGuard importEntriesStrict + updateStatus + releaseReorged + getClaimant
  const guard = new receipts.ReplayGuard();
  const key1 = receipts.canonicalTxKey('eip155:1', H_EVM);
  const key2 = receipts.canonicalTxKey('eip155:1', H_EVM_2);
  assert.equal(guard.claim(key1, 'intent-1'), true);
  assert.equal(guard.getClaimant(key1), 'intent-1');
  assert.equal(guard.updateStatus(key1, 'intent-1', 'finalized'), true);
  assert.equal(guard.getStatus(key1), 'finalized');
  assert.equal(guard.updateStatus(key1, 'intent-other', 'reorged'), false);
  // Cannot release a finalized claim
  assert.equal(guard.releaseReorged(key1, 'intent-1'), false);
  // Transition to reorged, then releaseReorged succeeds ONLY for owning intent
  assert.equal(guard.updateStatus(key1, 'intent-1', 'reorged'), true);
  assert.equal(guard.releaseReorged(key1, 'intent-other'), false);
  assert.equal(guard.releaseReorged(key1, 'intent-1'), true);
  assert.equal(guard.getClaimant(key1), undefined);
  assert.equal(guard.claim(key1, 'intent-retry'), true);

  // importEntriesStrict reports collisions without overwriting existing claims
  const report = guard.importEntriesStrict([
    [key1, 'attacker-intent'],
    [key2, 'intent-2'],
    ['bad-entry'],
  ]);
  assert.equal(report.imported, 1);
  assert.equal(report.skipped, 1);
  assert.equal(report.collisions.length, 1);
  assert.equal(report.collisions[0].existingIntentId, 'intent-retry');
  assert.equal(report.collisions[0].incomingIntentId, 'attacker-intent');
  assert.equal(guard.isClaimedByOther(key1, 'attacker-intent'), true);
});

// ---------------------------------------------------------------------------
// 13. Additional adversarial edge cases (paired TRON txID mismatch, Esplora float/no-tip,
//     Solana inner memo / duplicate accountIndex / stripped owner, verifyViaProviders failure paths)
// ---------------------------------------------------------------------------
test('W11-13 Edge cases: paired TRON txID mismatch, Esplora float & no-tip, Solana duplicate accountIndex & inner memo, verifyViaProviders resilience', async () => {
  // Paired TRON tx.txID mismatch fails closed
  const tronMismatch = receipts.parseTronTxEvidence({
    networkId: TRX_NET,
    expectedRecipient: TRX_ADDR,
    txInfo: { id: H_HEX, confirmations: 25, receipt: { result: 'SUCCESS' } },
    tx: { txID: 'aa'.repeat(32), raw_data: { contract: [{ type: 'TransferContract', parameter: { value: { to_address: tronAddrTo41Hex(TRX_ADDR), amount: 10_000_000 } } }] } },
  });
  assert.ok(tronMismatch.unverifiableReason);

  // Esplora confirmed:true without currentTipHeight yields confirmed (1), NOT finalized, with caveat
  const btcIntent = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.01' });
  const esploraNoTip = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    tx: { txid: H_HEX, status: { confirmed: true, block_height: 850_000, block_hash: 'aa'.repeat(32) }, vout: [{ scriptpubkey_address: BTC_ADDR, value: 1_000_000 }] },
  });
  assert.equal(esploraNoTip.confirmations, 1);
  assert.ok(esploraNoTip.caveat);
  assert.equal(receipts.verifyChainEvidence(btcIntent, esploraNoTip).status, 'confirmed');

  // Esplora float value fails closed (must be integer satoshis)
  const esploraFloat = receipts.parseUtxoTxEvidence({
    networkId: BTC_NET,
    expectedRecipient: BTC_ADDR,
    currentTipHeight: 850_005,
    tx: { txid: H_HEX, status: { confirmed: true, block_height: 850_000 }, vout: [{ scriptpubkey_address: BTC_ADDR, value: 0.01 }] },
  });
  assert.ok(esploraFloat.unverifiableReason);

  // Solana duplicate accountIndex fails closed; innerInstructions memo extracted
  const dupIdx = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    expectedMint: SOL_USDC,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL] },
      meta: {
        err: null,
        preTokenBalances: [],
        postTokenBalances: [
          { accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 6 } },
          { accountIndex: 2, owner: SOL_ADDR, mint: SOL_USDC, uiTokenAmount: { amount: '5000000', decimals: 6 } },
        ],
      },
    },
  });
  assert.ok(dupIdx.unverifiableReason);

  const innerMemo = receipts.parseSolanaTxEvidence({
    networkId: SOL_NET,
    expectedRecipient: SOL_ADDR,
    txResponse: {
      confirmationStatus: 'finalized',
      transaction: { signatures: [H_SOL], message: { accountKeys: ['FeePayer111111111111111111111111111111111111', SOL_ADDR] } },
      meta: {
        err: null,
        preBalances: [2_000_000_000, 0],
        postBalances: [1_499_995_000, 500_000_000],
        innerInstructions: [{ instructions: [{ programId: MEMO_V2, parsed: 'inner-memo-1' }] }],
      },
    },
  });
  assert.equal(innerMemo.memo, 'inner-memo-1');

  // verifyViaProviders: handles rejected provider + detects spoofed txHash from 1 of 2 providers + throws on network mismatch
  const ethIntent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.1' });
  const goodEv = { txHash: H_EVM, networkId: 'eip155:1', recipient: ETH_ADDR, amountAtomic: '100000000000000000', confirmations: 15, txSucceeded: true };
  const pOk = receipts.createGuardedRpcProvider({ networkId: 'eip155:1', endpointUrl: 'http://127.0.0.1:9001', transportPolicy: 'tor-only', fetcher: async () => goodEv });
  const pErr = receipts.createGuardedRpcProvider({ networkId: 'eip155:1', endpointUrl: 'http://127.0.0.1:9002', transportPolicy: 'tor-only', fetcher: async () => { throw new Error('timeout'); } });
  const pSpoof = receipts.createGuardedRpcProvider({ networkId: 'eip155:1', endpointUrl: 'http://127.0.0.1:9003', transportPolicy: 'tor-only', fetcher: async () => ({ ...goodEv, txHash: H_EVM_2 }) });
  const pWrongNet = receipts.createGuardedRpcProvider({ networkId: 'eip155:8453', endpointUrl: 'http://127.0.0.1:9004', transportPolicy: 'tor-only', fetcher: async () => goodEv });

  const oneDown = await receipts.verifyViaProviders([pOk, pErr], ethIntent, H_EVM);
  assert.equal(oneDown.verified, false);
  assert.equal(oneDown.status, 'unverified');
  assert.match(oneDown.reason, /Insufficient/i);

  const spoofed = await receipts.verifyViaProviders([pOk, pSpoof], ethIntent, H_EVM);
  assert.equal(spoofed.verified, false);
  assert.equal(spoofed.status, 'unverified');
  assert.ok(spoofed.contradictions.length > 0);

  await assert.rejects(() => receipts.verifyViaProviders([pOk, pWrongNet], ethIntent, H_EVM), /network mismatch/i);
});

test('W11-15 EVM hex currentBlockNumber: parseEvmReceiptEvidence and sniffAndParseEvidence accept eth_blockNumber hex strings and reject malformed values', () => {
  const raw = {
    receipt: { transactionHash: H_EVM, status: '0x1', blockNumber: '0x64', blockHash: H_EVM_2, logs: [] },
    tx: { hash: H_EVM, chainId: '0x1', to: ETH_ADDR, value: '0xb1a2bc2ec50000' },
    currentBlockNumber: '0x72',
  };
  const parsed = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: raw.receipt,
    tx: raw.tx,
    currentBlockNumber: raw.currentBlockNumber,
    expectedRecipient: ETH_ADDR,
  });
  assert.equal(parsed.unverifiableReason, undefined);
  assert.equal(parsed.confirmations, 15);
  assert.equal(parsed.amountAtomic, '50000000000000000');

  const ethIntent = createDonationIntent({ assetId: 'ETH', networkId: 'eip155:1', creatorRecipient: { address: ETH_ADDR }, creatorAmountDecimal: '0.05' });
  const sniffed = receipts.sniffAndParseEvidence(raw, ethIntent);
  assert.equal(sniffed.confirmations, 15);
  assert.equal(sniffed.amountAtomic, '50000000000000000');

  const badHex = receipts.parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: raw.receipt,
    tx: raw.tx,
    currentBlockNumber: '0xZZ',
    expectedRecipient: ETH_ADDR,
  });
  assert.ok(badHex.unverifiableReason);
});
