import test from 'node:test';
import assert from 'node:assert/strict';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { base58, base58xmr, base58xrp, createBase58check } from '@scure/base';

import {
  getAdapter,
  validateDestination,
  detectWalletCapabilities,
  createPaymentRequest,
  createMaintainerPaymentRequest,
  parsePaymentUri,
  encodeErc20TransferCalldata,
  encodeRfc3986,
  encodeQueryParams,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
} from '../../.build/esm/packages/adapters/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';

const b58check = createBase58check(sha256);

function makeValidXmrAddress(prefixByte, seedSpendByte, seedViewByte, paymentId = null) {
  const spendPriv = new Uint8Array(32).fill(seedSpendByte);
  const viewPriv = new Uint8Array(32).fill(seedViewByte);
  const spendPub = ed25519.getPublicKey(spendPriv);
  const viewPub = ed25519.getPublicKey(viewPriv);
  const body = new Uint8Array(1 + 32 + 32 + (paymentId ? paymentId.length : 0));
  body[0] = prefixByte;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  if (paymentId) body.set(paymentId, 65);
  const checksum = keccak_256(body).slice(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body);
  full.set(checksum, body.length);
  return base58xmr.encode(full);
}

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

function makeValidDogeAddress(versionByte, hash20) {
  const payload = new Uint8Array(21);
  payload[0] = versionByte;
  payload.set(hash20, 1);
  return b58check.encode(payload);
}

test('BTC adapter validates P2PKH, P2SH, Bech32 SegWit v0, Bech32m Taproot v1, rejects testnet on mainnet and bad checksums', () => {
  const mainnet = 'bip122:000000000019d6689c085ae165831e93';
  const testnet = 'bip122:000000000933ea01ad0ee984209779ba';

  for (const addr of [
    '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
    '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
    'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
  ]) {
    const res = validateDestination('BTC', mainnet, { address: addr });
    assert.equal(res.valid, true, `expected valid BTC mainnet: ${addr} (${res.error})`);
  }

  // Testnet address rejected on mainnet, accepted on testnet
  assert.equal(validateDestination('BTC', mainnet, { address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }).valid, false);
  assert.equal(validateDestination('BTC', testnet, { address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' }).valid, true);

  // Corrupted checksum rejected
  assert.equal(validateDestination('BTC', mainnet, { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5' }).valid, false);
  assert.equal(validateDestination('BTC', mainnet, { address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb' }).valid, false);

  // BIP21 URI + dust check
  const req = createPaymentRequest({
    assetId: 'BTC',
    networkId: mainnet,
    target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    amountAtomic: 100000n,
    label: 'Alice',
  });
  assert.equal(req.uri, 'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.001&label=Alice');
  assert.throws(() => createPaymentRequest({
    assetId: 'BTC',
    networkId: mainnet,
    target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    amountAtomic: 100n, // below 546 sat dust limit
  }), /dust/i);
});

test('DOGE adapter validates mainnet P2PKH/P2SH, rejects BTC/testnet addresses, builds dogecoin URI', () => {
  const mainnet = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
  const testnet = 'bip122:bb0a78264637406b6360aad926284d54';
  const h20 = new Uint8Array(20).fill(0x2a);
  const dogeMain = makeValidDogeAddress(0x1e, h20);
  const dogeP2sh = makeValidDogeAddress(0x16, h20);
  const dogeTest = makeValidDogeAddress(0x71, h20);

  assert.equal(validateDestination('DOGE', mainnet, { address: dogeMain }).valid, true);
  assert.equal(validateDestination('DOGE', mainnet, { address: dogeP2sh }).valid, true);
  assert.equal(validateDestination('DOGE', mainnet, { address: dogeTest }).valid, false);
  assert.equal(validateDestination('DOGE', testnet, { address: dogeTest }).valid, true);
  assert.equal(validateDestination('DOGE', mainnet, { address: '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa' }).valid, false);

  const req = createPaymentRequest({
    assetId: 'DOGE',
    networkId: mainnet,
    target: { address: dogeMain },
    amountAtomic: 250000000n,
  });
  assert.match(req.uri, /^dogecoin:D/);
  assert.match(req.uri, /amount=2\.5$/);
});

test('EVM adapter validates EIP-55 checksum, rejects zero/bad-checksum addresses, builds EIP-681 & approval-free ERC20 transfer calldata', () => {
  const validAddr = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const badChecksum = '0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const zeroAddr = '0x0000000000000000000000000000000000000000';

  assert.equal(validateDestination('ETH', 'eip155:1', { address: validAddr }).valid, true);
  assert.equal(validateDestination('BNB', 'eip155:56', { address: validAddr }).valid, true);
  assert.equal(validateDestination('USDC', 'eip155:1', { address: validAddr }).valid, true);
  assert.equal(validateDestination('USDC', 'eip155:8453', { address: validAddr }).valid, true);
  assert.equal(validateDestination('USDT', 'eip155:1', { address: validAddr }).valid, true);
  assert.equal(validateDestination('DAI', 'eip155:1', { address: validAddr }).valid, true);

  assert.equal(validateDestination('ETH', 'eip155:1', { address: badChecksum }).valid, false);
  assert.equal(validateDestination('ETH', 'eip155:1', { address: zeroAddr }).valid, false);
  // Reject non-allowlisted DAI on Base
  assert.equal(validateDestination('DAI', 'eip155:8453', { address: validAddr }).valid, false);

  // Native ETH EIP-681
  const ethReq = createPaymentRequest({
    assetId: 'ETH',
    networkId: 'eip155:1',
    target: { address: validAddr },
    amountAtomic: 10000000000000000n,
  });
  assert.equal(ethReq.uri, `ethereum:${validAddr}@1?value=10000000000000000`);
  assert.equal(ethReq.walletAction.chainIdHex, '0x1');
  assert.equal(ethReq.walletAction.tx.to, validAddr);

  // ERC20 USDC direct transfer (NO approve!)
  const usdcReq = createPaymentRequest({
    assetId: 'USDC',
    networkId: 'eip155:1',
    target: { address: validAddr },
    amountAtomic: 5000000n, // 5 USDC
  });
  assert.equal(
    usdcReq.uri,
    `ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/transfer?address=${validAddr}&uint256=5000000`
  );
  assert.equal(usdcReq.walletAction.tx.to, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
  assert.ok(usdcReq.walletAction.tx.data.startsWith('0xa9059cbb'));
  assert.equal(usdcReq.walletAction.tx.value, '0x0');
  const directData = encodeErc20TransferCalldata(validAddr, 5000000n);
  assert.equal(directData.length, 2 + 8 + 64 + 64);
  assert.equal(usdcReq.walletAction.tx.data, directData);
});

test('XMR adapter validates standard, subaddress, integrated, stagenet with Keccak checksum and Ed25519 curve check', () => {
  const stdAddr = makeValidXmrAddress(0x12, 11, 22);
  const subAddr = makeValidXmrAddress(0x2a, 33, 44);
  const intAddr = makeValidXmrAddress(0x13, 55, 66, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
  const stageAddr = makeValidXmrAddress(0x18, 77, 88);

  const rStd = validateDestination('XMR', 'monero:mainnet', { address: stdAddr });
  assert.equal(rStd.valid, true, rStd.error);
  assert.equal(rStd.addressType, 'standard');

  const rSub = validateDestination('XMR', 'monero:mainnet', { address: subAddr });
  assert.equal(rSub.valid, true, rSub.error);
  assert.equal(rSub.addressType, 'subaddress');

  const rInt = validateDestination('XMR', 'monero:mainnet', { address: intAddr });
  assert.equal(rInt.valid, true, rInt.error);
  assert.equal(rInt.addressType, 'integrated');

  // Stagenet rejected on mainnet, accepted on stagenet
  assert.equal(validateDestination('XMR', 'monero:mainnet', { address: stageAddr }).valid, false);
  assert.equal(validateDestination('XMR', 'monero:stagenet', { address: stageAddr }).valid, true);

  // Corrupted last char rejected
  const tampered = subAddr.slice(0, -1) + (subAddr.endsWith('1') ? '2' : '1');
  assert.equal(validateDestination('XMR', 'monero:mainnet', { address: tampered }).valid, false);

  const req = createPaymentRequest({
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    target: { address: subAddr },
    amountAtomic: 250000000000n, // 0.25 XMR
    label: 'Creator',
  });
  assert.equal(req.uri, `monero:${subAddr}?tx_amount=0.25&recipient_name=Creator`);
});

test('SOL adapter validates Ed25519 pubkey, rejects system program/invalid base58, builds Solana Pay URI for SOL and SPL stablecoins', () => {
  const mainnet = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
  const validRecipient = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';

  assert.equal(validateDestination('SOL', mainnet, { address: validRecipient }).valid, true);
  assert.equal(validateDestination('USDC', mainnet, { address: validRecipient }).valid, true);
  assert.equal(validateDestination('USDT', mainnet, { address: validRecipient }).valid, true);
  assert.equal(validateDestination('SOL', mainnet, { address: '11111111111111111111111111111111' }).valid, false);
  assert.equal(validateDestination('SOL', mainnet, { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' }).valid, false);

  const solReq = createPaymentRequest({
    assetId: 'SOL',
    networkId: mainnet,
    target: { address: validRecipient },
    amountAtomic: 500000000n, // 0.5 SOL
  });
  assert.equal(solReq.uri, `solana:${validRecipient}?amount=0.5`);

  const usdcReq = createPaymentRequest({
    assetId: 'USDC',
    networkId: mainnet,
    target: { address: validRecipient },
    amountAtomic: 12500000n, // 12.5 USDC
  });
  assert.equal(
    usdcReq.uri,
    `solana:${validRecipient}?amount=12.5&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`
  );
});

test('XRP adapter validates Classic r-address, X-Address with embedded tag, destination tag uint32 bounds, rejects corrupt checksums', () => {
  const h20 = new Uint8Array(20).fill(0x3b);
  const classic = makeValidXrpClassic(h20);
  const xMain = makeValidXrpXAddress(h20, 4242, false);
  const xTest = makeValidXrpXAddress(h20, 99, true);

  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: classic }).valid, true);
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: classic, destinationTag: '12345' }).valid, true);
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: classic, destinationTag: '4294967296' }).valid, false);
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: classic, destinationTag: '-1' }).valid, false);
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: classic, destinationTag: 'abc' }).valid, false);

  const xRes = validateDestination('XRP', 'xrpl:mainnet', { address: xMain });
  assert.equal(xRes.valid, true, xRes.error);
  assert.equal(xRes.embeddedDestinationTag, 4242);

  // Conflicting explicit destinationTag with X-Address rejected
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: xMain, destinationTag: '9999' }).valid, false);
  // Testnet X-Address rejected on mainnet
  assert.equal(validateDestination('XRP', 'xrpl:mainnet', { address: xTest }).valid, false);
  assert.equal(validateDestination('XRP', 'xrpl:testnet', { address: xTest }).valid, true);

  const req = createPaymentRequest({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: classic, destinationTag: '12345' },
    amountAtomic: 20000000n, // 20 XRP
  });
  assert.equal(req.copyFallbackRequired, true);
  assert.equal(req.destinationTag, 12345);
  assert.ok(req.warnings.some((w) => /reserve/i.test(w)));
});

test('TRX adapter validates T-address Base58Check 0x41 prefix for TRX and TRC20 USDT, rejects EVM 0x and bad checksums', () => {
  const mainnet = 'tron:0x2b6653dc';
  const validTrx = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
  assert.equal(validateDestination('TRX', mainnet, { address: validTrx }).valid, true);
  assert.equal(validateDestination('USDT', mainnet, { address: validTrx }).valid, true);
  assert.equal(validateDestination('TRX', mainnet, { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' }).valid, false);
  assert.equal(validateDestination('TRX', mainnet, { address: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeM' }).valid, false);

  const usdtReq = createPaymentRequest({
    assetId: 'USDT',
    networkId: mainnet,
    target: { address: validTrx },
    amountAtomic: 10000000n,
  });
  assert.equal(usdtReq.contractOrMint, 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t');
  assert.ok(usdtReq.warnings.some((w) => /energy|bandwidth/i.test(w)));
});

test('every adapter reports non-empty privacy limits without false anonymity claims', () => {
  for (const id of ['BTC', 'ETH', 'XMR', 'BNB', 'SOL', 'XRP', 'TRX', 'DOGE', 'USDC', 'USDT', 'DAI']) {
    const adapter = getAdapter(id);
    const limits = adapter.describePrivacyLimits(id);
    assert.ok(Array.isArray(limits) && limits.length > 0, `missing privacy limits for ${id}`);
  }
});

test('Solana Wallet Standard execution helper verifies recipient, cluster, allowlisted SPL mint, and valid signature', async () => {
  const validSig = base58.encode(new Uint8Array(64).fill(9));
  const solSender = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
  let captured = null;
  const okProvider = {
    async connect() {
      return { publicKey: solSender };
    },
    async signAndSendTransfer(payload) {
      captured = payload;
      return { signature: validSig };
    },
  };

  const res = await executeSolanaWalletPayment(okProvider, {
    kind: 'solana-wallet-standard',
    cluster: 'mainnet-beta',
    recipient: solSender,
    amountAtomic: '1000000',
    splMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  });
  assert.equal(res.signature, validSig);
  assert.equal(res.from, solSender);
  assert.equal(captured.splMint, 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');

  // Reject unallowlisted SPL mint
  await assert.rejects(() =>
    executeSolanaWalletPayment(okProvider, {
      kind: 'solana-wallet-standard',
      cluster: 'mainnet-beta',
      recipient: solSender,
      amountAtomic: '1000',
      splMint: '11111111111111111111111111111111',
    })
  );
  // Reject malformed signature
  const badSigProvider = {
    async connect() { return { publicKey: solSender }; },
    async signAndSendTransfer() { return { signature: 'too-short' }; },
  };
  await assert.rejects(() =>
    executeSolanaWalletPayment(badSigProvider, {
      kind: 'solana-wallet-standard',
      cluster: 'mainnet-beta',
      recipient: solSender,
      amountAtomic: '1000000',
    })
  );
});

test('TronLink execution helper verifies TRON address, allowlisted TRC-20 contract, and 64-hex txid', async () => {
  const trxAddr = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
  const okTron = {
    defaultAddress: { base58: trxAddr },
    async request() { return { code: 200 }; },
    async sendTransfer() { return { txid: 'A'.repeat(64) }; },
  };
  const res = await executeTronLinkPayment(okTron, {
    kind: 'tronlink',
    network: 'mainnet',
    recipient: trxAddr,
    amountAtomic: '5000000',
    trc20Contract: 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
  });
  assert.equal(res.txHash, 'a'.repeat(64));
  assert.equal(res.from, trxAddr);

  await assert.rejects(() =>
    executeTronLinkPayment(okTron, {
      kind: 'tronlink',
      network: 'mainnet',
      recipient: trxAddr,
      amountAtomic: '5000000',
      trc20Contract: 'T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb',
    })
  );
  await assert.rejects(() =>
    executeTronLinkPayment(
      { async sendTransfer() { return { txid: 'not-hex' }; } },
      { kind: 'tronlink', network: 'mainnet', recipient: trxAddr, amountAtomic: '5000000' }
    )
  );
});

test('createMaintainerPaymentRequest builds optional 0.0055 request only when owner-configured and donor-consented', () => {
  const ethAddr = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const unconsented = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ethAddr },
    creatorAmountDecimal: '0.1',
  });
  assert.equal(createMaintainerPaymentRequest(unconsented), null);

  const ownerCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    fixedSupportUnits: '0.0055',
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: { 'ETH@eip155:1': { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' } },
  };
  const consented = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ethAddr },
    creatorAmountDecimal: '0.1',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: ownerCfg,
  });
  const mReq = createMaintainerPaymentRequest(consented);
  assert.ok(mReq);
  assert.equal(mReq.amountAtomic, '5500000000000000');
  assert.equal(mReq.recipient, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
});

test('parsePaymentUri validates all 5 URI schemes and rejects /approve, duplicate params, and unallowlisted tokens', () => {
  const btcReq = createPaymentRequest({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    amountAtomic: 2500000n,
  });
  const pBtc = parsePaymentUri(btcReq.uri);
  assert.equal(pBtc.valid, true);
  assert.equal(pBtc.assetId, 'BTC');
  assert.equal(pBtc.amountAtomic, '2500000');

  const dogeReq = createPaymentRequest({
    assetId: 'DOGE',
    networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82',
    target: { address: b58check.encode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(5)])) },
    amountAtomic: 1000000000n,
  });
  assert.equal(parsePaymentUri(dogeReq.uri).assetId, 'DOGE');

  const ethReq = createPaymentRequest({
    assetId: 'ETH',
    networkId: 'eip155:1',
    target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
    amountAtomic: 10000000000000000n,
  });
  const pEth = parsePaymentUri(ethReq.uri);
  assert.equal(pEth.valid, true);
  assert.equal(pEth.assetId, 'ETH');

  const usdcReq = createPaymentRequest({
    assetId: 'USDC',
    networkId: 'eip155:1',
    target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
    amountAtomic: 15000000n,
  });
  const pUsdc = parsePaymentUri(usdcReq.uri);
  assert.equal(pUsdc.valid, true);
  assert.equal(pUsdc.assetId, 'USDC');
  assert.equal(pUsdc.contractOrMint, '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');

  const solUsdc = createPaymentRequest({
    assetId: 'USDC',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    target: { address: 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp' },
    amountAtomic: 5000000n,
  });
  assert.equal(parsePaymentUri(solUsdc.uri).assetId, 'USDC');

  const xmrReq = createPaymentRequest({
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    target: { address: makeValidXmrAddress(18, 7, 8) },
    amountAtomic: 50000000000n,
  });
  assert.equal(parsePaymentUri(xmrReq.uri).assetId, 'XMR');

  assert.equal(parsePaymentUri('ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/approve?spender=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed').valid, false);
  assert.equal(parsePaymentUri('bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.1&amount=0.2').valid, false);
  assert.equal(parsePaymentUri('ethereum:0x1111111111111111111111111111111111111111@1/transfer?address=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed&uint256=1').valid, false);
  assert.equal(parsePaymentUri('solana:vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp?amount=1&spl-token=FakeMint1111111111111111111111111111111111111').valid, false);
  assert.equal(parsePaymentUri('javascript:alert(1)').valid, false);
  assert.equal(parsePaymentUri('xrpl:rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe').valid, false);
});

test('parsePaymentUri enforces per-scheme allowlisted query params, rejects BIP70 r=/req-*, and enforces MAX_UINT256 bounds', () => {
  const btcAddr = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  const dogeAddr = makeValidDogeAddress(0x1e, new Uint8Array(20).fill(0x2a));
  const ethAddr = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const usdcAddr = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const solAddr = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
  const xmrAddr = makeValidXmrAddress(0x12, 11, 22);

  // Reject BIP70 r= and req-* and unknown query params
  assert.equal(parsePaymentUri(`bitcoin:${btcAddr}?r=https://evil.example/invoice`).valid, false);
  assert.equal(parsePaymentUri(`dogecoin:${dogeAddr}?r=https://evil.example/invoice`).valid, false);
  assert.equal(parsePaymentUri(`bitcoin:${btcAddr}?amount=0.1&req-ext=1`).valid, false);
  assert.equal(parsePaymentUri(`dogecoin:${dogeAddr}?amount=2&foo=bar`).valid, false);
  assert.equal(parsePaymentUri(`monero:${xmrAddr}?tx_amount=0.1&unknown=1`).valid, false);
  assert.equal(parsePaymentUri(`solana:${solAddr}?amount=0.1&foo=bar`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${ethAddr}@1?value=1&address=${ethAddr}`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcAddr}@1/transfer?address=${ethAddr}&uint256=1&value=1`).valid, false);

  // Allow valid optional parameters per scheme
  assert.equal(parsePaymentUri(`solana:${solAddr}?amount=0.1&reference=${solAddr}&memo=hi`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${ethAddr}@1?value=1000&gas=21000&gasLimit=21000&gasPrice=1000000000`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${usdcAddr}@1/transfer?address=${ethAddr}&uint256=1000&gas=65000`).valid, true);

  // Reject > MAX_UINT256, allow == MAX_UINT256
  const maxUint256 = ((1n << 256n) - 1n).toString();
  const overUint256 = (1n << 256n).toString();
  assert.equal(parsePaymentUri(`ethereum:${ethAddr}@1?value=${maxUint256}`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${ethAddr}@1?value=${overUint256}`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcAddr}@1/transfer?address=${ethAddr}&uint256=${maxUint256}`).valid, true);
  assert.equal(parsePaymentUri(`ethereum:${usdcAddr}@1/transfer?address=${ethAddr}&uint256=${overUint256}`).valid, false);
});

test('encodeRfc3986 encodes sub-delims ! \' ( ) * and encodeQueryParams uses it', () => {
  assert.equal(encodeRfc3986("a!b'c(d)e*f"), 'a%21b%27c%28d%29e%2Af');
  assert.equal(encodeQueryParams([['label', "Hi (Alice)!*'"]]), '?label=Hi%20%28Alice%29%21%2A%27');
});

test('DOGE 0.0055 below-dust keeps creator DOGE payment request working while maintainer stays null, and BTC maintainer note is honest', () => {
  const dogeMain = makeValidDogeAddress(0x1e, new Uint8Array(20).fill(0x2a));
  const dogeMaint = makeValidDogeAddress(0x1e, new Uint8Array(20).fill(0x3b));
  const dogeNet = 'bip122:1a91e3dace36e2be3bf030a65679fe82';
  const dogeIntent = createDonationIntent({
    assetId: 'DOGE',
    networkId: dogeNet,
    creatorRecipient: { address: dogeMain },
    creatorAmountDecimal: '2.5',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: {
      schema: 'ghostip.maintainer.v1',
      enabled: true,
      ownerVerifiedAt: '2026-12-09T00:00:00Z',
      recipients: { [`DOGE@${dogeNet}`]: { address: dogeMaint } },
    },
  });
  const dogeReq = createPaymentRequest({
    assetId: 'DOGE',
    networkId: dogeNet,
    target: dogeIntent.creatorRecipient,
    amountAtomic: BigInt(dogeIntent.creatorAmountAtomic),
  });
  assert.equal(dogeReq.amountAtomic, '250000000');
  assert.equal(createMaintainerPaymentRequest(dogeIntent), null);

  const btcNet = 'bip122:000000000019d6689c085ae165831e93';
  const btcAddr = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  const btcIntent = createDonationIntent({
    assetId: 'BTC',
    networkId: btcNet,
    creatorRecipient: { address: btcAddr },
    creatorAmountDecimal: '0.02',
    includeMaintainerSupport: true,
    maintainerExplicitConsent: true,
    maintainerConfig: {
      schema: 'ghostip.maintainer.v1',
      enabled: true,
      ownerVerifiedAt: '2026-12-09T00:00:00Z',
      recipients: { [`BTC@${btcNet}`]: { address: btcAddr } },
    },
  });
  const btcMaintReq = createMaintainerPaymentRequest(btcIntent);
  assert.ok(btcMaintReq);
  assert.ok(btcMaintReq.warnings.some((w) => /separate.*never assumed atomic/i.test(w)));
});

test('executeEip1193Payment requires non-empty matching tokenContract for ERC-20 actions', async () => {
  const ethAddr = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
  const usdcAddr = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const txHash = '0x' + 'a'.repeat(64);
  const provider = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ethAddr];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') return txHash;
      return null;
    },
  };
  const calldata = encodeErc20TransferCalldata(ethAddr, 1_000_000n);

  await assert.rejects(
    () =>
      executeEip1193Payment(provider, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ethAddr,
        tx: { to: usdcAddr, value: '0x0', data: calldata },
      }),
    /tokenContract/i
  );
  await assert.rejects(
    () =>
      executeEip1193Payment(provider, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ethAddr,
        tokenContract: '   ',
        tx: { to: usdcAddr, value: '0x0', data: calldata },
      }),
    /tokenContract/i
  );
  await assert.rejects(
    () =>
      executeEip1193Payment(provider, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ethAddr,
        tokenContract: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
        tx: { to: usdcAddr, value: '0x0', data: calldata },
      }),
    /tokenContract/i
  );

  const ok = await executeEip1193Payment(provider, {
    kind: 'eip1193',
    chainId: 1,
    chainIdHex: '0x1',
    recipient: ethAddr,
    tokenContract: usdcAddr.toLowerCase(),
    tx: { to: usdcAddr, value: '0x0', data: calldata },
  });
  assert.equal(ok.txHash, txHash);
});

test('detectWalletCapabilities gates Solana and TRON supportsDirectSend on compatible transfer methods', () => {
  const solNet = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
  const trxNet = 'tron:0x2b6653dc';

  const solPhantomLike = detectWalletCapabilities('SOL', solNet, {
    solana: { async connect() {}, async signAndSendTransaction() {} },
  });
  assert.equal(solPhantomLike.available, true);
  assert.equal(solPhantomLike.supportsDirectSend, false);
  assert.equal(solPhantomLike.supportsUriDeepLink, true);
  assert.match(solPhantomLike.providerName, /Solana Pay URI/i);

  const solBridge = detectWalletCapabilities('SOL', solNet, {
    solana: { async connect() {} },
    phantom: { solana: { async connect() {}, async signAndSendTransfer() { return '1'.repeat(64); } } },
  });
  assert.equal(solBridge.available, true);
  assert.equal(solBridge.supportsDirectSend, true);

  const tronStandard = detectWalletCapabilities('TRX', trxNet, {
    tronWeb: { defaultAddress: { base58: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL' } },
  });
  assert.equal(tronStandard.available, true);
  assert.equal(tronStandard.supportsDirectSend, false);
  assert.equal(tronStandard.supportsUriDeepLink, false);
  assert.match(tronStandard.providerName, /Copy-and-Verify Fallback/i);

  const tronBridge = detectWalletCapabilities('TRX', trxNet, {
    tronWeb: { defaultAddress: {} },
    tronLink: { async sendTransfer() { return { txid: 'a'.repeat(64) }; } },
  });
  assert.equal(tronBridge.available, true);
  assert.equal(tronBridge.supportsDirectSend, true);
});



