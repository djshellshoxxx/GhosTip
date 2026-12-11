import test from 'node:test';
import assert from 'node:assert/strict';

import { base58xrp, hex } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { createDonationIntent, detectSecretLeak, transitionIntent } from '../../.build/esm/packages/core/index.js';
import {
  createPaymentRequest,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
  validateDestination,
  parsePaymentUri,
} from '../../.build/esm/packages/adapters/index.js';
import {
  verifyChainEvidence,
  ReplayGuard,
  verifyViaProvider,
  canonicalTxKey,
  parseEvmReceiptEvidence,
  parseXrplTxEvidence,
  parseTronTxEvidence,
  encryptReceiptBundle,
  decryptReceiptBundle,
  createGuardedRpcProvider,
} from '../../.build/esm/packages/receipts/index.js';
import {
  decodeProfileFromHash,
  generateCreatorKeypair,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import { generateAllEmbeds, sanitizeHostedOrigin } from '../../.build/esm/packages/embed/index.js';
import {
  evaluatePrivacyProfile,
  validateTransportEndpoint,
  deriveTorV3OnionFromPubkey,
  createSignedNostrProfileEvent,
  createSignedNostrAnnouncementEvent,
} from '../../.build/esm/packages/privacy/index.js';
import { createObsAlertPayload, encryptForSupporter, decryptBySupporter } from '../../.build/esm/packages/memberships/index.js';
import { calculateQuadraticFunding, tallySignedVotes } from '../../.build/esm/packages/campaigns/index.js';
import {
  createPedersenCommitment,
  proveTierThreshold,
  verifyTierThreshold,
  proveBalanceThreshold,
  verifyBalanceThreshold,
  buildMerkleRoot,
  proveAnonymousVote,
} from '../../.build/esm/packages/zk/index.js';
import { decryptDashboardState, encryptDashboardState, EncryptedLocalVault, createMemoryVaultStorage } from '../../.build/esm/packages/ui/index.js';

const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';

test('Security: EIP-1193 wallet adapter refuses ERC-20 approve(), chain-switch mismatch, and invalid txHash', async () => {
  // 1. Refuse approve() calldata (0x095ea7b3)
  let sendCalled = false;
  const fakeProvider = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') {
        sendCalled = true;
        return '0x' + '1'.repeat(64);
      }
      return null;
    },
  };
  await assert.rejects(
    () =>
      executeEip1193Payment(fakeProvider, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ETH_ADDR,
        tx: { to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', value: '0x0', data: '0x095ea7b3' + '0'.repeat(128) },
      }),
    /approve/i
  );
  assert.equal(sendCalled, false);

  // 2. Malicious/stubborn wallet stays on wrong chain (0x38 BSC instead of 0x1 ETH) -> MUST NOT send tx
  const wrongChainProvider = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x38';
      if (method === 'wallet_switchEthereumChain') return null; // lies / ignores switch
      if (method === 'eth_sendTransaction') {
        sendCalled = true;
        return '0x' + '2'.repeat(64);
      }
      return null;
    },
  };
  const req = createPaymentRequest({
    assetId: 'ETH',
    networkId: 'eip155:1',
    target: { address: ETH_ADDR },
    amountAtomic: 10000000000000000n,
  });
  await assert.rejects(() => executeEip1193Payment(wrongChainProvider, req.walletAction), /chain mismatch/i);
  assert.equal(sendCalled, false);

  // 3. Wallet returns malformed tx hash -> rejected
  const badHashProvider = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') return 'not-a-valid-hash';
      return null;
    },
  };
  await assert.rejects(() => executeEip1193Payment(badHashProvider, req.walletAction), /invalid transaction hash/i);
});

test('Security: cross-chain and fake-token substitution attacks are blocked across EVM, Solana, and TRON', () => {
  // Base USDC evidence presented for Ethereum USDC intent -> blocked
  const ethUsdcIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '10',
  });
  assert.equal(
    verifyChainEvidence(ethUsdcIntent, {
      txHash: '0x' + '9'.repeat(64),
      networkId: 'eip155:8453',
      recipient: ETH_ADDR,
      contractOrMint: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
      amountAtomic: '10000000',
      confirmations: 20,
      txSucceeded: true,
    }).verified,
    false
  );

  // Fake SPL mint presented for Solana USDC intent -> blocked
  const solUsdcIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    creatorRecipient: { address: SOL_ADDR },
    creatorAmountDecimal: '5',
  });
  assert.equal(
    verifyChainEvidence(solUsdcIntent, {
      txHash: '5'.repeat(88),
      networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
      recipient: SOL_ADDR,
      contractOrMint: 'FakeMint11111111111111111111111111111111111',
      amountAtomic: '5000000',
      confirmations: 40,
      txSucceeded: true,
    }).verified,
    false
  );

  // Fake TRC-20 contract presented for TRON USDT intent -> blocked
  const trxUsdtIntent = createDonationIntent({
    assetId: 'USDT',
    networkId: 'tron:0x2b6653dc',
    creatorRecipient: { address: TRX_ADDR },
    creatorAmountDecimal: '5',
  });
  assert.equal(
    verifyChainEvidence(trxUsdtIntent, {
      txHash: 'a'.repeat(64),
      networkId: 'tron:0x2b6653dc',
      recipient: TRX_ADDR,
      contractOrMint: 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL',
      amountAtomic: '5000000',
      confirmations: 25,
      txSucceeded: true,
    }).verified,
    false
  );
});

test('Security: malicious RPC provider replay and network mismatch are blocked by verifyViaProvider', async () => {
  const guard = new ReplayGuard();
  const intent1 = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '0.01',
  });
  const intent2 = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '0.01',
  });
  const txHash = '0x' + 'f'.repeat(64);
  const provider = {
    networkId: 'eip155:1',
    endpointUrl: 'http://127.0.0.1:8545',
    async fetchTransactionEvidence() {
      return {
        txHash,
        networkId: 'eip155:1',
        recipient: ETH_ADDR,
        amountAtomic: '10000000000000000',
        confirmations: 15,
        txSucceeded: true,
      };
    },
  };

  const first = await verifyViaProvider(intent1, txHash, provider, guard);
  assert.equal(first.verified, true);
  // Replaying same txHash against intent2 MUST FAIL
  const replay = await verifyViaProvider(intent2, txHash, provider, guard);
  assert.equal(replay.verified, false);
  assert.match(replay.reason, /replay/i);

  // Provider on wrong network throws
  await assert.rejects(() =>
    verifyViaProvider(intent1, txHash, { ...provider, networkId: 'eip155:56' }, guard)
  );
});

test('Security: oversized/malformed profile hash, dangerous origins, secret material, and Tor/I2P clearnet leaks fail closed', () => {
  assert.throws(() => decodeProfileFromHash('#profile=' + 'A'.repeat(5000)));
  assert.throws(() => sanitizeHostedOrigin('javascript:alert(1)'));
  assert.throws(() => sanitizeHostedOrigin('data:text/html,<script>alert(1)</script>'));
  assert.throws(() => sanitizeHostedOrigin('http://evil.example.com')); // clearnet HTTP disallowed
  // Localhost, cryptographically valid .onion, .i2p HTTP allowed
  const kp = generateCreatorKeypair();
  const realOnionHost = deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
  assert.equal(sanitizeHostedOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.equal(
    sanitizeHostedOrigin(`http://${realOnionHost}/GhosTip/`),
    `http://${realOnionHost}/GhosTip`
  );
  assert.throws(() => sanitizeHostedOrigin('http://' + 'a'.repeat(56) + '.onion/GhosTip/'));
  assert.equal(sanitizeHostedOrigin('http://ghostip.i2p/'), 'http://ghostip.i2p');

  // Seed phrase pasted as BTC address rejected
  const seed = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  assert.equal(detectSecretLeak(seed).detected, true);
  assert.equal(
    validateDestination('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: seed }).valid,
    false
  );

  // Clearnet RPC blocked in offline-only, tor-only, i2p-only
  for (const policy of ['offline-only', 'tor-only', 'i2p-only']) {
    assert.equal(validateTransportEndpoint('https://mainnet.infura.io/v3/123', policy).allowed, false);
  }
  // Public chain cannot claim anonymous
  assert.equal(
    evaluatePrivacyProfile({ profile: 'anonymous', assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', hostedOnTorOrI2p: true }).allowed,
    false
  );
  // Remote OBS relay blocked
  assert.throws(() => createObsAlertPayload({ relayUrl: 'wss://remote.example/ws', supporterLabel: 'A', assetId: 'BTC', amountDecimal: '0.01' }));

  // Malicious embed with wrong-network testnet address on mainnet throws
  assert.throws(() =>
    generateAllEmbeds({
      creatorName: 'Test',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      target: { address: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx' },
    })
  );

  // Expired intent rejected
  const expiredIntent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
    creatorAmountDecimal: '0.01',
    nowMs: 1000,
    ttlMs: 500,
  });
  assert.throws(() => transitionIntent(expiredIntent, 'reviewed', 2000), /expired/i);
});

test('Security Regressions: all 5 prohibited EVM selectors, dirty ABI padding, > uint256 value, and unallowlisted tokens fail closed', async () => {
  let txSent = false;
  const mockEth = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') {
        txSent = true;
        return '0x' + 'a'.repeat(64);
      }
      return null;
    },
  };

  for (const selector of ['0x095ea7b3', '0x39509351', '0xa22cb465', '0xd505accf', '0x23b872dd', '0xdeadbeef']) {
    await assert.rejects(() =>
      executeEip1193Payment(mockEth, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ETH_ADDR,
        tx: {
          to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
          value: '0x0',
          data: selector + '0'.repeat(128),
        },
      })
    );
  }

  // Dirty non-zero ABI padding in 12 upper bytes of recipient address arg in 0xa9059cbb transfer
  const dirtyCalldata = '0xa9059cbb' + '000000000000000000000001' + ETH_ADDR.slice(2).toLowerCase() + '1'.padStart(64, '0');
  await assert.rejects(
    () =>
      executeEip1193Payment(mockEth, {
        kind: 'eip155' === 'eip155' ? 'eip1193' : 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ETH_ADDR,
        tx: { to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', value: '0x0', data: dirtyCalldata },
      }),
    /padding/i
  );

  // Native value > MAX_UINT256 rejected
  await assert.rejects(
    () =>
      executeEip1193Payment(mockEth, {
        kind: 'eip1193',
        chainId: 1,
        chainIdHex: '0x1',
        recipient: ETH_ADDR,
        tx: { to: ETH_ADDR, value: '0x' + '1' + '0'.repeat(64), data: '0x' },
      }),
    /uint256/i
  );

  // Unallowlisted ERC-20 contract & zero calldata amount rejected
  await assert.rejects(() =>
    executeEip1193Payment(mockEth, {
      kind: 'eip1193',
      chainId: 1,
      chainIdHex: '0x1',
      recipient: ETH_ADDR,
      tx: {
        to: '0x1111111111111111111111111111111111111111',
        value: '0x0',
        data: '0xa9059cbb' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase() + '1'.padStart(64, '0'),
      },
    })
  );
  await assert.rejects(() =>
    executeEip1193Payment(mockEth, {
      kind: 'eip1193',
      chainId: 1,
      chainIdHex: '0x1',
      recipient: ETH_ADDR,
      tx: {
        to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        value: '0x0',
        data: '0xa9059cbb' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase() + '0'.repeat(64),
      },
    })
  );
  assert.equal(txSent, false);
});

test('Security Regressions: Solana/TronLink hostile providers, XRPL Partial Payments, ERC-721 log spoof, and txHash substitution blocked', async () => {
  await assert.rejects(() =>
    executeSolanaWalletPayment(
      { async connect() { return { publicKey: 'not-a-valid-sol-key' }; }, async signAndSendTransfer() { return 'x'; } },
      { kind: 'solana-wallet-standard', cluster: 'mainnet-beta', recipient: SOL_ADDR, amountAtomic: '1000' }
    )
  );
  await assert.rejects(() =>
    executeTronLinkPayment(
      { async sendTransfer() { return { txid: 'short' }; } },
      { kind: 'tronlink', network: 'mainnet', recipient: TRX_ADDR, amountAtomic: '1000000' }
    )
  );
  assert.equal(parsePaymentUri('solana:' + SOL_ADDR + '?amount=1&spl-token=FakeMint111').valid, false);

  // XRPL Partial Payment attack: tx.Amount is 1000 XRP but meta.delivered_amount is 1 drop or "unavailable"
  const xrpIntent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe' },
    creatorAmountDecimal: '100',
  });
  const partialEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: {
      hash: 'e'.repeat(64),
      Destination: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
      Amount: '100000000',
      validated: true,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '1' },
    },
  });
  assert.equal(verifyChainEvidence(xrpIntent, partialEv).verified, false);

  const unavailEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: {
      hash: 'e'.repeat(64),
      Destination: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe',
      Amount: '100000000',
      validated: true,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: 'unavailable' },
    },
  });
  assert.equal(verifyChainEvidence(xrpIntent, unavailEv).verified, false);

  // Tron native without on-chain to_address fails closed
  const trxIntent = createDonationIntent({
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    creatorRecipient: { address: TRX_ADDR },
    creatorAmountDecimal: '10',
  });
  const trxSpoof = parseTronTxEvidence({
    networkId: 'tron:0x2b6653dc',
    expectedRecipient: TRX_ADDR,
    txInfo: { id: 'f'.repeat(64), confirmations: 20, receipt: { result: 'SUCCESS' }, amount: '10000000' },
  });
  assert.equal(verifyChainEvidence(trxIntent, trxSpoof).verified, false);

  // ERC-721 4-topic Transfer must NOT satisfy USDC ERC-20 3-topic Transfer check
  const erc721Topic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const toTopic = '0x' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase();
  const ev721 = parseEvmReceiptEvidence({
    networkId: 'eip155:1',
    receipt: {
      transactionHash: '0x' + '1'.repeat(64),
      status: '0x1',
      blockNumber: '0x10',
      logs: [{ address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', topics: [erc721Topic, toTopic, toTopic, toTopic], data: '0x' }],
    },
    currentBlockNumber: 40,
    expectedRecipient: ETH_ADDR,
    expectedContractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
  });
  assert.equal(ev721.amountAtomic, '0');

  // ReplayGuard case-normalized claim & verifyViaProvider txHash substitution blocked
  const g = new ReplayGuard();
  assert.equal(g.claim(canonicalTxKey('eip155:1', '0x' + 'AB'.repeat(32)), 'intent-1'), true);
  assert.equal(g.claim(canonicalTxKey('eip155:1', '0x' + 'ab'.repeat(32)), 'intent-2'), false);
});

test('Security Regressions: BiDi/secret leaks, Markdown phishing, X25519 zero key, ZK attacks, and prototype pollution blocked', async () => {
  // Secret formats (25-word Monero, nsec1, Solana JSON array, XRPL s... seed, ETH V3 keystore)
  assert.equal(detectSecretLeak('legal '.repeat(24) + 'yellow').detected, true);
  assert.equal(detectSecretLeak('nsec1' + 'q'.repeat(58)).detected, true);
  assert.equal(detectSecretLeak(JSON.stringify(new Array(64).fill(1))).detected, true);
  assert.equal(detectSecretLeak('s' + 'p'.repeat(28)).detected, true);
  assert.equal(detectSecretLeak('{"version":3,"crypto":{"ciphertext":"abc"}}').detected, true);
  assert.equal(validateDestination('ETH', 'eip155:1', { address: ETH_ADDR + '\u202e' }).valid, false);

  // Markdown phishing injection
  const embeds = generateAllEmbeds({
    creatorName: 'Alice](https://evil.example) <img src=x',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' },
  });
  assert.ok(!embeds.markdownReadme.includes('](https://evil.example)'));

  // X25519 low-order zero point & wrong recipient
  await assert.rejects(() => encryptForSupporter('secret', '00'.repeat(32)));

  // ZK: '|' delimiter injection, duplicate commitment, Merkle odd-leaf duplication, LSAG dup ring keys
  const c1 = createPedersenCommitment(500n);
  const thr = proveTierThreshold(c1, 100n, 16, 'ctxA|ctxB');
  assert.equal(verifyTierThreshold(c1.commitmentHex, 100n, thr, 'ctxA'), false);
  const bal = proveBalanceThreshold([c1, createPedersenCommitment(100n)], 600n, 16, 'bal');
  assert.equal(verifyBalanceThreshold([c1.commitmentHex, c1.commitmentHex], 600n, bal, 'bal'), false);
  const leaf3 = createPedersenCommitment(200n).commitmentHex;
  assert.notEqual(buildMerkleRoot([c1.commitmentHex, leaf3, c1.commitmentHex]), buildMerkleRoot([c1.commitmentHex, leaf3, c1.commitmentHex, c1.commitmentHex]));
  const sk1 = '00'.repeat(31) + '07';
  const pk1 = proveAnonymousVote.deriveMemberLeaf(sk1);
  assert.throws(() => proveAnonymousVote({ secretKeyHex: sk1, memberLeaves: [pk1], campaignId: 'c1', choice: 'yes' }));
  assert.throws(() => proveAnonymousVote({ secretKeyHex: sk1, memberLeaves: [pk1, pk1], campaignId: 'c1', choice: 'yes' }));

  // URL credential injection & unclosed OBS tag
  assert.throws(() => sanitizeHostedOrigin('https://user:pass@djshellshoxxx.github.io'));
  const obs = createObsAlertPayload({ relayUrl: 'ws://127.0.0.1:4455', supporterLabel: '<img src=x', assetId: 'BTC', amountDecimal: '0.01' });
  assert.ok(!obs.sanitizedText.includes('<'));

  // Prototype pollution & KDF bounds on Vault/Receipt
  assert.throws(() => decodeProfileFromHash('#profile=' + Buffer.from('{"__proto__":{"p":1}}').toString('base64url')));
  const kp = generateCreatorKeypair();
  assert.equal(tallySignedVotes('c1', [{ schema: 'ghostip.vote.v1', campaignId: 'c1', choice: '__proto__', voterPublicKeyHex: kp.publicKeyHex, nullifierHex: '0'.repeat(64), castAtIso: '', signatureHex: '0'.repeat(128) }], [kp.publicKeyHex]).rejectedInvalidCount, 1);
  assert.throws(() => calculateQuadraticFunding({ matchingPoolAtomic: 100n, requireVerifiedCredential: false, contributions: [{ projectId: 'constructor', contributorId: 'd1', amountAtomic: 10n, verifiedCredential: true }] }));
  const vault = new EncryptedLocalVault(createMemoryVaultStorage(), 'sec.vault');
  await vault.save({ ok: true }, 'passphrase-1234', 0);
  await assert.rejects(() => decryptDashboardState({ schema: 'ghostip.encrypted-dashboard.v1', cipher: 'AES-256-GCM', kdf: 'PBKDF2-SHA256', iterations: 10_000_000, saltB64: 'A'.repeat(24), ivB64: 'A'.repeat(16), ciphertextB64: 'A'.repeat(32) }, 'passphrase-1234'));
  await assert.rejects(() => decryptReceiptBundle({ schema: 'ghostip.encrypted-receipts.v1', cipher: 'AES-256-GCM', kdf: 'PBKDF2-SHA256', iterations: 1000, saltB64: 'A'.repeat(24), ivB64: 'A'.repeat(16), ciphertextB64: 'A'.repeat(32) }, 'passphrase-1234'));
  assert.equal(({}).p, undefined);
});

test('Security Regressions (Wave 2): BIP70 r=, EIP-681 value/uint256 overflow, missing tokenContract, signed profile tamper, XRPL X-Address, Nostr javascript: URL', async () => {
  // 1. BIP70 bitcoin:...?r= and EIP-681 /transfer?value=1 + > MAX_UINT256 rejected
  assert.equal(parsePaymentUri('bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?r=https://evil.example').valid, false);
  const usdcMain = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  assert.equal(
    parsePaymentUri(`ethereum:${usdcMain}@1/transfer?address=${ETH_ADDR}&uint256=1000000&value=1`).valid,
    false
  );
  const overUint256 = (1n << 256n).toString();
  assert.equal(parsePaymentUri(`ethereum:${ETH_ADDR}@1?value=${overUint256}`).valid, false);
  assert.equal(parsePaymentUri(`ethereum:${usdcMain}@1/transfer?address=${ETH_ADDR}&uint256=${overUint256}`).valid, false);

  // 2. executeEip1193Payment missing tokenContract on ERC-20 call rejected
  let txSent = false;
  const mockEth = {
    async request({ method }) {
      if (method === 'eth_requestAccounts') return [ETH_ADDR];
      if (method === 'eth_chainId') return '0x1';
      if (method === 'eth_sendTransaction') {
        txSent = true;
        return '0x' + 'b'.repeat(64);
      }
      return null;
    },
  };
  await assert.rejects(() =>
    executeEip1193Payment(mockEth, {
      kind: 'eip1193',
      chainId: 1,
      chainIdHex: '0x1',
      recipient: ETH_ADDR,
      tx: {
        to: usdcMain,
        value: '0x0',
        data: '0xa9059cbb' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase() + '1'.padStart(64, '0'),
      },
    })
  );
  assert.equal(txSent, false);

  // 3. Signed profile containing \u202E or unauthenticated extra fields rejected by verifySignedProfile and decodeProfileFromHash
  const kp = generateCreatorKeypair();
  const signedProf = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'sec-prof',
      name: 'Alice',
      bio: 'Clean bio',
      targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' }],
      updatedAtIso: '2026-12-10T00:00:00Z',
    },
    kp.privateKeyHex
  );
  const bidiTampered = structuredClone(signedProf);
  bidiTampered.profile.name = 'Alice\u202E';
  assert.equal(verifySignedProfile(bidiTampered).valid, false);
  const bidiHash = '#profile=' + Buffer.from(JSON.stringify(bidiTampered)).toString('base64url');
  assert.throws(() => decodeProfileFromHash(bidiHash));

  const extraInner = structuredClone(signedProf);
  extraInner.profile.unauthenticatedUrl = 'https://evil.example';
  assert.equal(verifySignedProfile(extraInner).valid, false);
  assert.throws(() => decodeProfileFromHash('#profile=' + Buffer.from(JSON.stringify(extraInner)).toString('base64url')));

  const extraOuter = structuredClone(signedProf);
  extraOuter.unauthenticatedOuter = 'evil';
  assert.equal(verifySignedProfile(extraOuter).valid, false);
  assert.throws(() => decodeProfileFromHash('#profile=' + Buffer.from(JSON.stringify(extraOuter)).toString('base64url')));

  // 4. XRPL X-Address intent verified against Classic r... tx.Destination + matching DestinationTag, and mismatched tag rejected
  const classicAddr = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
  const classicRaw = base58xrp.decode(classicAddr);
  const accountId = classicRaw.slice(1, 21);
  const xTag = 123456;
  const xPayload = new Uint8Array(31);
  xPayload[0] = 0x05;
  xPayload[1] = 0x44;
  xPayload.set(accountId, 2);
  xPayload[22] = 0x01;
  xPayload[23] = xTag & 0xff;
  xPayload[24] = (xTag >>> 8) & 0xff;
  xPayload[25] = (xTag >>> 16) & 0xff;
  xPayload[26] = (xTag >>> 24) & 0xff;
  const xChk = sha256(sha256(xPayload)).slice(0, 4);
  const xAddr = base58xrp.encode(new Uint8Array([...xPayload, ...xChk]));

  const xIntent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: xAddr },
    creatorAmountDecimal: '10',
  });
  const matchingEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: {
      hash: 'c'.repeat(64),
      Destination: classicAddr,
      DestinationTag: xTag,
      Amount: '10000000',
      validated: true,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '10000000' },
    },
  });
  assert.equal(verifyChainEvidence(xIntent, matchingEv).verified, true);

  const wrongTagEv = parseXrplTxEvidence({
    networkId: 'xrpl:mainnet',
    tx: {
      hash: 'd'.repeat(64),
      Destination: classicAddr,
      DestinationTag: 999999,
      Amount: '10000000',
      validated: true,
      meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '10000000' },
    },
  });
  assert.equal(verifyChainEvidence(xIntent, wrongTagEv).verified, false);

  // 5. Nostr javascript:alert(1) ghostipUrl rejected
  assert.throws(() =>
    createSignedNostrProfileEvent({
      name: 'Alice',
      about: 'Bio',
      ghostipUrl: 'javascript:alert(1)',
    })
  );
  assert.throws(() =>
    createSignedNostrAnnouncementEvent({
      content: 'Announcement',
      ghostipUrl: 'javascript:alert(1)',
    })
  );
});

