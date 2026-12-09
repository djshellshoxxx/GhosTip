import test from 'node:test';
import assert from 'node:assert/strict';

import { createDonationIntent, detectSecretLeak, transitionIntent } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, executeEip1193Payment, validateDestination } from '../../.build/esm/packages/adapters/index.js';
import { verifyChainEvidence, ReplayGuard, verifyViaProvider } from '../../.build/esm/packages/receipts/index.js';
import { decodeProfileFromHash } from '../../.build/esm/packages/profile/index.js';
import { generateAllEmbeds, sanitizeHostedOrigin } from '../../.build/esm/packages/embed/index.js';
import { evaluatePrivacyProfile, validateTransportEndpoint } from '../../.build/esm/packages/privacy/index.js';
import { createObsAlertPayload } from '../../.build/esm/packages/memberships/index.js';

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
  // Localhost, .onion, .i2p HTTP allowed
  assert.equal(sanitizeHostedOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.equal(
    sanitizeHostedOrigin('http://' + 'a'.repeat(56) + '.onion/GhosTip/'),
    'http://' + 'a'.repeat(56) + '.onion/GhosTip'
  );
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
