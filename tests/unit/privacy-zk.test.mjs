import test from 'node:test';
import assert from 'node:assert/strict';

import {
  evaluatePrivacyProfile,
  validateTransportEndpoint,
  createGhostPayAdapterV1,
  createSignedNostrProfileEvent,
  verifyNostrEvent,
} from '../../.build/esm/packages/privacy/index.js';

import {
  createPedersenCommitment,
  proveCommitmentOpening,
  verifyCommitmentOpening,
  proveConservation,
  verifyConservation,
  proveTierThreshold,
  verifyTierThreshold,
  buildMerkleRoot,
  proveAnonymousVote,
  verifyAnonymousVote,
  createFheCapabilityGate,
} from '../../.build/esm/packages/zk/index.js';

test('privacy profiles fail closed when public ledger asset cannot satisfy anonymous/confidential claims', () => {
  // Public BTC/ETH mainnet cannot claim "anonymous" even when hosted on Tor!
  const btcAnon = evaluatePrivacyProfile({
    profile: 'anonymous',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    hostedOnTorOrI2p: true,
  });
  assert.equal(btcAnon.allowed, false);
  assert.match(btcAnon.reason, /public|Tor/i);

  // XMR subaddress over Tor satisfies enhanced/anonymous with explicit residual-risk disclosures
  const xmrAnon = evaluatePrivacyProfile({
    profile: 'anonymous',
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    addressType: 'subaddress',
    hostedOnTorOrI2p: true,
  });
  assert.equal(xmrAnon.allowed, true);
  assert.ok(xmrAnon.disclosures.length > 0);

  // Confidential/maximum requires qualified FHE/ZK runtime -> fails closed by default
  const conf = evaluatePrivacyProfile({
    profile: 'confidential',
    assetId: 'ETH',
    networkId: 'eip155:1',
  });
  assert.equal(conf.allowed, false);
});

test('Tor/I2P transport validator blocks clearnet leaks in anonymous modes and validates v3 onion & i2p hostnames', () => {
  const validOnion = 'http://' + 'a'.repeat(56) + '.onion/rpc';
  const validI2p = 'http://ghostip-node.i2p/rpc';
  const clearnet = 'https://eth-mainnet.alchemyapi.io/v2/abc';

  assert.equal(validateTransportEndpoint(validOnion, 'tor-only').allowed, true);
  assert.equal(validateTransportEndpoint(clearnet, 'tor-only').allowed, false);
  assert.equal(validateTransportEndpoint(validI2p, 'i2p-only').allowed, true);
  assert.equal(validateTransportEndpoint(clearnet, 'i2p-only').allowed, false);
  // Short v2 onion (deprecated/insecure 16 chars) rejected
  assert.equal(validateTransportEndpoint('http://' + 'a'.repeat(16) + '.onion', 'tor-only').allowed, false);
});

test('GhostPay adapter is strictly versioned, decoupled, and opt-in without mutating GhostPay beta', () => {
  const adapter = createGhostPayAdapterV1();
  assert.equal(adapter.schema, 'ghostpay.adapter.v1');
  assert.equal(adapter.connected, false);
});

test('Nostr NIP-01 profile/announcement event signs and verifies with BIP340 secp256k1 Schnorr', () => {
  const { event, publicKeyHex } = createSignedNostrProfileEvent({
    name: 'Alice',
    about: 'Crypto-only creator via GhosTip',
    ghostipUrl: 'https://djshellshoxxx.github.io/GhosTip/',
  });
  assert.equal(event.pubkey, publicKeyHex);
  assert.equal(event.kind, 0);
  assert.equal(verifyNostrEvent(event), true);

  // Tamper content -> verification fails
  assert.equal(verifyNostrEvent({ ...event, content: '{"name":"Evil"}' }), false);
});

test('Pedersen commitment opening proof and sum conservation proof verify honestly and reject tampering', () => {
  const c1 = createPedersenCommitment(100n);
  const c2 = createPedersenCommitment(250n);
  const proof1 = proveCommitmentOpening(c1, 'donation-receipt-1');
  assert.equal(verifyCommitmentOpening(c1.commitmentHex, proof1, 'donation-receipt-1'), true);
  // Wrong domain context fails
  assert.equal(verifyCommitmentOpening(c1.commitmentHex, proof1, 'wrong-context'), false);

  // Conservation: 100 + 250 == 150 + 200 without revealing values
  const out1 = createPedersenCommitment(150n);
  const out2 = createPedersenCommitment(200n);
  const consProof = proveConservation([c1, c2], [out1, out2], 'campaign-balance-v1');
  assert.equal(
    verifyConservation(
      [c1.commitmentHex, c2.commitmentHex],
      [out1.commitmentHex, out2.commitmentHex],
      consProof,
      'campaign-balance-v1'
    ),
    true
  );

  // Unbalanced (100 + 250 != 150 + 201) -> cannot forge conservation proof
  const badOut = createPedersenCommitment(201n);
  assert.throws(() => proveConservation([c1, c2], [out1, badOut], 'campaign-balance-v1'));
});

test('ZK tier threshold proof proves amount >= tierMin in zero knowledge and fails when below threshold or tampered', () => {
  const tierMin = 1000n;
  const donation = createPedersenCommitment(1750n);
  const proof = proveTierThreshold(donation, tierMin, 16, 'tier-gold-2026');
  assert.equal(verifyTierThreshold(donation.commitmentHex, tierMin, proof, 'tier-gold-2026'), true);

  // Tampered proof fails
  const tampered = structuredClone(proof);
  tampered.bitProofs[0].c0Hex = '00'.repeat(32);
  assert.equal(verifyTierThreshold(donation.commitmentHex, tierMin, tampered, 'tier-gold-2026'), false);

  // Below threshold cannot construct valid proof
  const tooSmall = createPedersenCommitment(999n);
  assert.throws(() => proveTierThreshold(tooSmall, tierMin, 16, 'tier-gold-2026'));
});

test('ZK anonymous membership voting proves set inclusion with unique campaign-scoped nullifier', () => {
  const sk1 = '11'.repeat(32);
  const sk2 = '22'.repeat(32);
  const sk3 = '33'.repeat(32);
  const leaves = [sk1, sk2, sk3].map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));
  const root = buildMerkleRoot(leaves);

  const voteA = proveAnonymousVote({
    secretKeyHex: sk1,
    memberLeaves: leaves,
    campaignId: 'gov-prop-1',
    choice: 'yes',
  });
  assert.equal(verifyAnonymousVote(voteA, root, 'gov-prop-1'), true);
  // Replay on different campaign fails
  assert.equal(verifyAnonymousVote(voteA, root, 'gov-prop-2'), false);
  // Same voter in same campaign produces identical nullifier (preventing double vote)
  const voteADup = proveAnonymousVote({
    secretKeyHex: sk1,
    memberLeaves: leaves,
    campaignId: 'gov-prop-1',
    choice: 'no',
  });
  assert.equal(voteA.nullifierHex, voteADup.nullifierHex);
  // Same voter in different campaign produces different unlinked nullifier
  const voteOtherCamp = proveAnonymousVote({
    secretKeyHex: sk1,
    memberLeaves: leaves,
    campaignId: 'gov-prop-2',
    choice: 'yes',
  });
  assert.notEqual(voteA.nullifierHex, voteOtherCamp.nullifierHex);
});

test('FHE capability gate fails closed without an external audited FHE runtime', () => {
  const gate = createFheCapabilityGate();
  assert.equal(gate.qualified, false);
  assert.equal(gate.status, 'requires-external-audited-fhe-runtime');
  assert.throws(() => gate.encryptConfidentialAmount(100n));
});
