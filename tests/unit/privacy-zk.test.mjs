import test from 'node:test';
import assert from 'node:assert/strict';

import { hex } from '@scure/base';
import {
  evaluatePrivacyProfile,
  validateTransportEndpoint,
  deriveTorV3OnionFromPubkey,
  isValidTorV3OnionHost,
  isValidI2pHost,
  validateIpfsCid,
  sanitizeSafePublicUrl,
  createGhostPayAdapterV1,
  createSignedNostrProfileEvent,
  createSignedNostrAnnouncementEvent,
  verifyNostrEvent,
} from '../../.build/esm/packages/privacy/index.js';
import { generateCreatorKeypair } from '../../.build/esm/packages/profile/index.js';

import {
  createPedersenCommitment,
  proveCommitmentOpening,
  verifyCommitmentOpening,
  proveConservation,
  verifyConservation,
  proveTierThreshold,
  verifyTierThreshold,
  proveBalanceThreshold,
  verifyBalanceThreshold,
  proveReputationThreshold,
  verifyReputationThreshold,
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
  const kp = generateCreatorKeypair();
  const realOnionHost = deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
  const validOnion = `http://${realOnionHost}/rpc`;
  const fakeOnion = 'http://' + 'a'.repeat(56) + '.onion/rpc';
  const validI2p = 'http://ghostip-node.i2p/rpc';
  const clearnet = 'https://eth-mainnet.alchemyapi.io/v2/abc';

  assert.equal(validateTransportEndpoint(validOnion, 'tor-only').allowed, true);
  assert.equal(validateTransportEndpoint(fakeOnion, 'tor-only').allowed, false);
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

test('Tor v3 checksum/curve check, I2P .b32.i2p check, IPFS CID validator, and Nostr NIP-01 announcement work strictly', () => {
  const kp = generateCreatorKeypair();
  const onionHost = deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
  assert.equal(isValidTorV3OnionHost(onionHost), true);
  // Flip one character -> invalid checksum
  const tamperedHost = (onionHost[0] === 'a' ? 'b' : 'a') + onionHost.slice(1);
  assert.equal(isValidTorV3OnionHost(tamperedHost), false);
  assert.equal(isValidTorV3OnionHost('a'.repeat(16) + '.onion'), false);
  // Zero 32-byte key -> invalid torsion/point or checksum mismatch
  assert.equal(isValidTorV3OnionHost('a'.repeat(56) + '.onion'), false);

  assert.equal(isValidI2pHost('ghostip.i2p'), true);
  assert.equal(isValidI2pHost('a'.repeat(52) + '.b32.i2p'), true);
  assert.equal(isValidI2pHost('a'.repeat(56) + '.b32.i2p'), true);
  assert.equal(isValidI2pHost('short.b32.i2p'), false);

  // Valid CIDv0 (sha2-256 prefix 0x12 0x20 + 32 bytes) & CIDv1 check
  assert.equal(validateIpfsCid('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG').valid, true);
  assert.equal(validateIpfsCid('bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi').valid, true);
  assert.equal(validateIpfsCid('invalid-cid').valid, false);

  const ann = createSignedNostrAnnouncementEvent({
    content: 'Now accepting Monero & Bitcoin directly via GhosTip!',
    ghostipUrl: `http://${onionHost}/`,
  });
  assert.equal(ann.event.kind, 1);
  assert.equal(verifyNostrEvent(ann.event), true);
  assert.equal(verifyNostrEvent({ ...ann.event, content: 'Tampered' }), false);
});

test('ZK balance threshold, reputation threshold, duplicate commitment rejection, and Merkle odd-leaf separation', () => {
  const c1 = createPedersenCommitment(300n);
  const c2 = createPedersenCommitment(450n);

  const balProof = proveBalanceThreshold([c1, c2], 700n, 16, 'supporter-bal');
  assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 700n, balProof, 'supporter-bal'), true);
  assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], 701n, balProof, 'supporter-bal'), false);
  // Duplicate commitment attack [c1, c1] must fail in both prover and verifier
  assert.throws(() => proveBalanceThreshold([c1, c1], 600n, 16, 'dup-attack'));
  assert.equal(verifyBalanceThreshold([c1.commitmentHex, c1.commitmentHex], 600n, balProof, 'supporter-bal'), false);

  const repProof = proveReputationThreshold([c1, c2], 500n, 16, 'rep-check');
  assert.equal(verifyReputationThreshold([c1.commitmentHex, c2.commitmentHex], 500n, repProof, 'rep-check'), true);
  assert.equal(verifyReputationThreshold([c1.commitmentHex, c2.commitmentHex], 500n, repProof, 'wrong-ctx'), false);

  // Merkle odd-leaf promotion must NOT collide with padded duplicate [A, B, C, C]
  const l1 = c1.commitmentHex;
  const l2 = c2.commitmentHex;
  const l3 = createPedersenCommitment(100n).commitmentHex;
  assert.notEqual(buildMerkleRoot([l1, l2, l3]), buildMerkleRoot([l1, l2, l3, l3]));
});

test('Nostr rejects javascript:/unsafe URLs and accepts valid Tor v3 .onion URLs via sanitizeSafePublicUrl', () => {
  const kp = generateCreatorKeypair();
  const onionHost = deriveTorV3OnionFromPubkey(hex.decode(kp.publicKeyHex));
  const onionUrl = `http://${onionHost}/GhosTip/`;

  assert.equal(sanitizeSafePublicUrl('https://djshellshoxxx.github.io/GhosTip/'), 'https://djshellshoxxx.github.io/GhosTip/');
  assert.equal(sanitizeSafePublicUrl(onionUrl), onionUrl);
  assert.equal(sanitizeSafePublicUrl('http://ghostip.i2p/'), 'http://ghostip.i2p/');
  assert.equal(sanitizeSafePublicUrl('http://localhost:8080/'), 'http://localhost:8080/');
  assert.throws(() => sanitizeSafePublicUrl('https://example.com/' + 'a'.repeat(220)), /too long/, 'over-length URLs are rejected, never truncated after validation');
  assert.equal(sanitizeSafePublicUrl('https://example.com/' + 'a'.repeat(180)).length, 200);

  for (const bad of [
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'vbscript:msgbox(1)',
    'http://clearnet.example.com/',
    'https://user:pass@example.com/',
    'http://' + 'a'.repeat(56) + '.onion/',
    'not-a-url',
  ]) {
    assert.throws(() => sanitizeSafePublicUrl(bad));
  }

  assert.throws(() =>
    createSignedNostrProfileEvent({
      name: 'Mallory',
      about: 'XSS',
      ghostipUrl: 'javascript:alert(1)',
    })
  );
  assert.throws(() =>
    createSignedNostrAnnouncementEvent({
      content: 'XSS',
      ghostipUrl: 'javascript:alert(1)',
    })
  );
  assert.throws(() =>
    createSignedNostrProfileEvent({
      name: 'Bob',
      about: 'Short key',
      ghostipUrl: onionUrl,
      privateKeyHex: 'abcd',
    })
  );
  assert.throws(() =>
    createSignedNostrAnnouncementEvent({
      content: 'Short key',
      ghostipUrl: onionUrl,
      privateKeyHex: 'abcd',
    })
  );

  const prof = createSignedNostrProfileEvent({
    name: 'TorCreator',
    about: 'Private',
    ghostipUrl: onionUrl,
  });
  assert.equal(verifyNostrEvent(prof.event), true);
  assert.equal(JSON.parse(prof.event.content).website, onionUrl);
});

test('ZK provers reject mismatched commitment/blinding pairs across opening, tier threshold, conservation, and balance proofs', () => {
  const c1 = createPedersenCommitment(200n);
  const c2 = createPedersenCommitment(300n);
  const wrongBlind = '00'.repeat(31) + '07';

  assert.throws(() => proveCommitmentOpening({ ...c1, commitmentHex: c2.commitmentHex }, 'ctx'));
  assert.throws(() => proveCommitmentOpening({ ...c1, blindingHex: wrongBlind }, 'ctx'));

  assert.throws(() => proveTierThreshold({ ...c1, commitmentHex: c2.commitmentHex }, 100n, 8, 'ctx'));
  assert.throws(() => proveTierThreshold({ ...c1, blindingHex: wrongBlind }, 100n, 8, 'ctx'));

  const out = createPedersenCommitment(200n);
  assert.throws(() => proveConservation([{ ...c1, commitmentHex: c2.commitmentHex }], [out], 'ctx'));
  assert.throws(() => proveConservation([c1], [{ ...out, commitmentHex: c2.commitmentHex }], 'ctx'));

  assert.throws(() => proveBalanceThreshold([{ ...c1, commitmentHex: c2.commitmentHex }, c2], 100n, 16, 'ctx'));
  assert.throws(() => proveBalanceThreshold([{ ...c1, blindingHex: wrongBlind }, c2], 100n, 16, 'ctx'));
});

