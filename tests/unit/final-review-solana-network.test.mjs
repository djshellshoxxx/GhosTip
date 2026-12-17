// Final-review finding INV3-F5: a Solana Pay URI carries no cluster, so GhosTip assumes mainnet-beta. Like a chain-less
// EIP-681 link it must say so (networkAssumed + warning) so the URI inspector asks the user to check the wallet network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';

const SOL = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';

test('solana: URI flags the assumed mainnet-beta cluster and warns', () => {
  const r = parsePaymentUri(`solana:${SOL}?amount=1`);
  assert.equal(r.valid, true);
  assert.equal(r.networkId, 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
  assert.equal(r.networkAssumed, true);
  assert.equal(r.warnings?.length, 1);
  assert.match(r.warnings[0], /ASSUMED/);
  assert.match(r.warnings[0], /Verify the network in your wallet/);
});

test('solana: SPL token URI is also flagged as network-assumed', () => {
  const r = parsePaymentUri(`solana:${SOL}?amount=1&spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`);
  assert.equal(r.valid, true);
  assert.equal(r.assetId, 'USDC');
  assert.equal(r.networkAssumed, true);
});

test('solana: invalid URI is not flagged (error path unchanged)', () => {
  const r = parsePaymentUri('solana:notanaddress?amount=1');
  assert.equal(r.valid, false);
  assert.equal(r.networkAssumed, undefined);
});

test('evm: explicit chain id is not flagged, chain-less still is (no regression)', () => {
  const a = parsePaymentUri('ethereum:0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359@1?value=1e18');
  assert.equal(a.valid, true);
  assert.equal(a.networkAssumed, undefined);
  const b = parsePaymentUri('ethereum:0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359?value=1e18');
  assert.equal(b.networkAssumed, true);
});
