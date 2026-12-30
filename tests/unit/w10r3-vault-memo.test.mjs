// Regression (round-3 review): checkMemoField returns undefined for a valid memo, but vault restore tested `!== null`,
// so every profile target that carried a memo was skipped as "invalid" on restore.
import test from 'node:test';
import assert from 'node:assert/strict';
import { validateVaultPayload } from '../../.build/esm/packages/ui/index.js';

const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const target = (extra) => ({ assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, ...extra });

test('vault restore keeps a valid memo on a profile target', () => {
  const out = validateVaultPayload({ schema: 'ghostip.dashboard.v1', profileTargets: [target({ memo: 'order-7' })] });
  assert.equal(out.profileTargets.length, 1);
  assert.equal(out.profileTargets[0].memo, 'order-7');
});

test('vault restore still skips a target whose memo is invalid (control characters, secret-looking text, non-string)', () => {
  for (const memo of ['bad\u0007memo', 12345, 'x'.repeat(5000)]) {
    const out = validateVaultPayload({ schema: 'ghostip.dashboard.v1', profileTargets: [target({ memo }), target({})] });
    assert.equal(out.profileTargets.length, 1, `memo ${String(memo).slice(0, 12)} must be skipped`);
    assert.equal(out.profileTargets[0].memo, undefined);
  }
});
