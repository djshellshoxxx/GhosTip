// Round 3: the stale-signed-amount warning names the amount the form really holds (or says none is chosen), never the example
// amount (0.01, or 10 for stablecoins) the embed snippets fall back to for display.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';

const XRP_NET = 'xrpl:mainnet';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

const signedWith = (extra) =>
  signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'xrp',
      name: 'Lib',
      bio: '',
      targets: [{ assetId: 'XRP', networkId: XRP_NET, address: XRP_ADDR, destinationTag: '7' }],
      preferredAsset: 'XRP',
      updatedAtIso: '2026-01-01T00:00:00.000Z',
      ...extra,
    },
    generateCreatorKeypair().privateKeyHex
  );
const embeds = (extra, signed) =>
  generateAllEmbeds({
    creatorName: 'Lib',
    assetId: 'XRP',
    networkId: XRP_NET,
    target: { address: XRP_ADDR, destinationTag: '7' },
    signedProfile: signed,
    ...extra,
  });
const amountWarnings = (e) => e.warnings.filter((w) => /suggested amount/i.test(w));

test('no amount chosen in the form: the warning does not claim the signed amount replaces the 0.01 example', () => {
  const [w, ...rest] = amountWarnings(embeds({}, signedWith({ defaultAmountDecimal: '3' })));
  assert.equal(rest.length, 0);
  assert.match(w, /suggested amount of 3 XRP/);
  assert.match(w, /its own default \(no amount chosen\)/);
  assert.doesNotMatch(w, /0\.01/, 'the example amount is not the form value');
  assert.match(w, /Sign the profile again/);
});

test('an amount chosen in the form is named exactly', () => {
  const [w] = amountWarnings(embeds({ defaultAmountDecimal: '7.5' }, signedWith({ defaultAmountDecimal: '3' })));
  assert.match(w, /suggested amount of 3 XRP/);
  assert.match(w, /instead of 7\.5 XRP\./);
  assert.doesNotMatch(w, /no amount chosen/);
});

test('stablecoin example amount (10) is not named either when nothing is chosen', () => {
  const usdcSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'usdc',
      name: 'Lib',
      bio: '',
      targets: [{ assetId: 'USDC', networkId: 'eip155:1', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' }],
      preferredAsset: 'USDC',
      defaultAmountDecimal: '25',
      updatedAtIso: '2026-01-01T00:00:00.000Z',
    },
    generateCreatorKeypair().privateKeyHex
  );
  const [w] = amountWarnings(
    generateAllEmbeds({ creatorName: 'Lib', assetId: 'USDC', networkId: 'eip155:1', target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' }, signedProfile: usdcSigned })
  );
  assert.match(w, /suggested amount of 25 USDC/);
  assert.doesNotMatch(w, /instead of 10 USDC/);
});

test('the unchanged cases keep their wording: signed profile without an amount, matching amounts, nothing at all', () => {
  const [w] = amountWarnings(embeds({ defaultAmountDecimal: '4' }, signedWith({})));
  assert.match(w, /carries no suggested amount/);
  assert.match(w, /instead of 4 XRP/);
  assert.deepEqual(amountWarnings(embeds({ defaultAmountDecimal: '3' }, signedWith({ defaultAmountDecimal: '3' }))), []);
  assert.deepEqual(amountWarnings(embeds({}, signedWith({}))), []);
});
