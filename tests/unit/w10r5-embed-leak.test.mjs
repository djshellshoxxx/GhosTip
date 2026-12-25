// Round 5, S7: what "Generate Widget" publishes. With a target list of their own, the creator's code and downloads must hold
// that list and the form, and nothing of a link opened before. Runs apps/web/main.ts bundled from SOURCE.
import test from 'node:test';
import assert from 'node:assert/strict';
import { BTC_NET, ETH_NET, SOL_NET, XRP_NET, BTC_ADDR, ETH_ADDR, SOL_ADDR, importProfile, link, studioPayee, type } from './w10r2-flow-helpers.mjs';
import { hashFor, open, profileOf, signDoc } from './w10r3-payee-helpers.mjs';
import { embeds, mine, sign } from './w10r5-helpers.mjs';

const OWN = [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }, { assetId: 'SOL', networkId: SOL_NET, address: SOL_ADDR, memo: 'mine-1' }];
const EVIL_XRP = 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh';
const EVIL_SOL = 'So11111111111111111111111111111111111111112';
// The tag is anchored: the generated code holds a random hex key fingerprint, in which a bare 987654 can occur by chance.
const TRACES = /rEb8TK3gBgk5|So1111111|(?<![0-9A-Za-z])987654(?![0-9A-Za-z])|EVIL-999|Mallory/;
const LINKS = {
  'payment link': link('XRP', XRP_NET, EVIL_XRP, '&tag=987654&memo=EVIL-999&name=Mallory'),
  'profile link': hashFor(profileOf({ name: 'Mallory', targets: [{ assetId: 'XRP', networkId: XRP_NET, address: EVIL_XRP, destinationTag: '987654', memo: 'EVIL-999' }, { assetId: 'SOL', networkId: SOL_NET, address: EVIL_SOL }] })),
};

for (const [kind, hash] of Object.entries(LINKS)) {
  test(`S7: a ${kind} opened over the creator's own list leaves no address, tag or memo in the generated widget`, async () => {
    for (const prof of [mine(OWN), signDoc(mine(OWN))]) {
      const h = open();
      await importProfile(h, prof);
      h.setHash(hash);
      studioPayee(h, 'ETH', ETH_NET, ETH_ADDR);
      type(h, 'studio-name', 'Real');
      type(h, 'studio-bio', '');
      for (const made of [embeds(h), (sign(h), embeds(h))]) {
        assert.ok(made.profiles.length > 0, 'the iframe profile was decoded');
        for (const p of made.profiles) {
          assert.deepEqual(p.targets.map((t) => [t.address, t.destinationTag, t.memo]), [[ETH_ADDR, undefined, undefined], [BTC_ADDR, undefined, undefined], [SOL_ADDR, undefined, 'mine-1']]);
        }
        assert.doesNotMatch(made.all, TRACES);
      }
    }
  });
}
