// Round 3, payee track: checkout and Studio state never outlives the payee it came with, whichever entry path replaces it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { XRP_NET, SOL_NET, deepText, prepare } from './w10r2-flow-helpers.mjs';
import { ENTRY, RICH, RICH_TRACES, banner, checkout, open, pickCoin, studio } from './w10r3-payee-helpers.mjs';

const BOB_XRP = 'rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh';
const BOB_ETH = '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359';
const sleep = () => new Promise((r) => setTimeout(r, 0));

/** Bob with nothing optional (the case where the payee before could shine through) and Bob with everything, same and other coin. */
const BOBS = {
  'bare, same coin': { name: 'Bob', targets: [{ assetId: 'XRP', networkId: XRP_NET, address: BOB_XRP }] },
  'full, same coin': { name: 'Bob', amount: '12.5', targets: [{ assetId: 'XRP', networkId: XRP_NET, address: BOB_XRP, destinationTag: '4', memo: 'bobmemo' }] },
  'bare, other coin': { name: 'Bob', targets: [{ assetId: 'ETH', networkId: 'eip155:1', address: BOB_ETH }] },
};

async function run(steps) {
  const h = open();
  for (const [i, [via, payee]] of steps.entries()) {
    await ENTRY[via](h, payee);
    if (i < steps.length - 1) {
      // Leave everything on the page that a careless switch could keep: a prepared request and both links.
      prepare(h);
      h.click('request-link-btn');
      h.click('share-hash-btn');
      await sleep();
    }
  }
  const onArrival = { checkout: checkout(h), studio: studio(h), banner: banner(h) };
  prepare(h);
  return { h, onArrival, prepared: checkout(h) };
}

for (const [from] of Object.entries(ENTRY)) {
  for (const [to] of Object.entries(ENTRY)) {
    test(`payee switch: ${from} -> ${to} leaves nothing of the first payee`, async () => {
      for (const [kind, bob] of Object.entries(BOBS)) {
        const fresh = await run([[to, bob]]);
        const after = await run([[from, RICH], [to, bob]]);
        const why = `${kind}: `;
        assert.deepEqual(after.onArrival.checkout, fresh.onArrival.checkout, `${why}the checkout equals the one of a fresh page`);
        assert.deepEqual(after.prepared, fresh.prepared, `${why}so does the prepared request`);
        assert.doesNotMatch(JSON.stringify([after.onArrival.checkout, after.prepared]), RICH_TRACES, why);
        assert.doesNotMatch(after.onArrival.banner, RICH_TRACES, `${why}banner`);
        if (to === 'dropdown') continue; // The menu only moves the checkout; the Studio form is still the first payee's own.
        assert.deepEqual(after.onArrival.studio, fresh.onArrival.studio, `${why}the Studio equals the one of a fresh page`);
        if (to === 'Load into Donor Checkout') continue; // The Studio's own target list is not what this button replaces.
        // A plain payment link never touches the creator's own list, a profile link only fills an empty one; every other path
        // replaces it whole.
        const before = await run([[from, RICH]]);
        const plain = to === 'query link' || to === 'fragment link' || (/profile$/.test(to) && deepText(before.h, 'studio-targets-list') !== '');
        const expected = plain ? before : fresh;
        assert.equal(deepText(after.h, 'studio-targets-list'), deepText(expected.h, 'studio-targets-list'), `${why}target list`);
        if (!plain) assert.doesNotMatch(deepText(after.h, 'studio-targets-list'), RICH_TRACES, `${why}target list`);
        // The coin menu cannot reach the first payee either.
        pickCoin(after.h, 'SOL');
        assert.match(prepare(after.h), /There is no SOL receiving address/, why);
        after.h.click('request-link-btn');
        after.h.click('share-hash-btn');
        await sleep();
        assert.notEqual(after.h.el('request-link-output').value, '', why);
        assert.doesNotMatch(decodeURIComponent(after.h.el('request-link-output').value), RICH_TRACES, `${why}request link`);
      }
    });
  }
}

test('payee switch: each path shows the amount, memo and tag its own source carries', async () => {
  const bob = BOBS['full, same coin'];
  for (const via of ['query link', 'fragment link', 'signed profile', 'unsigned profile', 'signed vault restore']) {
    const { onArrival, prepared } = await run([['fragment link', RICH], [via, bob]]);
    assert.equal(onArrival.checkout.amount, '12.5', via);
    assert.equal(onArrival.studio['default-amount'], '12.5', via);
    assert.match(onArrival.checkout.tag, /: 4$/, via);
    assert.match(prepared.review, /12\.5 XRP.*bobmemo/s, via);
    assert.equal(onArrival.checkout.verified, via.startsWith('signed'), via);
  }
});

test('payee switch: a target kept in the Studio list is only ever offered under the name it was published with', async () => {
  const { h } = await run([['signed profile', RICH], ['Load into Donor Checkout', BOBS['bare, other coin']]]);
  assert.equal(checkout(h).name, 'Bob');
  pickCoin(h, 'SOL');
  const c = checkout(h);
  assert.equal(c.address, RICH.targets[1].address);
  assert.equal(c.name, 'Alicexx', 'never this address under Bob');
  assert.equal(c.verified, true, 'and it is exactly what the profile signed');
  assert.equal(h.el('donate-network').value, SOL_NET);
});
