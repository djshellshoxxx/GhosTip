// w10 #13: widget.html must follow the URL fragment. A same-document navigation (a pasted #profile= for another creator)
// fires `hashchange` and no page load, so without a listener the widget keeps showing the previous creator's address.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHarness, widgetSource } from './w10-share-links-harness.mjs';
import { encodeProfileToHash } from '../../.build/esm/packages/profile/index.js';

const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
const BTC_A = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const profile = (name, address) => encodeProfileToHash({ schema: 'ghostip.profile.v1', name, bio: '', targets: [{ assetId: 'BTC', networkId: BTC_NET, address }] });

test('w10 #13: the widget registers a hashchange listener and reloads when the fragment changes', () => {
  const h = createHarness(widgetSource(), { hash: `#profile=${profile('Alice', BTC_A)}` });
  assert.equal(h.el('w-address').textContent, BTC_A);
  assert.ok(h.windowListenerTypes().includes('hashchange'), 'window hashchange listener');
  assert.equal(h.reloads.length, 0, 'no reload on first load');
  h.setHash(`#profile=${profile('Mallory', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq')}`);
  assert.equal(h.reloads.length, 1, 'the page reloads so the new fragment is verified and shown');
});

test('w10 #13: the "no profile" and "rejected profile" states also follow the URL', () => {
  const none = createHarness(widgetSource(), { hash: '' });
  assert.match(none.el('w-sig').textContent, /NO PROFILE/);
  assert.ok(none.windowListenerTypes().includes('hashchange'));
  none.setHash(`#profile=${profile('Alice', BTC_A)}`);
  assert.equal(none.reloads.length, 1);

  const bad = createHarness(widgetSource(), { hash: '#profile=%%%not-base64' });
  assert.match(bad.el('w-sig').textContent, /INVALID/);
  assert.ok(bad.windowListenerTypes().includes('hashchange'));
});
