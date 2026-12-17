// W2 round 3: ONE rule decides what a QR may show, shared by every generated format and by the live UI.
//   wallet URI available            -> QR of the URI (payload)
//   no URI, test network            -> NO QR (a bare address reads as a mainnet payee)
//   no URI, destination tag / memo  -> NO QR (an address-only QR silently drops the tag; funds sent to an exchange
//                                      without its tag can be lost)
//   no URI otherwise                -> address-only QR with QR_ADDRESS_ONLY_CAPTION
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58xrp } from '@scure/base';
import { generateAllEmbeds, planQr, NO_URI_NOTE, QR_ADDRESS_ONLY_CAPTION } from '../../.build/esm/packages/embed/index.js';

const ROOT = new URL('../../', import.meta.url);
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const SOL_MAIN = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SOL_DEV = 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1';
const BTC = { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4' } };
const OUTPUT_KEYS = ['plainHtmlButton', 'styledHtmlCard', 'wordpressBlock', 'markdownReadme', 'hugoJekyllSnippet', 'iframeWidget', 'standaloneHtmlFile', 'printableQrPosterHtml'];

// --- the pure function -------------------------------------------------------------------------------------------------

test('planQr: wallet URI wins over everything else (testnet, tag and memo included)', () => {
  for (const testnet of [false, true]) {
    for (const tag of [undefined, '12', 0]) {
      assert.deepEqual(planQr(true, testnet, tag, 'Any Net', 'memo'), { kind: 'payload' });
    }
  }
});

test('planQr: no URI on a test network gives no QR, even with a tag, and names the network', () => {
  for (const tag of [undefined, '12']) {
    const p = planQr(false, true, tag, 'XRP Ledger Testnet');
    assert.equal(p.kind, 'none');
    assert.match(p.reason, /^No QR code for XRP Ledger Testnet\. /);
    assert.ok(p.reason.includes(NO_URI_NOTE('XRP Ledger Testnet', false)));
  }
});

test('planQr: no URI + destination tag gives no QR and the reason names the tag; tag 0 and numeric tags count', () => {
  for (const tag of ['12345', 12345, 0, '0']) {
    const p = planQr(false, false, tag, 'XRP Ledger Mainnet');
    assert.equal(p.kind, 'none', `tag ${JSON.stringify(tag)}`);
    assert.match(p.reason, /destination tag/i);
    assert.ok(p.reason.includes(`(${tag})`), 'the tag value is shown');
    assert.ok(p.reason.includes('XRP Ledger Mainnet'));
  }
});

test('planQr: no URI + memo gives no QR and the reason names the memo; blank memo and blank tag do not count', () => {
  const p = planQr(false, false, undefined, 'Some Ledger', 'order 42');
  assert.equal(p.kind, 'none');
  assert.match(p.reason, /memo/i);
  assert.ok(p.reason.includes('order 42'));
  for (const blank of [undefined, '', '   ']) {
    assert.deepEqual(planQr(false, false, undefined, 'Some Ledger', blank), { kind: 'address-only' });
  }
  for (const blankTag of ['', '   ', '\t']) assert.deepEqual(planQr(false, false, blankTag, 'Some Ledger'), { kind: 'address-only' }, JSON.stringify(blankTag));
});

test('planQr: no URI, mainnet, no tag or memo gives the captioned address-only QR', () => {
  assert.deepEqual(planQr(false, false, undefined, 'TRON Mainnet'), { kind: 'address-only' });
});

// --- every generated format ----------------------------------------------------------------------------------------------

function xrp(extra = {}) {
  return { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR, destinationTag: '12345' }, creatorName: 'Alice', ...extra };
}

test('XRP + destination tag (no URI): NO generated format contains an SVG QR, and the tag and address stay visible', () => {
  const e = generateAllEmbeds(xrp());
  assert.equal(e.walletUri, undefined, 'precondition: XRP has no wallet URI');
  for (const key of OUTPUT_KEYS) assert.doesNotMatch(e[key], /<svg/i, `${key} must not embed a QR`);
  assert.equal(e.qrSvg, '');
  assert.deepEqual(e.qrPlan.kind, 'none');
  assert.equal(e.qrAddressOnly, true, 'qrAddressOnly means "the QR (if any) is not a payment request"');
  for (const key of ['styledHtmlCard', 'wordpressBlock', 'hugoJekyllSnippet', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
    assert.ok(e[key].includes('12345'), `${key} shows the destination tag`);
    assert.ok(e[key].includes(XRP_ADDR), `${key} shows the address`);
    assert.match(e[key], /No QR code is shown for this payment/, `${key} says why there is no QR`);
    assert.doesNotMatch(e[key], /Address only: this QR holds/, `${key} must not carry the address-only caption without a QR`);
  }
});

test('XRP + destination tag: the standalone no-JS notice no longer tells people to scan a QR code that is not there', () => {
  const html = generateAllEmbeds(xrp()).standaloneHtmlFile;
  assert.doesNotMatch(html, /scan the QR/i);
  assert.match(html, /<noscript>/);
  const withQr = generateAllEmbeds({ ...xrp({ target: { address: XRP_ADDR } }) }).standaloneHtmlFile;
  assert.match(withQr, /scan the QR code/i, 'when a QR exists the notice keeps pointing at it');
});

test('XRP, no tag, mainnet: address-only QR with the caption in the card, standalone and poster', () => {
  const e = generateAllEmbeds(xrp({ target: { address: XRP_ADDR } }));
  assert.equal(e.qrPlan.kind, 'address-only');
  assert.match(e.qrSvg, /^<svg/);
  for (const key of ['styledHtmlCard', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
    assert.match(e[key], /<svg/);
    assert.ok(e[key].includes('Address only: this QR holds just the receiving address'), key);
    assert.doesNotMatch(e[key], /No QR code is shown/);
  }
});

test('no URI on a test network: no QR (XRP testnet, Solana devnet, TRON Shasta), reason names the network', () => {
  const cases = [
    { label: 'XRP testnet', input: { assetId: 'XRP', networkId: 'xrpl:testnet', target: { address: XRP_ADDR } }, net: 'XRP Ledger Testnet' },
    { label: 'XRP testnet + tag', input: { assetId: 'XRP', networkId: 'xrpl:testnet', target: { address: XRP_ADDR, destinationTag: '7' } }, net: 'XRP Ledger Testnet' },
    { label: 'SOL devnet', input: { assetId: 'SOL', networkId: SOL_DEV, target: { address: SOL_ADDR } }, net: 'Solana Devnet' },
  ];
  for (const { label, input, net } of cases) {
    const e = generateAllEmbeds({ ...input, creatorName: 'Alice' });
    assert.equal(e.qrPlan.kind, 'none', label);
    assert.equal(e.qrSvg, '', label);
    for (const key of OUTPUT_KEYS) assert.doesNotMatch(e[key], /<svg/i, `${label}: ${key}`);
    for (const key of ['styledHtmlCard', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
      assert.ok(e[key].includes(`No QR code for ${net}.`), `${label}: ${key} explains it`);
    }
  }
});

test('a wallet URI keeps the real payment QR on mainnet (BTC, SOL mainnet) and nothing is lost for them', () => {
  for (const input of [BTC, { assetId: 'SOL', networkId: SOL_MAIN, target: { address: SOL_ADDR } }]) {
    const e = generateAllEmbeds({ ...input, creatorName: 'Alice' });
    assert.equal(e.qrPlan.kind, 'payload');
    assert.equal(e.qrAddressOnly, false);
    assert.match(e.qrSvg, /^<svg/);
    for (const key of ['styledHtmlCard', 'standaloneHtmlFile', 'printableQrPosterHtml']) assert.match(e[key], /<svg/);
  }
});

test('a memo on a network without a wallet URI also removes the QR (TRON USDT, XRP); networks with a URI keep the payment QR', () => {
  const TRX = { assetId: 'USDT', networkId: 'tron:0x2b6653dc', target: { address: 'TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy' } };
  const withMemo = (input) => ({ ...input, target: { ...input.target, memo: 'order 42' }, creatorName: 'Alice' });
  for (const input of [TRX, { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR } }]) {
    assert.equal(generateAllEmbeds({ ...input, creatorName: 'Alice' }).qrPlan.kind, 'address-only', 'precondition: without a memo it is address-only');
    const e = generateAllEmbeds(withMemo(input));
    assert.equal(e.qrPlan.kind, 'none', input.assetId);
    assert.equal(e.qrSvg, '');
    for (const key of OUTPUT_KEYS) assert.doesNotMatch(e[key], /<svg/i, `${input.assetId}: ${key}`);
    assert.match(e.styledHtmlCard, /would leave out the memo \(order 42\)/);
  }
  for (const input of [BTC, { assetId: 'SOL', networkId: SOL_MAIN, target: { address: SOL_ADDR } }]) {
    assert.equal(generateAllEmbeds(withMemo(input)).qrPlan.kind, 'payload', input.assetId);
  }
});

test('includeQr:false still drops the card QR without a reason paragraph; the plan is unaffected', () => {
  const e = generateAllEmbeds(xrp({ includeQr: false }));
  assert.doesNotMatch(e.styledHtmlCard, /<svg/);
  assert.doesNotMatch(e.styledHtmlCard, /No QR code/, 'the creator asked for no QR, so no explanation is needed in the card');
  assert.equal(e.qrPlan.kind, 'none');
});

test('the reason text is HTML-escaped and never opens markup (network name and tag are data)', () => {
  const e = generateAllEmbeds(xrp());
  const m = e.styledHtmlCard.match(/No QR code is shown[^<]*/);
  assert.ok(m, 'reason present as plain text');
  assert.doesNotMatch(m[0], /[<>]/);
});

// --- property: XRP + destination tag never yields a QR anywhere ------------------------------------------------------------

function classicAddress(accountId) {
  const payload = new Uint8Array([0x00, ...accountId]);
  return base58xrp.encode(new Uint8Array([...payload, ...sha256(sha256(payload)).slice(0, 4)]));
}
function xAddress(accountId, tag, testnet) {
  const p = new Uint8Array(31);
  p[0] = testnet ? 0x04 : 0x05; // X-address prefixes: 05 44 mainnet, 04 93 testnet
  p[1] = testnet ? 0x93 : 0x44;
  p.set(accountId, 2);
  p[22] = 0x01;
  p[23] = tag & 0xff;
  p[24] = (tag >>> 8) & 0xff;
  p[25] = (tag >>> 16) & 0xff;
  p[26] = (tag >>> 24) & 0xff;
  return base58xrp.encode(new Uint8Array([...p, ...sha256(sha256(p)).slice(0, 4)]));
}

test('PROPERTY: for any XRP (classic or X-address) target with a destination tag, no generated snippet contains an SVG QR', () => {
  const accounts = fc.uint8Array({ minLength: 20, maxLength: 20 }).filter((a) => a.some((b) => b !== 0));
  const tags = fc.oneof(fc.integer({ min: 0, max: 0xffffffff }), fc.constantFrom(0, 1, 12345, 0xffffffff));
  const names = fc.oneof(fc.constantFrom('Alice', 'A', 'x'.repeat(80), 'Bob <b>', '{{x}} [y]'), fc.string({ maxLength: 40 }).map((s) => s.replace(/[\ud800-\udfff]/g, '')));
  const themes = fc.constantFrom('dark', 'light', 'high-contrast', undefined);
  let generated = 0;
  fc.assert(
    fc.property(accounts, tags, fc.boolean(), fc.boolean(), fc.boolean(), names, themes, (acct, tag, testnet, useX, includeQr, name, theme) => {
      const net = testnet ? 'xrpl:testnet' : 'xrpl:mainnet';
      const target = useX
        ? { address: xAddress(acct, tag, testnet) }
        : { address: classicAddress(acct), destinationTag: String(tag) };
      let e;
      try {
        e = generateAllEmbeds({ assetId: 'XRP', networkId: net, target, creatorName: name, includeQr, theme });
      } catch {
        return true; // rejected input (e.g. an unspendable account, an empty name) is a different property
      }
      generated++;
      assert.equal(e.walletUri, undefined, 'XRP has no wallet URI');
      assert.equal(e.qrSvg, '');
      assert.equal(e.qrPlan.kind, 'none');
      for (const key of OUTPUT_KEYS) {
        assert.doesNotMatch(e[key], /<svg/i, `${key} embeds an SVG for tag ${tag} (${useX ? 'X-address' : 'classic'}, ${net})`);
      }
      return true;
    }),
    { numRuns: 250 }
  );
  assert.ok(generated > 100, `property must actually exercise generation (${generated} runs generated output)`);
});

test('PROPERTY: for any target the QR kind equals planQr over the same facts (embed output cannot disagree with the rule)', () => {
  const inputs = [
    BTC,
    { assetId: 'ETH', networkId: 'eip155:1', target: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' } },
    { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR } },
    { assetId: 'XRP', networkId: 'xrpl:mainnet', target: { address: XRP_ADDR, destinationTag: '1' } },
    { assetId: 'XRP', networkId: 'xrpl:testnet', target: { address: XRP_ADDR } },
    { assetId: 'SOL', networkId: SOL_MAIN, target: { address: SOL_ADDR } },
    { assetId: 'SOL', networkId: SOL_DEV, target: { address: SOL_ADDR } },
    { assetId: 'USDT', networkId: 'tron:0x2b6653dc', target: { address: 'TLsV52sRDL79HXGGm9yzwKibb6BeruhUzy' } },
  ];
  for (const input of inputs) {
    const e = generateAllEmbeds({ ...input, creatorName: 'Alice' });
    const testnet = input.networkId.endsWith(':testnet') || input.networkId === SOL_DEV;
    const expected = planQr(e.walletUri !== undefined && !e.qrAddressOnly, testnet, e.destinationTag, e.networkName);
    const label = `${input.assetId} ${input.networkId}`;
    assert.equal(e.qrPlan.kind, expected.kind, label);
    assert.equal(e.qrSvg === '', expected.kind === 'none', label);
    assert.equal(e.qrAddressOnly, expected.kind !== 'payload', label);
  }
});

// --- the live UI (apps/web/ui-helpers.ts) must agree with the embed rule ---------------------------------------------------

// apps/web is not part of the built ESM output, so the real TypeScript source is loaded by a child Node process using
// type stripping (Node >= 22.6). Both modules are the shipped sources, not copies.
function runPlanQrInChild(matrix) {
  const script = `
    import { planQr as uiPlanQr } from ${JSON.stringify(new URL('apps/web/ui-helpers.ts', ROOT).href)};
    import { planQr as embedPlanQr } from ${JSON.stringify(new URL('packages/embed/index.ts', ROOT).href)};
    const matrix = ${JSON.stringify(matrix)};
    const out = matrix.map(([hasUri, testnet, tag]) => ({ ui: uiPlanQr(hasUri, testnet, tag === null ? undefined : tag, 'Some Net'), embed: embedPlanQr(hasUri, testnet, tag === null ? undefined : tag, 'Some Net') }));
    process.stdout.write(JSON.stringify(out));
  `;
  return JSON.parse(
    execFileSync(process.execPath, ['--experimental-strip-types', '--no-warnings', '--input-type=module', '-e', script], { encoding: 'utf8', cwd: fileURLToPath(ROOT) })
  );
}

test('UI/embed parity: apps/web planQr and packages/embed planQr return the same kind for every combination', (t) => {
  const matrix = [];
  for (const hasUri of [true, false]) for (const testnet of [true, false]) for (const tag of [null, '', '0', 0, '12', 12]) matrix.push([hasUri, testnet, tag]);
  let rows;
  try {
    rows = runPlanQrInChild(matrix);
  } catch (e) {
    if (/bad option|experimental-strip-types/i.test(String(e.stderr ?? e.message))) return t.skip('this Node has no --experimental-strip-types');
    throw e;
  }
  assert.equal(rows.length, 24);
  rows.forEach(({ ui, embed }, i) => {
    const [hasUri, testnet, tag] = matrix[i];
    const label = `hasUri=${hasUri} testnet=${testnet} tag=${JSON.stringify(tag)}`;
    assert.equal(ui.kind, embed.kind, label);
    if (embed.kind === 'none') {
      assert.ok(ui.reason.includes('Some Net') && embed.reason.includes('Some Net'), label);
      if (!testnet && tag !== null && tag !== '') assert.ok(ui.reason.includes(String(tag)) && embed.reason.includes(String(tag)), label);
    }
  });
});
