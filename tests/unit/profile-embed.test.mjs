import test from 'node:test';
import assert from 'node:assert/strict';

import {
  generateCreatorKeypair,
  signCreatorProfile,
  verifySignedProfile,
  rotateCreatorKey,
  encodeProfileToHash,
  decodeProfileFromHash,
} from '../../.build/esm/packages/profile/index.js';

import {
  generateQrSvg,
  generateAllEmbeds,
} from '../../.build/esm/packages/embed/index.js';

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';

test('Ed25519 profile signing, verification, tamper rejection, and key rotation chain', () => {
  const kp1 = generateCreatorKeypair();
  const profile = {
    schema: 'ghostip.profile.v1',
    id: 'creator-alice',
    name: 'Alice Dev',
    bio: 'Open-source privacy tools.',
    targets: [
      { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_ADDR },
      { assetId: 'USDC', networkId: 'eip155:1', address: ETH_ADDR },
    ],
    presets: ['0.001', '0.01', '0.05'],
    theme: 'midnight-cipher',
    updatedAtIso: '2026-12-09T12:00:00Z',
  };

  const signed = signCreatorProfile(profile, kp1.privateKeyHex);
  const v1 = verifySignedProfile(signed);
  assert.equal(v1.valid, true, v1.error);
  assert.equal(v1.activePublicKeyHex, kp1.publicKeyHex);
  assert.equal(v1.genesisPublicKeyHex, kp1.publicKeyHex);

  // Tamper receiving address -> MUST FAIL verification
  const tampered = structuredClone(signed);
  tampered.profile.targets[0].address = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
  assert.equal(verifySignedProfile(tampered).valid, false);

  // Rotate key kp1 -> kp2
  const kp2 = generateCreatorKeypair();
  const rotated = rotateCreatorKey(signed, kp1.privateKeyHex, kp2.publicKeyHex, kp2.privateKeyHex, 'Scheduled annual rotation');
  const v2 = verifySignedProfile(rotated);
  assert.equal(v2.valid, true, v2.error);
  assert.equal(v2.activePublicKeyHex, kp2.publicKeyHex);
  assert.equal(v2.genesisPublicKeyHex, kp1.publicKeyHex);
  assert.equal(v2.rotationCount, 1);

  // Forged rotation certificate signed by attacker key -> MUST FAIL
  const attacker = generateCreatorKeypair();
  const forged = structuredClone(rotated);
  forged.rotations[0].newPublicKeyHex = attacker.publicKeyHex;
  assert.equal(verifySignedProfile(forged).valid, false);
});

test('URL hash profile export/import roundtrips cleanly and strips any privateKey field', () => {
  const hash = encodeProfileToHash({
    schema: 'ghostip.profile.v1',
    id: 'creator-1',
    name: 'Bob',
    bio: 'Crypto builder',
    privateKeyHex: 'SHOULD_NEVER_EXPORT',
    targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_ADDR }],
    updatedAtIso: '2026-12-09T12:00:00Z',
  });
  assert.ok(!hash.includes('SHOULD_NEVER_EXPORT'));
  const decoded = decodeProfileFromHash(hash);
  assert.equal(decoded.name, 'Bob');
  assert.equal('privateKeyHex' in decoded, false);
});

test('offline SVG QR generator produces accessible vector SVG with zero remote URLs and safe escaping', () => {
  const svg = generateQrSvg(`bitcoin:${BTC_ADDR}?amount=0.01`, 'Donate <script>alert(1)</script>');
  assert.match(svg, /^<svg\b/);
  assert.doesNotMatch(svg, /<script>/i);
  assert.doesNotMatch(svg, /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i);
  assert.match(svg, /role="img"/);
  assert.match(svg, /&lt;script&gt;/);
});

test('one-address embed generator validates addresses, blocks XSS/malicious URLs, and emits all 7 embed modes + printable poster', () => {
  // Reject invalid BTC address
  assert.throws(() =>
    generateAllEmbeds({
      creatorName: 'Alice',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      target: { address: 'not-a-btc-address' },
    })
  );

  // Reject javascript: hostedOrigin
  assert.throws(() =>
    generateAllEmbeds({
      creatorName: 'Alice',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      target: { address: BTC_ADDR },
      hostedOrigin: 'javascript:alert(1)',
    })
  );

  const embeds = generateAllEmbeds({
    creatorName: 'Alice <img src=x onerror=alert(1)>',
    bio: 'Privacy researcher & dev',
    assetId: 'USDC',
    networkId: 'eip155:1',
    target: { address: ETH_ADDR },
    defaultAmountDecimal: '10',
    accentColor: '#88ebbf',
    hostedOrigin: 'https://djshellshoxxx.github.io/GhosTip',
  });

  // XSS strictly escaped across all HTML outputs (no raw HTML element tags injected)
  for (const html of [
    embeds.plainHtmlButton,
    embeds.styledHtmlCard,
    embeds.wordpressBlock,
    embeds.hugoJekyllSnippet,
    embeds.iframeWidget,
    embeds.standaloneHtmlFile,
    embeds.printableQrPosterHtml,
  ]) {
    assert.doesNotMatch(html, /<img\b/i);
    assert.doesNotMatch(html, /<script[^>]*>alert/i);
  }
  assert.match(embeds.plainHtmlButton, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.doesNotMatch(embeds.markdownReadme, /shields\.io/i);

  // Verify token contract & exact network present on USDC card and standalone file
  assert.match(embeds.styledHtmlCard, /0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/);
  assert.match(embeds.styledHtmlCard, /Ethereum Mainnet/);
  assert.match(embeds.wordpressBlock, /<!-- wp:html -->/);
  assert.match(embeds.markdownReadme, /0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/);
  assert.match(embeds.iframeWidget, /sandbox="allow-scripts allow-popups"/);
  assert.match(embeds.iframeWidget, /referrerpolicy="no-referrer"/);
  assert.match(embeds.iframeWidget, /widget\.html#/);

  // Standalone downloadable HTML has strict CSP with hash-pinned inline script (no unsafe-inline script, no remote CDN)
  assert.match(embeds.standaloneHtmlFile, /Content-Security-Policy/);
  assert.match(embeds.standaloneHtmlFile, /connect-src 'none'/);
  assert.doesNotMatch(embeds.standaloneHtmlFile, /script-src[^"]*unsafe-inline/);
  assert.doesNotMatch(embeds.standaloneHtmlFile, /fonts\.googleapis\.com|unpkg\.com|jsdelivr\.net|cdnjs\./i);
  assert.match(embeds.printableQrPosterHtml, /@media print/);
});
