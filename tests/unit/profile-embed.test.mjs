import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base58xrp, base64urlnopad, hex, utf8 } from '@scure/base';

import {
  generateCreatorKeypair,
  signCreatorProfile,
  verifySignedProfile,
  rotateCreatorKey,
  encodeProfileToHash,
  decodeProfileFromHash,
  canonicalJson,
} from '../../.build/esm/packages/profile/index.js';

import {
  generateQrSvg,
  generateAllEmbeds,
  escapeMarkdown,
  generateSignedBadgeSvg,
} from '../../.build/esm/packages/embed/index.js';

const BTC_ADDR = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';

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

test('escapeMarkdown, generateSignedBadgeSvg, and multi-target signed iframe embeds prevent spoofing and XSS', () => {
  const escaped = escapeMarkdown('Alice](https://phish.example) <script>alert(1)</script>');
  assert.ok(!escaped.includes('](https://phish.example)'));
  assert.ok(!escaped.includes('<script>'));

  const badge = generateSignedBadgeSvg({
    creatorName: 'Bob <svg onload=alert(1)>',
    assetId: 'XMR',
    networkName: 'Monero Mainnet',
    verifiedSigned: true,
    accentColor: 'javascript:alert(1)',
  });
  assert.match(badge, /^<svg /);
  // No fingerprint was supplied, so nothing backs a "signed" claim: the neutral label only (the signed case is next).
  assert.match(badge, />CRYPTO SUPPORT TARGET</);
  assert.doesNotMatch(badge, /SIGNED/);
  assert.match(
    generateSignedBadgeSvg({ creatorName: 'Bob', assetId: 'XMR', networkName: 'Monero Mainnet', verifiedSigned: true, keyFingerprint: 'ab12cd34…ef56ab78' }),
    /ED25519 SIGNED CREATOR · KEY ab12cd34…ef56ab78/
  );
  assert.match(badge, /#88ebbf/);
  assert.ok(!badge.includes('<svg onload'));

  const kp = generateCreatorKeypair();
  const profile = {
    schema: 'ghostip.profile.v1',
    id: 'multi-creator',
    name: 'Multi Creator',
    bio: 'Supports multiple chains.',
    targets: [
      { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_ADDR },
      { assetId: 'ETH', networkId: 'eip155:1', address: ETH_ADDR },
    ],
    presets: ['0.01', '0.05'],
    theme: 'dark',
    updatedAtIso: '2026-12-09T12:00:00Z',
  };
  const signed = signCreatorProfile(profile, kp.privateKeyHex);
  const embeds = generateAllEmbeds({
    creatorName: 'Multi Creator',
    bio: 'Supports multiple chains.',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
    signedProfile: signed,
    extraTargets: [{ assetId: 'ETH', networkId: 'eip155:1', address: ETH_ADDR }],
  });
  const srcMatch = embeds.iframeWidget.match(/src="[^"]*widget\.html(#[^"]+)"/);
  assert.ok(srcMatch);
  const decoded = decodeProfileFromHash(srcMatch[1]);
  assert.equal(decoded.schema, 'ghostip.signed-profile.v1');
  assert.equal(decoded.profile.targets.length, 2);
  assert.equal(verifySignedProfile(decoded).valid, true);
});

test('verifySignedProfile and decodeProfileFromHash reject cyclic rotations, invalid timestamps, and prototype pollution', () => {
  const kp1 = generateCreatorKeypair();
  const kp2 = generateCreatorKeypair();
  const profile = {
    schema: 'ghostip.profile.v1',
    id: 'rot-test',
    name: 'Rotator',
    bio: 'Key rotation test.',
    targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_ADDR }],
    presets: ['0.01'],
    theme: 'dark',
    updatedAtIso: '2026-12-09T12:00:00Z',
  };
  const signed1 = signCreatorProfile(profile, kp1.privateKeyHex);
  const signed2 = rotateCreatorKey(signed1, kp1.privateKeyHex, kp2.publicKeyHex, kp2.privateKeyHex, 'Routine rotation');
  assert.equal(verifySignedProfile(signed2).valid, true);

  // Tampered/backdated timestamp rejected
  const backDateSigned = structuredClone(signed2);
  backDateSigned.rotations[0].rotatedAtIso = 'not-a-timestamp';
  assert.equal(verifySignedProfile(backDateSigned).valid, false);

  // Cyclic rotation (rotating back to kp1) rejected specifically as cyclic
  const cyclic = rotateCreatorKey(signed2, kp2.privateKeyHex, kp1.publicKeyHex, kp1.privateKeyHex, 'Cyclic rollback');
  const cyclicRes = verifySignedProfile(cyclic);
  assert.equal(cyclicRes.valid, false);
  assert.match(cyclicRes.error, /cyclic/i);

  // Prototype pollution JSON inside #profile= throws
  const b64url = Buffer.from('{"schema":"ghostip.profile-hash.v1","__proto__":{"polluted":true}}').toString('base64url');
  assert.throws(() => decodeProfileFromHash('#profile=' + b64url));
});

test('verifySignedProfile and decodeProfileFromHash reject BiDi, extra-field injection, rotation-reason BiDi, and prototype keys with valid name', () => {
  const kp1 = generateCreatorKeypair();
  const kp2 = generateCreatorKeypair();
  const baseProfile = {
    schema: 'ghostip.profile.v1',
    id: 'canon-test',
    name: 'Alice Dev',
    bio: 'Clean bio',
    targets: [{ assetId: 'ETH', networkId: 'eip155:1', address: ETH_ADDR }],
    updatedAtIso: '2026-12-09T12:00:00Z',
  };
  const signed = signCreatorProfile(baseProfile, kp1.privateKeyHex);
  assert.equal(verifySignedProfile(signed).valid, true);

  // BiDi \u202E injected in signed.profile.name (would normalize to same clean digest if canonical check is missing!)
  const bidiProfile = structuredClone(signed);
  bidiProfile.profile.name = 'Alice Dev\u202E';
  const bidiRes = verifySignedProfile(bidiProfile);
  assert.equal(bidiRes.valid, false);
  assert.match(bidiRes.error, /unnormalized|bidi|extra fields/i);
  const bidiHash = base64urlnopad.encode(utf8.decode(JSON.stringify(bidiProfile)));
  assert.throws(() => decodeProfileFromHash('#profile=' + bidiHash));

  // Unauthenticated extra field injected in signed.profile
  const extraFieldProfile = structuredClone(signed);
  extraFieldProfile.profile.extraEvil = 'https://evil.example';
  const extraRes = verifySignedProfile(extraFieldProfile);
  assert.equal(extraRes.valid, false);
  const extraHash = base64urlnopad.encode(utf8.decode(JSON.stringify(extraFieldProfile)));
  assert.throws(() => decodeProfileFromHash('#profile=' + extraHash));

  // Unnormalized lowercase EVM address inside signed.profile
  const unnormProfile = structuredClone(signed);
  unnormProfile.profile.targets[0].address = ETH_ADDR.toLowerCase();
  assert.equal(verifySignedProfile(unnormProfile).valid, false);

  // BiDi \u202E inside rotation certificate reason (even with valid old-key signature)
  const rotUnsigned = {
    schema: 'ghostip.key-rotation.v1',
    oldPublicKeyHex: kp1.publicKeyHex,
    newPublicKeyHex: kp2.publicKeyHex,
    rotatedAtIso: '2026-12-10T00:00:00Z',
    reason: 'Routine\u202ERotation',
  };
  const rotSig = hex.encode(
    ed25519.sign(
      sha256(utf8.decode('GhosTip-KeyRotation-v1:' + canonicalJson(rotUnsigned))),
      hex.decode(kp1.privateKeyHex)
    )
  );
  const dirtyRotSigned = signCreatorProfile(
    { ...baseProfile, updatedAtIso: '2026-12-10T00:00:00Z' },
    kp2.privateKeyHex,
    [{ ...rotUnsigned, signatureByOldKeyHex: rotSig }]
  );
  const dirtyRotRes = verifySignedProfile(dirtyRotSigned);
  assert.equal(dirtyRotRes.valid, false);
  assert.match(dirtyRotRes.error, /reason/i);

  // Prototype pollution with valid name must still throw
  const protoWithName = Buffer.from('{"name":"Bob","__proto__":{"polluted":true}}').toString('base64url');
  assert.throws(() => decodeProfileFromHash('#profile=' + protoWithName), /prototype-pollution/i);
  const ctorWithName = Buffer.from('{"name":"Bob","constructor":{"prototype":{"polluted":true}}}').toString('base64url');
  assert.throws(() => decodeProfileFromHash('#profile=' + ctorWithName), /prototype-pollution/i);
  assert.equal(({}).polluted, undefined);

  // Extra outer or cert fields are rejected by verifySignedProfile & decodeProfileFromHash; valid decoded signed profiles contain only allowlisted keys
  const rotated = rotateCreatorKey(signed, kp1.privateKeyHex, kp2.publicKeyHex, kp2.privateKeyHex, 'Annual rotation');
  const bloatedOuter = { ...rotated, unexpectedTopField: 'should-be-rejected' };
  assert.equal(verifySignedProfile(bloatedOuter).valid, false);
  assert.throws(() => decodeProfileFromHash('#profile=' + base64urlnopad.encode(utf8.decode(JSON.stringify(bloatedOuter)))));
  const bloatedCert = {
    ...rotated,
    rotations: [{ ...rotated.rotations[0], unexpectedCertField: 'should-be-rejected' }],
  };
  assert.equal(verifySignedProfile(bloatedCert).valid, false);
  assert.throws(() => decodeProfileFromHash('#profile=' + base64urlnopad.encode(utf8.decode(JSON.stringify(bloatedCert)))));

  const validHash = encodeProfileToHash(rotated);
  const decodedClean = decodeProfileFromHash('#profile=' + validHash);
  assert.deepEqual(Object.keys(decodedClean).sort(), [
    'chainSignatureHex',
    'profile',
    'profileDigestHex',
    'publicKeyHex',
    'rotations',
    'schema',
    'signatureHex',
  ]);
  assert.deepEqual(Object.keys(decodedClean.rotations[0]).sort(), [
    'newPublicKeyHex',
    'newSignatureHex',
    'oldPublicKeyHex',
    'profileId',
    'reason',
    'rotatedAtIso',
    'schema',
    'signatureByOldKeyHex',
  ]);
});

test('embeds enforce RFC 3986 Markdown URL safety, WCAG contrast ink, light-theme tag contrast, exact signed tag match, and standalone enhancements', () => {
  // 1. Markdown parentheses breakout prevented via RFC 3986 encoding (%29)
  const mdInject = generateAllEmbeds({
    creatorName: 'Alice) [Evil](https://evil.example)',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
  });
  assert.match(mdInject.markdownReadme, /name=Alice%29%20%5BEvil%5D%28https%3A%2F%2Fevil\.example%29/);
  assert.doesNotMatch(mdInject.markdownReadme, /\]\(https:\/\/evil\.example\)/);

  // 2. Dark accentColor '#112233' uses '#ffffff' button ink vs '#88ebbf' uses '#071b16'
  const darkAccent = generateAllEmbeds({
    creatorName: 'Dark Accent',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
    accentColor: '#112233',
  });
  assert.match(darkAccent.plainHtmlButton, /background:#112233;color:#ffffff/);
  assert.match(darkAccent.styledHtmlCard, /background:#112233;color:#ffffff/);
  assert.match(darkAccent.standaloneHtmlFile, /background:#112233;color:#ffffff/);

  const lightAccent = generateAllEmbeds({
    creatorName: 'Light Accent',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
    accentColor: '#88ebbf',
  });
  assert.match(lightAccent.plainHtmlButton, /background:#88ebbf;color:#071b16/);
  assert.match(lightAccent.styledHtmlCard, /background:#88ebbf;color:#071b16/);
  assert.match(lightAccent.standaloneHtmlFile, /background:#88ebbf;color:#071b16/);

  // 3. Light theme tagRow uses accessible '#7c5200'
  const lightTag = generateAllEmbeds({
    creatorName: 'XRP Light',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '777' },
    theme: 'light',
  });
  assert.match(lightTag.styledHtmlCard, /color:#7c5200/);

  // 4. Signed profile exact destinationTag equality check in generateAllEmbeds
  const kpXrp = generateCreatorKeypair();
  const signedXrp = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'xrp-creator',
      name: 'XRP Creator',
      bio: 'Tagged XRP creator.',
      targets: [{ assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, destinationTag: '12345' }],
      updatedAtIso: '2026-12-09T12:00:00Z',
    },
    kpXrp.privateKeyHex
  );
  assert.throws(() =>
    generateAllEmbeds({
      creatorName: 'XRP Creator',
      assetId: 'XRP',
      networkId: 'xrpl:mainnet',
      target: { address: XRP_ADDR },
      signedProfile: signedXrp,
    })
  );
  assert.throws(() =>
    generateAllEmbeds({
      creatorName: 'XRP Creator',
      assetId: 'XRP',
      networkId: 'xrpl:mainnet',
      target: { address: XRP_ADDR, destinationTag: '99999' },
      signedProfile: signedXrp,
    })
  );
  const matchedXrp = generateAllEmbeds({
    creatorName: 'XRP Creator',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '12345' },
    signedProfile: signedXrp,
  });
  assert.equal(matchedXrp.destinationTag, 12345);

  // 5. Standalone HTML contains <noscript>, signed key fingerprint, and <details> additional targets while keeping single <svg role="img">
  const kpMulti = generateCreatorKeypair();
  const signedMulti = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'multi-standalone',
      name: 'Multi Standalone',
      bio: 'Multi-asset creator.',
      targets: [
        { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_ADDR },
        { assetId: 'USDC', networkId: 'eip155:1', address: ETH_ADDR },
      ],
      updatedAtIso: '2026-12-09T12:00:00Z',
    },
    kpMulti.privateKeyHex
  );
  const multiEmbeds = generateAllEmbeds({
    creatorName: 'Multi Standalone',
    bio: 'Multi-asset creator.',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    target: { address: BTC_ADDR },
    signedProfile: signedMulti,
  });
  assert.match(multiEmbeds.standaloneHtmlFile, /<noscript><p class="warn">JavaScript is disabled/);
  assert.match(
    multiEmbeds.standaloneHtmlFile,
    new RegExp(`Ed25519 Signed Profile \\(Key: ${kpMulti.publicKeyHex.slice(0, 16)}\\.\\.\\.\\)`)
  );
  assert.match(
    multiEmbeds.standaloneHtmlFile,
    /<details style="margin-top:12px"><summary>Additional Supported Cryptocurrencies \(1\)<\/summary>/
  );
  assert.match(multiEmbeds.standaloneHtmlFile, /0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/);
  assert.match(multiEmbeds.standaloneHtmlFile, new RegExp(ETH_ADDR));
  assert.equal((multiEmbeds.standaloneHtmlFile.match(/<svg\b/g) ?? []).length, 1);
  assert.equal((multiEmbeds.standaloneHtmlFile.match(/<svg role="img"/g) ?? []).length, 1);

  // 6. Unsigned extraTargets dedup preserves distinct XRP destinationTags on same r-address
  const multiTagEmbeds = generateAllEmbeds({
    creatorName: 'Multi Tag XRP',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: XRP_ADDR, destinationTag: '100' },
    extraTargets: [
      { assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, destinationTag: '100' },
      { assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, destinationTag: '200' },
    ],
  });
  assert.match(
    multiTagEmbeds.standaloneHtmlFile,
    /<details style="margin-top:12px"><summary>Additional Supported Cryptocurrencies \(1\)<\/summary>/
  );
  assert.match(multiTagEmbeds.standaloneHtmlFile, /<code>200<\/code>/);
  // XRP has no wallet URI and a destination tag is set: an address-only QR would drop the tag, so NO QR is embedded (planQr).
  assert.equal((multiTagEmbeds.standaloneHtmlFile.match(/<svg\b/g) ?? []).length, 0);
  assert.match(multiTagEmbeds.standaloneHtmlFile, /No QR code is shown for this payment/);

  // 7. Signed XRP X-Address profile without redundant explicit destinationTag succeeds cleanly and omits duplicate from <details>
  const xPayload = new Uint8Array(31);
  xPayload[0] = 0x05;
  xPayload[1] = 0x44;
  xPayload.fill(0x22, 2, 22);
  xPayload[22] = 0x01;
  xPayload[23] = 42;
  const xCsum = sha256(sha256(xPayload)).slice(0, 4);
  const xAddr = base58xrp.encode(new Uint8Array([...xPayload, ...xCsum]));
  const kpX = generateCreatorKeypair();
  const signedXAddr = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'xrp-xaddr-signed',
      name: 'XRP XAddr',
      bio: 'X-Address test',
      targets: [{ assetId: 'XRP', networkId: 'xrpl:mainnet', address: xAddr }],
      updatedAtIso: '2026-12-09T12:00:00Z',
    },
    kpX.privateKeyHex
  );
  const xEmbeds = generateAllEmbeds({
    creatorName: 'XRP XAddr',
    bio: 'X-Address test',
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    target: { address: xAddr },
    signedProfile: signedXAddr,
  });
  assert.equal(xEmbeds.destinationTag, 42);
  assert.doesNotMatch(xEmbeds.standaloneHtmlFile, /Additional Supported Cryptocurrencies/);
});

test('generateSignedBadgeSvg adapts monogram ink and status label contrast for dark and bright accentColor values', () => {
  const darkBadge = generateSignedBadgeSvg({
    creatorName: 'Dark Badge',
    assetId: 'BTC',
    networkName: 'Bitcoin',
    verifiedSigned: false,
    accentColor: '#112233',
  });
  assert.match(darkBadge, /fill="#ffffff">G<\/text>/);
  assert.match(darkBadge, /fill="#88ebbf">CRYPTO SUPPORT TARGET<\/text>/);

  const brightBadge = generateSignedBadgeSvg({
    creatorName: 'Bright Badge',
    assetId: 'BTC',
    networkName: 'Bitcoin',
    verifiedSigned: false,
    accentColor: '#88ebbf',
  });
  assert.match(brightBadge, /fill="#071b16">G<\/text>/);
  assert.match(brightBadge, /fill="#88ebbf">CRYPTO SUPPORT TARGET<\/text>/);
});




