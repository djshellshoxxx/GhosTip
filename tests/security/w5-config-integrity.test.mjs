// Wave 6 / Worker 5: non-negotiable owner/architecture guardrails, asserted independently of tools/security-audit.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { DEFAULT_MAINTAINER_CONFIG, MAINTAINER_SUGGESTED_UNITS, SUPPORTED_PAIRS, validateMaintainerConfig } from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { createMaintainerPaymentRequest } from '../../.build/esm/packages/adapters/index.js';
import { createEscrowPolicy } from '../../.build/esm/packages/campaigns/index.js';
import { createFheCapabilityGate } from '../../.build/esm/packages/zk/index.js';
import { evaluatePrivacyProfile } from '../../.build/esm/packages/privacy/index.js';
import { createHash } from 'node:crypto';
import { encodeProfileToHash, generateCreatorKeypair, signCreatorProfile } from '../../.build/esm/packages/profile/index.js';
import { runBrowserBundle } from './w5-dom-harness.mjs';
import { BTC_ADDR, BTC_NET, ROOT, XRP_ADDR, XRP_NET, read, rel, walk } from './w5-helpers.mjs';

const LICENSE_NAME_RE = /^(?:licen[sc]e|copying|unlicen[sc]e|copyright|notice|patents)(?:[._-].*)?$/i;

function deepFrozen(o) {
  if (o === null || typeof o !== 'object') return true;
  if (!Object.isFrozen(o)) return false;
  return Object.values(o).every(deepFrozen);
}

test('W5 CONFIG: DEFAULT_MAINTAINER_CONFIG is disabled, empty and DEEPLY frozen (runtime tamper by other modules must throw)', () => {
  assert.equal(DEFAULT_MAINTAINER_CONFIG.schema, 'ghostip.maintainer.v1');
  assert.equal(DEFAULT_MAINTAINER_CONFIG.enabled, false);
  assert.deepEqual({ ...DEFAULT_MAINTAINER_CONFIG.recipients }, {});
  assert.equal(Object.keys(DEFAULT_MAINTAINER_CONFIG.recipients).length, 0);
  assert.ok(deepFrozen(DEFAULT_MAINTAINER_CONFIG), 'default maintainer config must be deeply frozen');
  assert.throws(() => {
    DEFAULT_MAINTAINER_CONFIG.enabled = true;
  }, TypeError);
  assert.throws(() => {
    DEFAULT_MAINTAINER_CONFIG.recipients['ETH@eip155:1'] = { address: '0x000000000000000000000000000000000000dEaD' };
  }, TypeError);
  assert.equal(validateMaintainerConfig(DEFAULT_MAINTAINER_CONFIG).valid, true);
  assert.equal(MAINTAINER_SUGGESTED_UNITS, '0.0055');
});

test('W5 CONFIG: with the default config no pair offers or authorizes maintainer support, even with donor consent flags set', () => {
  for (const p of SUPPORTED_PAIRS) {
    const target = p.networkId.startsWith('xrpl') ? { address: XRP_ADDR } : null;
    if (!target) continue; // address material for other families is covered in unit suites; XRP exercises the tag-bearing path
    const i = createDonationIntent({ assetId: p.assetId, networkId: p.networkId, creatorRecipient: target, creatorAmountDecimal: '1', includeMaintainerSupport: true, maintainerExplicitConsent: true });
    assert.equal(i.maintainerSupport.available, false);
    assert.equal(i.maintainerSupport.authorized, false);
    assert.equal(i.maintainerSupport.amountAtomic, '0');
    assert.equal(i.totalAtomic, i.creatorAmountAtomic, 'creator amount must never be skimmed');
    assert.equal(createMaintainerPaymentRequest(i), null);
  }
  const btc = createDonationIntent({ assetId: 'BTC', networkId: BTC_NET, creatorRecipient: { address: BTC_ADDR }, creatorAmountDecimal: '0.01', includeMaintainerSupport: true, maintainerExplicitConsent: true });
  assert.equal(btc.maintainerSupport.available, false);
  assert.equal(createMaintainerPaymentRequest(btc), null);
});

test('W5 CONFIG: no maintainer/owner receiving address is hard-coded anywhere in sources, bundles or HTML', () => {
  const nets = read('packages/registry/networks.ts');
  assert.match(nets, /enabled:\s*false/);
  assert.match(nets, /recipients:\s*Object\.freeze\(\{\}\)/);
  const files = [...walk(`${ROOT}/packages`, ['.ts']), ...walk(`${ROOT}/apps`, ['.ts']), `${ROOT}/index.html`, `${ROOT}/widget.html`];
  for (const f of files) {
    const src = readFileSync(f, 'utf8');
    assert.ok(!/ownerVerifiedAt\s*:\s*['"`]\d{4}-/.test(src), `${rel(f)} embeds a verified owner timestamp`);
    assert.ok(!/enabled\s*:\s*true[\s\S]{0,80}recipients/.test(src), `${rel(f)} embeds an enabled maintainer config`);
  }
});

test('W5 CONFIG: smart-contract escrow is non-deployable for every supported pair and no code path can flip it', () => {
  for (const p of SUPPORTED_PAIRS) {
    const pol = createEscrowPolicy({ mode: 'smart-contract', assetId: p.assetId, networkId: p.networkId });
    assert.equal(pol.deployable, false, `${p.key} must not be deployable`);
    assert.equal(pol.custodial, false);
    assert.ok(pol.blocker && /audit/i.test(pol.blocker));
  }
  const src = read('packages/campaigns/index.ts');
  const trues = [...src.matchAll(/deployable\s*:\s*true/g)];
  assert.equal(trues.length, 1, 'exactly one deployable:true (the non-custodial 2-of-3 multisig policy) may exist');
  const idx = trues[0].index;
  assert.ok(/non-custodial-multisig-2of3/.test(src.slice(Math.max(0, idx - 400), idx)), 'deployable:true must belong to the multisig branch');
  assert.ok(!/contract-?address|bytecode|deployContract|eth_sendTransaction[\s\S]{0,40}escrow/i.test(src));
  assert.throws(() => createEscrowPolicy({ mode: 'smart-contract-v2', assetId: 'ETH', networkId: 'eip155:1' }), Error, 'unknown escrow modes must not silently pass');
});

test('W5 CONFIG: FHE capability gate is unqualified, frozen and cannot encrypt; confidential/maximum privacy profiles fail closed', () => {
  const gate = createFheCapabilityGate();
  assert.equal(gate.qualified, false);
  assert.ok(Object.isFrozen(gate));
  assert.throws(() => gate.encryptConfidentialAmount(1n), /disabled|audited/i);
  assert.throws(() => {
    gate.qualified = true;
  }, TypeError);
  assert.equal(createFheCapabilityGate().qualified, false, 'fresh gate instances must never be qualified');
  for (const profile of ['confidential', 'maximum']) {
    for (const p of [{ assetId: 'BTC', networkId: BTC_NET }, { assetId: 'XRP', networkId: XRP_NET }]) {
      assert.equal(evaluatePrivacyProfile({ profile, ...p }).allowed, false, `${profile} on ${p.assetId}`);
    }
  }
  for (const a of [{ assetId: 'BTC', networkId: BTC_NET }]) {
    assert.equal(evaluatePrivacyProfile({ profile: 'anonymous', hostedOnTorOrI2p: true, ...a }).allowed, false, 'public ledgers are never certified anonymous');
  }
});

test(
  'W5-10 caller-supplied qualifiedFheRuntime flag must not be able to unlock confidential/maximum profiles (gate is the single source of truth)',
  { todo: 'owner: W2 (packages/privacy evaluatePrivacyProfile derives qualification from caller input instead of createFheCapabilityGate().qualified) - Low severity' },
  () => {
    for (const flag of [true, 'false', 1, {}]) {
      for (const profile of ['confidential', 'maximum']) {
        assert.equal(evaluatePrivacyProfile({ profile, assetId: 'BTC', networkId: BTC_NET, qualifiedFheRuntime: flag }).allowed, false, `${profile} unlocked by ${JSON.stringify(flag)}`);
      }
    }
  }
);

const ONION_V3 = `${'a'.repeat(55)}d.onion`;

function privacyLabResult(hostname, mode, profile = 'anonymous') {
  const page = runBrowserBundle('assets/ghostip-app.js', { hostname });
  assert.equal(page.thrown, undefined, `app bundle must load in the harness: ${page.thrown?.message}`);
  page.el('priv-profile-select').value = profile;
  page.el('priv-transport-mode').value = mode;
  page.el('priv-endpoint-input').value = '';
  page.el('studio-asset').value = 'XMR';
  page.el('studio-network').value = 'monero:mainnet';
  page.click('eval-privacy-btn');
  const out = page.textOf('privacy-output');
  assert.ok(out, 'privacy lab produced output');
  return JSON.parse(out).privacyProfile;
}

test('W5 UI harness (control): built widget and app bundles run in the fake DOM and show the real verification text', () => {
  const kp = generateCreatorKeypair();
  const signed = signCreatorProfile(
    { schema: 'ghostip.profile.v1', id: 'w5', name: 'Alice', bio: 'b', targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }], updatedAtIso: '2026-01-01T00:00:00.000Z' },
    kp.privateKeyHex
  );
  const hash = `#profile=${encodeProfileToHash(signed)}`;
  const widget = runBrowserBundle('assets/ghostip-widget.js', { hash });
  assert.equal(widget.thrown, undefined);
  assert.match(widget.textOf('w-sig') ?? '', /^ED25519 SIGNATURE VERIFIED/); // prefix only: a fix may append the signer fingerprint
  assert.equal(widget.textOf('w-name'), 'Alice');
  const app = runBrowserBundle('assets/ghostip-app.js', { hash });
  assert.equal(app.thrown, undefined);
  assert.match(app.textOf('checkout-sig-pill') ?? '', /^ED25519 VERIFIED/);
  assert.equal(app.textOf('checkout-creator-name'), 'Alice');
  const at = hash.length - 12;
  const tamperedHash = `${hash.slice(0, at)}${hash[at] === 'A' ? 'B' : 'A'}${hash.slice(at + 1)}`;
  const tampered = runBrowserBundle('assets/ghostip-widget.js', { hash: tamperedHash });
  assert.doesNotMatch(tampered.textOf('w-sig') ?? '', /VERIFIED/, 'a tampered fragment must not show as verified');
  // privacy lab control: clearnet + clearnet policy is never "anonymous"
  assert.equal(privacyLabResult('example.com', 'clearnet-allowed').allowed, false);
});

test(
  'W5-11 Privacy Lab "hosted on Tor/I2P" assurance must come from the real page origin, not from the user-selected transport dropdown (behaviour: XMR + anonymous on a clearnet origin with the dropdown set to tor-only)',
  { todo: 'owner: W3 (apps/web/main.ts eval-privacy-btn passes hostedOnTorOrI2p: mode === tor-only|i2p-only) - Medium severity (false anonymity assurance for XMR on a clearnet origin)' },
  () => {
    for (const mode of ['tor-only', 'i2p-only']) {
      const res = privacyLabResult('example.com', mode);
      assert.equal(res.allowed, false, `clearnet origin example.com + dropdown "${mode}" must not certify the anonymous profile (${res.reason})`);
    }
  }
);

test(
  'W5-12 "ED25519 VERIFIED" in the checkout and widget UI must show WHICH key signed (a fingerprint of the signer key must appear on the page), otherwise an attacker self-signed profile looks identical to the creator\'s',
  { todo: 'owner: W3 (apps/web/main.ts loadCheckoutTarget, apps/web/widget.ts) - Medium severity (verification without key pinning is not authentication; the embed standalone page already prints the key prefix)' },
  () => {
    const kp = generateCreatorKeypair();
    const signed = signCreatorProfile(
      { schema: 'ghostip.profile.v1', id: 'w5', name: 'Mallory', bio: 'self-signed', targets: [{ assetId: 'BTC', networkId: BTC_NET, address: BTC_ADDR }], updatedAtIso: '2026-01-01T00:00:00.000Z' },
      kp.privateKeyHex
    );
    const hash = `#profile=${encodeProfileToHash(signed)}`;
    const pubHex = kp.publicKeyHex.toLowerCase();
    const digestHex = createHash('sha256').update(Buffer.from(pubHex, 'hex')).digest('hex');
    // accept a prefix/any 8+ hex window of the key itself or of its SHA-256 (a hash-based fingerprint), ignoring separators and case
    const showsFingerprint = (texts) => {
      const flat = texts.join('\n').toLowerCase().replace(/[^0-9a-f\n]/g, '');
      for (const source of [pubHex, digestHex]) {
        for (let i = 0; i + 8 <= source.length; i++) if (flat.includes(source.slice(i, i + 8))) return true;
      }
      return false;
    };
    for (const [bundle, pill] of [['assets/ghostip-widget.js', 'w-sig'], ['assets/ghostip-app.js', 'checkout-sig-pill']]) {
      const page = runBrowserBundle(bundle, { hash });
      assert.equal(page.thrown, undefined);
      assert.match(page.textOf(pill) ?? '', /VERIFIED/, `${bundle}: precondition (self-signed profile shows as verified)`);
      assert.ok(showsFingerprint(page.texts()), `${bundle}: shows "${page.textOf(pill)}" but nothing identifies the signer key ${pubHex.slice(0, 16)}...`);
    }
  }
);

test('W5 CONFIG: no LICENSE-like file or SPDX license declaration is silently added (owner-only blocker), including nested manifests and dist', () => {
  const offenders = [];
  const scan = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (['node_modules', '.git', '.build'].includes(e.name)) continue;
      const full = join(dir, e.name);
      if (e.isDirectory()) scan(full);
      else if (LICENSE_NAME_RE.test(e.name.replace(/\.(md|txt|rst)$/i, ''))) offenders.push(rel(full));
    }
  };
  scan(ROOT);
  assert.deepEqual(offenders, [], 'license-like files must not exist until the owner chooses a license');
  for (const f of walk(ROOT, ['package.json'])) {
    const manifest = JSON.parse(readFileSync(f, 'utf8'));
    for (const key of ['license', 'licenses']) {
      if (manifest[key] === undefined) continue;
      assert.ok(manifest[key] === 'UNLICENSED' || /^SEE LICENSE IN /.test(String(manifest[key])), `${rel(f)} declares ${key}=${JSON.stringify(manifest[key])} (owner-only decision)`);
    }
  }
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.private, true, 'package must stay private (never accidentally publishable to npm)');
  for (const f of ['README.md', 'CONTRIBUTING.md', 'SECURITY.md']) {
    assert.ok(!/SPDX-License-Identifier|Licensed under the (?:MIT|Apache|GPL|BSD)/i.test(read(f)), `${f} must not assert a project license`);
  }
  if (existsSync(join(ROOT, 'dist'))) {
    for (const e of readdirSync(join(ROOT, 'dist'))) assert.ok(!LICENSE_NAME_RE.test(e.replace(/\.(md|txt|rst)$/i, '')), `dist/${e}`);
  }
});

test('W5 CONFIG: package.json pins exact versions, has no lifecycle scripts, and no .npmrc / registry override exists', () => {
  const pkg = JSON.parse(read('package.json'));
  for (const section of ['dependencies', 'devDependencies']) {
    for (const [name, range] of Object.entries(pkg[section] ?? {})) assert.match(range, /^\d+\.\d+\.\d+$/, `${section}.${name} must be an exact pin, got ${range}`);
  }
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepublish', 'prepare', 'prepack', 'postpack', 'publish']) {
    assert.equal(pkg.scripts?.[hook], undefined, `lifecycle script ${hook} is forbidden (supply-chain)`);
  }
  assert.equal(pkg.overrides, undefined, 'npm overrides can silently replace audited packages');
  assert.equal(pkg.resolutions, undefined);
  assert.ok(!existsSync(join(ROOT, '.npmrc')), '.npmrc could redirect the registry or disable integrity checks');
  assert.ok(!existsSync(join(ROOT, '.yarnrc.yml')) && !existsSync(join(ROOT, 'yarn.lock')) && !existsSync(join(ROOT, 'pnpm-lock.yaml')), 'single lockfile source of truth');
});

