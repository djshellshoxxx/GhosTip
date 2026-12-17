// Wave 7 Trail of Bits PBT / Fuzz Protocol Invariants Suite
// Covers multi-target signed profiles (ZWNJ/ZWJ, emoji, requireDestinationTag, secret refusal),
// planQr + offline QR SVG pixel-decode roundtrip across all 23 supported pairs,
// payment URI roundtrip/idempotence (incl. EIP-681 scientific notation & Solana Pay 1..8 vs >8 references),
// secp256k1 ZK proofs (Pedersen homomorphism, 16-bit CDS boundaries, conservation, LSAG linkability),
// and adversarial fuzzing across all 6 RPC receipt parsers + ReplayGuard case-folding.
import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base58, base58xmr, base58xrp, bech32, createBase58check, hex } from '@scure/base';

import { SUPPORTED_PAIRS, getNetwork, validateAddressForPair } from '../../.build/esm/packages/registry/index.js';
import { createDonationIntent, formatAtomicToDecimal } from '../../.build/esm/packages/core/index.js';
import { createPaymentRequest, parsePaymentUri } from '../../.build/esm/packages/adapters/index.js';
import {
  generateAllEmbeds,
  planQr,
  selectQrPayload,
  QR_QUIET_ZONE_MODULES,
} from '../../.build/esm/packages/embed/index.js';
import {
  canonicalJson,
  computeProfileDigest,
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
} from '../../.build/esm/packages/profile/index.js';
import {
  buildMerkleRoot,
  createPedersenCommitment,
  proveAnonymousVote,
  proveCommitmentOpening,
  proveConservation,
  proveTierThreshold,
  verifyAnonymousVote,
  verifyCommitmentOpening,
  verifyConservation,
  verifyTierThreshold,
} from '../../.build/esm/packages/zk/index.js';
import {
  ReplayGuard,
  canonicalTxKey,
  parseEvmReceiptEvidence,
  parseMoneroTxProofEvidence,
  parseSolanaTxEvidence,
  parseTronTxEvidence,
  parseUtxoTxEvidence,
  parseXrplTxEvidence,
  verifyChainEvidence,
} from '../../.build/esm/packages/receipts/index.js';
import { decodeQrSvg, extractQrSvgs } from '../unit/w2-qr-decode.mjs';

const b58check = createBase58check(sha256);

// Deterministic valid receiving addresses covering all 6 chain families (mainnet + testnet/stagenet)
const BTC_MAIN = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const BTC_TEST = bech32.encode('tb', [0, ...bech32.toWords(new Uint8Array(20).fill(0x22))]);
const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const XRP_ADDR = 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe';
const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const DOGE_MAIN = b58check.encode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(0x33)]));
const DOGE_TEST = b58check.encode(new Uint8Array([0x71, ...new Uint8Array(20).fill(0x44)]));

function makeXmrAddress(prefixByte, seedA, seedB) {
  const spendPub = ed25519.getPublicKey(new Uint8Array(32).fill(seedA));
  const viewPub = ed25519.getPublicKey(new Uint8Array(32).fill(seedB));
  const body = new Uint8Array([prefixByte, ...spendPub, ...viewPub]);
  return base58xmr.encode(new Uint8Array([...body, ...keccak_256(body).slice(0, 4)]));
}
const XMR_MAIN = makeXmrAddress(18, 0x21, 0x22);
const XMR_STAGE = makeXmrAddress(24, 0x23, 0x24);

function makeXrpXAddress(accountId20, tagUint32, testnet = false) {
  const payload = new Uint8Array(31);
  payload[0] = testnet ? 0x04 : 0x05;
  payload[1] = testnet ? 0x93 : 0x44;
  payload.set(accountId20, 2);
  payload[22] = 0x01;
  payload[23] = tagUint32 & 0xff;
  payload[24] = (tagUint32 >>> 8) & 0xff;
  payload[25] = (tagUint32 >>> 16) & 0xff;
  payload[26] = (tagUint32 >>> 24) & 0xff;
  const chk = sha256(sha256(payload)).slice(0, 4);
  return base58xrp.encode(new Uint8Array([...payload, ...chk]));
}

function makeXrpClassic(accountId20) {
  const payload = new Uint8Array([0x00, ...accountId20]);
  const chk = sha256(sha256(payload)).slice(0, 4);
  return base58xrp.encode(new Uint8Array([...payload, ...chk]));
}

const VALID_ADDRESS_BY_PAIR = {
  'BTC@bip122:000000000019d6689c085ae165831e93': BTC_MAIN,
  'BTC@bip122:000000000933ea01ad0ee984209779ba': BTC_TEST,
  'ETH@eip155:1': ETH_ADDR,
  'ETH@eip155:8453': ETH_ADDR,
  'ETH@eip155:11155111': ETH_ADDR,
  'XMR@monero:mainnet': XMR_MAIN,
  'XMR@monero:stagenet': XMR_STAGE,
  'BNB@eip155:56': ETH_ADDR,
  'SOL@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': SOL_ADDR,
  'SOL@solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1': SOL_ADDR,
  'XRP@xrpl:mainnet': XRP_ADDR,
  'XRP@xrpl:testnet': XRP_ADDR,
  'TRX@tron:0x2b6653dc': TRX_ADDR,
  'TRX@tron:0x94a9059e': TRX_ADDR,
  'DOGE@bip122:1a91e3dace36e2be3bf030a65679fe82': DOGE_MAIN,
  'DOGE@bip122:bb0a78264637406b6360aad926284d54': DOGE_TEST,
  'USDC@eip155:1': ETH_ADDR,
  'USDC@eip155:8453': ETH_ADDR,
  'USDC@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': SOL_ADDR,
  'USDT@eip155:1': ETH_ADDR,
  'USDT@tron:0x2b6653dc': TRX_ADDR,
  'USDT@solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': SOL_ADDR,
  'DAI@eip155:1': ETH_ADDR,
};

const ALL_EMBED_OUTPUT_KEYS = [
  'plainHtmlButton',
  'styledHtmlCard',
  'wordpressBlock',
  'markdownReadme',
  'hugoJekyllSnippet',
  'iframeWidget',
  'standaloneHtmlFile',
  'printableQrPosterHtml',
];

// =================================================================================================
// 1. Multi-target signed creator profiles: ZWNJ/ZWJ, emoji, requireDestinationTag & secret refusal
// =================================================================================================

test('W7-PBT-1: multi-target signed profile roundtrip & tamper rejection with ZWNJ/ZWJ, emoji, and requireDestinationTag', () => {
  const kp = generateCreatorKeypair();
  const intlFragment = fc.constantFrom(
    'می‌خواهم',          // Persian with ZWNJ (U+200C)
    '👩‍👩‍👧‍👦',             // Emoji family with ZWJ (U+200D)
    'Dev 🚀✨',          // Supplementary-plane emoji
    'Café & Co',
    '東京クリエイター'
  );
  const safeWord = fc.string({ unit: fc.constantFrom(...'abcdef0123456789-_'.split('')), minLength: 2, maxLength: 10 });

  fc.assert(
    fc.property(
      intlFragment,
      safeWord,
      intlFragment,
      safeWord,
      fc.integer({ min: 0, max: 0xffffffff }),
      fc.boolean(),
      (nameIntl, nameTail, bioIntl, noticeTail, xrpTag, requireTag) => {
        const name = `${nameIntl} ${nameTail}`;
        const bio = `Supporting ${bioIntl} via GhosTip`;
        const privacyNotice = `No trackers · ${noticeTail} ${nameIntl}`;

        const targets = [
          { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_MAIN },
          {
            assetId: 'XRP',
            networkId: 'xrpl:mainnet',
            address: XRP_ADDR,
            destinationTag: String(xrpTag),
            ...(requireTag ? { requireDestinationTag: true } : {}),
          },
          { assetId: 'USDC', networkId: 'eip155:1', address: ETH_ADDR },
        ];

        const signed = signCreatorProfile(
          {
            schema: 'ghostip.profile.v1',
            id: `prof-${nameTail}`,
            name,
            bio,
            targets,
            preferredAsset: 'XRP',
            privacyNotice,
            updatedAtIso: '2026-12-16T00:00:00.000Z',
          },
          kp.privateKeyHex
        );

        // Signed profile verifies cleanly and preserves ZWNJ/ZWJ, emoji, and requireDestinationTag
        const verdict = verifySignedProfile(signed);
        assert.equal(verdict.valid, true, verdict.error);
        assert.equal(verdict.profileDigestHex, computeProfileDigest(signed.profile));
        assert.equal(signed.profile.name, name);
        assert.equal(signed.profile.targets[1].destinationTag, String(xrpTag));
        assert.equal(signed.profile.targets[1].requireDestinationTag, requireTag ? true : undefined);

        // Hash encode -> decode roundtrip is byte-exact via canonicalJson
        const encoded = encodeProfileToHash(signed);
        const decoded = decodeProfileFromHash(`#profile=${encoded}`);
        assert.equal(canonicalJson(decoded), canonicalJson(signed));

        // Tampering any target or privacyNotice invalidates both verifySignedProfile and decodeProfileFromHash
        const tamperedTag = structuredClone(signed);
        tamperedTag.profile.targets[1].destinationTag = String((xrpTag + 1) >>> 0);
        assert.equal(verifySignedProfile(tamperedTag).valid, false);

        const tamperedReq = structuredClone(signed);
        tamperedReq.profile.targets[1].requireDestinationTag = !requireTag;
        assert.equal(verifySignedProfile(tamperedReq).valid, false);

        const tamperedNotice = structuredClone(signed);
        tamperedNotice.profile.privacyNotice = `${privacyNotice}!`;
        assert.equal(verifySignedProfile(tamperedNotice).valid, false);

        const tamperedHash = Buffer.from(canonicalJson(tamperedNotice), 'utf8').toString('base64url');
        assert.throws(() => decodeProfileFromHash(`#profile=${tamperedHash}`));

        // requireDestinationTag=true without a tag MUST fail closed; non-XRP requireDestinationTag=true MUST fail closed
        assert.throws(() =>
          sanitizePublicProfile({
            schema: 'ghostip.profile.v1',
            id: 'missing-tag',
            name,
            bio,
            targets: [{ assetId: 'XRP', networkId: 'xrpl:mainnet', address: XRP_ADDR, requireDestinationTag: true }],
            updatedAtIso: '2026-12-16T00:00:00.000Z',
          })
        );
        assert.throws(() =>
          sanitizePublicProfile({
            schema: 'ghostip.profile.v1',
            id: 'non-xrp-tag',
            name,
            bio,
            targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_MAIN, requireDestinationTag: true }],
            updatedAtIso: '2026-12-16T00:00:00.000Z',
          })
        );
      }
    ),
    { numRuns: 50 }
  );
});

test('W7-PBT-2: secret material injected into name, bio, or privacyNotice is ALWAYS refused before signing or publishing', () => {
  const kp = generateCreatorKeypair();
  const b58Chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.split('');
  const b32Chars = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.split('');
  const hexChars = '0123456789abcdef'.split('');

  const secretGen = fc.oneof(
    // 12-word BIP39-shaped mnemonic
    fc.array(fc.constantFrom('abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract'), { minLength: 12, maxLength: 12 }).map((w) => w.join(' ')),
    // 25-word Monero-shaped mnemonic
    fc.array(fc.constantFrom('abbey', 'abducts', 'ability', 'ablaze', 'abnormal', 'abort', 'abrasive', 'absorb'), { minLength: 25, maxLength: 25 }).map((w) => w.join(' ')),
    // 64-hex private key (embedded inside text)
    fc.string({ unit: fc.constantFrom(...hexChars), minLength: 64, maxLength: 64 }).map((h) => `creator key 0x${h}`),
    // WIF key (embedded inside text)
    fc.string({ unit: fc.constantFrom(...b58Chars), minLength: 50, maxLength: 51 }).map((t) => `backup 5${t}`),
    // Extended private key
    fc.string({ unit: fc.constantFrom(...b58Chars), minLength: 96, maxLength: 104 }).map((t) => `xprv${t}`),
    // Nostr nsec1
    fc.string({ unit: fc.constantFrom(...b32Chars), minLength: 58, maxLength: 58 }).map((t) => `contact nsec1${t}`),
    // XRPL family seed
    fc.string({ unit: fc.constantFrom(...b58Chars), minLength: 28, maxLength: 28 }).map((t) => `seed s${t}`),
    // PEM header
    fc.constant('-----BEGIN PRIVATE KEY----- MIIEvgIBADANBgkqhkiG9w0'),
    // Ethereum V3 keystore
    fc.constant('{"version":3,"crypto":{"ciphertext":"deadbeef"}}')
  );

  fc.assert(
    fc.property(
      secretGen,
      fc.constantFrom('name', 'bio', 'privacyNotice'),
      (secretPayload, field) => {
        const profInput = {
          schema: 'ghostip.profile.v1',
          id: 'secret-test',
          name: field === 'name' ? secretPayload : 'Safe Creator',
          bio: field === 'bio' ? secretPayload : 'Safe bio',
          privacyNotice: field === 'privacyNotice' ? secretPayload : 'Safe notice',
          targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_MAIN }],
          updatedAtIso: '2026-12-16T00:00:00.000Z',
        };
        assert.throws(() => sanitizePublicProfile(profInput), /Refused potential secret material/);
        assert.throws(() => signCreatorProfile(profInput, kp.privateKeyHex), /Refused potential secret material/);
        if (field === 'name' || field === 'bio') {
          assert.throws(
            () =>
              generateAllEmbeds({
                creatorName: profInput.name,
                bio: profInput.bio,
                assetId: 'BTC',
                networkId: 'bip122:000000000019d6689c085ae165831e93',
                target: { address: BTC_MAIN },
              }),
            /Refused potential secret material/
          );
        }
      }
    ),
    { numRuns: 80 }
  );
});

// =================================================================================================
// 2. planQr + offline QR SVG pixel-decode invariants across ALL 23 supported asset@network pairs
// =================================================================================================

test('W7-PBT-3: planQr + QR SVG pixel decode holds verbatim across ALL 23 supported pairs and never emits tagless/unsafe QR', () => {
  // Confirm fixture map covers every single pair in SUPPORTED_PAIRS (23/23)
  assert.equal(SUPPORTED_PAIRS.length, 23);
  for (const p of SUPPORTED_PAIRS) {
    assert.ok(VALID_ADDRESS_BY_PAIR[p.key], `Missing fixture address for ${p.key}`);
    assert.equal(validateAddressForPair(p.assetId, p.networkId, { address: VALID_ADDRESS_BY_PAIR[p.key] }).valid, true, p.key);
  }

  // Deterministic full sweep over all 23 pairs first (guarantees 100% pair coverage on every run)
  for (const pair of SUPPORTED_PAIRS) {
    const net = getNetwork(pair.networkId);
    const addr = VALID_ADDRESS_BY_PAIR[pair.key];
    const embeds = generateAllEmbeds({
      creatorName: 'Alice',
      assetId: pair.assetId,
      networkId: pair.networkId,
      target: { address: addr },
      defaultAmountDecimal: pair.assetId === 'DOGE' ? '2' : '1',
    });

    const expectedPlan = planQr(
      !embeds.qrAddressOnly && embeds.walletUri !== undefined,
      net.testnet === true,
      embeds.destinationTag,
      net.name
    );
    assert.deepEqual(embeds.qrPlan, expectedPlan, pair.key);

    if (embeds.qrPlan.kind === 'none') {
      assert.equal(embeds.qrSvg, '', `${pair.key}: qrSvg must be empty when planQr is none`);
      for (const k of ALL_EMBED_OUTPUT_KEYS) {
        assert.doesNotMatch(embeds[k], /<svg/i, `${pair.key}: ${k} must not contain <svg`);
      }
    } else {
      const expectedPayload = embeds.qrPlan.kind === 'payload' ? embeds.walletUri : embeds.normalizedAddress;
      const decoded = decodeQrSvg(embeds.qrSvg);
      assert.equal(decoded.text, expectedPayload, `${pair.key}: decoded QR text mismatch`);
      assert.equal(decoded.border, QR_QUIET_ZONE_MODULES, `${pair.key}: quiet zone must be 4 modules`);
      assert.equal(decoded.borderFarSide, QR_QUIET_ZONE_MODULES, `${pair.key}: far-side quiet zone must be 4 modules`);
      for (const htmlKey of ['styledHtmlCard', 'standaloneHtmlFile', 'printableQrPosterHtml']) {
        const svgs = extractQrSvgs(embeds[htmlKey]);
        assert.equal(svgs.length, 1, `${pair.key}: ${htmlKey} must embed exactly 1 QR SVG`);
        assert.equal(decodeQrSvg(svgs[0]).text, expectedPayload, `${pair.key}: ${htmlKey} QR payload mismatch`);
      }
    }
  }

  // Randomized property across all 23 pairs with amounts, optional XRPL tags, and optional memos
  fc.assert(
    fc.property(
      fc.constantFrom(...SUPPORTED_PAIRS),
      fc.integer({ min: 1, max: 500 }),
      fc.option(fc.integer({ min: 0, max: 0xffffffff }), { nil: undefined }),
      fc.option(fc.constantFrom('order-42', 'inv 99', 'tip-ok'), { nil: undefined }),
      (pair, wholeAmt, maybeTag, maybeMemo) => {
        const net = getNetwork(pair.networkId);
        const addr = VALID_ADDRESS_BY_PAIR[pair.key];
        const target = {
          address: addr,
          ...(net.family === 'xrpl' && maybeTag !== undefined ? { destinationTag: String(maybeTag) } : {}),
          ...(maybeMemo !== undefined ? { memo: maybeMemo } : {}),
        };
        const embeds = generateAllEmbeds({
          creatorName: 'Creator',
          assetId: pair.assetId,
          networkId: pair.networkId,
          target,
          defaultAmountDecimal: String(wholeAmt),
        });

        const hasWalletUri = Boolean(embeds.walletUri) && !embeds.qrAddressOnly;
        // Core safety invariant: whenever no URI + (testnet OR tag OR memo), NEVER emit a QR
        const mustSuppress =
          !hasWalletUri &&
          (net.testnet === true ||
            (net.family === 'xrpl' && maybeTag !== undefined) ||
            maybeMemo !== undefined);

        if (mustSuppress) {
          assert.equal(embeds.qrPlan.kind, 'none');
          assert.equal(embeds.qrSvg, '');
          for (const k of ALL_EMBED_OUTPUT_KEYS) {
            assert.doesNotMatch(embeds[k], /<svg/i, `Unsafe QR leaked into ${k} for ${pair.key}`);
          }
        } else {
          assert.notEqual(embeds.qrPlan.kind, 'none');
          const req = createPaymentRequest({
            assetId: pair.assetId,
            networkId: pair.networkId,
            target,
            amountAtomic: BigInt(wholeAmt) * 10n ** BigInt(pair.decimals),
            label: 'Creator',
          });
          const choice = selectQrPayload({
            uri: req.uri,
            copyFallbackRequired: req.copyFallbackRequired,
            recipient: embeds.normalizedAddress,
          });
          const decoded = decodeQrSvg(embeds.qrSvg);
          assert.equal(decoded.text, choice.payload);
          assert.equal(decoded.border, QR_QUIET_ZONE_MODULES);
        }
      }
    ),
    { numRuns: 50 }
  );
});

// =================================================================================================
// 3. Payment URI roundtrip + idempotence, EIP-681 scientific notation, Solana Pay reference bounds
// =================================================================================================

test('W7-PBT-4: Payment URI encode -> parsePaymentUri roundtrip & idempotence across native and stablecoin families', () => {
  const uriCapablePairs = SUPPORTED_PAIRS.filter((p) => {
    const net = getNetwork(p.networkId);
    if (net.family === 'xrpl' || net.family === 'tron') return false;
    if (net.family === 'solana' && net.testnet) return false; // Solana devnet intentionally emits no URI
    return true;
  });
  assert.ok(uriCapablePairs.length >= 16);

  const labelGen = fc.option(fc.constantFrom('Alice', 'Creator ✨', 'می‌خواهم', 'Dev & Co'), { nil: undefined });

  fc.assert(
    fc.property(
      fc.constantFrom(...uriCapablePairs),
      fc.bigInt({ min: 1_000_000n, max: 10n ** 12n }),
      labelGen,
      (pair, amountAtomic, label) => {
        const addr = VALID_ADDRESS_BY_PAIR[pair.key];
        const req = createPaymentRequest({
          assetId: pair.assetId,
          networkId: pair.networkId,
          target: { address: addr },
          amountAtomic,
          label,
        });
        assert.ok(req.uri, `Expected URI for ${pair.key}`);
        const parsed = parsePaymentUri(req.uri);
        assert.equal(parsed.valid, true, `${pair.key}: ${parsed.error}`);
        assert.equal(parsed.assetId, pair.assetId);
        assert.equal(parsed.networkId, pair.networkId);
        assert.equal(parsed.recipient, addr);
        assert.equal(parsed.amountAtomic, amountAtomic.toString());
        assert.equal(parsed.contractOrMint, pair.contractOrMint);

        // Idempotence: re-encoding parsed fields produces the exact same URI
        const req2 = createPaymentRequest({
          assetId: parsed.assetId,
          networkId: parsed.networkId,
          target: { address: parsed.recipient, memo: parsed.memo },
          amountAtomic: BigInt(parsed.amountAtomic),
          label: parsed.label,
          message: parsed.message,
        });
        assert.equal(req2.uri, req.uri);
      }
    ),
    { numRuns: 100 }
  );
});

test('W7-PBT-5: EIP-681 scientific notation exact BigInt parsing and out-of-range/fractional rejection', () => {
  const usdcContract = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  fc.assert(
    fc.property(
      fc.integer({ min: 1, max: 9999 }),
      fc.integer({ min: 0, max: 4 }),
      fc.integer({ min: 0, max: 18 }),
      fc.constantFrom('e', 'E'),
      fc.boolean(),
      (intPart, fracDigitsCount, extraShift, expChar, isErc20) => {
        const fracDigits = fracDigitsCount > 0 ? String(intPart % (10 ** fracDigitsCount)).padStart(fracDigitsCount, '0') : '';
        const exp = fracDigitsCount + extraShift; // ensures exact integer result
        const sci = fracDigitsCount > 0 ? `${intPart}.${fracDigits}${expChar}${exp}` : `${intPart}${expChar}${exp}`;
        const expectedAtomic = BigInt(`${intPart}${fracDigits}`) * 10n ** BigInt(extraShift);

        const uri = isErc20
          ? `ethereum:${usdcContract}@1/transfer?address=${ETH_ADDR}&uint256=${sci}`
          : `ethereum:${ETH_ADDR}@1?value=${sci}`;
        const parsed = parsePaymentUri(uri);
        assert.equal(parsed.valid, true, `Failed valid EIP-681 sci URI ${uri}: ${parsed.error}`);
        assert.equal(BigInt(parsed.amountAtomic), expectedAtomic);
      }
    ),
    { numRuns: 120 }
  );

  // Fractional non-integer, negative exponent, 3-digit exponent DoS, and > uint256 MUST fail closed
  const badSciCases = [
    `ethereum:${ETH_ADDR}@1?value=1.5e0`,
    `ethereum:${ETH_ADDR}@1?value=1.23e1`,
    `ethereum:${ETH_ADDR}@1?value=1e-2`,
    `ethereum:${ETH_ADDR}@1?value=1e100`,
    `ethereum:${ETH_ADDR}@1?value=1e9999999`,
    `ethereum:${ETH_ADDR}@1?value=1e78`,
    `ethereum:${usdcContract}@1/transfer?address=${ETH_ADDR}&uint256=0e5`,
    `ethereum:${usdcContract}@1/transfer?address=${ETH_ADDR}&uint256=2e78`,
  ];
  for (const bad of badSciCases) {
    assert.equal(parsePaymentUri(bad).valid, false, `Expected invalid EIP-681 URI to fail: ${bad}`);
  }
});

test('W7-PBT-6: Solana Pay multi-reference bounds accept 1..8 valid pubkeys in order and reject >8 or malformed references', () => {
  const validPubkey32 = fc
    .uint8Array({ minLength: 32, maxLength: 32 })
    .filter((b) => b.some((x) => x !== 0))
    .map((b) => base58.encode(b));

  // Valid 1..8 references (native SOL and SPL USDC)
  fc.assert(
    fc.property(
      fc.integer({ min: 1, max: 8 }).chain((n) => fc.array(validPubkey32, { minLength: n, maxLength: n })),
      fc.boolean(),
      (refs, isUsdc) => {
        const parts = ['amount=1.25'];
        if (isUsdc) parts.push('spl-token=EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
        for (const r of refs) parts.push(`reference=${r}`);
        const uri = `solana:${SOL_ADDR}?${parts.join('&')}`;
        const parsed = parsePaymentUri(uri);
        assert.equal(parsed.valid, true, parsed.error);
        assert.deepEqual(parsed.references, refs);
        assert.equal(parsed.networkAssumed, true);
      }
    ),
    { numRuns: 50 }
  );

  // >8 references (9..12) MUST be rejected
  fc.assert(
    fc.property(
      fc.integer({ min: 9, max: 12 }).chain((n) => fc.array(validPubkey32, { minLength: n, maxLength: n })),
      (tooManyRefs) => {
        const query = ['amount=1', ...tooManyRefs.map((r) => `reference=${r}`)].join('&');
        const parsed = parsePaymentUri(`solana:${SOL_ADDR}?${query}`);
        assert.equal(parsed.valid, false);
        assert.match(parsed.error, /too many.*reference/i);
      }
    ),
    { numRuns: 20 }
  );

  // Malformed reference (non-Base58 or wrong byte length) rejected
  assert.equal(parsePaymentUri(`solana:${SOL_ADDR}?amount=1&reference=0OIlbadref`).valid, false);
  assert.equal(parsePaymentUri(`solana:${SOL_ADDR}?amount=1&reference=${base58.encode(new Uint8Array(16).fill(1))}`).valid, false);
});

// =================================================================================================
// 4. ZK proof invariants on secp256k1: Pedersen homomorphism, 16-bit CDS, conservation, LSAG
// =================================================================================================

test('W7-PBT-7: secp256k1 Pedersen commitment homomorphic addition and Schnorr opening soundness', () => {
  const N = secp256k1.Point.Fn.ORDER;
  fc.assert(
    fc.property(
      fc.bigInt({ min: 0n, max: 10n ** 15n }),
      fc.bigInt({ min: 0n, max: 10n ** 15n }),
      fc.bigInt({ min: 1n, max: N - 1n }),
      fc.bigInt({ min: 1n, max: N - 1n }),
      (v1, v2, r1, r2Raw) => {
        const rSum = (r1 + r2Raw) % N;
        const r2 = rSum === 0n ? (r2Raw === N - 1n ? 1n : r2Raw + 1n) : r2Raw;
        const c1 = createPedersenCommitment(v1, r1);
        const c2 = createPedersenCommitment(v2, r2);
        const cCombined = createPedersenCommitment(v1 + v2, (r1 + r2) % N);

        // Homomorphism on secp256k1: Point(C1) + Point(C2) == Point(C(v1+v2, r1+r2))
        const pt1 = secp256k1.Point.fromBytes(hex.decode(c1.commitmentHex));
        const pt2 = secp256k1.Point.fromBytes(hex.decode(c2.commitmentHex));
        const ptSum = pt1.add(pt2);
        assert.equal(hex.encode(ptSum.toBytes(true)), cCombined.commitmentHex);

        // Opening proof on combined commitment verifies and fails under wrong context or tampered scalar
        const openProof = proveCommitmentOpening(cCombined, 'homomorphic-ctx');
        assert.equal(verifyCommitmentOpening(cCombined.commitmentHex, openProof, 'homomorphic-ctx'), true);
        assert.equal(verifyCommitmentOpening(cCombined.commitmentHex, openProof, 'other-ctx'), false);
        assert.equal(verifyCommitmentOpening(c1.commitmentHex, openProof, 'homomorphic-ctx'), false);
        const badSv = (openProof.svHex[0] === '0' ? '1' : '0') + openProof.svHex.slice(1);
        assert.equal(verifyCommitmentOpening(cCombined.commitmentHex, { ...openProof, svHex: badSv }, 'homomorphic-ctx'), false);
      }
    ),
    { numRuns: 12 }
  );
});

test('W7-PBT-8: 16-bit CDS tier-threshold boundary values (0, 1, 255, 256, 65535) pass and (-1, 65536) fail closed', () => {
  const validBoundaryDiffs = [0n, 1n, 255n, 256n, 65535n];
  for (const diff of validBoundaryDiffs) {
    const tierMin = 100_000n;
    const commit = createPedersenCommitment(tierMin + diff);
    const proof = proveTierThreshold(commit, tierMin, 16, `b16-${diff}`);
    assert.equal(verifyTierThreshold(commit.commitmentHex, tierMin, proof, `b16-${diff}`), true, `diff=${diff}`);
    assert.equal(verifyTierThreshold(commit.commitmentHex, tierMin, proof, 'wrong-ctx'), false, `diff=${diff} wrong ctx`);
    assert.equal(verifyTierThreshold(commit.commitmentHex, tierMin + 1n, proof, `b16-${diff}`), false, `diff=${diff} wrong tierMin`);
    // Tampering bit 0 response must invalidate verification
    const tampered = structuredClone(proof);
    tampered.bitProofs[0].s0Hex = (tampered.bitProofs[0].s0Hex[0] === '0' ? '1' : '0') + tampered.bitProofs[0].s0Hex.slice(1);
    assert.equal(verifyTierThreshold(commit.commitmentHex, tierMin, tampered, `b16-${diff}`), false, `diff=${diff} tampered bit`);
  }

  // Exact out-of-range boundaries: diff = -1 and diff = 65536 MUST throw
  fc.assert(
    fc.property(fc.bigInt({ min: 1n, max: 10n ** 9n }), (tierMin) => {
      const below = createPedersenCommitment(tierMin - 1n);
      assert.throws(() => proveTierThreshold(below, tierMin, 16, 'below-min'), /threshold range/i);
      const aboveMax = createPedersenCommitment(tierMin + 65536n);
      assert.throws(() => proveTierThreshold(aboveMax, tierMin, 16, 'above-16bit'), /threshold range/i);
    }),
    { numRuns: 20 }
  );
});

test('W7-PBT-9: conservation proof rejects sumIn != sumOut across arbitrary multi-input/output vectors', () => {
  fc.assert(
    fc.property(
      fc.array(fc.bigInt({ min: 1n, max: 10n ** 8n }), { minLength: 1, maxLength: 4 }),
      fc.bigInt({ min: 1n, max: 10n ** 6n }),
      fc.boolean(),
      (inVals, delta, addDelta) => {
        const sumIn = inVals.reduce((a, b) => a + b, 0n);
        const ins = inVals.map((v) => createPedersenCommitment(v));
        const balancedOut = createPedersenCommitment(sumIn);
        const balancedProof = proveConservation(ins, [balancedOut], 'cons-ctx');
        assert.equal(
          verifyConservation(ins.map((c) => c.commitmentHex), [balancedOut.commitmentHex], balancedProof, 'cons-ctx'),
          true
        );

        const unbalancedVal = addDelta ? sumIn + delta : sumIn > delta ? sumIn - delta : sumIn + 1n;
        const badOut = createPedersenCommitment(unbalancedVal, BigInt('0x' + balancedOut.blindingHex));
        assert.throws(() => proveConservation(ins, [badOut], 'cons-ctx'), /not equal/i);
        assert.equal(
          verifyConservation(ins.map((c) => c.commitmentHex), [badOut.commitmentHex], balancedProof, 'cons-ctx'),
          false
        );
      }
    ),
    { numRuns: 10 }
  );
});

test('W7-PBT-10: LSAG anonymous vote ring linkability, cross-campaign unlinkability, and duplicate-key rejection', () => {
  // Pre-derive 6 deterministic member keys for fast ring tests
  const keys = Array.from({ length: 6 }, (_, i) => (BigInt(i + 17) * 0x9e3779b9n + 13n).toString(16).padStart(64, '0'));
  const allLeaves = keys.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));

  fc.assert(
    fc.property(
      fc.integer({ min: 2, max: 6 }),
      fc.integer({ min: 0, max: 5 }),
      fc.string({ unit: fc.constantFrom(...'abcdef0123456789'.split('')), minLength: 3, maxLength: 12 }),
      fc.string({ unit: fc.constantFrom(...'abcdef0123456789'.split('')), minLength: 3, maxLength: 12 }),
      (ringSize, rawIdx, campSuffixA, campSuffixB) => {
        const campA = `camp-A-${campSuffixA}`;
        const campB = `camp-B-${campSuffixB}`;
        const signerIdx = rawIdx % ringSize;
        const ring = allLeaves.slice(0, ringSize);
        const ringRoot = buildMerkleRoot(ring);

        const vote1 = proveAnonymousVote({ secretKeyHex: keys[signerIdx], memberLeaves: ring, campaignId: campA, choice: 'yes' });
        const vote2 = proveAnonymousVote({ secretKeyHex: keys[signerIdx], memberLeaves: ring, campaignId: campA, choice: 'no' });
        const voteOtherCamp = proveAnonymousVote({ secretKeyHex: keys[signerIdx], memberLeaves: ring, campaignId: campB, choice: 'yes' });

        assert.equal(verifyAnonymousVote(vote1, ringRoot, campA), true);
        assert.equal(verifyAnonymousVote(vote2, ringRoot, campA), true);
        assert.equal(verifyAnonymousVote(voteOtherCamp, ringRoot, campB), true);

        // Linkability within same campaign (identical nullifier regardless of choice)
        assert.equal(vote1.nullifierHex, vote2.nullifierHex);
        // Unlinkability across distinct campaigns
        assert.notEqual(vote1.nullifierHex, voteOtherCamp.nullifierHex);

        // Wrong campaign or tampered choice fails verification
        assert.equal(verifyAnonymousVote(vote1, ringRoot, campB), false);
        assert.equal(verifyAnonymousVote({ ...vote1, choice: 'abstain' }, ringRoot, campA), false);

        // Duplicate public key in ring is rejected by both prover and verifier
        const dupRing = [ring[0], ring[0], ...ring.slice(1)];
        assert.throws(
          () => proveAnonymousVote({ secretKeyHex: keys[0], memberLeaves: dupRing, campaignId: campA, choice: 'yes' }),
          /Duplicate public keys/i
        );
        assert.equal(
          verifyAnonymousVote({ ...vote1, ringPublicKeysHex: dupRing, responsesHex: [...vote1.responsesHex, vote1.responsesHex[0]] }, buildMerkleRoot(dupRing), campA),
          false
        );
      }
    ),
    { numRuns: 6 }
  );
});

// =================================================================================================
// 5. Chain receipt adversarial fuzzing across all 6 RPC parsers + ReplayGuard case-folding
// =================================================================================================

test('W7-PBT-11: adversarial fuzzing across all 6 RPC parsers (removed logs, hash mismatch, imprecise floats, partial payments, Solana v0, TRON contractRet, Monero in_pool)', () => {
  const usdcContract = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
  const usdcTopic = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const ethToTopic = '0x' + '0'.repeat(24) + ETH_ADDR.slice(2).toLowerCase();

  const usdcIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '10',
  });
  const ethIntent = createDonationIntent({
    assetId: 'ETH',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_ADDR },
    creatorAmountDecimal: '0.1',
  });
  const btcIntent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_MAIN },
    creatorAmountDecimal: '0.01',
  });
  const solIntent = createDonationIntent({
    assetId: 'SOL',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    creatorRecipient: { address: SOL_ADDR },
    creatorAmountDecimal: '0.5',
  });
  const trxIntent = createDonationIntent({
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    creatorRecipient: { address: TRX_ADDR },
    creatorAmountDecimal: '10',
  });
  const xmrIntent = createDonationIntent({
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    creatorRecipient: { address: XMR_MAIN },
    creatorAmountDecimal: '0.2',
  });

  const hexChar = fc.constantFrom(...'0123456789abcdef'.split(''));
  const txHash64 = fc.string({ unit: hexChar, minLength: 64, maxLength: 64 });

  fc.assert(
    fc.property(
      txHash64,
      fc.uint8Array({ minLength: 20, maxLength: 20 }).filter((a) => a.some((b) => b !== 0)),
      fc.integer({ min: 0, max: 0xffffffff }),
      fc.constantFrom(0.123456789, 1e12, NaN, Infinity, -0.05),
      fc.constantFrom('REVERT', 'OUT_OF_ENERGY', 'FAILED', 'OUT_OF_TIME', ''),
      fc.integer({ min: 1, max: 4999999 }),
      (h, acct20, tag, badFloat, badTronRet, partialDrops) => {
        const evmHash = '0x' + h;
        const otherHash = '0x' + (h[0] === '0' ? '1' : '0') + h.slice(1);

        // 1) EVM: removed:true ERC-20 log MUST fail; valid log passes; tx.hash mismatch MUST fail
        const goodLog = { address: usdcContract, topics: [usdcTopic, ethToTopic, ethToTopic], data: '0x' + (10_000_000n).toString(16).padStart(64, '0') };
        const evGoodErc20 = parseEvmReceiptEvidence({
          networkId: 'eip155:1',
          receipt: { transactionHash: evmHash, status: '0x1', blockNumber: '0x100', logs: [goodLog] },
          currentBlockNumber: 0x120,
          expectedRecipient: ETH_ADDR,
          expectedContractOrMint: usdcContract,
        });
        assert.equal(verifyChainEvidence(usdcIntent, evGoodErc20).verified, true);

        const evRemovedLog = parseEvmReceiptEvidence({
          networkId: 'eip155:1',
          receipt: { transactionHash: evmHash, status: '0x1', blockNumber: '0x100', logs: [{ ...goodLog, removed: true }] },
          currentBlockNumber: 0x120,
          expectedRecipient: ETH_ADDR,
          expectedContractOrMint: usdcContract,
        });
        assert.equal(verifyChainEvidence(usdcIntent, evRemovedLog).verified, false);

        const evHashMismatch = parseEvmReceiptEvidence({
          networkId: 'eip155:1',
          receipt: { transactionHash: evmHash, status: '0x1', blockNumber: '0x100' },
          tx: { hash: otherHash, to: ETH_ADDR, value: '0x' + (10n ** 17n).toString(16) },
          currentBlockNumber: 0x120,
          expectedRecipient: ETH_ADDR,
        });
        assert.equal(verifyChainEvidence(ethIntent, evHashMismatch).verified, false);

        // 2) UTXO: imprecise float output MUST mark unverifiable even if a sibling output is valid
        const evBadUtxo = parseUtxoTxEvidence({
          networkId: 'bip122:000000000019d6689c085ae165831e93',
          tx: {
            txid: h,
            confirmations: 6,
            vout: [
              { valueSat: 1_000_000, scriptPubKey: { address: BTC_MAIN } },
              { value: badFloat, scriptPubKey: { address: BTC_MAIN } },
            ],
          },
          expectedRecipient: BTC_MAIN,
        });
        assert.ok(evBadUtxo.unverifiableReason);
        assert.equal(verifyChainEvidence(btcIntent, evBadUtxo).verified, false);

        // 3) XRPL: partial payment (inflated tx.Amount vs small delivered_amount) MUST fail; full delivered_amount + X-Address canonical match passes
        const classicAddr = makeXrpClassic(acct20);
        const xAddr = makeXrpXAddress(acct20, tag, false);
        const xrpIntent = createDonationIntent({
          assetId: 'XRP',
          networkId: 'xrpl:mainnet',
          creatorRecipient: { address: xAddr },
          creatorAmountDecimal: '5',
        });
        const evPartialXrp = parseXrplTxEvidence({
          networkId: 'xrpl:mainnet',
          tx: {
            hash: h,
            TransactionType: 'Payment',
            Destination: classicAddr,
            DestinationTag: tag,
            Amount: '5000000',
            validated: true,
            meta: { TransactionResult: 'tesSUCCESS', delivered_amount: String(partialDrops) },
          },
        });
        assert.equal(verifyChainEvidence(xrpIntent, evPartialXrp).verified, false);

        const evFullXrp = parseXrplTxEvidence({
          networkId: 'xrpl:mainnet',
          tx: {
            hash: h,
            TransactionType: 'Payment',
            Destination: classicAddr,
            DestinationTag: tag,
            Amount: '5000000',
            validated: true,
            meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
          },
        });
        assert.equal(verifyChainEvidence(xrpIntent, evFullXrp).verified, true);

        // 4) Solana v0: recipient located in meta.loadedAddresses.writable computes exact balance delta
        const solSig = base58.encode(new Uint8Array(64).fill(7));
        const evSolV0 = parseSolanaTxEvidence({
          networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
          txResponse: {
            transaction: { signatures: [solSig], message: { accountKeys: ['11111111111111111111111111111111'] } },
            meta: {
              err: null,
              loadedAddresses: { writable: [SOL_ADDR], readonly: [] },
              preBalances: [1_000_000_000, 100_000_000],
              postBalances: [499_995_000, 600_000_000],
            },
            confirmationStatus: 'finalized',
          },
          expectedRecipient: SOL_ADDR,
        });
        assert.equal(verifyChainEvidence(solIntent, evSolV0).verified, true);
        // Non-null meta.err fails even with full balance delta
        const evSolErr = parseSolanaTxEvidence({
          networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
          txResponse: {
            transaction: { signatures: [solSig], message: { accountKeys: ['11111111111111111111111111111111'] } },
            meta: {
              err: { InstructionError: [0, 'Custom'] },
              loadedAddresses: { writable: [SOL_ADDR], readonly: [] },
              preBalances: [1_000_000_000, 100_000_000],
              postBalances: [499_995_000, 600_000_000],
            },
            confirmationStatus: 'finalized',
          },
          expectedRecipient: SOL_ADDR,
        });
        assert.equal(verifyChainEvidence(solIntent, evSolErr).verified, false);

        // 5) TRON: contractRet !== 'SUCCESS' MUST fail
        const evBadTron = parseTronTxEvidence({
          networkId: 'tron:0x2b6653dc',
          txInfo: {
            id: h,
            confirmations: 25,
            ret: [{ contractRet: badTronRet }],
            to_address: TRX_ADDR,
            amount: '10000000',
          },
          expectedRecipient: TRX_ADDR,
        });
        assert.equal(verifyChainEvidence(trxIntent, evBadTron).verified, false);

        // 6) Monero: in_pool:true forces 0 confirmations -> unverified even when good:true
        const evPoolXmr = parseMoneroTxProofEvidence({
          networkId: 'monero:mainnet',
          txHash: h,
          proofResult: { good: true, in_pool: true, confirmations: 12, received: '200000000000', address: XMR_MAIN },
          expectedRecipient: XMR_MAIN,
        });
        assert.equal(verifyChainEvidence(xmrIntent, evPoolXmr).verified, false);
      }
    ),
    { numRuns: 50 }
  );
});

test('W7-PBT-12: ReplayGuard folds case for hex-hash chains and preserves case-sensitivity for Solana Base58 signatures', () => {
  const hexChar = fc.constantFrom(...'0123456789abcdefABCDEF'.split(''));
  const nonSolNets = [
    'eip155:1',
    'bip122:000000000019d6689c085ae165831e93',
    'xrpl:mainnet',
    'tron:0x2b6653dc',
    'monero:mainnet',
  ];
  const solNet = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
  const b58Alpha = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'.split('');

  fc.assert(
    fc.property(
      fc.constantFrom(...nonSolNets),
      fc.string({ unit: hexChar, minLength: 64, maxLength: 64 }),
      fc.string({ unit: fc.constantFrom(...b58Alpha), minLength: 64, maxLength: 64 }),
      fc.integer({ min: 0, max: 63 }),
      (netId, rawHex, solSig, flipIdx) => {
        const guard = new ReplayGuard();
        const prefix = netId.startsWith('eip155:') ? '0x' : '';
        const mixed = prefix + rawHex;
        const lower = mixed.toLowerCase();
        const upper = prefix + rawHex.toUpperCase();

        // First claim wins; same intent is idempotent; any case variant fails for a different intent
        assert.equal(guard.claim(canonicalTxKey(netId, mixed), 'intent-A'), true);
        assert.equal(guard.claim(canonicalTxKey(netId, lower), 'intent-A'), true);
        assert.equal(guard.claim(canonicalTxKey(netId, lower), 'intent-B'), false);
        assert.equal(guard.claim(canonicalTxKey(netId, upper), 'intent-C'), false);
        assert.equal(guard.isClaimedByOther(canonicalTxKey(netId, upper), 'intent-B'), true);

        // Solana Base58: flipping ASCII case of a letter creates a DISTINCT valid claim
        const ch = solSig[flipIdx];
        const flippedCh = ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase();
        const solSigFlipped = solSig.slice(0, flipIdx) + flippedCh + solSig.slice(flipIdx + 1);
        assert.notEqual(solSig, solSigFlipped);
        assert.equal(guard.claim(canonicalTxKey(solNet, solSig), 'sol-A'), true);
        assert.equal(guard.claim(canonicalTxKey(solNet, solSigFlipped), 'sol-B'), true);
        assert.equal(guard.claim(canonicalTxKey(solNet, solSig), 'sol-B'), false);

        // Export -> import roundtrip preserves every claim
        const restored = new ReplayGuard();
        restored.importEntries(guard.exportEntries());
        assert.equal(restored.size(), guard.size());
        assert.equal(restored.claim(canonicalTxKey(netId, upper), 'intent-D'), false);
        assert.equal(restored.claim(canonicalTxKey(solNet, solSigFlipped), 'sol-A'), false);
      }
    ),
    { numRuns: 100 }
  );
});
