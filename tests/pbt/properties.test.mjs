import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex, base58, base58xmr, base58xrp, createBase58check, bech32m } from '@scure/base';

import {
  parseDecimalToAtomic,
  formatAtomicToDecimal,
  createDonationIntent,
  detectSecretLeak,
} from '../../.build/esm/packages/core/index.js';
import { validateAddressForPair } from '../../.build/esm/packages/registry/index.js';
import {
  validateDestination,
  createPaymentRequest,
  parsePaymentUri,
} from '../../.build/esm/packages/adapters/index.js';
import {
  splitAmountExact,
  calculateQuadraticFunding,
  calculateDonationMatch,
  createPaymentStreamSchedule,
} from '../../.build/esm/packages/campaigns/index.js';
import {
  generateAllEmbeds,
  escapeMarkdown,
  generateSignedBadgeSvg,
} from '../../.build/esm/packages/embed/index.js';
import {
  generateCreatorKeypair,
  signCreatorProfile,
  verifySignedProfile,
  rotateCreatorKey,
} from '../../.build/esm/packages/profile/index.js';
import {
  createPedersenCommitment,
  proveConservation,
  verifyConservation,
  proveTierThreshold,
  verifyTierThreshold,
  proveBalanceThreshold,
  verifyBalanceThreshold,
  buildMerkleRoot,
} from '../../.build/esm/packages/zk/index.js';
import {
  parseEvmReceiptEvidence,
  parseUtxoTxEvidence,
  parseSolanaTxEvidence,
  parseXrplTxEvidence,
  parseTronTxEvidence,
  parseMoneroTxProofEvidence,
  verifyChainEvidence,
  createReceipt,
  encryptReceiptBundle,
  decryptReceiptBundle,
} from '../../.build/esm/packages/receipts/index.js';
import { encryptDashboardState, decryptDashboardState } from '../../.build/esm/packages/ui/index.js';
import {
  generateMessagingKeypair,
  encryptForSupporter,
  decryptBySupporter,
  encryptDigitalDownload,
  decryptDigitalDownload,
  createObsAlertPayload,
} from '../../.build/esm/packages/memberships/index.js';
import {
  deriveTorV3OnionFromPubkey,
  isValidTorV3OnionHost,
  validateTransportEndpoint,
  validateIpfsCid,
} from '../../.build/esm/packages/privacy/index.js';

const BTC_VALID = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_VALID = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const TRX_VALID = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';
const SOL_VALID = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
const DOGE_VALID = 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L';

test('PBT: decimal <-> atomic unit roundtrip, canonical formatting, and monotonicity across all supported decimals (6, 8, 9, 12, 18)', () => {
  for (const d of [6, 8, 9, 12, 18]) {
    assert.equal(formatAtomicToDecimal(0n, d), '0');
    assert.equal(parseDecimalToAtomic(formatAtomicToDecimal(1n, d), d), 1n);
  }
  fc.assert(
    fc.property(
      fc.constantFrom(6, 8, 9, 12, 18),
      fc.bigInt({ min: 1n, max: 10n ** 24n }),
      fc.bigInt({ min: 1n, max: 10n ** 12n }),
      (decimals, atomic, delta) => {
        const formatted = formatAtomicToDecimal(atomic, decimals);
        // Canonical form: no leading zeros (except 0.*), no trailing fractional zeros
        assert.match(formatted, /^(?:0|[1-9]\d*)(?:\.\d*[1-9])?$/);
        const reparsed = parseDecimalToAtomic(formatted, decimals);
        assert.equal(reparsed, atomic);
        // Idempotence on canonical decimal strings
        assert.equal(formatAtomicToDecimal(reparsed, decimals), formatted);
        // Strict order preservation
        const largerFormatted = formatAtomicToDecimal(atomic + delta, decimals);
        assert.ok(parseDecimalToAtomic(largerFormatted, decimals) > reparsed);
      }
    ),
    { numRuns: 300 }
  );
});

test('PBT: maintainer contribution is strictly additive, honors DOGE dust guard, and never skims creator donation', () => {
  const ownerCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: {
      'ETH@eip155:1': { address: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359' },
      'DOGE@bip122:1a91e3dace36e2be3bf030a65679fe82': { address: DOGE_VALID },
    },
  };
  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 21n }),
      fc.boolean(),
      fc.boolean(),
      (creatorAtomic, optIn, consent) => {
        const dec = formatAtomicToDecimal(creatorAtomic, 18);
        const intent = createDonationIntent({
          assetId: 'ETH',
          networkId: 'eip155:1',
          creatorRecipient: { address: ETH_VALID },
          creatorAmountDecimal: dec,
          includeMaintainerSupport: optIn,
          maintainerExplicitConsent: consent,
          maintainerConfig: ownerCfg,
        });
        assert.equal(BigInt(intent.creatorAmountAtomic), creatorAtomic);
        const expectedMaint = optIn && consent ? 5500000000000000n : 0n;
        assert.equal(BigInt(intent.maintainerSupport.amountAtomic), expectedMaint);
        assert.equal(BigInt(intent.totalAtomic), creatorAtomic + expectedMaint);

        // Default disabled config NEVER adds maintainer support regardless of optIn/consent
        const disabledIntent = createDonationIntent({
          assetId: 'ETH',
          networkId: 'eip155:1',
          creatorRecipient: { address: ETH_VALID },
          creatorAmountDecimal: dec,
          includeMaintainerSupport: optIn,
          maintainerExplicitConsent: consent,
        });
        assert.equal(disabledIntent.maintainerSupport.available, false);
        assert.equal(disabledIntent.maintainerSupport.authorized, false);
        assert.equal(BigInt(disabledIntent.maintainerSupport.amountAtomic), 0n);
        assert.equal(BigInt(disabledIntent.totalAtomic), creatorAtomic);
      }
    ),
    { numRuns: 150 }
  );

  // DOGE dust guard: 0.0055 DOGE (550,000 koinu) < 1,000,000 koinu dust floor -> always disabled without blocking creator
  fc.assert(
    fc.property(
      fc.bigInt({ min: 1_000_000n, max: 10n ** 14n }),
      fc.boolean(),
      fc.boolean(),
      (dogeAtomic, optIn, consent) => {
        const intent = createDonationIntent({
          assetId: 'DOGE',
          networkId: 'bip122:1a91e3dace36e2be3bf030a65679fe82',
          creatorRecipient: { address: DOGE_VALID },
          creatorAmountDecimal: formatAtomicToDecimal(dogeAtomic, 8),
          includeMaintainerSupport: optIn,
          maintainerExplicitConsent: consent,
          maintainerConfig: ownerCfg,
        });
        assert.equal(BigInt(intent.creatorAmountAtomic), dogeAtomic);
        assert.equal(intent.maintainerSupport.available, false);
        assert.equal(intent.maintainerSupport.authorized, false);
        assert.equal(BigInt(intent.maintainerSupport.amountAtomic), 0n);
        assert.equal(BigInt(intent.totalAtomic), dogeAtomic);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT: multi-creator split conserves exact atomic units with zero dust loss and fair floor bounds', () => {
  // Construct exact positive integer partitions summing to 10,000 directly (zero discarded runs)
  const exactBpsPartition = fc
    .uniqueArray(fc.integer({ min: 1, max: 9999 }), { minLength: 0, maxLength: 5 })
    .map((cuts) => {
      const sorted = [...cuts].sort((a, b) => a - b);
      const pts = [0, ...sorted, 10_000];
      const bps = [];
      for (let i = 1; i < pts.length; i++) bps.push(pts[i] - pts[i - 1]);
      return bps;
    });

  fc.assert(
    fc.property(
      fc.bigInt({ min: 0n, max: 10n ** 18n }),
      exactBpsPartition,
      (total, bps) => {
        const splits = splitAmountExact(
          total,
          bps.map((shareBps, i) => ({ recipient: `r${i}`, shareBps }))
        );
        assert.equal(splits.length, bps.length);
        const outSum = splits.reduce((acc, s) => acc + s.amountAtomic, 0n);
        assert.equal(outSum, total);

        let bestIdx = 0;
        for (let i = 1; i < bps.length; i++) {
          if (bps[i] > bps[bestIdx]) bestIdx = i;
        }
        let expectedFloorSum = 0n;
        for (let i = 0; i < splits.length; i++) {
          const floorShare = (total * BigInt(bps[i])) / 10_000n;
          expectedFloorSum += floorShare;
          assert.ok(splits[i].amountAtomic >= floorShare);
          if (i !== bestIdx) {
            assert.equal(splits[i].amountAtomic, floorShare);
          }
        }
        const remainder = total - expectedFloorSum;
        assert.equal(splits[bestIdx].amountAtomic, (total * BigInt(bps[bestIdx])) / 10_000n + remainder);
      }
    ),
    { numRuns: 200 }
  );
});

test('PBT: Quadratic Funding conserves matching pool, excludes unverified Sybils, and is invariant to contribution splitting', () => {
  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 12n }),
      fc.array(
        fc.record({
          projectId: fc.constantFrom('P1', 'P2', 'P3'),
          contributorId: fc.constantFrom('u1', 'u2', 'u3', 'u4', 'u5'),
          amountAtomic: fc.bigInt({ min: 2n, max: 10000n }),
          verifiedCredential: fc.boolean(),
        }),
        { minLength: 1, maxLength: 20 }
      ),
      (pool, contribs) => {
        const res = calculateQuadraticFunding({
          matchingPoolAtomic: pool,
          contributions: contribs,
          requireVerifiedCredential: true,
        });
        const expectedExcluded = contribs.filter((c) => !c.verifiedCredential).length;
        assert.equal(res.excludedSybilCount, expectedExcluded);
        const verifiedExists = contribs.some((c) => c.verifiedCredential);
        const totalAllocated = Object.values(res.allocations).reduce((a, b) => a + b, 0n);
        assert.equal(totalAllocated, verifiedExists ? pool : 0n);

        // Sybil resistance: splitting every verified contribution into 2 halves yields identical allocations
        const splitContribs = contribs.flatMap((c) => {
          if (!c.verifiedCredential) return [c];
          const half = c.amountAtomic / 2n;
          return [
            { ...c, amountAtomic: half },
            { ...c, amountAtomic: c.amountAtomic - half },
          ];
        });
        const resSplit = calculateQuadraticFunding({
          matchingPoolAtomic: pool,
          contributions: splitContribs,
          requireVerifiedCredential: true,
        });
        assert.deepEqual(resSplit.allocations, res.allocations);
      }
    ),
    { numRuns: 150 }
  );
});

function hasEventHandlerAttr(markup) {
  for (const m of markup.matchAll(/<([A-Za-z][\w:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g)) {
    const attrNamesOnly = m[2].replace(/"[^"]*"|'[^']*'/g, ' ');
    if (/(?:^|[\s/])on[a-z]+\s*=/i.test(attrNamesOnly)) return true;
  }
  return false;
}

test('PBT: adversarial Unicode/HTML/XSS/template creator names and bios never inject raw HTML or template tags into any embed', () => {
  const safeBase = fc.string({ unit: fc.constantFrom(...'abc123 <>&"\'{}[]!()|*_~'.split('')), minLength: 1, maxLength: 40 });
  const xssPayloads = fc.oneof(
    safeBase,
    fc.constantFrom(
      '<script>alert(1)</script>',
      '"><img src=x onerror=alert(1)>',
      "'><svg/onload=alert(1)>",
      'Alice & Bob <iframe src="javascript:alert(1)">',
      '{{ .Site.Params }} {% include evil %} [shortcode] \u202eSPOOF'
    )
  );
  fc.assert(
    fc.property(xssPayloads, xssPayloads, (rawName, rawBio) => {
      const name = rawName.replace(/\u202e/g, '').trim() ? rawName : 'Creator';
      const embeds = generateAllEmbeds({
        creatorName: name,
        bio: rawBio,
        assetId: 'BTC',
        networkId: 'bip122:000000000019d6689c085ae165831e93',
        target: { address: BTC_VALID },
      });
      for (const html of [
        embeds.plainHtmlButton,
        embeds.styledHtmlCard,
        embeds.wordpressBlock,
        embeds.hugoJekyllSnippet,
        embeds.printableQrPosterHtml,
      ]) {
        assert.doesNotMatch(html, /<script\b/i);
        assert.doesNotMatch(html, /<img\b/i);
        assert.doesNotMatch(html, /<iframe\b/i);
        assert.equal(hasEventHandlerAttr(html), false);
        assert.ok(!html.includes('\u202e'));
        assert.ok(!html.includes('{{'));
        assert.ok(!html.includes('{%'));
      }
      // Standalone HTML has strictly 1 hash-pinned copy script and no injected tags or handlers
      assert.equal((embeds.standaloneHtmlFile.match(/<script\b/gi) ?? []).length, 1);
      assert.doesNotMatch(embeds.standaloneHtmlFile, /<img\b|<iframe\b/i);
      assert.equal(hasEventHandlerAttr(embeds.standaloneHtmlFile), false);
      assert.ok(!embeds.standaloneHtmlFile.includes('\u202e'));
      assert.doesNotMatch(embeds.markdownReadme, /<script\b|<img\b|<iframe\b/i);
      assert.ok(!embeds.markdownReadme.includes('\u202e'));
    }),
    { numRuns: 100 }
  );
});

test('PBT: single-character checksum corruption across arbitrary substitutions is rejected for BTC Bech32 and TRON Base58Check', () => {
  const b32Alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const b58Alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  fc.assert(
    fc.property(
      fc.integer({ min: 4, max: BTC_VALID.length - 1 }),
      fc.integer({ min: 1, max: b32Alphabet.length - 1 }),
      (pos, step) => {
        const orig = BTC_VALID[pos];
        const alt = b32Alphabet[(b32Alphabet.indexOf(orig) + step) % b32Alphabet.length];
        const corrupted = BTC_VALID.slice(0, pos) + alt + BTC_VALID.slice(pos + 1);
        assert.equal(
          validateDestination('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: corrupted }).valid,
          false
        );
      }
    ),
    { numRuns: 80 }
  );

  fc.assert(
    fc.property(
      fc.integer({ min: 1, max: TRX_VALID.length - 1 }),
      fc.integer({ min: 1, max: b58Alphabet.length - 1 }),
      (pos, step) => {
        const orig = TRX_VALID[pos];
        const alt = b58Alphabet[(b58Alphabet.indexOf(orig) + step) % b58Alphabet.length];
        const corrupted = TRX_VALID.slice(0, pos) + alt + TRX_VALID.slice(pos + 1);
        assert.equal(validateDestination('TRX', 'tron:0x2b6653dc', { address: corrupted }).valid, false);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT: any modification to signed Ed25519 profile name, bio, or whitespace normalization invalidates signature', () => {
  const kp = generateCreatorKeypair();
  const baseSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'pbt-creator',
      name: 'Original Name',
      bio: 'Original Bio',
      targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_VALID }],
      updatedAtIso: '2026-12-09T00:00:00Z',
    },
    kp.privateKeyHex
  );
  assert.equal(verifySignedProfile(baseSigned).valid, true);

  // Even unnormalized padding around original name/bio must fail canonical check
  for (const field of ['name', 'bio']) {
    const padded = structuredClone(baseSigned);
    padded.profile[field] = ` ${padded.profile[field]} `;
    assert.equal(verifySignedProfile(padded).valid, false);
  }

  fc.assert(
    fc.property(
      fc.string({ minLength: 1, maxLength: 40 }).filter((s) => s !== 'Original Name' && s !== 'Original Bio'),
      fc.constantFrom('name', 'bio'),
      (tampered, field) => {
        const clone = structuredClone(baseSigned);
        clone.profile[field] = tampered;
        assert.equal(verifySignedProfile(clone).valid, false);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT: Pedersen commitment conservation holds for balanced sums and rejects unbalanced sums (including same-blinding tamper and wrong context)', () => {
  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 9n }),
      fc.bigInt({ min: 1n, max: 10n ** 9n }),
      fc.bigInt({ min: 1n, max: 10n ** 9n }),
      (a, b, split) => {
        const total = a + b;
        const out1v = split % total;
        const out2v = total - out1v;
        const in1 = createPedersenCommitment(a);
        const in2 = createPedersenCommitment(b);
        const o1 = createPedersenCommitment(out1v);
        const o2 = createPedersenCommitment(out2v);
        const proof = proveConservation([in1, in2], [o1, o2], 'pbt-conserve');
        assert.equal(
          verifyConservation([in1.commitmentHex, in2.commitmentHex], [o1.commitmentHex, o2.commitmentHex], proof, 'pbt-conserve'),
          true
        );
        // Wrong context must fail
        assert.equal(
          verifyConservation([in1.commitmentHex, in2.commitmentHex], [o1.commitmentHex, o2.commitmentHex], proof, 'wrong-ctx'),
          false
        );
        // Swapping out2 for out2 + 1 with the SAME blinding scalar proves binding on value (not blinding mismatch)
        const sameBlindBadO2 = createPedersenCommitment(out2v + 1n, BigInt('0x' + o2.blindingHex));
        assert.throws(() => proveConservation([in1, in2], [o1, sameBlindBadO2], 'pbt-conserve'));
        assert.equal(
          verifyConservation([in1.commitmentHex, in2.commitmentHex], [o1.commitmentHex, sameBlindBadO2.commitmentHex], proof, 'pbt-conserve'),
          false
        );
      }
    ),
    { numRuns: 20 }
  );
});

test('PBT 9: single-char corruption fails across BTC Taproot/Base58, DOGE, EVM EIP-55, XMR, XRP, TRX, and SOL', () => {
  const b58chk = createBase58check(sha256);
  const taproot = bech32m.encode('bc', [1, ...bech32m.toWords(new Uint8Array(32).fill(4))]);
  const btcBase58 = b58chk.encode(new Uint8Array([0x00, ...new Uint8Array(20).fill(5)]));
  const dogeValid = b58chk.encode(new Uint8Array([0x1e, ...new Uint8Array(20).fill(6)]));
  const xrpPayload = new Uint8Array([0x00, ...new Uint8Array(20).fill(7)]);
  const xrpValid = base58xrp.encode(new Uint8Array([...xrpPayload, ...sha256(sha256(xrpPayload)).slice(0, 4)]));
  const xmrBody = new Uint8Array([18, ...ed25519.getPublicKey(new Uint8Array(32).fill(3)), ...ed25519.getPublicKey(new Uint8Array(32).fill(4))]);
  const xmrValid = base58xmr.encode(new Uint8Array([...xmrBody, ...keccak_256(xmrBody).slice(0, 4)]));

  const b58Alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const b32Alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const xrpAlpha = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
  const eip55AlphaIndices = [];
  for (let i = 2; i < ETH_VALID.length; i++) {
    if (/[a-fA-F]/.test(ETH_VALID[i])) eip55AlphaIndices.push(i);
  }

  fc.assert(
    fc.property(fc.integer({ min: 0, max: 1000 }), fc.integer({ min: 1, max: 31 }), (seed, step) => {
      // Taproot Bech32m
      const tPos = 4 + (seed % (taproot.length - 4));
      const tAlt = b32Alphabet[(b32Alphabet.indexOf(taproot[tPos]) + step) % b32Alphabet.length];
      assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: taproot.slice(0, tPos) + tAlt + taproot.slice(tPos + 1) }).valid, false);

      // BTC Base58Check
      const bPos = 1 + (seed % (btcBase58.length - 1));
      const bAlt = b58Alphabet[(b58Alphabet.indexOf(btcBase58[bPos]) + step) % b58Alphabet.length];
      assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: btcBase58.slice(0, bPos) + bAlt + btcBase58.slice(bPos + 1) }).valid, false);

      // DOGE Base58Check
      const dPos = 1 + (seed % (dogeValid.length - 1));
      const dAlt = b58Alphabet[(b58Alphabet.indexOf(dogeValid[dPos]) + step) % b58Alphabet.length];
      assert.equal(validateAddressForPair('DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82', { address: dogeValid.slice(0, dPos) + dAlt + dogeValid.slice(dPos + 1) }).valid, false);

      // EVM EIP-55 mixed-case case-flip
      const ePos = eip55AlphaIndices[seed % eip55AlphaIndices.length];
      const eChar = ETH_VALID[ePos];
      const flipped = eChar === eChar.toLowerCase() ? eChar.toUpperCase() : eChar.toLowerCase();
      const badEvm = ETH_VALID.slice(0, ePos) + flipped + ETH_VALID.slice(ePos + 1);
      assert.equal(validateAddressForPair('ETH', 'eip155:1', { address: badEvm }).valid, false);

      // XMR Keccak checksum + Ed25519
      const mPos = seed % xmrValid.length;
      const mAlt = b58Alphabet[(b58Alphabet.indexOf(xmrValid[mPos]) + step) % b58Alphabet.length];
      assert.equal(validateAddressForPair('XMR', 'monero:mainnet', { address: xmrValid.slice(0, mPos) + mAlt + xmrValid.slice(mPos + 1) }).valid, false);

      // XRP double-SHA256
      const xPos = 1 + (seed % (xrpValid.length - 1));
      const xAlt = xrpAlpha[(xrpAlpha.indexOf(xrpValid[xPos]) + step) % xrpAlpha.length];
      assert.equal(validateAddressForPair('XRP', 'xrpl:mainnet', { address: xrpValid.slice(0, xPos) + xAlt + xrpValid.slice(xPos + 1) }).valid, false);

      // TRX Base58Check
      const rPos = 1 + (seed % (TRX_VALID.length - 1));
      const rAlt = b58Alphabet[(b58Alphabet.indexOf(TRX_VALID[rPos]) + step) % b58Alphabet.length];
      assert.equal(validateAddressForPair('TRX', 'tron:0x2b6653dc', { address: TRX_VALID.slice(0, rPos) + rAlt + TRX_VALID.slice(rPos + 1) }).valid, false);

      // SOL non-Base58 corruption and length truncation/extension
      const sPos = seed % SOL_VALID.length;
      assert.equal(validateAddressForPair('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', { address: SOL_VALID.slice(0, sPos) + '0' + SOL_VALID.slice(sPos + 1) }).valid, false);
      assert.equal(validateAddressForPair('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', { address: SOL_VALID.slice(0, 20 + (seed % 10)) }).valid, false);
      assert.equal(validateAddressForPair('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', { address: SOL_VALID + '1111' }).valid, false);
    }),
    { numRuns: 100 }
  );
});

test('PBT 10: BiDi override, zero-width, and control-character injection into valid addresses always fails', () => {
  const nonTrimStealth = ['\u202e', '\u202d', '\u202a', '\u2066', '\u200b', '\u200f', '\x00'];
  const interiorStealth = ['\ufeff', '\r', '\n'];
  fc.assert(
    fc.property(
      fc.constantFrom(...nonTrimStealth, ...interiorStealth),
      fc.integer({ min: 0, max: 60 }),
      fc.constantFrom(
        ['BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_VALID],
        ['ETH', 'eip155:1', ETH_VALID],
        ['TRX', 'tron:0x2b6653dc', TRX_VALID],
        ['SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', SOL_VALID]
      ),
      (badChar, rawPos, [assetId, networkId, addr]) => {
        const pos = interiorStealth.includes(badChar)
          ? 1 + (rawPos % (addr.length - 1))
          : rawPos % (addr.length + 1);
        const poisoned = addr.slice(0, pos) + badChar + addr.slice(pos);
        assert.equal(validateAddressForPair(assetId, networkId, { address: poisoned }).valid, false);
      }
    ),
    { numRuns: 140 }
  );
});

test('PBT 11: parsePaymentUri roundtrips createPaymentRequest outputs idempotently and rejects adversarial/malformed URIs', () => {
  const xmrBody = new Uint8Array([18, ...ed25519.getPublicKey(new Uint8Array(32).fill(5)), ...ed25519.getPublicKey(new Uint8Array(32).fill(6))]);
  const xmrValid = base58xmr.encode(new Uint8Array([...xmrBody, ...keccak_256(xmrBody).slice(0, 4)]));
  const cases = [
    { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_VALID }, decimals: 8 },
    { assetId: 'ETH', networkId: 'eip155:1', target: { address: ETH_VALID }, decimals: 18 },
    { assetId: 'USDC', networkId: 'eip155:1', target: { address: ETH_VALID }, decimals: 6, contractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' },
    { assetId: 'SOL', networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', target: { address: SOL_VALID }, decimals: 9 },
    { assetId: 'XMR', networkId: 'monero:mainnet', target: { address: xmrValid }, decimals: 12 },
  ];

  fc.assert(
    fc.property(
      fc.constantFrom(...cases),
      fc.bigInt({ min: 1_000_000n, max: 10n ** 10n }),
      (c, amt) => {
        const req = createPaymentRequest({ assetId: c.assetId, networkId: c.networkId, target: c.target, amountAtomic: amt });
        const parsed = parsePaymentUri(req.uri);
        assert.equal(parsed.valid, true);
        assert.equal(parsed.assetId, c.assetId);
        assert.equal(parsed.networkId, c.networkId);
        assert.equal(parsed.recipient, c.target.address);
        assert.equal(parsed.amountAtomic, amt.toString());
        if (c.contractOrMint) assert.equal(parsed.contractOrMint, c.contractOrMint);
        // Re-encoding from parsed fields yields the identical URI (idempotence)
        const reencoded = createPaymentRequest({
          assetId: parsed.assetId,
          networkId: parsed.networkId,
          target: { address: parsed.recipient },
          amountAtomic: BigInt(parsed.amountAtomic),
        });
        assert.equal(reencoded.uri, req.uri);
      }
    ),
    { numRuns: 100 }
  );

  // Structured adversarial URI generator (guarantees dangerous vectors are exercised on every run)
  const safeToken = fc.string({ unit: fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789'.split('')), minLength: 1, maxLength: 24 });
  const adversarialUri = fc.oneof(
    safeToken.map((t) => `ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/approve?address=${ETH_VALID}&uint256=1000&${t}=1`),
    safeToken.map((t) => `ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48@1/transferFrom?address=${ETH_VALID}&uint256=1&x=${t}`),
    safeToken.map((t) => `ethereum:${ETH_VALID}@1?value=1000&data=0x${t}`),
    safeToken.map((t) => `bitcoin:${BTC_VALID}?amount=0.1&r=https://evil.example/${t}`),
    safeToken.map((t) => `bitcoin:${BTC_VALID}?amount=0.1&req-${t}=1`),
    safeToken.map((t) => `javascript:${t}`),
    safeToken.map((t) => `data:text/html,${t}`),
    safeToken.map((t) => `bitcoin://${BTC_VALID}?amount=0.1&label=${t}`),
    safeToken.map((t) => `bitcoin:${BTC_VALID}?amount=0.1&label=ok\u202e${t}`),
    fc.string({ maxLength: 140 }).filter((s) => !/^(?:bitcoin|dogecoin|ethereum|monero|solana):/i.test(s.trim()))
  );
  fc.assert(
    fc.property(adversarialUri, (uri) => {
      const res = parsePaymentUri(uri);
      assert.equal(res.valid, false, `Expected adversarial URI to be rejected: ${uri}`);
      assert.ok(typeof res.error === 'string' && res.error.length > 0);
    }),
    { numRuns: 200 }
  );
});

test('PBT 12: all 6 RPC evidence parsers survive arbitrary malformed objects and never verify bad evidence against real intents', () => {
  const xmrBody = new Uint8Array([18, ...ed25519.getPublicKey(new Uint8Array(32).fill(11)), ...ed25519.getPublicKey(new Uint8Array(32).fill(12))]);
  const xmrValid = base58xmr.encode(new Uint8Array([...xmrBody, ...keccak_256(xmrBody).slice(0, 4)]));
  const xrpPayload = new Uint8Array([0x00, ...new Uint8Array(20).fill(9)]);
  const xrpValid = base58xrp.encode(new Uint8Array([...xrpPayload, ...sha256(sha256(xrpPayload)).slice(0, 4)]));

  const btcIntent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_VALID },
    creatorAmountDecimal: '0.05',
  });
  const ethIntent = createDonationIntent({
    assetId: 'USDC',
    networkId: 'eip155:1',
    creatorRecipient: { address: ETH_VALID },
    creatorAmountDecimal: '25',
  });
  const solIntent = createDonationIntent({
    assetId: 'SOL',
    networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    creatorRecipient: { address: SOL_VALID },
    creatorAmountDecimal: '1',
  });
  const xrpIntent = createDonationIntent({
    assetId: 'XRP',
    networkId: 'xrpl:mainnet',
    creatorRecipient: { address: xrpValid, destinationTag: '42' },
    creatorAmountDecimal: '10',
  });
  const trxIntent = createDonationIntent({
    assetId: 'TRX',
    networkId: 'tron:0x2b6653dc',
    creatorRecipient: { address: TRX_VALID },
    creatorAmountDecimal: '10',
  });
  const xmrIntent = createDonationIntent({
    assetId: 'XMR',
    networkId: 'monero:mainnet',
    creatorRecipient: { address: xmrValid },
    creatorAmountDecimal: '0.25',
  });

  const fuzzObj = fc.dictionary(fc.string({ maxLength: 20 }), fc.oneof(fc.string(), fc.integer(), fc.boolean(), fc.constant(null)));
  fc.assert(
    fc.property(fuzzObj, (obj) => {
      const evEvm = parseEvmReceiptEvidence({
        networkId: 'eip155:1',
        receipt: obj,
        tx: obj,
        currentBlockNumber: 1000,
        expectedRecipient: ETH_VALID,
        expectedContractOrMint: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
      });
      assert.equal(verifyChainEvidence(ethIntent, evEvm).verified, false);

      const evUtxo = parseUtxoTxEvidence({
        networkId: 'bip122:000000000019d6689c085ae165831e93',
        tx: obj,
        expectedRecipient: BTC_VALID,
      });
      assert.equal(verifyChainEvidence(btcIntent, evUtxo).verified, false);

      const evSol = parseSolanaTxEvidence({
        networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
        txResponse: obj,
        expectedRecipient: SOL_VALID,
      });
      assert.equal(verifyChainEvidence(solIntent, evSol).verified, false);

      const evXrp = parseXrplTxEvidence({ networkId: 'xrpl:mainnet', tx: obj });
      assert.equal(verifyChainEvidence(xrpIntent, evXrp).verified, false);

      const evTrx = parseTronTxEvidence({
        networkId: 'tron:0x2b6653dc',
        txInfo: obj,
        expectedRecipient: TRX_VALID,
      });
      assert.equal(verifyChainEvidence(trxIntent, evTrx).verified, false);

      const evXmr = parseMoneroTxProofEvidence({
        networkId: 'monero:mainnet',
        txHash: 'a'.repeat(64),
        proofResult: obj,
        expectedRecipient: xmrValid,
      });
      assert.equal(verifyChainEvidence(xmrIntent, evXmr).verified, false);
    }),
    { numRuns: 100 }
  );
});

test('PBT 13: Ed25519 signed profile & rotation chain fuzzing rejects any metadata, target, digest, key, or cert tamper', () => {
  const kp1 = generateCreatorKeypair();
  const kp2 = generateCreatorKeypair();
  const kp3 = generateCreatorKeypair();
  const base = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'pbt-rot',
      name: 'Alice',
      bio: 'Bio text',
      targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_VALID }],
      presets: ['0.01', '0.05'],
      updatedAtIso: '2026-12-09T00:00:00Z',
    },
    kp1.privateKeyHex
  );
  const rotated = rotateCreatorKey(base, kp1.privateKeyHex, kp2.publicKeyHex, kp2.privateKeyHex, 'Key rotation #1');
  assert.equal(verifySignedProfile(rotated).valid, true);

  fc.assert(
    fc.property(
      fc.integer({ min: 0, max: 7 }),
      fc.string({ minLength: 1, maxLength: 30 }).filter((s) => !/^0\.0[15]$/.test(s.trim()) && s.trim() !== 'Key rotation #1' && s.trim() !== ''),
      (fieldChoice, replacement) => {
        const clone = structuredClone(rotated);
        if (fieldChoice === 0) clone.profile.presets = [replacement];
        else if (fieldChoice === 1) clone.profile.targets[0].address = ETH_VALID;
        else if (fieldChoice === 2) clone.rotations[0].reason = replacement;
        else if (fieldChoice === 3) clone.signatureHex = (clone.signatureHex[0] === 'a' ? 'b' : 'a') + clone.signatureHex.slice(1);
        else if (fieldChoice === 4) clone.profileDigestHex = (clone.profileDigestHex[0] === 'a' ? 'b' : 'a') + clone.profileDigestHex.slice(1);
        else if (fieldChoice === 5) clone.publicKeyHex = kp3.publicKeyHex;
        else if (fieldChoice === 6) clone.rotations[0].newPublicKeyHex = kp3.publicKeyHex;
        else clone.rotations[0].rotatedAtIso = '2020-01-01T00:00:00.000Z';
        const verdict = verifySignedProfile(clone);
        assert.equal(verdict.valid, false);
        assert.ok(typeof verdict.error === 'string' && verdict.error.length > 0);
      }
    ),
    { numRuns: 120 }
  );
});

test('PBT 14: HTML, Markdown, SVG badge, and OBS payload escaping never emit raw XSS, handlers, controls, or phishing links', () => {
  const hostile = fc.string({ maxLength: 80 }).map((s) => `${s}<script>alert(1)</script><img src=x onerror=alert(1)](https://evil.example)"'`);
  fc.assert(
    fc.property(hostile, (payload) => {
      const md = escapeMarkdown(payload);
      assert.ok(!md.includes('](https://'));
      assert.ok(!md.includes('<script>'));
      assert.ok(!md.includes('<img'));

      const svg = generateSignedBadgeSvg({
        creatorName: payload,
        assetId: 'BTC',
        networkName: 'Bitcoin',
        verifiedSigned: true,
        accentColor: payload,
      });
      assert.ok(!svg.includes('<script'));
      assert.ok(!svg.includes('<img'));
      assert.equal(hasEventHandlerAttr(svg), false);
      assert.ok(svg.includes('#88ebbf'));

      const obs = createObsAlertPayload({
        relayUrl: 'ws://127.0.0.1:4455',
        supporterLabel: payload,
        assetId: 'ETH',
        amountDecimal: '0.1',
        message: payload,
      });
      assert.ok(!obs.sanitizedText.includes('<') && !obs.sanitizedText.includes('>'));
      assert.doesNotMatch(obs.sanitizedText, /[\u0000-\u001f\u007f]/);
    }),
    { numRuns: 100 }
  );
});

test('PBT 15: AES-256-GCM and X25519 ciphertext/IV/salt/AAD bit-flip fuzzing always rejects decryption', async () => {
  const intent = createDonationIntent({
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    creatorRecipient: { address: BTC_VALID },
    creatorAmountDecimal: '0.01',
  });
  const ev = verifyChainEvidence(intent, {
    txHash: 'a'.repeat(64),
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    recipient: BTC_VALID,
    amountAtomic: '1000000',
    confirmations: 6,
    txSucceeded: true,
  });
  const receipt = createReceipt(intent, ev);
  const pass = 'pbt-strong-passphrase-2026';
  const rBundle = await encryptReceiptBundle([receipt], pass);
  const dBundle = await encryptDashboardState({ receipts: [receipt], version: 1 }, pass);

  const flipB64 = (b64, posRaw, mask) => {
    const bytes = Buffer.from(b64, 'base64');
    bytes[posRaw % bytes.length] ^= mask;
    return bytes.toString('base64');
  };

  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 0, max: 200 }),
      fc.integer({ min: 1, max: 255 }),
      fc.constantFrom('ciphertextB64', 'ivB64', 'saltB64'),
      async (posRaw, mask, field) => {
        await assert.rejects(() =>
          decryptReceiptBundle({ ...rBundle, [field]: flipB64(rBundle[field], posRaw, mask) }, pass)
        );
        await assert.rejects(() =>
          decryptDashboardState({ ...dBundle, [field]: flipB64(dBundle[field], posRaw, mask) }, pass)
        );
      }
    ),
    { numRuns: 6 }
  );

  const kp = generateMessagingKeypair();
  const msg = await encryptForSupporter('Secret supporter key', kp.publicKeyHex, 'ctx-orig');
  const dl = await encryptDigitalDownload({
    filename: 'secret.txt',
    mimeType: 'text/plain',
    contentBase64: Buffer.from('binary-release-data').toString('base64'),
    recipientPublicKeyHex: kp.publicKeyHex,
  });
  await fc.assert(
    fc.asyncProperty(
      fc.integer({ min: 0, max: 200 }),
      fc.integer({ min: 1, max: 255 }),
      fc.constantFrom('ciphertextB64', 'ivB64'),
      fc.string({ minLength: 1, maxLength: 24 }).filter((s) => s !== 'ctx-orig'),
      async (posRaw, mask, field, badCtx) => {
        await assert.rejects(() =>
          decryptBySupporter({ ...msg, [field]: flipB64(msg[field], posRaw, mask) }, kp.privateKeyHex)
        );
        // AAD context tampering MUST invalidate AES-GCM tag
        await assert.rejects(() =>
          decryptBySupporter({ ...msg, context: badCtx }, kp.privateKeyHex)
        );
        await assert.rejects(() =>
          decryptDigitalDownload(
            { ...dl, envelope: { ...dl.envelope, [field]: flipB64(dl.envelope[field], posRaw, mask) } },
            kp.privateKeyHex
          )
        );
      }
    ),
    { numRuns: 25 }
  );
});

test('PBT 16: calculateDonationMatch and createPaymentStreamSchedule conserve BigInt totals, enforce caps/monotonicity, and block prototype keys', () => {
  fc.assert(
    fc.property(
      fc.bigInt({ min: 0n, max: 10n ** 12n }),
      fc.integer({ min: 1, max: 50_000 }),
      fc.bigInt({ min: 1n, max: 10n ** 8n }),
      fc.array(
        fc.record({
          projectId: fc.constantFrom('alpha', 'beta', 'gamma'),
          donorId: fc.constantFrom('d1', 'd2', 'd3', 'd4'),
          amountAtomic: fc.bigInt({ min: 1n, max: 10n ** 9n }),
        }),
        { minLength: 1, maxLength: 20 }
      ),
      (pool, ratio, cap, contribs) => {
        const res = calculateDonationMatch({
          matchingPoolAtomic: pool,
          matchRatioBps: ratio,
          perDonorCapAtomic: cap,
          contributions: contribs,
        });
        assert.equal(res.totalMatchedAtomic + res.unallocatedPoolAtomic, pool);
        assert.ok(res.totalMatchedAtomic <= pool);
        assert.ok(res.unallocatedPoolAtomic >= 0n);
        const sumAlloc = Object.values(res.allocations).reduce((a, b) => a + b, 0n);
        assert.equal(sumAlloc, res.totalMatchedAtomic);
        // Upper bound from per-donor cap across distinct (project, donor) pairs
        const pairCount = BigInt(new Set(contribs.map((c) => `${c.projectId}:${c.donorId}`)).size);
        const maxCappedMatch = (pairCount * cap * BigInt(ratio)) / 10_000n;
        assert.ok(res.totalMatchedAtomic <= maxCappedMatch);
      }
    ),
    { numRuns: 100 }
  );

  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 10n }),
      fc.integer({ min: 1, max: 52 }),
      fc.integer({ min: 0, max: 90 }),
      fc.constantFrom('__proto__', 'constructor', 'prototype'),
      (amtAtomic, intervals, cliffDays, badKey) => {
        const sched = createPaymentStreamSchedule({
          assetId: 'USDC',
          networkId: 'eip155:1',
          totalDecimal: formatAtomicToDecimal(amtAtomic, 6),
          startIso: '2026-12-10T00:00:00Z',
          cliffDays,
          durationDays: 365,
          intervals,
        });
        assert.equal(sched.autoExecutionSupported, false);
        assert.equal(sched.tranches.length, intervals);
        const trancheSum = sched.tranches.reduce((a, tr) => a + BigInt(tr.amountAtomic), 0n);
        assert.equal(trancheSum, BigInt(sched.totalAtomic));
        for (let i = 0; i < sched.tranches.length; i++) {
          assert.ok(BigInt(sched.tranches[i].amountAtomic) >= 0n);
          if (i > 0) {
            assert.ok(Date.parse(sched.tranches[i].unlockAtIso) >= Date.parse(sched.tranches[i - 1].unlockAtIso));
          }
        }
        assert.throws(() =>
          calculateDonationMatch({
            matchingPoolAtomic: 100n,
            matchRatioBps: 10000,
            contributions: [{ projectId: badKey, donorId: 'd1', amountAtomic: 10n }],
          })
        );
        assert.equal(({}).polluted, undefined);
      }
    ),
    { numRuns: 100 }
  );
});

test('PBT 17: buildMerkleRoot avoids odd-leaf duplication collision and depends strictly on leaf count and order', () => {
  const hexChar = fc.constantFrom(...'0123456789abcdef'.split(''));
  const leafGen = fc.string({ unit: hexChar, minLength: 66, maxLength: 66 });
  // Direct odd-length generator (zero discarded runs): 3, 5, 7, 9, or 11 distinct leaves
  const oddDistinctLeaves = fc
    .integer({ min: 1, max: 5 })
    .chain((k) => fc.uniqueArray(leafGen, { minLength: 2 * k + 1, maxLength: 2 * k + 1 }));

  fc.assert(
    fc.property(oddDistinctLeaves, (oddLeaves) => {
      const root = buildMerkleRoot(oddLeaves);
      const padded = [...oddLeaves, oddLeaves[oddLeaves.length - 1]];
      assert.notEqual(root, buildMerkleRoot(padded));
      assert.equal(root, buildMerkleRoot([...oddLeaves]));
      // Order sensitivity: swapping two distinct adjacent leaves must change the root
      const swapped = [oddLeaves[1], oddLeaves[0], ...oddLeaves.slice(2)];
      assert.notEqual(root, buildMerkleRoot(swapped));
    }),
    { numRuns: 100 }
  );
});

test('PBT 18: ZK hashToScalar resists | delimiter injection and variable-width/balance thresholds reject over-threshold claims', () => {
  const safeSeg = fc.string({ unit: fc.constantFrom('a', 'b', 'c', '1', '2', '3'), minLength: 1, maxLength: 12 });
  fc.assert(
    fc.property(safeSeg, safeSeg, (p1, p2) => {
      const c = createPedersenCommitment(200n);
      const ctx = `${p1}|${p2}`;
      const proof = proveTierThreshold(c, 100n, 8, ctx);
      assert.equal(verifyTierThreshold(c.commitmentHex, 100n, proof, ctx), true);
      assert.equal(verifyTierThreshold(c.commitmentHex, 100n, proof, p1), false);
      assert.equal(verifyTierThreshold(c.commitmentHex, 100n, proof, `${p1}|${p2}|extra`), false);
    }),
    { numRuns: 12 }
  );

  fc.assert(
    fc.property(
      fc.constantFrom(1, 8, 16),
      fc.integer({ min: 0, max: 1000 }),
      fc.integer({ min: 0, max: 500 }),
      (bits, tierMin, rawDiff) => {
        const maxDiff = (1 << bits) - 1;
        const diff = rawDiff % (maxDiff + 1);
        const total = tierMin + diff;
        const v1 = BigInt(Math.floor(total / 2));
        const v2 = BigInt(total) - v1;
        const c1 = createPedersenCommitment(v1);
        const c2 = createPedersenCommitment(v2);
        const balProof = proveBalanceThreshold([c1, c2], BigInt(tierMin), bits, 'pbt-bal');
        assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], BigInt(tierMin), balProof, 'pbt-bal'), true);
        // Unconditional negative checks (never skipped by conditional branch)
        assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], BigInt(tierMin), balProof, 'wrong-ctx'), false);
        assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], BigInt(tierMin + 1), balProof, 'pbt-bal'), false);
        assert.throws(() => proveBalanceThreshold([c1, c2], BigInt(total + 1), bits, 'pbt-bal'));
      }
    ),
    { numRuns: 12 }
  );
});

test('PBT 19: Tor v3 single-char corruption fails curve/checksum check, trailing-dot & unknown policies fail closed, and CID validation rejects corruption', () => {
  fc.assert(
    fc.property(
      fc.integer({ min: 0, max: 55 }),
      fc.uint8Array({ minLength: 32, maxLength: 32 }),
      fc.string({ maxLength: 40 }).filter((s) => !['offline-only', 'tor-only', 'i2p-only', 'tor-or-i2p', 'user-rpc-opt-in'].includes(s)),
      (pos, digestBytes, unknownPolicy) => {
        const { publicKey } = ed25519.keygen();
        const onionHost = deriveTorV3OnionFromPubkey(publicKey);
        assert.equal(isValidTorV3OnionHost(onionHost), true);
        const b32 = 'abcdefghijklmnopqrstuvwxyz234567';
        const alt = b32[(b32.indexOf(onionHost[pos]) + 1) % b32.length];
        const badHost = onionHost.slice(0, pos) + alt + onionHost.slice(pos + 1);
        assert.equal(isValidTorV3OnionHost(badHost), false);

        // Clearnet blocked under all anonymity policies; trailing-dot .onion. rejected even under user-rpc-opt-in
        assert.equal(validateTransportEndpoint('https://clearnet.example.com/rpc', 'tor-only').allowed, false);
        assert.equal(validateTransportEndpoint('https://clearnet.example.com/rpc', 'i2p-only').allowed, false);
        assert.equal(validateTransportEndpoint('https://clearnet.example.com/rpc', 'tor-or-i2p').allowed, false);
        assert.equal(validateTransportEndpoint(`http://${onionHost}/rpc`, 'offline-only').allowed, false);
        assert.equal(validateTransportEndpoint(`https://${onionHost}./rpc`, 'user-rpc-opt-in').allowed, false);
        assert.equal(validateTransportEndpoint(`http://${onionHost}/rpc`, unknownPolicy).allowed, false);

        // Valid CIDv0 (0x12 0x20 || 32-byte digest) passes, wrong multihash prefix fails
        const cidV0 = base58.encode(new Uint8Array([0x12, 0x20, ...digestBytes]));
        assert.equal(validateIpfsCid(cidV0).valid, true);
        assert.equal(validateIpfsCid(cidV0).version, 0);
        const badCidV0 = base58.encode(new Uint8Array([0x12, 0x21, ...digestBytes]));
        assert.equal(validateIpfsCid(badCidV0).valid, false);
      }
    ),
    { numRuns: 60 }
  );
});

test('PBT 20: detectSecretLeak flags all 9 secret classes (seeds, WIF, xprv, hex64, nsec1, Solana JSON, XRPL s..., PEM, ETH keystore) without false-flagging short names', () => {
  const b58Alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const b32Chars = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const hexChar = fc.constantFrom(...'0123456789abcdef'.split(''));
  fc.assert(
    fc.property(
      fc.constantFrom(12, 15, 18, 24, 25),
      fc.array(fc.constantFrom('legal', 'winner', 'thank', 'year', 'wave', 'sausage', 'worth', 'useful', 'yellow', 'abandon'), { minLength: 25, maxLength: 25 }),
      fc.string({ unit: hexChar, minLength: 64, maxLength: 64 }),
      fc.array(fc.constantFrom(...b32Chars.split('')), { minLength: 58, maxLength: 58 }),
      fc.array(fc.integer({ min: 0, max: 255 }), { minLength: 64, maxLength: 64 }),
      fc.array(fc.constantFrom(...b58Alphabet.split('')), { minLength: 28, maxLength: 28 }),
      fc.array(fc.constantFrom(...b58Alphabet.split('')), { minLength: 50, maxLength: 51 }),
      fc.array(fc.constantFrom(...b58Alphabet.split('')), { minLength: 96, maxLength: 107 }),
      (wc, words, hex64, nsecArr, solArr, xrpSeedArr, wifTail, xprvTail) => {
        assert.equal(detectSecretLeak(words.slice(0, wc).join(' ')).detected, true);
        assert.equal(detectSecretLeak(words.slice(0, wc).join(' ').toUpperCase()).detected, true);
        assert.equal(detectSecretLeak('0x' + hex64).detected, true);
        assert.equal(detectSecretLeak(hex64).detected, true);
        assert.equal(detectSecretLeak('nsec1' + nsecArr.join('')).detected, true);
        assert.equal(detectSecretLeak(JSON.stringify(solArr)).detected, true);
        assert.equal(detectSecretLeak('s' + xrpSeedArr.join('')).detected, true);
        assert.equal(detectSecretLeak('5' + wifTail.join('')).detected, true);
        assert.equal(detectSecretLeak('xprv' + xprvTail.join('')).detected, true);
        assert.equal(detectSecretLeak(`-----BEGIN EC PRIVATE KEY-----\n${hex64}`).detected, true);
        assert.equal(detectSecretLeak(`{"version":3,"crypto":{"ciphertext":"${hex64}"}}`).detected, true);
        // Ordinary short display names must not false-positive
        assert.equal(detectSecretLeak('Alice Dev').detected, false);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT 21: XRPL X-Address <-> Classic r... canonical equivalence across mainnet & testnet AccountIDs and uint32 tags in verifyChainEvidence', () => {
  fc.assert(
    fc.property(
      fc.uint8Array({ minLength: 20, maxLength: 20 }).filter((a) => a.some((b) => b !== 0)),
      fc.integer({ min: 0, max: 0xffffffff }),
      fc.boolean(),
      (accountId, tag, testnet) => {
        const networkId = testnet ? 'xrpl:testnet' : 'xrpl:mainnet';
        const classicPayload = new Uint8Array([0x00, ...accountId]);
        const classicChk = sha256(sha256(classicPayload)).slice(0, 4);
        const classicAddr = base58xrp.encode(new Uint8Array([...classicPayload, ...classicChk]));

        const xPayload = new Uint8Array(31);
        xPayload[0] = testnet ? 0x04 : 0x05;
        xPayload[1] = testnet ? 0x93 : 0x44;
        xPayload.set(accountId, 2);
        xPayload[22] = 0x01;
        xPayload[23] = tag & 0xff;
        xPayload[24] = (tag >>> 8) & 0xff;
        xPayload[25] = (tag >>> 16) & 0xff;
        xPayload[26] = (tag >>> 24) & 0xff;
        const xChk = sha256(sha256(xPayload)).slice(0, 4);
        const xAddr = base58xrp.encode(new Uint8Array([...xPayload, ...xChk]));

        const xIntent = createDonationIntent({
          assetId: 'XRP',
          networkId,
          creatorRecipient: { address: xAddr },
          creatorAmountDecimal: '5',
        });

        const matchingEv = parseXrplTxEvidence({
          networkId,
          tx: {
            hash: 'a'.repeat(64),
            Destination: classicAddr,
            DestinationTag: tag,
            Amount: '5000000',
            validated: true,
            meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
          },
        });
        assert.equal(verifyChainEvidence(xIntent, matchingEv).verified, true);

        // Reverse direction: classic intent with explicit destinationTag matches X-Address evidence
        const classicIntent = createDonationIntent({
          assetId: 'XRP',
          networkId,
          creatorRecipient: { address: classicAddr, destinationTag: String(tag) },
          creatorAmountDecimal: '5',
        });
        assert.equal(
          verifyChainEvidence(classicIntent, { ...matchingEv, recipient: xAddr }).verified,
          true
        );

        const mismatchedTag = (tag + 1) >>> 0;
        const wrongTagEv = parseXrplTxEvidence({
          networkId,
          tx: {
            hash: 'b'.repeat(64),
            Destination: classicAddr,
            DestinationTag: mismatchedTag,
            Amount: '5000000',
            validated: true,
            meta: { TransactionResult: 'tesSUCCESS', delivered_amount: '5000000' },
          },
        });
        assert.equal(verifyChainEvidence(xIntent, wrongTagEv).verified, false);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT 22: hostile Markdown names with )(][! never create raw unencoded ) or query params inside hostedCheckoutUrl in generateAllEmbeds', () => {
  const mdChar = fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789 )(][!\'"*<>\\'.split(''));
  fc.assert(
    fc.property(
      fc.string({ unit: mdChar, minLength: 1, maxLength: 60 }).filter((s) => s.trim().length > 0 && !detectSecretLeak(s).detected),
      (hostileName) => {
        const embeds = generateAllEmbeds({
          creatorName: hostileName,
          assetId: 'BTC',
          networkId: 'bip122:000000000019d6689c085ae165831e93',
          target: { address: BTC_VALID },
        });
        const linkLine = embeds.markdownReadme.split('\n').find((l) => l.startsWith('**[Support '));
        assert.ok(linkLine);
        const startIdx = linkLine.indexOf('](https://');
        assert.ok(startIdx > 0);
        assert.ok(linkLine.endsWith(')**'));
        const hostedCheckoutUrl = linkLine.slice(startIdx + 2, -3);
        assert.ok(hostedCheckoutUrl.includes('/#asset='), `Expected fragment-form checkout URL: ${hostedCheckoutUrl}`);
        assert.ok(!hostedCheckoutUrl.includes('?'), `Query leak in hostedCheckoutUrl: ${hostedCheckoutUrl}`);
        assert.ok(!hostedCheckoutUrl.includes(')'), `Unencoded ) found in hostedCheckoutUrl: ${hostedCheckoutUrl}`);
        assert.ok(!hostedCheckoutUrl.includes('('), `Unencoded ( found in hostedCheckoutUrl: ${hostedCheckoutUrl}`);
        assert.ok(!hostedCheckoutUrl.includes('[') && !hostedCheckoutUrl.includes(']') && !/\s/.test(hostedCheckoutUrl));
      }
    ),
    { numRuns: 100 }
  );
});

test('PBT 23: appending any unauthenticated extra field or BiDi char to a signed profile always fails while ZWNJ/ZWJ verifies cleanly', () => {
  const kp = generateCreatorKeypair();
  const baseSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'pbt-strict-prof',
      name: 'Alice\u200c\u200dDev',
      bio: 'Clean bio',
      targets: [{ assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', address: BTC_VALID }],
      updatedAtIso: '2026-12-10T00:00:00Z',
    },
    kp.privateKeyHex
  );
  assert.equal(verifySignedProfile(baseSigned).valid, true);

  const reservedKeys = new Set([
    'schema', 'id', 'name', 'bio', 'targets', 'preferredAsset', 'presets',
    'theme', 'accentColor', 'customDomain', 'privacyNotice', 'updatedAtIso',
    'profile', 'profileDigestHex', 'publicKeyHex', 'signatureHex', 'rotations',
    '__proto__', 'constructor', 'prototype',
  ]);
  const keyChar = fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789_'.split(''));
  const bidiChar = fc.constantFrom('\u200b', '\u200f', '\u202a', '\u202d', '\u202e', '\u2066', '\u2069', '\ufeff');

  fc.assert(
    fc.property(
      fc.string({ unit: keyChar, minLength: 1, maxLength: 16 }).filter((k) => !reservedKeys.has(k)),
      fc.string({ maxLength: 24 }),
      bidiChar,
      (extraKey, extraVal, bidi) => {
        const innerExtra = structuredClone(baseSigned);
        innerExtra.profile[extraKey] = extraVal;
        assert.equal(verifySignedProfile(innerExtra).valid, false);

        const outerExtra = structuredClone(baseSigned);
        outerExtra[extraKey] = extraVal;
        assert.equal(verifySignedProfile(outerExtra).valid, false);

        const bidiName = structuredClone(baseSigned);
        bidiName.profile.name = bidiName.profile.name + bidi;
        assert.equal(verifySignedProfile(bidiName).valid, false);

        const bidiBio = structuredClone(baseSigned);
        bidiBio.profile.bio = bidiBio.profile.bio + bidi;
        assert.equal(verifySignedProfile(bidiBio).valid, false);
      }
    ),
    { numRuns: 100 }
  );
});

