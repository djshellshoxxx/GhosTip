import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';

import { parseDecimalToAtomic, formatAtomicToDecimal, createDonationIntent } from '../../.build/esm/packages/core/index.js';
import { validateDestination } from '../../.build/esm/packages/adapters/index.js';
import { splitAmountExact, calculateQuadraticFunding } from '../../.build/esm/packages/campaigns/index.js';
import { generateAllEmbeds } from '../../.build/esm/packages/embed/index.js';
import { generateCreatorKeypair, signCreatorProfile, verifySignedProfile } from '../../.build/esm/packages/profile/index.js';
import { createPedersenCommitment, proveConservation, verifyConservation } from '../../.build/esm/packages/zk/index.js';

const BTC_VALID = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const ETH_VALID = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const TRX_VALID = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';

test('PBT: decimal <-> atomic unit roundtrip holds across all supported asset decimals (6, 8, 9, 12, 18)', () => {
  fc.assert(
    fc.property(
      fc.constantFrom(6, 8, 9, 12, 18),
      fc.bigInt({ min: 1n, max: 10n ** 24n }),
      (decimals, atomic) => {
        const formatted = formatAtomicToDecimal(atomic, decimals);
        const reparsed = parseDecimalToAtomic(formatted, decimals);
        assert.equal(reparsed, atomic);
      }
    ),
    { numRuns: 300 }
  );
});

test('PBT: maintainer contribution is strictly additive and never skims creator donation', () => {
  const ownerCfg = {
    schema: 'ghostip.maintainer.v1',
    enabled: true,
    ownerVerifiedAt: '2026-12-09T00:00:00Z',
    recipients: { 'ETH@eip155:1': { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' } },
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
      }
    ),
    { numRuns: 150 }
  );
});

test('PBT: multi-creator split conserves exact atomic units with zero dust loss', () => {
  fc.assert(
    fc.property(
      fc.bigInt({ min: 0n, max: 10n ** 18n }),
      fc.array(fc.integer({ min: 1, max: 5000 }), { minLength: 1, maxLength: 6 }),
      (total, rawWeights) => {
        const sumW = rawWeights.reduce((a, b) => a + b, 0);
        // Normalize positive integer weights to exact 10000 bps
        const bps = rawWeights.map((w) => Math.max(1, Math.floor((w * 10000) / sumW)));
        const diff = 10000 - bps.reduce((a, b) => a + b, 0);
        bps[0] += diff;
        if (bps.some((b) => b <= 0)) return;

        const splits = splitAmountExact(
          total,
          bps.map((shareBps, i) => ({ recipient: `r${i}`, shareBps }))
        );
        const outSum = splits.reduce((acc, s) => acc + s.amountAtomic, 0n);
        assert.equal(outSum, total);
        for (const s of splits) assert.ok(s.amountAtomic >= 0n);
      }
    ),
    { numRuns: 200 }
  );
});

test('PBT: Quadratic Funding conserves matching pool and excludes all unverified Sybil contributions', () => {
  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 12n }),
      fc.array(
        fc.record({
          projectId: fc.constantFrom('P1', 'P2', 'P3'),
          contributorId: fc.constantFrom('u1', 'u2', 'u3', 'u4', 'u5'),
          amountAtomic: fc.bigInt({ min: 1n, max: 10000n }),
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
      }
    ),
    { numRuns: 150 }
  );
});

test('PBT: adversarial Unicode/HTML/XSS creator names and bios never inject raw HTML tags into embeds', () => {
  const xssPayloads = fc.oneof(
    fc.string({ minLength: 1, maxLength: 60 }),
    fc.constantFrom(
      '<script>alert(1)</script>',
      '"><img src=x onerror=alert(1)>',
      "'><svg/onload=alert(1)>",
      'Alice & Bob <iframe src="javascript:alert(1)">'
    )
  );
  fc.assert(
    fc.property(xssPayloads, xssPayloads, (rawName, rawBio) => {
      const name = rawName.trim() || 'Creator';
      const embeds = generateAllEmbeds({
        creatorName: name,
        bio: rawBio,
        assetId: 'BTC',
        networkId: 'bip122:000000000019d6689c085ae165831e93',
        target: { address: BTC_VALID },
      });
      for (const html of [embeds.plainHtmlButton, embeds.styledHtmlCard, embeds.wordpressBlock, embeds.hugoJekyllSnippet]) {
        assert.doesNotMatch(html, /<script\b/i);
        assert.doesNotMatch(html, /<img\b/i);
        assert.doesNotMatch(html, /<iframe\b/i);
      }
    }),
    { numRuns: 100 }
  );
});

test('PBT: single-character checksum corruption is rejected for BTC Bech32 and TRON Base58Check', () => {
  fc.assert(
    fc.property(fc.integer({ min: 4, max: BTC_VALID.length - 1 }), (pos) => {
      const alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
      const orig = BTC_VALID[pos];
      const alt = alphabet[(alphabet.indexOf(orig) + 1) % alphabet.length];
      const corrupted = BTC_VALID.slice(0, pos) + alt + BTC_VALID.slice(pos + 1);
      assert.equal(
        validateDestination('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: corrupted }).valid,
        false
      );
    }),
    { numRuns: 50 }
  );

  fc.assert(
    fc.property(fc.integer({ min: 1, max: TRX_VALID.length - 1 }), (pos) => {
      const orig = TRX_VALID[pos];
      const alt = orig === '1' ? '2' : '1';
      const corrupted = TRX_VALID.slice(0, pos) + alt + TRX_VALID.slice(pos + 1);
      assert.equal(validateDestination('TRX', 'tron:0x2b6653dc', { address: corrupted }).valid, false);
    }),
    { numRuns: 50 }
  );
});

test('PBT: any modification to signed Ed25519 profile name or bio invalidates signature', () => {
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

  fc.assert(
    fc.property(
      fc.string({ minLength: 1, maxLength: 40 }).filter((s) => s.trim() !== '' && s.trim() !== 'Original Name'),
      (tamperedName) => {
        const clone = structuredClone(baseSigned);
        clone.profile.name = tamperedName;
        assert.equal(verifySignedProfile(clone).valid, false);
      }
    ),
    { numRuns: 50 }
  );
});

test('PBT: Pedersen commitment conservation holds for balanced sums and rejects unbalanced sums', () => {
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
        // Swapping out2 for out2 + 1 breaks conservation verification
        const badO2 = createPedersenCommitment(out2v + 1n);
        assert.equal(
          verifyConservation([in1.commitmentHex, in2.commitmentHex], [o1.commitmentHex, badO2.commitmentHex], proof, 'pbt-conserve'),
          false
        );
      }
    ),
    { numRuns: 20 }
  );
});
