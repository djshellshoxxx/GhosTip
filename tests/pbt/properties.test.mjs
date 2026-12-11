import test from 'node:test';
import assert from 'node:assert/strict';
import fc from 'fast-check';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { hex, base58xmr, base58xrp, createBase58check, bech32m } from '@scure/base';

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
  const eip55AlphaIndices = [];
  for (let i = 2; i < ETH_VALID.length; i++) {
    if (/[a-fA-F]/.test(ETH_VALID[i])) eip55AlphaIndices.push(i);
  }

  fc.assert(
    fc.property(fc.integer({ min: 0, max: 1000 }), (seed) => {
      // Taproot Bech32m
      const tPos = 4 + (seed % (taproot.length - 4));
      const tAlt = b32Alphabet[(b32Alphabet.indexOf(taproot[tPos]) + 1) % b32Alphabet.length];
      assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: taproot.slice(0, tPos) + tAlt + taproot.slice(tPos + 1) }).valid, false);

      // BTC Base58Check
      const bPos = 1 + (seed % (btcBase58.length - 1));
      const bAlt = b58Alphabet[(b58Alphabet.indexOf(btcBase58[bPos]) + 1) % b58Alphabet.length];
      assert.equal(validateAddressForPair('BTC', 'bip122:000000000019d6689c085ae165831e93', { address: btcBase58.slice(0, bPos) + bAlt + btcBase58.slice(bPos + 1) }).valid, false);

      // DOGE Base58Check
      const dPos = 1 + (seed % (dogeValid.length - 1));
      const dAlt = b58Alphabet[(b58Alphabet.indexOf(dogeValid[dPos]) + 1) % b58Alphabet.length];
      assert.equal(validateAddressForPair('DOGE', 'bip122:1a91e3dace36e2be3bf030a65679fe82', { address: dogeValid.slice(0, dPos) + dAlt + dogeValid.slice(dPos + 1) }).valid, false);

      // EVM EIP-55 mixed-case case-flip
      const ePos = eip55AlphaIndices[seed % eip55AlphaIndices.length];
      const eChar = ETH_VALID[ePos];
      const flipped = eChar === eChar.toLowerCase() ? eChar.toUpperCase() : eChar.toLowerCase();
      const badEvm = ETH_VALID.slice(0, ePos) + flipped + ETH_VALID.slice(ePos + 1);
      assert.equal(validateAddressForPair('ETH', 'eip155:1', { address: badEvm }).valid, false);

      // XMR Keccak checksum + Ed25519
      const mPos = seed % xmrValid.length;
      const mAlt = b58Alphabet[(b58Alphabet.indexOf(xmrValid[mPos]) + 1) % b58Alphabet.length];
      assert.equal(validateAddressForPair('XMR', 'monero:mainnet', { address: xmrValid.slice(0, mPos) + mAlt + xmrValid.slice(mPos + 1) }).valid, false);

      // XRP double-SHA256
      const xPos = 1 + (seed % (xrpValid.length - 1));
      const xrpAlpha = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
      const xAlt = xrpAlpha[(xrpAlpha.indexOf(xrpValid[xPos]) + 1) % xrpAlpha.length];
      assert.equal(validateAddressForPair('XRP', 'xrpl:mainnet', { address: xrpValid.slice(0, xPos) + xAlt + xrpValid.slice(xPos + 1) }).valid, false);

      // SOL non-Base58 corruption or truncation
      const sPos = seed % SOL_VALID.length;
      assert.equal(validateAddressForPair('SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', { address: SOL_VALID.slice(0, sPos) + '0' + SOL_VALID.slice(sPos + 1) }).valid, false);
    }),
    { numRuns: 100 }
  );
});

test('PBT 10: BiDi override, zero-width, and control-character injection into valid addresses always fails', () => {
  const stealthChars = ['\u202e', '\u202d', '\u202a', '\u2066', '\u200b', '\u200f', '\ufeff', '\x00', '\r', '\n'];
  fc.assert(
    fc.property(
      fc.constantFrom(...stealthChars),
      fc.integer({ min: 1, max: 40 }),
      fc.constantFrom(
        ['BTC', 'bip122:000000000019d6689c085ae165831e93', BTC_VALID],
        ['ETH', 'eip155:1', ETH_VALID],
        ['TRX', 'tron:0x2b6653dc', TRX_VALID],
        ['SOL', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', SOL_VALID]
      ),
      (badChar, rawPos, [assetId, networkId, addr]) => {
        const pos = 1 + (rawPos % (addr.length - 1));
        const poisoned = addr.slice(0, pos) + badChar + addr.slice(pos);
        assert.equal(validateAddressForPair(assetId, networkId, { address: poisoned }).valid, false);
      }
    ),
    { numRuns: 120 }
  );
});

test('PBT 11: parsePaymentUri roundtrips createPaymentRequest outputs and safely rejects malformed/adversarial URIs', () => {
  const xmrBody = new Uint8Array([18, ...ed25519.getPublicKey(new Uint8Array(32).fill(5)), ...ed25519.getPublicKey(new Uint8Array(32).fill(6))]);
  const xmrValid = base58xmr.encode(new Uint8Array([...xmrBody, ...keccak_256(xmrBody).slice(0, 4)]));
  const cases = [
    { assetId: 'BTC', networkId: 'bip122:000000000019d6689c085ae165831e93', target: { address: BTC_VALID }, decimals: 8 },
    { assetId: 'ETH', networkId: 'eip155:1', target: { address: ETH_VALID }, decimals: 18 },
    { assetId: 'USDC', networkId: 'eip155:1', target: { address: ETH_VALID }, decimals: 6 },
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
        assert.equal(parsed.amountAtomic, amt.toString());
      }
    ),
    { numRuns: 100 }
  );

  fc.assert(
    fc.property(fc.string({ maxLength: 140 }), (fuzz) => {
      const res = parsePaymentUri(fuzz);
      assert.equal(typeof res.valid, 'boolean');
      if (fuzz.toLowerCase().includes('/approve') || fuzz.startsWith('javascript:')) {
        assert.equal(res.valid, false);
      }
    }),
    { numRuns: 200 }
  );
});

test('PBT 12: all 6 RPC evidence parsers survive arbitrary malformed objects and never verify bad evidence against a real intent', () => {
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

      assert.doesNotThrow(() => {
        parseSolanaTxEvidence({ networkId: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', txResponse: obj, expectedRecipient: SOL_VALID });
        parseXrplTxEvidence({ networkId: 'xrpl:mainnet', tx: obj });
        parseTronTxEvidence({ networkId: 'tron:0x2b6653dc', txInfo: obj, expectedRecipient: TRX_VALID });
        parseMoneroTxProofEvidence({ networkId: 'monero:mainnet', txHash: 'a'.repeat(64), proofResult: obj, expectedRecipient: '4'.repeat(95) });
      });
    }),
    { numRuns: 100 }
  );
});

test('PBT 13: Ed25519 signed profile & rotation chain fuzzing rejects any metadata, target, or cert tamper', () => {
  const kp1 = generateCreatorKeypair();
  const kp2 = generateCreatorKeypair();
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
      fc.integer({ min: 0, max: 3 }),
      fc.string({ minLength: 1, maxLength: 30 }).filter((s) => !/^0\.0[15]$/.test(s.trim()) && s.trim() !== 'Key rotation #1' && s.trim() !== ''),
      (fieldChoice, replacement) => {
        const clone = structuredClone(rotated);
        if (fieldChoice === 0) clone.profile.presets = [replacement];
        else if (fieldChoice === 1) clone.profile.targets[0].address = ETH_VALID;
        else if (fieldChoice === 2) clone.rotations[0].reason = replacement;
        else clone.signatureHex = (clone.signatureHex[0] === 'a' ? 'b' : 'a') + clone.signatureHex.slice(1);
        assert.equal(verifySignedProfile(clone).valid, false);
      }
    ),
    { numRuns: 100 }
  );
});

test('PBT 14: HTML, Markdown, SVG badge, and OBS payload escaping never emit raw XSS or phishing links', () => {
  const hostile = fc.string({ maxLength: 80 }).map((s) => `${s}<script>alert(1)</script><img src=x](https://evil.example)"'`);
  fc.assert(
    fc.property(hostile, (payload) => {
      const md = escapeMarkdown(payload);
      assert.ok(!md.includes('](https://'));
      assert.ok(!md.includes('<script>'));

      const svg = generateSignedBadgeSvg({
        creatorName: payload,
        assetId: 'BTC',
        networkName: 'Bitcoin',
        verifiedSigned: true,
        accentColor: payload,
      });
      assert.ok(!svg.includes('<script'));
      assert.ok(!svg.includes('<img'));
      assert.ok(svg.includes('#88ebbf'));

      const obs = createObsAlertPayload({
        relayUrl: 'ws://127.0.0.1:4455',
        supporterLabel: payload,
        assetId: 'ETH',
        amountDecimal: '0.1',
        message: payload,
      });
      assert.ok(!obs.sanitizedText.includes('<') && !obs.sanitizedText.includes('>'));
    }),
    { numRuns: 100 }
  );
});

test('PBT 15: AES-256-GCM and X25519 ciphertext/IV/tag bit-flip fuzzing always rejects decryption', async () => {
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

  await fc.assert(
    fc.asyncProperty(fc.integer({ min: 0, max: 200 }), fc.integer({ min: 1, max: 255 }), async (posRaw, mask) => {
      const rBytes = Buffer.from(rBundle.ciphertextB64, 'base64');
      rBytes[posRaw % rBytes.length] ^= mask;
      await assert.rejects(() => decryptReceiptBundle({ ...rBundle, ciphertextB64: rBytes.toString('base64') }, pass));

      const dBytes = Buffer.from(dBundle.ivB64, 'base64');
      dBytes[posRaw % dBytes.length] ^= mask;
      await assert.rejects(() => decryptDashboardState({ ...dBundle, ivB64: dBytes.toString('base64') }, pass));
    }),
    { numRuns: 6 }
  );

  const kp = generateMessagingKeypair();
  const msg = await encryptForSupporter('Secret supporter key', kp.publicKeyHex);
  const dl = await encryptDigitalDownload({
    filename: 'secret.txt',
    mimeType: 'text/plain',
    contentBase64: Buffer.from('binary-release-data').toString('base64'),
    recipientPublicKeyHex: kp.publicKeyHex,
  });
  await fc.assert(
    fc.asyncProperty(fc.integer({ min: 0, max: 200 }), fc.integer({ min: 1, max: 255 }), async (posRaw, mask) => {
      const mBytes = Buffer.from(msg.ciphertextB64, 'base64');
      mBytes[posRaw % mBytes.length] ^= mask;
      await assert.rejects(() => decryptBySupporter({ ...msg, ciphertextB64: mBytes.toString('base64') }, kp.privateKeyHex));

      const dlBytes = Buffer.from(dl.envelope.ciphertextB64, 'base64');
      dlBytes[posRaw % dlBytes.length] ^= mask;
      await assert.rejects(() =>
        decryptDigitalDownload({ ...dl, envelope: { ...dl.envelope, ciphertextB64: dlBytes.toString('base64') } }, kp.privateKeyHex)
      );
    }),
    { numRuns: 25 }
  );
});

test('PBT 16: calculateDonationMatch and createPaymentStreamSchedule conserve BigInt totals and block prototype keys', () => {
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
        const sumAlloc = Object.values(res.allocations).reduce((a, b) => a + b, 0n);
        assert.equal(sumAlloc, res.totalMatchedAtomic);
      }
    ),
    { numRuns: 100 }
  );

  fc.assert(
    fc.property(
      fc.bigInt({ min: 1n, max: 10n ** 10n }),
      fc.integer({ min: 1, max: 52 }),
      fc.constantFrom('__proto__', 'constructor', 'prototype'),
      (amtAtomic, intervals, badKey) => {
        const sched = createPaymentStreamSchedule({
          assetId: 'USDC',
          networkId: 'eip155:1',
          totalDecimal: formatAtomicToDecimal(amtAtomic, 6),
          startIso: '2026-12-10T00:00:00Z',
          cliffDays: 0,
          durationDays: 365,
          intervals,
        });
        const trancheSum = sched.tranches.reduce((a, tr) => a + BigInt(tr.amountAtomic), 0n);
        assert.equal(trancheSum, BigInt(sched.totalAtomic));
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

test('PBT 17: buildMerkleRoot avoids odd-leaf duplication collision and depends strictly on leaf count/order', () => {
  const hexChar = fc.constantFrom(...'0123456789abcdef'.split(''));
  fc.assert(
    fc.property(
      fc.array(fc.string({ unit: hexChar, minLength: 66, maxLength: 66 }), { minLength: 3, maxLength: 11 }).filter((arr) => arr.length % 2 === 1),
      (oddLeaves) => {
        const padded = [...oddLeaves, oddLeaves[oddLeaves.length - 1]];
        assert.notEqual(buildMerkleRoot(oddLeaves), buildMerkleRoot(padded));
        assert.equal(buildMerkleRoot(oddLeaves), buildMerkleRoot([...oddLeaves]));
      }
    ),
    { numRuns: 100 }
  );
});

test('PBT 18: ZK hashToScalar resists | delimiter injection and variable-width/balance thresholds hold cleanly', () => {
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
        const v1 = BigInt(Math.floor((tierMin + diff) / 2));
        const v2 = BigInt(tierMin + diff) - v1;
        const c1 = createPedersenCommitment(v1);
        const c2 = createPedersenCommitment(v2);
        const balProof = proveBalanceThreshold([c1, c2], BigInt(tierMin), bits, 'pbt-bal');
        assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], BigInt(tierMin), balProof, 'pbt-bal'), true);
        if (diff === 0) {
          assert.equal(verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], BigInt(tierMin + 1), balProof, 'pbt-bal'), false);
        }
      }
    ),
    { numRuns: 12 }
  );
});

test('PBT 19: Tor v3 single-char corruption fails curve/checksum check and transport/CID fuzzers never leak clearnet', () => {
  fc.assert(
    fc.property(fc.integer({ min: 0, max: 55 }), fc.string({ maxLength: 100 }), (pos, rawStr) => {
      const { publicKey } = ed25519.keygen();
      const onionHost = deriveTorV3OnionFromPubkey(publicKey);
      assert.equal(isValidTorV3OnionHost(onionHost), true);
      const b32 = 'abcdefghijklmnopqrstuvwxyz234567';
      const alt = b32[(b32.indexOf(onionHost[pos]) + 1) % b32.length];
      const badHost = onionHost.slice(0, pos) + alt + onionHost.slice(pos + 1);
      assert.equal(isValidTorV3OnionHost(badHost), false);

      assert.equal(validateTransportEndpoint('https://clearnet.example.com/' + encodeURIComponent(rawStr), 'tor-only').allowed, false);
      assert.equal(validateTransportEndpoint('https://clearnet.example.com/' + encodeURIComponent(rawStr), 'i2p-only').allowed, false);
      assert.equal(validateTransportEndpoint(`http://${onionHost}/rpc`, 'offline-only').allowed, false);
      assert.equal(typeof validateIpfsCid(rawStr).valid, 'boolean');
    }),
    { numRuns: 60 }
  );
});

test('PBT 20: detectSecretLeak flags BIP39/Monero word seeds, 64-hex keys, nsec1, Solana JSON arrays, and XRPL s... seeds', () => {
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
      (wc, words, hex64, nsecArr, solArr, xrpSeedArr) => {
        assert.equal(detectSecretLeak(words.slice(0, wc).join(' ')).detected, true);
        assert.equal(detectSecretLeak(words.slice(0, wc).join(' ').toUpperCase()).detected, true);
        assert.equal(detectSecretLeak('0x' + hex64).detected, true);
        assert.equal(detectSecretLeak('nsec1' + nsecArr.join('')).detected, true);
        assert.equal(detectSecretLeak(JSON.stringify(solArr)).detected, true);
        assert.equal(detectSecretLeak('s' + xrpSeedArr.join('')).detected, true);
      }
    ),
    { numRuns: 80 }
  );
});

test('PBT 21: XRPL X-Address <-> Classic r... canonical equivalence across random 20-byte AccountIDs and uint32 tags in verifyChainEvidence', () => {
  fc.assert(
    fc.property(
      fc.uint8Array({ minLength: 20, maxLength: 20 }).filter((a) => a.some((b) => b !== 0)),
      fc.integer({ min: 0, max: 0xffffffff }),
      (accountId, tag) => {
        const classicPayload = new Uint8Array([0x00, ...accountId]);
        const classicChk = sha256(sha256(classicPayload)).slice(0, 4);
        const classicAddr = base58xrp.encode(new Uint8Array([...classicPayload, ...classicChk]));

        const xPayload = new Uint8Array(31);
        xPayload[0] = 0x05;
        xPayload[1] = 0x44;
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
          networkId: 'xrpl:mainnet',
          creatorRecipient: { address: xAddr },
          creatorAmountDecimal: '5',
        });

        const matchingEv = parseXrplTxEvidence({
          networkId: 'xrpl:mainnet',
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

        const mismatchedTag = (tag + 1) >>> 0;
        const wrongTagEv = parseXrplTxEvidence({
          networkId: 'xrpl:mainnet',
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

test('PBT 22: hostile Markdown names with )(][! never create raw unencoded ) inside hostedCheckoutUrl in generateAllEmbeds', () => {
  const mdChar = fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789 )(][!\'"*<>\\'.split(''));
  fc.assert(
    fc.property(
      fc.string({ unit: mdChar, minLength: 1, maxLength: 60 }).filter((s) => s.trim().length > 0),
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
        assert.ok(!hostedCheckoutUrl.includes(')'), `Unencoded ) found in hostedCheckoutUrl: ${hostedCheckoutUrl}`);
        assert.ok(!hostedCheckoutUrl.includes('('), `Unencoded ( found in hostedCheckoutUrl: ${hostedCheckoutUrl}`);
      }
    ),
    { numRuns: 100 }
  );
});

test('PBT 23: appending any unauthenticated extra field or BiDi char to a signed profile always fails verifySignedProfile', () => {
  const kp = generateCreatorKeypair();
  const baseSigned = signCreatorProfile(
    {
      schema: 'ghostip.profile.v1',
      id: 'pbt-strict-prof',
      name: 'Alice',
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

