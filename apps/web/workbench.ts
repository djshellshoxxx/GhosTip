/**
 * Wave 11 Interactive Workbench (on-demand browser chunk: assets/ghostip-workbench.js).
 * Mounted into `#w11-workbench-root` via `globalThis.__ghostipHost`.
 * Offline, zero-network, zero-storage, zero-fingerprinting, zero-innerHTML, zero inline styles.
 */

import {
  SUPPORTED_PAIRS,
  getAsset,
  getNetwork,
  getSupportedPair,
  validateAddressForPair,
  type AssetId,
} from '../../packages/registry/index.ts';
import { formatAtomicToDecimal, parseDecimalToAtomic, type DonationIntent } from '../../packages/core/index.ts';
import {
  decryptSigningKeyBackup,
  encryptSigningKeyBackup,
  revokeCreatorKey,
  sanitizePublicProfile,
  signCreatorBadge,
  signPaymentRequest,
  verifyCreatorBadge,
  verifyKeyRevocation,
  verifySignedPaymentRequest,
  type CreatorKeypair,
  type CreatorTarget,
  type EncryptedKeyRecoveryBundle,
  type KeyRevocationCertificate,
  type KeyRotationCertificate,
  type SignedCreatorBadge,
  type SignedCreatorProfile,
  type SignedPaymentRequest,
  type SigningKeyBackupPayload,
} from '../../packages/profile/index.ts';
import {
  assembleChunkedDownload,
  createMembershipTier,
  createRevocationEntry,
  decryptMemberNewsletter,
  encryptChunkedDownload,
  encryptNewsletterForMembers,
  generateMessagingKeypair,
  getMissingDownloadChunks,
  issueSupporterCredential,
  rotateMessagingKey,
  signMessagingKey,
  verifyDownloadChunk,
  verifyMessagingKey,
  verifySupporterCredential,
  verifySupporterCredentialWithProfile,
  type ChunkedEncryptedDownloadManifest,
  type CredentialRevocation,
  type EncryptedDownloadChunk,
  type EncryptedNewsletter,
  type MembershipPassType,
  type MessagingKeypair,
  type SignedMessagingKey,
  type SupporterCredential,
} from '../../packages/memberships/index.ts';
import {
  calculateDonationMatch,
  calculateQuadraticFunding,
  createCampaign,
  createPaymentStreamSchedule,
  reconcileCampaignReceipts,
  summarizeCampaignAccounting,
  type CampaignReceiptInput,
  type CrowdfundingCampaign,
  type QfMode,
  type SplitRecipient,
} from '../../packages/campaigns/index.ts';
import {
  buildMerkleRoot,
  createFheCapabilityGate,
  createMerkleProof,
  createPedersenCommitment,
  describeZkCapabilities,
  proveAnonymousVote,
  proveCommitmentOpening,
  proveCommitmentRange,
  proveTierThreshold,
  randomSecpScalarHex,
  tallyAnonymousVotes,
  verifyAnonymousVote,
  verifyCommitmentOpening,
  verifyCommitmentRange,
  verifyMerkleProof,
  verifyTierThreshold,
  type AnonymousVoteProof,
  type CommitmentRangeProof,
  type MerkleInclusionProof,
  type OpeningProof,
  type TierThresholdProof,
} from '../../packages/zk/index.ts';
import {
  detectChainReorg,
  encryptReceiptBundle,
  reconcileChainEvidence,
  signPortableReceipt,
  sniffAndParseEvidence,
  sniffEvidenceFamily,
  verifyPortableReceipt,
  type DonationReceipt,
  type ProviderEvidenceObservation,
  type ReorgComparable,
  type SignedPortableReceipt,
} from '../../packages/receipts/index.ts';
import { verifyEncryptedBackup } from '../../packages/ui/index.ts';
import {
  buildSolanaTransferTransaction,
  discoverSolanaStandardWallets,
  executeSolanaStandardPayment,
  type DiscoveredSolanaStandardWallet,
  type SolanaEventTargetLike,
} from '../../packages/adapters/solana/index.ts';
import {
  buildTronTransferParams,
  detectTronProviderNetwork,
  executeTronWebPayment,
  type TronWebCompatibleProvider,
} from '../../packages/adapters/tron/index.ts';
import { buildXrplPaymentTemplate, convertXrpAddress } from '../../packages/adapters/xrpl/index.ts';

export interface GhostipWorkbenchHost {
  getReceipts(): readonly DonationReceipt[];
  getCreatorTargets(): readonly CreatorTarget[];
  getCreatorName(): string;
  getHostedOrigin(): string;
  getSignedProfile(): SignedCreatorProfile | null;
  getSessionKeypair(): CreatorKeypair | null;
  ensureSessionKeypair(): CreatorKeypair;
  setSessionKeypair(kp: CreatorKeypair, rotations?: KeyRotationCertificate[]): void;
  getRotations(): readonly KeyRotationCertificate[];
  setRotations(rotations: KeyRotationCertificate[]): void;
  addKeyRevocation(cert: KeyRevocationCertificate): void;
  getKeyRevocations(): readonly KeyRevocationCertificate[];
  loadSignedPaymentRequestIntoCheckout(req: SignedPaymentRequest): void;
  downloadText(filename: string, content: string, mime?: string): void;
  setMainStatus(msg: string, kind?: 'ok' | 'err' | 'info'): void;
}

type StKind = 'ok' | 'err' | 'info' | 'muted';
const ST_CLS: Record<StKind, string> = {
  ok: 'banner-ok small-text',
  err: 'banner-err small-text',
  info: 'notice small-text',
  muted: 'muted small-text',
};
const UINT_RE = /^(?:0|[1-9]\d*)$/;

const errMsg = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const pretty = (v: unknown): string => JSON.stringify(v, (_k, x: unknown) => (typeof x === 'bigint' ? x.toString() : x), 2);
const setSt = (el: HTMLElement, k: StKind, t: string): void => {
  el.className = ST_CLS[k];
  el.textContent = t;
};
const pJson = <T = unknown>(raw: string, lbl: string): T => {
  const s = raw.trim();
  if (!s) throw new Error(`${lbl} required.`);
  try {
    return JSON.parse(s) as T;
  } catch (e) {
    throw new Error(`${lbl} invalid JSON: ${errMsg(e)}`);
  }
};
const pBig = (raw: string, lbl: string): bigint => {
  const s = raw.trim();
  if (!UINT_RE.test(s)) throw new Error(`${lbl} must be a non-negative integer.`);
  return BigInt(s);
};
const pInt = (raw: string, lbl: string, min: number, max: number): number => {
  const s = raw.trim();
  const n = /^-?\d+$/.test(s) ? Number(s) : NaN;
  if (!Number.isSafeInteger(n) || n < min || n > max) throw new Error(`${lbl} must be ${min}..${max}.`);
  return n;
};
const pPair = (key: string): { assetId: AssetId; networkId: string } => {
  const i = key.indexOf('@');
  if (i <= 0) throw new Error('Invalid asset/network pair.');
  return { assetId: key.slice(0, i) as AssetId, networkId: key.slice(i + 1) };
};
const splitLines = (raw: string): string[] => raw.split('\n').map((l) => l.trim()).filter(Boolean);

function mk<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  id?: string,
  cls?: string,
  text?: string,
  attrs?: Record<string, string>
): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  if (id) n.id = id;
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  if (attrs) for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

const add = (p: HTMLElement, kids: readonly Node[]): HTMLElement => {
  for (const k of kids) p.appendChild(k);
  return p;
};
const lbl = (forId: string, t: string) => mk('label', undefined, undefined, t, { for: forId });
const row = (kids: readonly Node[], cls = 'row mt-10') => add(mk('div', undefined, cls), kids);
const sep = () => mk('div', undefined, 'separator');
const card = (title: string, kids: readonly Node[]) => add(mk('article', undefined, 'card'), [mk('h3', undefined, undefined, title), ...kids]);
const st = (id: string, text = '') => mk('p', id, 'muted small-text', text, { 'data-status': '' });
const out = (id: string, aria: string, text = '') =>
  mk('pre', id, 'mono-box small-text scroll-out', text, { tabindex: '0', role: 'group', 'aria-label': aria });

function fld(
  id: string,
  label: string,
  value = '',
  opts?: { type?: string; cls?: string; im?: string; ro?: boolean; ph?: string }
): { w: HTMLElement; el: HTMLInputElement } {
  const i = mk('input', id, opts?.cls, undefined, {
    autocomplete: 'off',
    spellcheck: 'false',
    ...(opts?.type ? { type: opts.type } : {}),
    ...(opts?.im ? { inputmode: opts.im } : {}),
    ...(opts?.ph ? { placeholder: opts.ph } : {}),
  });
  if (opts?.type) i.type = opts.type;
  i.value = value;
  if (opts?.ro) i.readOnly = true;
  return { w: add(mk('div', undefined, 'grow'), [lbl(id, label), i]), el: i };
}

function area(id: string, label: string, value = '', rows = 4, ph?: string): { w: HTMLElement; el: HTMLTextAreaElement } {
  const t = mk('textarea', id, 'code-out', undefined, {
    rows: String(rows),
    spellcheck: 'false',
    ...(ph ? { placeholder: ph } : {}),
  });
  t.value = value;
  return { w: add(mk('div'), [lbl(id, label), t]), el: t };
}

function sel(id: string, label: string, opts: ReadonlyArray<[string, string]>): { w: HTMLElement; el: HTMLSelectElement } {
  const s = mk('select', id);
  for (const [v, t] of opts) {
    const o = mk('option', undefined, undefined, t);
    o.value = v;
    s.appendChild(o);
  }
  if (opts.length && !s.value) s.value = opts[0]![0];
  return { w: add(mk('div', undefined, 'grow'), [lbl(id, label), s]), el: s };
}

function chk(id: string, label: string, checked = false): { w: HTMLLabelElement; el: HTMLInputElement } {
  const c = mk('input', id, undefined, undefined, { type: 'checkbox' });
  c.type = 'checkbox';
  c.checked = checked;
  return { w: add(mk('label', undefined, 'check', undefined, { for: id }), [c, mk('span', undefined, undefined, label)]) as HTMLLabelElement, el: c };
}

function btn(id: string, text: string, primary = false, disabled = false): HTMLButtonElement {
  const b = mk('button', id, primary ? 'button small primary' : 'button small', text, { type: 'button' });
  b.disabled = disabled;
  return b;
}

function on(button: HTMLButtonElement, statusEl: HTMLElement, fn: () => unknown | Promise<unknown>): void {
  button.addEventListener('click', async () => {
    try {
      await fn();
    } catch (e) {
      setSt(statusEl, 'err', errMsg(e));
    }
  });
}

const PAIRS: Array<[string, string]> = SUPPORTED_PAIRS.map((p) => {
  const net = getNetwork(p.networkId);
  const a = getAsset(p.assetId);
  return [`${p.assetId}@${p.networkId}`, `${a ? a.symbol : p.assetId} — ${net ? net.name : p.networkId}${net?.testnet ? ' [TESTNET]' : ''}`];
});

let activeHost: GhostipWorkbenchHost | null = null;
const H = (): GhostipWorkbenchHost => {
  if (!activeHost) throw new Error('Workbench host bridge not connected.');
  return activeHost;
};

function buildMinimalIntent(assetId: AssetId, networkId: string, address: string, amountDec: string, tag?: string): DonationIntent {
  const pair = getSupportedPair(assetId, networkId);
  if (!pair) throw new Error(`Unsupported pair ${assetId}@${networkId}.`);
  const target = { address: address.trim(), ...(tag ? { destinationTag: tag.trim() } : {}) };
  const v = validateAddressForPair(assetId, networkId, target);
  if (!v.valid) throw new Error(`Invalid address: ${v.error}`);
  const atomic = parseDecimalToAtomic(amountDec, pair.decimals).toString();
  const now = Date.now();
  return {
    schema: 'ghostip.intent.v1',
    intentId: 'wb_intent',
    createdAtMs: now,
    expiresAtMs: now + 900_000,
    assetId,
    networkId,
    decimals: pair.decimals,
    ...(pair.contractOrMint ? { contractOrMint: pair.contractOrMint } : {}),
    creatorRecipient: { address: v.normalizedAddress ?? target.address, ...(tag ? { destinationTag: tag.trim() } : {}) },
    creatorAmountAtomic: atomic,
    maintainerSupport: {
      suggestedDecimal: '0.0055',
      available: false,
      authorized: false,
      amountAtomic: '0',
      atomicWithCreator: false,
      highValueWarning: false,
      reason: 'Disabled',
    },
    totalAtomic: atomic,
    state: 'validated',
    stateHistory: [{ state: 'validated', atMs: now }],
    warnings: [],
  };
}

// ---------------------------------------------------------------------------
// Tab 1: Identity, Key Recovery, Revocation, Signed Payment Requests & Badge
// ---------------------------------------------------------------------------
function buildIdentityTab() {
  const panel = mk('div', 'wb-panel-identity', 'grid-2', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-identity' });

  const recPass = fld('wb-recovery-passphrase', 'Recovery Passphrase (min 8 chars)', '', { type: 'password' });
  const recJson = area('wb-recovery-json', 'Encrypted Key Recovery JSON (ghostip.encrypted-key-recovery.v1)', '', 4);
  const recExp = btn('wb-recovery-export-btn', 'Encrypt & Download Key Backup', true);
  const recRes = btn('wb-recovery-restore-btn', 'Decrypt & Restore into Session');
  const recSt = st('wb-recovery-status');

  on(recExp, recSt, async () => {
    const host = H();
    const kp = host.ensureSessionKeypair();
    const sp = host.getSignedProfile();
    const rotations = [...host.getRotations()];
    const payload: SigningKeyBackupPayload = {
      keyRole: 'ed25519-profile-signing',
      privateKeyHex: kp.privateKeyHex,
      publicKeyHex: kp.publicKeyHex,
      ...(sp?.profile?.id ? { profileId: sp.profile.id } : {}),
      ...(rotations.length ? { rotations } : {}),
    };
    const outStr = pretty(await encryptSigningKeyBackup(payload, recPass.el.value));
    recJson.el.value = outStr;
    host.downloadText('ghostip-key-recovery.v1.json', outStr, 'application/json');
    const msg = `Encrypted Ed25519 key backup ready (${kp.publicKeyHex.slice(0, 12)}..., ${rotations.length} rotation(s), walletKeysExcluded=true).`;
    setSt(recSt, 'ok', msg);
    host.setMainStatus(msg, 'ok');
  });

  on(recRes, recSt, async () => {
    const host = H();
    const restored = await decryptSigningKeyBackup(pJson<EncryptedKeyRecoveryBundle>(recJson.el.value, 'Recovery JSON'), recPass.el.value);
    if (restored.keyRole !== 'ed25519-profile-signing') throw new Error(`Expected ed25519-profile-signing, got ${restored.keyRole}.`);
    const rots = restored.rotations ? [...restored.rotations] : [];
    host.setSessionKeypair({ publicKeyHex: restored.publicKeyHex, privateKeyHex: restored.privateKeyHex }, rots);
    host.setRotations(rots);
    const msg = `Restored Ed25519 signing key ${restored.publicKeyHex.slice(0, 12)}... (${rots.length} rotation(s)).`;
    setSt(recSt, 'ok', msg);
    host.setMainStatus(msg, 'ok');
  });

  const revReason = fld('wb-revoke-reason', 'Revocation Reason', 'Routine key retirement');
  const revJson = area('wb-revoke-json', 'Key Revocation JSON (ghostip.key-revocation.v1)', '', 4);
  const revGen = btn('wb-revoke-gen-btn', 'Sign & Record Revocation', true);
  const revVer = btn('wb-revoke-verify-btn', 'Verify Revocation JSON');
  const revSt = st('wb-revoke-status');

  on(revGen, revSt, () => {
    const host = H();
    const kp = host.ensureSessionKeypair();
    const sp = host.getSignedProfile();
    const cert = revokeCreatorKey(kp.publicKeyHex, kp.privateKeyHex, revReason.el.value.trim() || 'Key revoked', sp?.profile?.id ? { profileId: sp.profile.id } : undefined);
    const check = verifyKeyRevocation(cert);
    if (!check.valid) throw new Error(check.error ?? 'Self-check failed.');
    host.addKeyRevocation(cert);
    revJson.el.value = pretty(cert);
    setSt(revSt, 'ok', `VALID revocation recorded for ${cert.publicKeyHex.slice(0, 12)}... (count=${host.getKeyRevocations().length}).`);
  });

  on(revVer, revSt, () => {
    const res = verifyKeyRevocation(pJson<KeyRevocationCertificate>(revJson.el.value, 'Revocation JSON'));
    setSt(revSt, res.valid ? 'ok' : 'err', res.valid ? `VALID revocation for ${res.publicKeyHex} (${res.revokedAtIso}).` : `INVALID: ${res.error}`);
  });

  const tSel = sel('wb-payreq-target-select', 'Creator Target', []);
  const tRef = btn('wb-payreq-refresh-btn', 'Refresh Targets');
  const prAmt = fld('wb-payreq-amount', 'Amount (optional)', '0.01', { im: 'decimal' });
  const prExp = fld('wb-payreq-expiry-mins', 'Expiry (mins)', '60', { im: 'numeric' });
  const prJson = area('wb-payreq-json', 'Signed Payment Request JSON (ghostip.signed-payment-request.v1)', '', 4);
  const prBind = chk('wb-payreq-bind-profile', 'Bind verification against active Signed Profile', false);
  const prSign = btn('wb-payreq-sign-btn', 'Sign Payment Request', true);
  const prVer = btn('wb-payreq-verify-btn', 'Verify Payment Request');
  const prLoad = btn('wb-payreq-load-checkout-btn', 'Load Verified Request into Checkout', false, true);
  const prSt = st('wb-payreq-status');
  let verifiedReq: SignedPaymentRequest | null = null;

  const refreshTargets = (): void => {
    const targets = H().getCreatorTargets();
    const prev = tSel.el.value;
    tSel.el.replaceChildren();
    if (!targets.length) {
      const o = mk('option', undefined, undefined, '(No targets yet)');
      o.value = '';
      tSel.el.appendChild(o);
      tSel.el.value = '';
      return;
    }
    targets.forEach((t, i) => {
      const o = mk('option', undefined, undefined, `${t.assetId} (${t.networkId}) — ${t.address.slice(0, 16)}...`);
      o.value = String(i);
      tSel.el.appendChild(o);
    });
    tSel.el.value = prev && Number(prev) < targets.length ? prev : '0';
  };

  on(tRef, prSt, () => {
    refreshTargets();
    setSt(prSt, 'info', `Loaded ${H().getCreatorTargets().length} target(s).`);
  });

  on(prSign, prSt, () => {
    const host = H();
    const targets = host.getCreatorTargets();
    if (!targets.length) throw new Error('Add a validated target in Creator Studio first.');
    const target = targets[Number(tSel.el.value || '0')] ?? targets[0]!;
    const kp = host.ensureSessionKeypair();
    const sp = host.getSignedProfile();
    const useSigned =
      sp !== null &&
      sp.publicKeyHex === kp.publicKeyHex &&
      sp.profile.targets.some((t) => t.assetId === target.assetId && t.networkId === target.networkId && t.address === target.address);
    const profile = useSigned
      ? sp
      : sanitizePublicProfile({
          schema: 'ghostip.profile.v1',
          id: `creator-${kp.publicKeyHex.slice(0, 12)}`,
          name: host.getCreatorName() || 'Independent Creator',
          bio: '',
          targets: [...targets],
        });
    const amt = prAmt.el.value.trim();
    const expMins = prExp.el.value.trim();
    const expiresAtIso = expMins ? new Date(Date.now() + pInt(expMins, 'Expiry minutes', 1, 525_600) * 60_000).toISOString() : undefined;
    const req = signPaymentRequest({ profile, target, ...(amt ? { amountDecimal: amt } : {}), ...(expiresAtIso ? { expiresAtIso } : {}) }, kp.privateKeyHex);
    prJson.el.value = pretty(req);
    verifiedReq = req;
    prLoad.disabled = false;
    setSt(prSt, 'ok', `Signed payment request (${req.assetId} ${req.address.slice(0, 16)}...).`);
  });

  on(prVer, prSt, () => {
    const host = H();
    const req = pJson<SignedPaymentRequest>(prJson.el.value, 'Signed payment request JSON');
    const sp = prBind.el.checked ? host.getSignedProfile() : null;
    if (prBind.el.checked && !sp) throw new Error('No active Signed Profile loaded.');
    const res = verifySignedPaymentRequest(req, { revocations: [...host.getKeyRevocations()], ...(sp ? { signedProfile: sp } : {}) });
    verifiedReq = res.valid ? req : null;
    prLoad.disabled = !res.valid;
    setSt(prSt, res.valid ? 'ok' : 'err', res.valid ? `VALID payment request (${req.assetId}, signer ${res.publicKeyHex?.slice(0, 12)}...).` : `INVALID: ${res.error}`);
  });

  on(prLoad, prSt, () => {
    const host = H();
    const req = verifiedReq ?? pJson<SignedPaymentRequest>(prJson.el.value, 'Signed payment request JSON');
    const res = verifySignedPaymentRequest(req, { revocations: [...host.getKeyRevocations()] });
    if (!res.valid) throw new Error(res.error ?? 'Invalid payment request.');
    host.loadSignedPaymentRequestIntoCheckout(req);
    const msg = `Loaded verified signed payment request (${req.assetId}) into Checkout.`;
    setSt(prSt, 'ok', msg);
    host.setMainStatus(msg, 'ok');
  });

  const badgeJson = area('wb-badge-json', 'Signed Creator Badge JSON (ghostip.signed-badge.v1)', '', 4);
  const badgeSign = btn('wb-badge-sign-btn', 'Sign Creator Badge', true);
  const badgeVer = btn('wb-badge-verify-btn', 'Verify Badge JSON');
  const badgeSt = st('wb-badge-status');

  on(badgeSign, badgeSt, () => {
    const host = H();
    const sp = host.getSignedProfile();
    if (!sp) throw new Error('Sign a Creator Profile first.');
    const kp = host.ensureSessionKeypair();
    const o = (host.getHostedOrigin() || '').trim();
    const badge = signCreatorBadge(sp, kp.privateKeyHex, /^https?:\/\//i.test(o) ? { hostedOrigin: o } : undefined);
    badgeJson.el.value = pretty(badge);
    setSt(badgeSt, 'ok', `Signed creator badge (${badge.genesisFingerprint}, ${badge.targets.length} target(s)).`);
  });

  on(badgeVer, badgeSt, () => {
    const badge = pJson<SignedCreatorBadge>(badgeJson.el.value, 'Signed badge JSON');
    const res = verifyCreatorBadge(badge, { revocations: [...H().getKeyRevocations()] });
    setSt(badgeSt, res.valid ? 'ok' : 'err', res.valid ? `VALID badge "${badge.creatorName}" (${badge.genesisFingerprint}).` : `INVALID: ${res.error}`);
  });

  add(panel, [
    card('Encrypted Key Backup & Revocation', [
      recPass.w,
      recJson.w,
      row([recExp, recRes]),
      recSt,
      sep(),
      mk('h4', undefined, undefined, 'Key Revocation Certificate'),
      revReason.w,
      revJson.w,
      row([revGen, revVer]),
      revSt,
    ]),
    card('Signed Payment Request & Creator Badge', [
      row([tSel.w, tRef], 'row'),
      row([prAmt.w, prExp.w], 'row'),
      prJson.w,
      prBind.w,
      row([prSign, prVer, prLoad]),
      prSt,
      sep(),
      mk('h4', undefined, undefined, 'Signed Creator Badge'),
      badgeJson.w,
      row([badgeSign, badgeVer]),
      badgeSt,
    ]),
  ]);
  return { panel, refreshTargets };
}

// ---------------------------------------------------------------------------
// Tab 2: Interactive Memberships & Encrypted Delivery
// ---------------------------------------------------------------------------
function buildMembershipsTab() {
  const panel = mk('div', 'wb-panel-memberships', 'stack hidden', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-memberships' });

  const tId = fld('wb-tier-id', 'Tier ID', 'founding-supporter');
  const tName = fld('wb-tier-name', 'Tier Name', 'Founding Supporter');
  const tPair = sel('wb-tier-pair', 'Asset & Network', PAIRS);
  const tMin = fld('wb-tier-min-amount', 'Min Amount', '0.01', { im: 'decimal' });
  const tDays = fld('wb-tier-duration', 'Duration (days)', '30', { im: 'numeric' });
  const tPerks = fld('wb-tier-perks', 'Perks (comma-separated)', 'Encrypted newsletter, Early releases');
  const cPass = sel('wb-cred-pass-type', 'Pass Type', [
    ['prepaid', 'Prepaid'],
    ['gift', 'Gift'],
    ['lifetime', 'Lifetime'],
  ]);
  const cHandle = fld('wb-cred-handle', 'Supporter Handle', 'Supporter');
  const cOptIn = chk('wb-cred-public-optin', 'Public badge opt-in', false);
  const rSel = sel('wb-cred-receipt-select', 'Verified Receipt', []);
  const rRef = btn('wb-cred-refresh-receipts-btn', 'Refresh Receipts');
  const cTx = fld('wb-cred-txhash', 'Receipt txHash', '', { cls: 'mono-input' });
  const cIssue = btn('wb-cred-issue-btn', 'Create Tier & Issue Credential', true);
  const cRevoke = btn('wb-cred-revoke-btn', 'Sign Revocation');
  const cSt = st('wb-cred-status');

  const cJson = area('wb-cred-json', 'Credential JSON (ghostip.credential.v1)', '', 4);
  const cRevJson = area('wb-cred-revocation-json', 'Optional Revocation JSON', '', 3);
  const cExpIss = fld('wb-cred-expected-issuer', 'Expected Issuer PubKey', '', { cls: 'mono-input' });
  const cExpTier = fld('wb-cred-expected-tier', 'Expected Tier ID', 'founding-supporter');
  const cVer = btn('wb-cred-verify-btn', 'Verify Credential', true);
  const cVerProf = btn('wb-cred-verify-profile-btn', 'Verify via Profile Rotation Chain');
  const cvSt = st('wb-cred-verify-status');
  const cvOut = out('wb-cred-verify-out', 'Credential verification output');

  const refreshReceipts = (): void => {
    const receipts = H().getReceipts();
    rSel.el.replaceChildren();
    const custom = mk('option', undefined, undefined, '(Custom txHash)');
    custom.value = '';
    rSel.el.appendChild(custom);
    for (const r of receipts) {
      if (!r.txHash) continue;
      const o = mk('option', undefined, undefined, `${r.assetId} [${r.status}] ${r.txHash.slice(0, 16)}...`);
      o.value = r.txHash;
      rSel.el.appendChild(o);
    }
    if (receipts[0]?.txHash && !cTx.el.value.trim()) {
      rSel.el.value = receipts[0].txHash;
      cTx.el.value = receipts[0].txHash;
    } else rSel.el.value = '';
  };

  rSel.el.addEventListener('change', () => {
    if (rSel.el.value) cTx.el.value = rSel.el.value;
  });
  on(rRef, cSt, () => {
    refreshReceipts();
    setSt(cSt, 'info', `Loaded ${H().getReceipts().length} receipt(s).`);
  });

  on(cIssue, cSt, () => {
    const { assetId, networkId } = pPair(tPair.el.value);
    const tier = createMembershipTier({
      id: tId.el.value,
      name: tName.el.value,
      assetId,
      networkId,
      minAmountDecimal: tMin.el.value,
      durationDays: pInt(tDays.el.value, 'Duration days', 1, 3650),
      perks: tPerks.el.value.split(',').map((s) => s.trim()).filter(Boolean),
    });
    const kp = H().ensureSessionKeypair();
    const cred = issueSupporterCredential({
      tier,
      passType: cPass.el.value as MembershipPassType,
      supporterHandle: cHandle.el.value,
      publicBadgeOptIn: cOptIn.el.checked,
      receiptTxHash: cTx.el.value,
      creatorPrivateKeyHex: kp.privateKeyHex,
    });
    cJson.el.value = pretty(cred);
    cExpIss.el.value = kp.publicKeyHex;
    cExpTier.el.value = tier.id;
    setSt(cSt, 'ok', `Issued ${cred.credentialId} (${cred.passType}, tier=${tier.id}).`);
  });

  on(cRevoke, cSt, () => {
    const cred = pJson<SupporterCredential>(cJson.el.value, 'Credential JSON');
    const rev = createRevocationEntry(cred.credentialId, 'Revoked via workbench', H().ensureSessionKeypair().privateKeyHex);
    cRevJson.el.value = pretty(rev);
    setSt(cSt, 'ok', `Signed revocation for ${rev.credentialId}.`);
  });

  const optRevs = (): CredentialRevocation[] => {
    const raw = cRevJson.el.value.trim();
    if (!raw) return [];
    const p = pJson<CredentialRevocation | CredentialRevocation[]>(raw, 'Revocation JSON');
    return Array.isArray(p) ? p : [p];
  };

  on(cVer, cvSt, () => {
    const cred = pJson<SupporterCredential>(cJson.el.value, 'Credential JSON');
    const issuer = cExpIss.el.value.trim() || H().getSessionKeypair()?.publicKeyHex || '';
    const tierOpt = cExpTier.el.value.trim();
    const res = verifySupporterCredential(cred, issuer, optRevs(), tierOpt ? { expectedTierId: tierOpt } : {});
    cvOut.textContent = pretty(res);
    setSt(cvSt, res.valid ? 'ok' : 'err', res.valid ? `VALID credential ${cred.credentialId}.` : `INVALID: ${res.error}`);
  });

  on(cVerProf, cvSt, () => {
    const sp = H().getSignedProfile();
    if (!sp) throw new Error('No active Signed Profile loaded.');
    const cred = pJson<SupporterCredential>(cJson.el.value, 'Credential JSON');
    const tierOpt = cExpTier.el.value.trim();
    const res = verifySupporterCredentialWithProfile(cred, sp, optRevs(), tierOpt ? { expectedTierId: tierOpt } : {});
    cvOut.textContent = pretty(res);
    setSt(cvSt, res.valid ? 'ok' : 'err', res.valid ? `VALID via profile chain (${res.issuerKeyStatus}).` : `INVALID: ${res.error}`);
  });

  // X25519 Messaging Keys + Newsletter
  const mReason = fld('wb-msgkey-reason', 'Rotation Reason', 'Scheduled epoch rotation');
  const mExpCr = fld('wb-msgkey-expected-creator', 'Expected Creator Ed25519 PubKey', '', { cls: 'mono-input' });
  const mPriv = fld('wb-msgkey-priv', 'Active X25519 Private Key (local)', '', { cls: 'mono-input', ro: true });
  const mJson = area('wb-msgkey-json', 'Signed Messaging Key JSON', '', 4);
  const mGen = btn('wb-msgkey-gen-btn', 'Generate & Bind X25519 Key', true);
  const mRot = btn('wb-msgkey-rotate-btn', 'Rotate X25519 Key');
  const mVer = btn('wb-msgkey-verify-btn', 'Verify Signed Messaging Key');
  const mSt = st('wb-msgkey-status');
  let activeMsgKp: MessagingKeypair | null = null;
  let activeSignedMsg: SignedMessagingKey | null = null;

  on(mGen, mSt, () => {
    const kp = H().ensureSessionKeypair();
    const mkp = generateMessagingKeypair();
    const signed = signMessagingKey(mkp.publicKeyHex, kp.publicKeyHex, kp.privateKeyHex);
    activeMsgKp = mkp;
    activeSignedMsg = signed;
    mPriv.el.value = mkp.privateKeyHex;
    mExpCr.el.value = kp.publicKeyHex;
    mJson.el.value = pretty(signed);
    setSt(mSt, 'ok', `Bound X25519 key ${signed.keyId} (epoch ${signed.epoch}).`);
  });

  on(mRot, mSt, () => {
    const kp = H().ensureSessionKeypair();
    const prev = mJson.el.value.trim() ? pJson<SignedMessagingKey>(mJson.el.value, 'Signed messaging key JSON') : activeSignedMsg;
    if (!prev) throw new Error('Generate or paste a signed messaging key first.');
    const next = generateMessagingKeypair();
    const rot = rotateMessagingKey(prev, next.publicKeyHex, kp.privateKeyHex, { reason: mReason.el.value.trim() || 'Rotation' });
    activeMsgKp = next;
    activeSignedMsg = rot;
    mPriv.el.value = next.privateKeyHex;
    mJson.el.value = pretty(rot);
    setSt(mSt, 'ok', `Rotated to ${rot.keyId} (epoch ${rot.epoch}, rotations=${rot.rotations.length}).`);
  });

  on(mVer, mSt, () => {
    const parsed = pJson<SignedMessagingKey>(mJson.el.value, 'Signed messaging key JSON');
    const cr = mExpCr.el.value.trim() || H().getSessionKeypair()?.publicKeyHex || '';
    const res = verifyMessagingKey(parsed, cr);
    setSt(mSt, res.valid ? 'ok' : 'err', res.valid ? `VALID ${res.keyId} (epoch ${res.epoch}, rotations=${res.rotationCount}).` : `INVALID: ${res.error}`);
  });

  const nlId = fld('wb-nl-id', 'Newsletter ID', 'issue-001');
  const nlSub = fld('wb-nl-subject', 'Subject', 'Supporter Release Digest');
  const nlBody = area('wb-nl-body', 'Body', 'Verified offline supporter update.', 2);
  const nlRecips = area('wb-nl-recipients', 'Recipients (memberId:x25519PubHex)', '', 3);
  const nlGenM = btn('wb-nl-gen-member-btn', 'Add Test Member Keypair');
  const nlEnc = btn('wb-nl-encrypt-btn', 'Encrypt & Sign Newsletter', true);
  const nlDl = btn('wb-nl-download-btn', 'Download Newsletter JSON', false, true);
  const nlJson = area('wb-nl-json', 'Encrypted Newsletter JSON', '', 4);
  const nlDecId = fld('wb-nl-dec-member-id', 'Member ID');
  const nlDecPriv = fld('wb-nl-dec-x25519-priv', 'Member X25519 Private Key', '', { type: 'password', cls: 'mono-input' });
  const nlDecCr = fld('wb-nl-dec-creator-pub', 'Creator Ed25519 PubKey', '', { cls: 'mono-input' });
  const nlDec = btn('wb-nl-decrypt-btn', 'Decrypt & Verify Newsletter');
  const nlSt = st('wb-nl-status');
  const nlOut = out('wb-nl-dec-out', 'Decrypted newsletter output');
  let mSeq = 0;

  on(nlGenM, nlSt, () => {
    const mkp = generateMessagingKeypair();
    const id = `member-${++mSeq}`;
    nlRecips.el.value = nlRecips.el.value.trim() ? `${nlRecips.el.value.trim()}\n${id}:${mkp.publicKeyHex}` : `${id}:${mkp.publicKeyHex}`;
    nlDecId.el.value = id;
    nlDecPriv.el.value = mkp.privateKeyHex;
    setSt(nlSt, 'info', `Added ${id} X25519 keypair.`);
  });

  on(nlEnc, nlSt, async () => {
    const kp = H().ensureSessionKeypair();
    const recipients = splitLines(nlRecips.el.value).map((line) => {
      const i = line.indexOf(':');
      if (i <= 0) throw new Error(`Bad recipient "${line}".`);
      return { memberId: line.slice(0, i).trim(), x25519PublicKeyHex: line.slice(i + 1).trim() };
    });
    const enc = await encryptNewsletterForMembers({
      newsletterId: nlId.el.value,
      subject: nlSub.el.value,
      body: nlBody.el.value,
      recipients,
      creatorEd25519PublicKeyHex: kp.publicKeyHex,
      creatorEd25519PrivateKeyHex: kp.privateKeyHex,
    });
    nlJson.el.value = pretty(enc);
    nlDecCr.el.value = kp.publicKeyHex;
    nlDl.disabled = false;
    setSt(nlSt, 'ok', `Encrypted newsletter "${enc.newsletterId}" for ${enc.recipients.length} recipient(s).`);
  });

  on(nlDl, nlSt, () => {
    const raw = nlJson.el.value.trim();
    if (!raw) throw new Error('Encrypt newsletter first.');
    const safe = (nlId.el.value.trim() || 'newsletter').replace(/[^A-Za-z0-9._-]/g, '-');
    H().downloadText(`ghostip-newsletter-${safe}.json`, raw, 'application/json');
    setSt(nlSt, 'ok', `Downloaded ghostip-newsletter-${safe}.json.`);
  });

  on(nlDec, nlSt, async () => {
    const nl = pJson<EncryptedNewsletter>(nlJson.el.value, 'Newsletter JSON');
    const cr = nlDecCr.el.value.trim() || H().getSessionKeypair()?.publicKeyHex || '';
    const dec = await decryptMemberNewsletter(nl, nlDecId.el.value, nlDecPriv.el.value, cr);
    nlOut.textContent = pretty(dec);
    setSt(nlSt, 'ok', `Decrypted "${dec.subject}".`);
  });

  // Chunked Download
  const chFile = fld('wb-chunk-filename', 'Filename', 'supporter-pack.txt');
  const chMime = fld('wb-chunk-mime', 'MIME', 'text/plain');
  const chSize = fld('wb-chunk-size', 'Chunk Bytes', '32', { im: 'numeric' });
  const chPub = fld('wb-chunk-recipient-pub', 'Recipient X25519 PubKey', '', { cls: 'mono-input' });
  const chPriv = fld('wb-chunk-recipient-priv', 'Recipient X25519 PrivKey', '', { type: 'password', cls: 'mono-input' });
  const chPay = area('wb-chunk-payload', 'Plaintext Payload', 'GhosTip resumable chunked encrypted delivery payload across authenticated chunks.', 2);
  const chDrop = fld('wb-chunk-drop-indices', 'Simulated Missing Indices', '1');
  const chGen = btn('wb-chunk-gen-key-btn', 'Generate Recipient Key');
  const chEnc = btn('wb-chunk-encrypt-btn', 'Encrypt Chunked Download', true);
  const chVer = btn('wb-chunk-verify-btn', 'Verify Chunks & Missing');
  const chAsm = btn('wb-chunk-assemble-btn', 'Assemble & Decrypt');
  const chJson = area('wb-chunk-bundle-json', 'Chunked Bundle JSON ({ manifest, chunks })', '', 4);
  const chSt = st('wb-chunk-status');
  const chOut = out('wb-chunk-out', 'Chunked download output');

  on(chGen, chSt, () => {
    const mkp = generateMessagingKeypair();
    chPub.el.value = mkp.publicKeyHex;
    chPriv.el.value = mkp.privateKeyHex;
    setSt(chSt, 'info', `Generated recipient key ${mkp.publicKeyHex.slice(0, 12)}...`);
  });

  on(chEnc, chSt, async () => {
    const kp = H().ensureSessionKeypair();
    if (!chPub.el.value.trim() && activeMsgKp) {
      chPub.el.value = activeMsgKp.publicKeyHex;
      chPriv.el.value = activeMsgKp.privateKeyHex;
    }
    const b = await encryptChunkedDownload({
      filename: chFile.el.value,
      mimeType: chMime.el.value,
      bytes: new Uint8Array(new TextEncoder().encode(chPay.el.value)),
      recipientX25519PublicKeyHex: chPub.el.value.trim(),
      creatorEd25519PublicKeyHex: kp.publicKeyHex,
      creatorEd25519PrivateKeyHex: kp.privateKeyHex,
      chunkSizeBytes: pInt(chSize.el.value, 'Chunk size', 16, 1_048_576),
    });
    chJson.el.value = pretty(b);
    chOut.textContent = pretty({ downloadId: b.manifest.downloadId, totalChunks: b.manifest.totalChunks, totalPlaintextBytes: b.manifest.totalPlaintextBytes });
    setSt(chSt, 'ok', `Encrypted ${b.manifest.totalPlaintextBytes} B into ${b.chunks.length} chunk(s).`);
  });

  on(chVer, chSt, () => {
    const b = pJson<{ manifest: ChunkedEncryptedDownloadManifest; chunks: EncryptedDownloadChunk[] }>(chJson.el.value, 'Chunk bundle JSON');
    const drop = new Set(chDrop.el.value.split(',').map((s) => s.trim()).filter(Boolean).map((s) => pInt(s, 'Drop index', 0, 4095)));
    const checks = b.chunks.map((c) => ({ chunkIndex: c.chunkIndex, ...verifyDownloadChunk(b.manifest, c) }));
    const missing = getMissingDownloadChunks(b.manifest, b.chunks.filter((c) => !drop.has(c.chunkIndex)));
    chOut.textContent = pretty({ allChunksValid: checks.every((c) => c.valid), missingChunksDetected: missing, checks });
    setSt(chSt, checks.every((c) => c.valid) ? 'ok' : 'err', `Verified ${checks.filter((c) => c.valid).length}/${b.chunks.length}; missing=[${missing.join(', ')}].`);
  });

  on(chAsm, chSt, async () => {
    const b = pJson<{ manifest: ChunkedEncryptedDownloadManifest; chunks: EncryptedDownloadChunk[] }>(chJson.el.value, 'Chunk bundle JSON');
    const asm = await assembleChunkedDownload(b.manifest, b.chunks, chPriv.el.value.trim(), b.manifest.creatorEd25519PublicKeyHex);
    chOut.textContent = pretty({
      downloadId: asm.downloadId,
      filename: asm.filename,
      mimeType: asm.mimeType,
      byteLength: asm.bytes.length,
      sha256Hex: asm.sha256Hex,
      decodedText: new TextDecoder().decode(asm.bytes),
    });
    setSt(chSt, 'ok', `Assembled "${asm.filename}" (${asm.bytes.length} B).`);
  });

  add(panel, [
    add(mk('div', undefined, 'grid-2'), [
      card('Tiers, Credentials & Rotation-Chain Verifier', [
        row([tId.w, tName.w], 'row'),
        row([tPair.w, cPass.w], 'row'),
        row([tMin.w, tDays.w], 'row'),
        tPerks.w,
        cHandle.w,
        cOptIn.w,
        row([rSel.w, rRef], 'row'),
        cTx.w,
        row([cIssue, cRevoke]),
        cSt,
        sep(),
        cJson.w,
        cRevJson.w,
        row([cExpIss.w, cExpTier.w], 'row'),
        row([cVer, cVerProf]),
        cvSt,
        cvOut,
      ]),
      card('X25519 Messaging Keys & Encrypted Newsletter', [
        row([mReason.w, mExpCr.w], 'row'),
        mPriv.w,
        mJson.w,
        row([mGen, mRot, mVer]),
        mSt,
        sep(),
        mk('h4', undefined, undefined, 'Multi-Recipient Newsletter'),
        row([nlId.w, nlSub.w], 'row'),
        nlBody.w,
        nlRecips.w,
        row([nlGenM, nlEnc, nlDl]),
        nlJson.w,
        row([nlDecId.w, nlDecPriv.w], 'row'),
        nlDecCr.w,
        row([nlDec]),
        nlSt,
        nlOut,
      ]),
    ]),
    card('Resumable Chunked Encrypted Download', [
      row([chFile.w, chMime.w, chSize.w], 'row'),
      row([chPub.w, chPriv.w], 'row'),
      chPay.w,
      chDrop.w,
      row([chGen, chEnc, chVer, chAsm]),
      chJson.w,
      chSt,
      chOut,
    ]),
  ]);
  return { panel, refreshReceipts };
}

// ---------------------------------------------------------------------------
// Tab 3: Interactive Crowdfunding Campaigns
// ---------------------------------------------------------------------------
function buildCampaignsTab() {
  const panel = mk('div', 'wb-panel-campaigns', 'grid-2 hidden', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-campaigns' });

  const cId = fld('wb-camp-id', 'Campaign ID', 'oss-release-v1');
  const cTitle = fld('wb-camp-title', 'Title', 'Open-Source Release Campaign');
  const cPair = sel('wb-camp-pair', 'Asset & Network', PAIRS);
  const cGoal = fld('wb-camp-goal', 'Goal (decimal)', '1.0', { im: 'decimal' });
  const cDead = fld('wb-camp-deadline', 'Deadline (ISO-8601 UTC)', new Date(Date.now() + 30 * 86_400_000).toISOString());
  const cRecs = area('wb-camp-recipients', 'Recipients (label,address,shareBps[,tag])', '', 3);
  const cMs = area('wb-camp-milestones', 'Milestones (id,title,targetDecimal)', 'm1,Initial Release,0.5\nm2,Full Goal,1.0', 2);
  const cPre = chk('wb-camp-allow-prefinalized', 'Track pre-finalized receipts separately', true);
  const cBuild = btn('wb-camp-build-btn', 'Create Campaign', true);
  const cRecon = btn('wb-camp-reconcile-btn', 'Reconcile Verified Receipts');
  const cSt = st('wb-camp-status');
  const cOut = out('wb-camp-out', 'Campaign output');

  const mkCampaign = (): CrowdfundingCampaign => {
    const { assetId, networkId } = pPair(cPair.el.value);
    const recipients: SplitRecipient[] = splitLines(cRecs.el.value).map((l) => {
      const p = l.split(',').map((s) => s.trim());
      if (p.length < 3) throw new Error(`Bad recipient "${l}".`);
      return { label: p[0]!, address: p[1]!, shareBps: pInt(p[2]!, 'shareBps', 1, 10_000), ...(p[3] ? { destinationTag: p[3] } : {}) };
    });
    const milestones = splitLines(cMs.el.value).map((l) => {
      const p = l.split(',').map((s) => s.trim());
      if (p.length < 3) throw new Error(`Bad milestone "${l}".`);
      return { id: p[0]!, title: p[1]!, targetDecimal: p[2]! };
    });
    return createCampaign({ id: cId.el.value, title: cTitle.el.value, assetId, networkId, goalDecimal: cGoal.el.value, deadlineIso: cDead.el.value.trim(), recipients, milestones });
  };

  on(cBuild, cSt, () => {
    const camp = mkCampaign();
    cOut.textContent = pretty(camp);
    setSt(cSt, 'ok', `Created campaign "${camp.title}" (goal=${camp.goalAtomic} atomic).`);
  });

  on(cRecon, cSt, () => {
    const camp = mkCampaign();
    const receipts = H().getReceipts() as readonly CampaignReceiptInput[];
    const reconciliation = reconcileCampaignReceipts(camp, receipts, { allowPreFinalized: cPre.el.checked });
    const accounting = summarizeCampaignAccounting(camp, reconciliation);
    cOut.textContent = pretty({ accounting, reconciliation });
    setSt(
      cSt,
      'ok',
      `Raised=${accounting.raisedDecimal} ${accounting.assetId}, milestones=[${accounting.reachedMilestoneIds.join(', ')}], sampleExcluded=${accounting.sampleExcludedCount}, rejected=${accounting.rejectedReceiptCount}, refundRequired=${accounting.refundRequired}.`
    );
  });

  // Matching, QF, Stream
  const mPool = fld('wb-match-pool', 'Match Pool (atomic)', '10000', { im: 'numeric' });
  const mRatio = fld('wb-match-ratio-bps', 'Ratio bps', '10000', { im: 'numeric' });
  const mCap = fld('wb-match-cap', 'Per-Donor Cap', '4000', { im: 'numeric' });
  const mCon = area('wb-match-contribs', 'Contributions (projectId,donorId,amountAtomic)', 'proj-alpha,donor-1,5000\nproj-beta,donor-2,3000', 2);
  const mRun = btn('wb-match-run-btn', 'Calculate Match', true);
  const mSt = st('wb-match-status');
  const mOut = out('wb-match-out', 'Match output');

  on(mRun, mSt, () => {
    const cap = mCap.el.value.trim();
    const res = calculateDonationMatch({
      matchingPoolAtomic: pBig(mPool.el.value, 'Pool'),
      matchRatioBps: pInt(mRatio.el.value, 'Ratio bps', 1, 100_000),
      ...(cap ? { perDonorCapAtomic: pBig(cap, 'Cap') } : {}),
      contributions: splitLines(mCon.el.value).map((l) => {
        const [projectId = '', donorId = '', amt = ''] = l.split(',').map((s) => s.trim());
        return { projectId, donorId, amountAtomic: pBig(amt, 'Amount') };
      }),
    });
    mOut.textContent = pretty(res);
    setSt(mSt, 'ok', `Matched=${res.totalMatchedAtomic}, unallocated=${res.unallocatedPoolAtomic}, capped=${res.cappedDonorCount}.`);
  });

  const qPool = fld('wb-qf-pool', 'QF Pool (atomic)', '100000', { im: 'numeric' });
  const qMode = sel('wb-qf-mode', 'QF Mode', [
    ['clr-strict', 'Strict CLR'],
    ['proportional-sqrt', 'Proportional Sqrt'],
  ]);
  const qCap = fld('wb-qf-cap', 'Contributor Cap', '', { im: 'numeric' });
  const qReq = chk('wb-qf-require-cred', 'Require verified credential', true);
  const qCon = area('wb-qf-contribs', 'QF Lines (project,contributor,atomic,verified)', 'grassroots,alice,100,true\ngrassroots,bob,100,true\ngrassroots,carol,100,true\nwhale,solo,300,true\ngrassroots,sybil,500,false', 3);
  const qRun = btn('wb-qf-run-btn', 'Compute QF', true);
  const qSt = st('wb-qf-status');
  const qOut = out('wb-qf-out', 'QF output');

  on(qRun, qSt, () => {
    const cap = qCap.el.value.trim();
    const res = calculateQuadraticFunding({
      matchingPoolAtomic: pBig(qPool.el.value, 'QF pool'),
      requireVerifiedCredential: qReq.el.checked,
      mode: qMode.el.value as QfMode,
      ...(cap ? { perContributorCapAtomic: pBig(cap, 'Cap') } : {}),
      contributions: splitLines(qCon.el.value).map((l) => {
        const [projectId = '', contributorId = '', amt = '', ver = 'true'] = l.split(',').map((s) => s.trim());
        return { projectId, contributorId, amountAtomic: pBig(amt, 'Amount'), verifiedCredential: ver.toLowerCase() === 'true' };
      }),
    });
    qOut.textContent = pretty(res);
    setSt(qSt, 'ok', `QF ${res.mode}: excludedSybil=${res.excludedSybilCount}, unallocated=${res.unallocatedPoolAtomic}.`);
  });

  const sPair = sel('wb-stream-pair', 'Stream Asset & Network', PAIRS);
  const sTot = fld('wb-stream-total', 'Total Decimal', '1.2', { im: 'decimal' });
  const sStart = fld('wb-stream-start', 'Start ISO-8601 UTC', new Date().toISOString());
  const sCliff = fld('wb-stream-cliff', 'Cliff (days)', '0', { im: 'numeric' });
  const sDur = fld('wb-stream-duration', 'Duration (days)', '90', { im: 'numeric' });
  const sInt = fld('wb-stream-intervals', 'Intervals', '3', { im: 'numeric' });
  const sRun = btn('wb-stream-build-btn', 'Build Non-Custodial Schedule');
  const sSt = st('wb-stream-status');
  const sOut = out('wb-stream-out', 'Stream schedule output');

  on(sRun, sSt, () => {
    const { assetId, networkId } = pPair(sPair.el.value);
    const sched = createPaymentStreamSchedule({
      assetId,
      networkId,
      totalDecimal: sTot.el.value,
      startIso: sStart.el.value.trim(),
      cliffDays: pInt(sCliff.el.value, 'Cliff', 0, 3650),
      durationDays: pInt(sDur.el.value, 'Duration', 1, 3650),
      intervals: pInt(sInt.el.value, 'Intervals', 1, 365),
    });
    sOut.textContent = pretty(sched);
    setSt(sSt, 'info', `Built ${sched.tranches.length} tranche(s); autoExecutionSupported=${String(sched.autoExecutionSupported)}. ${sched.notice}`);
  });

  add(panel, [
    card('Campaign Builder & Live Receipt Reconciliation', [
      row([cId.w, cTitle.w], 'row'),
      row([cPair.w, cGoal.w], 'row'),
      cDead.w,
      cRecs.w,
      cMs.w,
      cPre.w,
      row([cBuild, cRecon]),
      cSt,
      cOut,
    ]),
    card('Matching, Strict CLR QF & Payment Schedules', [
      row([mPool.w, mRatio.w, mCap.w], 'row'),
      mCon.w,
      row([mRun]),
      mSt,
      mOut,
      sep(),
      row([qPool.w, qMode.w, qCap.w], 'row'),
      qReq.w,
      qCon.w,
      row([qRun]),
      qSt,
      qOut,
      sep(),
      row([sPair.w, sTot.w], 'row'),
      sStart.w,
      row([sCliff.w, sDur.w, sInt.w], 'row'),
      row([sRun]),
      sSt,
      sOut,
    ]),
  ]);
  return { panel };
}

// ---------------------------------------------------------------------------
// Tab 4: Interactive ZK Prover & Independent Verifier
// ---------------------------------------------------------------------------
function buildZkTab() {
  const panel = mk('div', 'wb-panel-zk', 'stack hidden', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-zk' });

  const zVal = fld('wb-zk-value', 'Secret Atomic Value', '1500', { im: 'numeric' });
  const zMin = fld('wb-zk-threshold', 'Tier Threshold', '1000', { im: 'numeric' });
  const zBits = fld('wb-zk-bits', 'Bits (1..64)', '16', { im: 'numeric' });
  const zCtx = fld('wb-zk-context', 'Context', 'ghostip-tier-2026');
  const zProve = btn('wb-zk-prove-btn', 'Generate Opening, Range & Threshold Proofs', true);
  const zPSt = st('wb-zk-prove-status');
  const zPub = area('wb-zk-public-json', 'Public Proof Bundle JSON (blinding EXCLUDED)', '', 5);
  const zSec = out('wb-zk-secret-opening', 'Local secret commitment opening', 'Private blinding scalar shown separately here.');

  const vJson = area('wb-zk-verify-json', 'External Proof JSON (Tier/Opening/Range/Merkle/LSAG)', '', 5);
  const vCom = fld('wb-zk-verify-commitment', 'Commitment Hex', '', { cls: 'mono-input' });
  const vCtx = fld('wb-zk-verify-context', 'Context / Campaign ID');
  const vMin = fld('wb-zk-verify-threshold', 'Expected Threshold', '', { im: 'numeric' });
  const vBits = fld('wb-zk-verify-bits', 'Expected Bits', '', { im: 'numeric' });
  const vLeaf = fld('wb-zk-verify-leaf', 'Leaf Hex (Merkle)', '', { cls: 'mono-input' });
  const vRoot = fld('wb-zk-verify-root', 'Expected Root / Ring Root Hex', '', { cls: 'mono-input' });
  const vRun = btn('wb-zk-verify-btn', 'Verify External Proof', true);
  const vSt = st('wb-zk-verify-status');
  const vOut = out('wb-zk-verify-out', 'External ZK proof verification output');

  on(zProve, zPSt, () => {
    const val = pBig(zVal.el.value, 'Secret value');
    const min = pBig(zMin.el.value, 'Threshold');
    const bits = pInt(zBits.el.value, 'Bits', 1, 64);
    const ctx = zCtx.el.value;
    const secret = createPedersenCommitment(val);
    const openingProof = proveCommitmentOpening(secret, ctx);
    const rangeProof = proveCommitmentRange(secret, bits, ctx);
    const tierThresholdProof = proveTierThreshold(secret, min, bits, ctx);
    zPub.el.value = pretty({
      schema: 'ghostip.zk-public-bundle.v1',
      commitmentHex: secret.commitmentHex,
      context: ctx,
      bits,
      tierMinAtomic: min.toString(),
      openingProof,
      rangeProof,
      tierThresholdProof,
    });
    zSec.textContent = pretty({ warning: 'PRIVATE OPENING — DO NOT PUBLISH', valueAtomic: secret.valueAtomic.toString(), blindingHex: secret.blindingHex, commitmentHex: secret.commitmentHex });
    vCom.el.value = secret.commitmentHex;
    vCtx.el.value = ctx;
    vMin.el.value = min.toString();
    vBits.el.value = String(bits);
    setSt(zPSt, 'ok', `Generated opening, ${bits}-bit range & threshold proofs for ${secret.commitmentHex.slice(0, 14)}...`);
  });

  on(vRun, vSt, () => {
    const p = pJson<Record<string, unknown>>(vJson.el.value, 'Proof JSON');
    const sc = p?.schema;
    let valid = false;
    if (sc === 'ghostip.zk-tier-threshold.v1') {
      const tp = p as unknown as TierThresholdProof;
      valid = verifyTierThreshold(vCom.el.value.trim(), pBig(vMin.el.value.trim() || tp.tierMinAtomic, 'Threshold'), tp, vCtx.el.value);
    } else if (sc === 'ghostip.zk-opening.v1') {
      valid = verifyCommitmentOpening(vCom.el.value.trim(), p as unknown as OpeningProof, vCtx.el.value);
    } else if (sc === 'ghostip.zk-range.v1') {
      const rp = p as unknown as CommitmentRangeProof;
      valid = verifyCommitmentRange(vCom.el.value.trim(), pInt(vBits.el.value.trim() || String(rp.bits), 'Bits', 1, 64), rp, vCtx.el.value);
    } else if (sc === 'ghostip.zk-merkle-proof.v1') {
      valid = verifyMerkleProof(vLeaf.el.value.trim(), p as unknown as MerkleInclusionProof, vRoot.el.value.trim());
    } else if (sc === 'ghostip.zk-lsag-vote.v1') {
      valid = verifyAnonymousVote(p as unknown as AnonymousVoteProof, vRoot.el.value.trim(), vCtx.el.value.trim());
    } else throw new Error(`Unsupported proof schema "${String(sc)}".`);
    vOut.textContent = pretty({ schema: sc, valid });
    setSt(vSt, valid ? 'ok' : 'err', `${valid ? 'VALID' : 'INVALID'} (${String(sc)})`);
  });

  // Merkle & LSAG
  const mLeaves = area('wb-merkle-leaves', 'Merkle Leaves / Ring Public Keys (one per line)', '', 3);
  const mIdx = fld('wb-merkle-index', 'Leaf Index', '0', { im: 'numeric' });
  const mRun = btn('wb-merkle-build-btn', 'Build Merkle Root & Proof', true);
  const mSt = st('wb-merkle-status');
  const mOut = out('wb-merkle-out', 'Merkle proof output');

  on(mRun, mSt, () => {
    const leaves = splitLines(mLeaves.el.value);
    const idx = pInt(mIdx.el.value, 'Leaf index', 0, Math.max(0, leaves.length - 1));
    const rootHex = buildMerkleRoot(leaves);
    const proof = createMerkleProof(leaves, idx);
    const verified = verifyMerkleProof(leaves[idx]!, proof, rootHex);
    mOut.textContent = pretty({ rootHex, leafIndex: idx, leafHex: leaves[idx], verified, proof });
    setSt(mSt, verified ? 'ok' : 'err', `${verified ? 'VALID' : 'INVALID'} Merkle proof (root ${rootHex.slice(0, 14)}...).`);
  });

  const lCamp = fld('wb-lsag-campaign', 'Campaign ID', 'grant-round-1');
  const lSec = area('wb-lsag-secrets', 'Ring Secret Keys (64-hex, one per line)', '', 3);
  const lIdx = fld('wb-lsag-voter-index', 'Voter Index', '0', { im: 'numeric' });
  const lChoice = fld('wb-lsag-choice', 'Choice', 'approve');
  const lGen = btn('wb-lsag-gen-ring-btn', 'Generate 3-Member Ring');
  const lCast = btn('wb-lsag-cast-btn', 'Cast LSAG Vote', true);
  const lTally = btn('wb-lsag-tally-btn', 'Verify & Tally Batch');
  const lVotes = area('wb-lsag-votes-json', 'Cast LSAG Vote Proofs Array', '[]', 4);
  const lSt = st('wb-lsag-status');
  const lOut = out('wb-lsag-out', 'LSAG batch tally output');

  on(lGen, lSt, () => {
    const keys = [randomSecpScalarHex(), randomSecpScalarHex(), randomSecpScalarHex()];
    const leaves = keys.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk));
    lSec.el.value = keys.join('\n');
    mLeaves.el.value = leaves.join('\n');
    lVotes.el.value = '[]';
    setSt(lSt, 'info', `Generated 3-member ring (root ${buildMerkleRoot(leaves).slice(0, 14)}...).`);
  });

  on(lCast, lSt, () => {
    const secrets = splitLines(lSec.el.value);
    if (secrets.length < 2) throw new Error('Ring requires >= 2 secret keys.');
    const idx = pInt(lIdx.el.value, 'Voter index', 0, secrets.length - 1);
    const proof = proveAnonymousVote({
      secretKeyHex: secrets[idx]!,
      memberLeaves: secrets.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk)),
      campaignId: lCamp.el.value.trim(),
      choice: lChoice.el.value.trim(),
    });
    const list = pJson<AnonymousVoteProof[]>(lVotes.el.value || '[]', 'LSAG votes');
    if (!Array.isArray(list)) throw new Error('Votes JSON must be an array.');
    list.push(proof);
    lVotes.el.value = pretty(list);
    setSt(lSt, 'ok', `Cast vote #${list.length} (nullifier ${proof.nullifierHex.slice(0, 14)}...).`);
  });

  on(lTally, lSt, () => {
    const proofs = pJson<AnonymousVoteProof[]>(lVotes.el.value, 'LSAG votes');
    const secs = splitLines(lSec.el.value);
    const ring = secs.length >= 2 ? secs.map((sk) => proveAnonymousVote.deriveMemberLeaf(sk)) : splitLines(mLeaves.el.value);
    const tally = tallyAnonymousVotes(proofs, ring, lCamp.el.value.trim());
    lOut.textContent = pretty(tally);
    setSt(lSt, 'ok', `Accepted=${tally.acceptedCount}, duplicateNullifiers=${tally.duplicateNullifierCount}, rejected=${tally.rejectedCount}.`);
  });

  // Capabilities & FHE gate
  const fBtn = btn('wb-zk-fhe-check-btn', 'Inspect Capabilities & Test FHE Fail-Closed Gate');
  const fSt = st('wb-zk-fhe-status');
  const fOut = out('wb-zk-caps-out', 'ZK capabilities and FHE gate');

  const renderCaps = (invokeFhe: boolean): void => {
    const caps = describeZkCapabilities();
    const gate = createFheCapabilityGate();
    let refusal = 'Not invoked';
    if (invokeFhe) {
      try {
        gate.encryptConfidentialAmount(100n);
        refusal = 'UNEXPECTED';
      } catch (e) {
        refusal = errMsg(e);
      }
    }
    fOut.textContent = pretty({ capabilities: caps, fheGate: { schema: gate.schema, qualified: gate.qualified, status: gate.status, frozen: Object.isFrozen(gate), refusal } });
    setSt(fSt, gate.qualified === false ? 'info' : 'err', `FHE qualified=${String(gate.qualified)} (${gate.status}); maxRangeBits=${caps.maxRangeBits}.`);
  };
  on(fBtn, fSt, () => renderCaps(true));
  renderCaps(false);

  add(panel, [
    add(mk('div', undefined, 'grid-2'), [
      card('Commitment, Opening, Range & Threshold Prover', [row([zVal.w, zMin.w], 'row'), row([zBits.w, zCtx.w], 'row'), row([zProve]), zPSt, zPub.w, zSec]),
      card('Independent External Proof Verifier', [vJson.w, row([vCom.w, vCtx.w], 'row'), row([vMin.w, vBits.w], 'row'), row([vLeaf.w, vRoot.w], 'row'), row([vRun]), vSt, vOut]),
    ]),
    add(mk('div', undefined, 'grid-2'), [
      card('Merkle Inclusion & LSAG Batch Tally', [
        mLeaves.w,
        row([mIdx.w, mRun], 'row'),
        mSt,
        mOut,
        sep(),
        row([lCamp.w, lIdx.w, lChoice.w], 'row'),
        lSec.w,
        row([lGen, lCast, lTally]),
        lVotes.w,
        lSt,
        lOut,
      ]),
      card('Capability & FHE Gate Inspector', [row([fBtn]), fSt, fOut]),
    ]),
  ]);
  return { panel };
}

// ---------------------------------------------------------------------------
// Tab 5: Receipts, Multi-Provider Quorum, Reorg & Backup Verification Lab
// ---------------------------------------------------------------------------
function buildQuorumTab() {
  const panel = mk('div', 'wb-panel-quorum', 'stack hidden', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-quorum' });

  const qPair = sel('wb-quorum-pair', 'Asset & Network', PAIRS);
  const qRec = fld('wb-quorum-recipient', 'Expected Recipient', '', { cls: 'mono-input' });
  const qAmt = fld('wb-quorum-amount', 'Expected Amount', '0.01', { im: 'decimal' });
  const qTag = fld('wb-quorum-tag', 'Destination Tag (optional)', '', { im: 'numeric' });
  const qMin = fld('wb-quorum-min', 'Min Quorum', '2', { im: 'numeric' });
  const p1Id = fld('wb-quorum-p1-id', 'Provider 1 ID', 'provider-alpha');
  const p1Json = area('wb-quorum-p1-json', 'Provider 1 Evidence JSON', '', 3);
  const p2Id = fld('wb-quorum-p2-id', 'Provider 2 ID', 'provider-beta');
  const p2Json = area('wb-quorum-p2-json', 'Provider 2 Evidence JSON', '', 3);
  const p3Id = fld('wb-quorum-p3-id', 'Provider 3 ID (optional)', 'provider-gamma');
  const p3Json = area('wb-quorum-p3-json', 'Provider 3 Evidence JSON (optional)', '', 2);
  const qRun = btn('wb-quorum-run-btn', 'Parse & Reconcile Quorum', true);
  const qSt = st('wb-quorum-status');
  const qOut = out('wb-quorum-out', 'Quorum reconciliation output');

  const mkQIntent = (): DonationIntent => {
    const { assetId, networkId } = pPair(qPair.el.value);
    return buildMinimalIntent(assetId, networkId, qRec.el.value, qAmt.el.value, qTag.el.value.trim() || undefined);
  };

  on(qRun, qSt, () => {
    const intent = mkQIntent();
    const minQuorum = pInt(qMin.el.value, 'Min quorum', 1, 10);
    const entries = [
      [p1Id.el.value.trim(), p1Json.el.value.trim()],
      [p2Id.el.value.trim(), p2Json.el.value.trim()],
      ...(p3Json.el.value.trim() ? [[p3Id.el.value.trim(), p3Json.el.value.trim()]] : []),
    ];
    const obs: ProviderEvidenceObservation[] = [];
    for (const [id, raw] of entries) {
      if (!raw) continue;
      obs.push({ providerId: id!, evidence: sniffAndParseEvidence(pJson(raw, `Provider "${id}" JSON`), intent) });
    }
    const res = reconcileChainEvidence(intent, obs, { minQuorum });
    qOut.textContent = pretty(res);
    if (res.contradictions.length) setSt(qSt, 'err', `CONTRADICTION (${res.contradictions.length}): ${res.contradictions.join(' ')}`);
    else if (res.verified) setSt(qSt, 'ok', `QUORUM AGREED (${res.quorumAgreed}/${res.quorumRequired}): status=${res.status}, minConfirmations=${res.confirmations}.`);
    else setSt(qSt, 'info', `Quorum status=${res.status}: ${res.reason}`);
  });

  // Chain Reorg
  const rPrior = area('wb-reorg-prior-json', 'Prior Evidence / Receipt JSON', '', 4);
  const rCurr = area('wb-reorg-current-json', 'Current Evidence / Receipt JSON', '', 4);
  const rRun = btn('wb-reorg-run-btn', 'Detect Chain Reorg', true);
  const rSt = st('wb-reorg-status');
  const rOut = out('wb-reorg-out', 'Chain reorg detection output');

  const toComp = (raw: unknown): ReorgComparable => {
    if (raw && typeof raw === 'object' && !Array.isArray(raw) && sniffEvidenceFamily(raw as Record<string, unknown>) !== undefined) {
      try {
        return sniffAndParseEvidence(raw, mkQIntent());
      } catch {
        // fallback direct comparable
      }
    }
    return raw as ReorgComparable;
  };

  on(rRun, rSt, () => {
    const res = detectChainReorg(toComp(pJson(rPrior.el.value, 'Prior JSON')), toComp(pJson(rCurr.el.value, 'Current JSON')));
    rOut.textContent = pretty(res);
    setSt(rSt, res.reorged ? 'err' : res.sameTransaction ? 'ok' : 'info', res.reorged ? `REORG DETECTED: ${res.reasons.join(' ')}` : res.sameTransaction ? 'No chain reorg detected.' : `Not same tx: ${res.reasons.join(' ')}`);
  });

  // Portable Ed25519 Signed Receipt + Encrypted Receipt Bundle + Non-Destructive Backup Verifier
  const rcSel = sel('wb-rcpt-select', 'Session Receipt to Sign', []);
  const rcRaw = area('wb-rcpt-raw-json', 'Receipt JSON (ghostip.receipt.v1)', '', 3);
  const rcSign = btn('wb-rcpt-sign-btn', 'Sign Portable Receipt (Ed25519)', true);
  const rcSigned = area('wb-rcpt-signed-json', 'Signed Portable Receipt JSON (ghostip.signed-receipt.v1)', '', 4);
  const rcExpIss = fld('wb-rcpt-expected-issuer', 'Expected Issuer Ed25519 PubKey (optional)', '', { cls: 'mono-input' });
  const rcVer = btn('wb-rcpt-verify-btn', 'Verify Portable Receipt');
  const rcSt = st('wb-rcpt-status');
  const rcOut = out('wb-rcpt-out', 'Portable receipt verification output');

  const bkPass = fld('wb-backup-pass', 'Backup Passphrase (min 8 chars)', '', { type: 'password' });
  const bkJson = area('wb-backup-json', 'Encrypted Backup JSON (receipts / dashboard / vault-record)', '', 4);
  const bkExport = btn('wb-backup-export-receipts-btn', 'Encrypt & Download Receipt Bundle', true);
  const bkVerify = btn('wb-backup-verify-btn', 'Dry-Run Verify Encrypted Backup');
  const bkSt = st('wb-backup-status');
  const bkOut = out('wb-backup-out', 'Backup dry-run verification output');

  const syncDefaults = (): void => {
    const first = H().getCreatorTargets()[0];
    if (first && !qRec.el.value.trim()) {
      qPair.el.value = `${first.assetId}@${first.networkId}`;
      qRec.el.value = first.address;
      if (first.destinationTag) qTag.el.value = first.destinationTag;
    }
    const receipts = H().getReceipts();
    rcSel.el.replaceChildren();
    const custom = mk('option', undefined, undefined, '(Paste custom receipt JSON)');
    custom.value = '';
    rcSel.el.appendChild(custom);
    receipts.forEach((r, i) => {
      const o = mk('option', undefined, undefined, `${r.assetId} [${r.status}] ${r.txHash.slice(0, 14)}...`);
      o.value = String(i);
      rcSel.el.appendChild(o);
    });
    if (receipts.length && !rcRaw.el.value.trim()) {
      rcSel.el.value = '0';
      rcRaw.el.value = pretty(receipts[0]);
    }
  };

  rcSel.el.addEventListener('change', () => {
    const idx = Number(rcSel.el.value);
    const r = rcSel.el.value !== '' ? H().getReceipts()[idx] : undefined;
    if (r) rcRaw.el.value = pretty(r);
  });

  on(rcSign, rcSt, () => {
    const kp = H().ensureSessionKeypair();
    const receipt = pJson<DonationReceipt>(rcRaw.el.value, 'Receipt JSON');
    const signed = signPortableReceipt(receipt, kp.privateKeyHex);
    rcSigned.el.value = pretty(signed);
    rcExpIss.el.value = signed.issuerPublicKeyHex;
    setSt(rcSt, 'ok', `Signed portable receipt (digest ${signed.receiptDigestHex.slice(0, 14)}...).`);
  });

  on(rcVer, rcSt, () => {
    const signed = pJson<SignedPortableReceipt>(rcSigned.el.value, 'Signed receipt JSON');
    const exp = rcExpIss.el.value.trim() || undefined;
    const res = verifyPortableReceipt(signed, exp);
    rcOut.textContent = pretty(res);
    setSt(rcSt, res.valid ? 'ok' : 'err', res.valid ? `VALID portable receipt (issuer ${res.issuerPublicKeyHex?.slice(0, 12)}...).` : `INVALID: ${res.error}`);
  });

  on(bkExport, bkSt, async () => {
    const host = H();
    const list = host.getReceipts().length ? [...host.getReceipts()] : [pJson<DonationReceipt>(rcRaw.el.value, 'Receipt JSON')];
    const enc = await encryptReceiptBundle(list, bkPass.el.value);
    const str = pretty(enc);
    bkJson.el.value = str;
    host.downloadText('ghostip-encrypted-receipts.v1.json', str, 'application/json');
    setSt(bkSt, 'ok', `Encrypted ${list.length} receipt(s) into ghostip.encrypted-receipts.v1.`);
  });

  on(bkVerify, bkSt, async () => {
    const blob = pJson<unknown>(bkJson.el.value, 'Encrypted backup JSON');
    const res = await verifyEncryptedBackup(blob, bkPass.el.value);
    bkOut.textContent = pretty(res);
    setSt(
      bkSt,
      res.valid ? 'ok' : 'err',
      res.valid
        ? `VALID backup (${res.schema}, receipts=${res.receiptCount}, targets=${res.targetCount}, signedProfile=${res.hasSignedProfile}).`
        : `INVALID backup: ${res.error ?? 'failed'}`
    );
  });

  add(panel, [
    add(mk('div', undefined, 'grid-2'), [
      card('Multi-Provider Quorum Reconciliation', [row([qPair.w, qMin.w], 'row'), qRec.w, row([qAmt.w, qTag.w], 'row'), p1Id.w, p1Json.w, p2Id.w, p2Json.w, p3Id.w, p3Json.w, row([qRun]), qSt, qOut]),
      card('Chain Reorg Detection Lab', [rPrior.w, rCurr.w, row([rRun]), rSt, rOut]),
    ]),
    add(mk('div', undefined, 'grid-2'), [
      card('Portable Ed25519 Signed Receipt', [rcSel.w, rcRaw.w, row([rcSign]), rcSigned.w, rcExpIss.w, row([rcVer]), rcSt, rcOut]),
      card('Encrypted Receipt Export & Non-Destructive Backup Verifier', [bkPass.w, bkJson.w, row([bkExport, bkVerify]), bkSt, bkOut]),
    ]),
  ]);
  return { panel, syncDefaults };
}

// ---------------------------------------------------------------------------
// Tab 6: Wallets & Offline Transaction Builders (Solana, TRON, XRPL)
// ---------------------------------------------------------------------------
function buildWalletsTab() {
  const panel = mk('div', 'wb-panel-wallets', 'stack hidden', undefined, { role: 'tabpanel', 'aria-labelledby': 'wb-tab-wallets' });

  // Solana Wallet Standard + Offline Legacy Wire Tx Builder
  const sNet = sel('wb-sol-network', 'Solana Cluster', [
    ['mainnet-beta', 'Mainnet Beta'],
    ['devnet', 'Devnet'],
  ]);
  const sPayer = fld('wb-sol-payer', 'Payer Pubkey (Base58 Ed25519)', '', { cls: 'mono-input' });
  const sRec = fld('wb-sol-recipient', 'Recipient Pubkey (Base58)', '', { cls: 'mono-input' });
  const sAmt = fld('wb-sol-amount', 'Amount (atomic lamports/SPL)', '1000000', { im: 'numeric' });
  const sMint = fld('wb-sol-mint', 'Allowlisted SPL Mint (optional)', '', { cls: 'mono-input' });
  const sBh = fld('wb-sol-blockhash', 'Recent Blockhash (from your node)', '', { cls: 'mono-input' });
  const sMemo = fld('wb-sol-memo', 'Memo (optional)');
  const sDisc = btn('wb-sol-discover-btn', 'Discover Solana Standard Wallets');
  const sBuild = btn('wb-sol-build-btn', 'Build Offline Solana Tx', true);
  const sExec = btn('wb-sol-exec-btn', 'Send via Discovered Standard Wallet');
  const sSt = st('wb-sol-status');
  const sOut = out('wb-sol-out', 'Solana wallet and transaction output');
  let lastSolWallets: DiscoveredSolanaStandardWallet[] = [];

  on(sDisc, sSt, () => {
    const netId = sNet.el.value === 'devnet' ? 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1' : 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
    const res = discoverSolanaStandardWallets(globalThis as unknown as SolanaEventTargetLike, netId);
    lastSolWallets = res.standardWallets;
    sOut.textContent = pretty({
      standardWallets: res.standardWallets.map((w) => ({ name: w.name, chains: w.chains, bridgeMode: w.bridgeMode })),
      legacyProviders: res.legacyProviders.map((p) => ({ id: p.id, name: p.name, bridgeMode: p.bridgeMode })),
    });
    setSt(sSt, 'info', `Found ${res.standardWallets.length} Wallet Standard wallet(s), ${res.legacyProviders.length} legacy provider(s).`);
  });

  on(sBuild, sSt, () => {
    const mint = sMint.el.value.trim();
    const memo = sMemo.el.value.trim();
    const built = buildSolanaTransferTransaction({
      payer: sPayer.el.value.trim(),
      recipient: sRec.el.value.trim(),
      amountAtomic: sAmt.el.value.trim(),
      network: sNet.el.value as 'mainnet-beta' | 'devnet',
      recentBlockhash: sBh.el.value.trim(),
      ...(mint ? { contractOrMint: mint } : {}),
      ...(memo ? { memo } : {}),
    });
    sOut.textContent = pretty({
      base64: built.base64,
      wireByteLength: built.wireBytes.length,
      instructionsCount: built.instructionsCount,
      accountKeys: built.accountKeys,
      ...(built.payerAta ? { payerAta: built.payerAta, recipientAta: built.recipientAta } : {}),
    });
    setSt(sSt, 'ok', `Built offline Solana tx (${built.wireBytes.length} B, ${built.instructionsCount} instruction(s)).`);
  });

  on(sExec, sSt, async () => {
    const targetWallet = lastSolWallets[0]?.wallet;
    if (!targetWallet) throw new Error('Discover a Solana Wallet Standard provider first.');
    const mint = sMint.el.value.trim();
    const memo = sMemo.el.value.trim();
    const res = await executeSolanaStandardPayment(
      targetWallet,
      {
        kind: 'solana-wallet-standard',
        recipient: sRec.el.value.trim(),
        amountAtomic: sAmt.el.value.trim(),
        cluster: sNet.el.value as 'mainnet-beta' | 'devnet',
        ...(mint ? { splMint: mint } : {}),
        ...(memo ? { memo } : {}),
      },
      { recentBlockhash: sBh.el.value.trim() }
    );
    sOut.textContent = pretty({ signature: res.signature, from: res.from, bridgeMode: res.bridgeMode, wireByteLength: res.wireBytes.length });
    setSt(sSt, 'ok', `Sent Solana standard payment (${res.signature.slice(0, 16)}...).`);
  });

  // TRON Network Detect + Transfer Params + TronWeb Execution
  const tNet = sel('wb-trx-network', 'TRON Network', [
    ['mainnet', 'Mainnet'],
    ['shasta', 'Shasta Testnet'],
  ]);
  const tRec = fld('wb-trx-recipient', 'TRON Recipient (T...)', '', { cls: 'mono-input' });
  const tAmt = fld('wb-trx-amount', 'Amount (atomic sun / TRC-20)', '1000000', { im: 'numeric' });
  const tCtr = fld('wb-trx-contract', 'Allowlisted TRC-20 Contract (optional)', '', { cls: 'mono-input' });
  const tMemo = fld('wb-trx-memo', 'Memo (optional)');
  const tDet = btn('wb-trx-detect-btn', 'Detect TRON Provider Network');
  const tBuild = btn('wb-trx-build-btn', 'Build TRON Transfer Params', true);
  const tExec = btn('wb-trx-exec-btn', 'Execute via TronWeb');
  const tSt = st('wb-trx-status');
  const tOut = out('wb-trx-out', 'TRON transfer output');

  const getTronProv = (): TronWebCompatibleProvider | undefined =>
    (Reflect.get(globalThis, 'tronLink') ?? Reflect.get(globalThis, 'tronWeb')) as TronWebCompatibleProvider | undefined;

  on(tDet, tSt, () => {
    const net = detectTronProviderNetwork(getTronProv());
    tOut.textContent = pretty({ detectedNetwork: net });
    setSt(tSt, 'info', `Detected TRON provider network: ${net}.`);
  });

  on(tBuild, tSt, () => {
    const ctr = tCtr.el.value.trim();
    const memo = tMemo.el.value.trim();
    const params = buildTronTransferParams({
      recipient: tRec.el.value.trim(),
      amountAtomic: tAmt.el.value.trim(),
      network: tNet.el.value as 'mainnet' | 'shasta',
      ...(ctr ? { trc20Contract: ctr } : {}),
      ...(memo ? { memo } : {}),
    });
    tOut.textContent = pretty(params);
    setSt(tSt, 'ok', `Built TRON ${params.kind} transfer params (${params.recipientBase58}).`);
  });

  on(tExec, tSt, async () => {
    const prov = getTronProv();
    if (!prov) throw new Error('No TronLink / TronWeb provider detected.');
    const ctr = tCtr.el.value.trim();
    const memo = tMemo.el.value.trim();
    const res = await executeTronWebPayment(prov, {
      kind: 'tronlink',
      recipient: tRec.el.value.trim(),
      amountAtomic: tAmt.el.value.trim(),
      network: tNet.el.value as 'mainnet' | 'shasta',
      ...(ctr ? { trc20Contract: ctr } : {}),
      ...(memo ? { memo } : {}),
    });
    tOut.textContent = pretty(res);
    setSt(tSt, 'ok', `Sent TRON tx ${res.txHash.slice(0, 16)}... (${res.network}).`);
  });

  // XRPL Converter & Payment Template
  const xNet = sel('wb-xrp-network', 'XRPL Network', [
    ['xrpl:mainnet', 'XRPL Mainnet'],
    ['xrpl:testnet', 'XRPL Testnet'],
  ]);
  const xAddr = fld('wb-xrp-address', 'Classic r... or X-Address', '', { cls: 'mono-input' });
  const xTag = fld('wb-xrp-tag', 'Destination Tag (optional uint32)', '', { im: 'numeric' });
  const xAmt = fld('wb-xrp-amount', 'Amount (drops)', '1000000', { im: 'numeric' });
  const xMemo = fld('wb-xrp-memo', 'Memo (optional)');
  const xConv = btn('wb-xrp-convert-btn', 'Convert Classic <-> X-Address', true);
  const xTpl = btn('wb-xrp-template-btn', 'Build XRPL Payment Template');
  const xSt = st('wb-xrp-status');
  const xOut = out('wb-xrp-out', 'XRPL address and template output');

  on(xConv, xSt, () => {
    const tag = xTag.el.value.trim();
    const conv = convertXrpAddress(xAddr.el.value.trim(), xNet.el.value, tag || undefined);
    xOut.textContent = pretty(conv);
    setSt(xSt, 'ok', `Converted (${conv.inputType}): ${conv.classicAddress} <-> ${conv.xAddress}`);
  });

  on(xTpl, xSt, () => {
    const tag = xTag.el.value.trim();
    const memo = xMemo.el.value.trim();
    const amt = xAmt.el.value.trim();
    const netId = xNet.el.value;
    const tpl = buildXrplPaymentTemplate({
      schema: 'ghostip.wallet-request.v1',
      assetId: 'XRP',
      networkId: netId,
      networkName: netId === 'xrpl:testnet' ? 'XRP Ledger Testnet' : 'XRP Ledger',
      recipient: xAddr.el.value.trim(),
      amountAtomic: amt,
      amountDecimal: formatAtomicToDecimal(amt, 6),
      ...(tag ? { destinationTag: pInt(tag, 'Destination tag', 0, 0xffffffff) } : {}),
      ...(memo ? { memo } : {}),
      copyFallbackRequired: true,
      walletAction: { kind: 'copy-verify', recipient: xAddr.el.value.trim(), amountDecimal: formatAtomicToDecimal(amt, 6) },
      warnings: [],
      privacyLimits: [],
    });
    xOut.textContent = pretty(tpl);
    setSt(xSt, 'ok', `Built unsigned XRPL Payment template (Destination=${tpl.Destination}, Flags=0).`);
  });

  add(panel, [
    add(mk('div', undefined, 'grid-2'), [
      card('Solana Wallet Standard & Offline Wire Tx', [row([sNet.w, sAmt.w], 'row'), sPayer.w, sRec.w, sMint.w, sBh.w, sMemo.w, row([sDisc, sBuild, sExec]), sSt, sOut]),
      card('TRON Network Detector & Transfer Params', [row([tNet.w, tAmt.w], 'row'), tRec.w, tCtr.w, tMemo.w, row([tDet, tBuild, tExec]), tSt, tOut]),
    ]),
    card('XRPL Address Converter & Offline Payment Template', [row([xNet.w, xTag.w, xAmt.w], 'row'), xAddr.w, xMemo.w, row([xConv, xTpl]), xSt, xOut]),
  ]);
  return { panel };
}

// ---------------------------------------------------------------------------
// Idempotent Accessible Mount
// ---------------------------------------------------------------------------
export function mountWorkbench(host: GhostipWorkbenchHost): void {
  activeHost = host;
  const root = document.getElementById('w11-workbench-root');
  if (!root || root.getAttribute('data-wb-mounted') === 'true') return;
  root.setAttribute('data-wb-mounted', 'true');
  root.replaceChildren();

  const identity = buildIdentityTab();
  const memberships = buildMembershipsTab();
  const campaigns = buildCampaignsTab();
  const zk = buildZkTab();
  const quorum = buildQuorumTab();
  const wallets = buildWalletsTab();

  const tabs: Array<{ id: string; label: string; panel: HTMLElement; onAct?: () => void }> = [
    { id: 'wb-tab-identity', label: 'Identity & Key Recovery', panel: identity.panel, onAct: identity.refreshTargets },
    { id: 'wb-tab-memberships', label: 'Memberships & Delivery', panel: memberships.panel, onAct: memberships.refreshReceipts },
    { id: 'wb-tab-campaigns', label: 'Crowdfunding Campaigns', panel: campaigns.panel },
    { id: 'wb-tab-zk', label: 'ZK Prover & Verifier', panel: zk.panel },
    { id: 'wb-tab-quorum', label: 'Receipts, Quorum & Reorg', panel: quorum.panel, onAct: quorum.syncDefaults },
    { id: 'wb-tab-wallets', label: 'Wallets & Offline Tx', panel: wallets.panel },
  ];

  const tablist = mk('div', 'wb-tablist', 'tablist', undefined, { role: 'tablist', 'aria-label': 'GhosTip interactive workbench sections' });
  const btns: HTMLButtonElement[] = [];

  const activate = (idx: number, focus = false): void => {
    tabs.forEach((t, i) => {
      const selOn = i === idx;
      const b = btns[i]!;
      b.setAttribute('aria-selected', selOn ? 'true' : 'false');
      b.setAttribute('tabindex', selOn ? '0' : '-1');
      if (selOn) {
        t.panel.classList.remove('hidden');
        t.onAct?.();
        if (focus) b.focus();
      } else {
        t.panel.classList.add('hidden');
      }
    });
  };

  tabs.forEach((t, idx) => {
    const b = mk('button', t.id, 'tab-btn', t.label, {
      role: 'tab',
      type: 'button',
      'aria-selected': idx === 0 ? 'true' : 'false',
      'aria-controls': t.panel.id,
      tabindex: idx === 0 ? '0' : '-1',
    });
    b.addEventListener('click', () => activate(idx));
    b.addEventListener('keydown', (ev: KeyboardEvent) => {
      const k = ev.key;
      if (k === 'ArrowRight' || k === 'ArrowLeft' || k === 'Home' || k === 'End') {
        ev.preventDefault();
        activate(k === 'Home' ? 0 : k === 'End' ? tabs.length - 1 : (idx + (k === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length, true);
      }
    });
    btns.push(b);
    tablist.appendChild(b);
  });

  root.appendChild(tablist);
  for (const t of tabs) root.appendChild(t.panel);
  identity.refreshTargets();
  memberships.refreshReceipts();
  quorum.syncDefaults();
}

const g = globalThis as Record<string, unknown>;
g.__ghostipMountWorkbench = mountWorkbench;
if (g.__ghostipHost && typeof document !== 'undefined' && document.getElementById('w11-workbench-root')) {
  mountWorkbench(g.__ghostipHost as GhostipWorkbenchHost);
}
