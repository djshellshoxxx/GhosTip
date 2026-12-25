import { hex } from '@scure/base';
import {
  ASSETS,
  ASSET_DUST_MIN_ATOMIC,
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
  accountOf,
  getAsset,
  getMaintainerEconomicAssessment,
  getNetwork,
  getSupportedPair,
  listSupportedPairs,
  validateMaintainerConfig,
  type AssetId,
  type MaintainerConfig,
} from '../../packages/registry/index.ts';
import {
  computeMaintainerAtomicUnits,
  createDonationIntent,
  formatAtomicToDecimal,
  transitionIntent,
  type DonationIntent,
} from '../../packages/core/index.ts';
import {
  createMaintainerPaymentRequest,
  createPaymentRequest,
  describeCopyAndVerify,
  detectWalletCapabilities,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
  getAdapter,
  memoNotCarriedWarning,
  networkCarriesMemo,
  parsePaymentUri,
  toSafeUriLabel,
  validateDestination,
  type Eip1193Provider,
  type EvmWalletTxAction,
  type PaymentRequest,
  type SolanaWalletAction,
  type SolanaWalletProvider,
  type TronLinkProvider,
  type TronWalletAction,
} from '../../packages/adapters/index.ts';
import {
  ReplayGuard,
  canonicalTxKey,
  createReceipt,
  parseEvmReceiptEvidence,
  parseSolanaTxEvidence,
  parseTronTxEvidence,
  parseUtxoTxEvidence,
  parseXrplTxEvidence,
  verifyChainEvidence,
  type ChainEvidence,
} from '../../packages/receipts/index.ts';
import { explainAmountProblem, parseAmountAtomic } from './amounts.ts';
import {
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  refuseSecretText,
  rotateCreatorKey,
  sanitizePublicProfile,
  signCreatorProfile,
  verifySignedProfile,
  type CreatorKeypair,
  type CreatorProfile,
  type CreatorTarget,
  type SignedCreatorProfile,
} from '../../packages/profile/index.ts';
import {
  buildCheckoutLink,
  generateAllEmbeds,
  generateQrSvg,
  generateSignedBadgeSvg,
  sanitizeHostedOrigin,
  selectQrPayload,
  type GeneratedEmbeds,
} from '../../packages/embed/index.ts';
import {
  EncryptedLocalVault,
  VaultConflictError,
  createIndexedDbVaultStorage,
  decryptDashboardState,
  encryptDashboardState,
  SAMPLE_RECEIPT_NOTE,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
  isSampleReceipt,
  summarizeAccounting,
  t,
  validateVaultPayload,
  type EncryptedDashboardBlob,
  type ReceiptRecord,
} from '../../packages/ui/index.ts';
import {
  buildManualRecurringReminder,
  createMembershipTier,
  createObsAlertPayload,
  createRevocationEntry,
  decryptBySupporter,
  encryptForSupporter,
  generateMessagingKeypair,
  issueSupporterCredential,
  verifySupporterCredential,
  type SupporterCredential,
} from '../../packages/memberships/index.ts';
import {
  advanceBounty,
  calculateQuadraticFunding,
  castSignedVote,
  createBounty,
  createCampaign,
  createEscrowPolicy,
  evaluateCampaignProgress,
  splitAmountExact,
  tallySignedVotes,
} from '../../packages/campaigns/index.ts';
import {
  createGhostPayAdapterV1,
  createSignedNostrProfileEvent,
  deriveTorV3OnionFromPubkey,
  describePirDiscoveryInterface,
  evaluatePrivacyProfile,
  explainVaultError,
  isValidI2pHost,
  isValidTorV3OnionHost,
  validateTransportEndpoint,
  verifyNostrEvent,
  type PrivacyProfileLevel,
  type TransportPolicyMode,
} from '../../packages/privacy/index.ts';
import {
  buildMerkleRoot,
  createFheCapabilityGate,
  createPedersenCommitment,
  proveAnonymousVote,
  proveBalanceThreshold,
  proveConservation,
  proveTierThreshold,
  verifyAnonymousVote,
  verifyBalanceThreshold,
  verifyConservation,
  verifyTierThreshold,
} from '../../packages/zk/index.ts';
import {
  applyNetworkBadge,
  copyShortcutHint,
  copyWithFeedback,
  NO_URI_NOTE,
  keyFingerprint,
  planQr,
  registerClipboard,
  signatureAdvice,
  detectCapabilities,
  explainWalletError,
  networkBadge,
  renderReviewList,
  mountQr,
  setInvalid,
  setStatus,
  watchStatusRegions,
  type Capabilities,
  type NetworkBadge,
  type ReviewRow,
  type StatusKind,
} from './ui-helpers.ts';
import { cleanDisplayText, parsePresetList } from './guards.ts';

function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

const mk = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
};
const hide = (el: HTMLElement, hidden = true): void => { el.classList.toggle('hidden', hidden); };
const on = (el: EventTarget, ev: string, fn: (e: Event) => unknown): void => el.addEventListener(ev, fn);
const onClick = (el: HTMLElement, fn: () => unknown): void => el.addEventListener('click', fn);
const pretty = (v: unknown): string => JSON.stringify(v, null, 2);
/** Result of a demo that runs on fixed example inputs: the first key says so, so a copied result is never mistaken for real data. */
const sampleResult = (note: string, body: Record<string, unknown>): string => pretty({ SAMPLE_DATA: note, ...body });
const SAMPLE_PREFIX = 'Sample data, not yours.';
/** Fallback text for a wallet prompt that was cancelled or failed without a clearer reason. */
const notSent = (who: string): string => `${who} authorization cancelled or failed. Nothing was sent.`;
const ALREADY_SENT = ' already broadcast for this intent; prepare a new payment request to avoid duplicate transfers.';
const BTC_MAINNET = 'bip122:000000000019d6689c085ae165831e93';
const errMsg = (err: unknown, fallback: string): string => (err instanceof Error ? err.message : fallback);

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = mk('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function fillSelect(sel: HTMLSelectElement, items: Array<{ value: string; label: string }>): void {
  sel.replaceChildren();
  for (const item of items) {
    const opt = mk('option', '', item.label);
    opt.value = item.value;
    sel.appendChild(opt);
  }
}

/** Opens any collapsed <details> that hides `el` (progressive disclosure) so it can be seen and focused. */
function openAncestorDetails(el: Element | null): void {
  for (let d = el?.closest('details'); d; d = d.parentElement?.closest('details') ?? null) {
    d.open = true;
  }
}

function revealAndFocus(id: string, invalid = false): void {
  const el = document.getElementById(id);
  if (!el) return;
  openAncestorDetails(el);
  if (invalid) setInvalid(el);
  el.focus();
}

/** The coin and network chosen in the Studio form or in the checkout. */
const menuPair = (menu: 'studio' | 'donate'): { assetId: AssetId; networkId: string } => ({
  assetId: $<HTMLSelectElement>(`${menu}-asset`).value as AssetId,
  networkId: $<HTMLSelectElement>(`${menu}-network`).value,
});
const studioText = (): { name: string; bio: string } => ({
  name: $<HTMLInputElement>('studio-name').value.trim(),
  bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
});
const decimalsOf = (assetId: AssetId, networkId: string): number => getSupportedPair(assetId, networkId)?.decimals ?? 8;
const netNameOf = (networkId: string): string => getNetwork(networkId)?.name ?? networkId;

function networkBadgeFor(networkId: string): NetworkBadge {
  return networkBadge(getNetwork(networkId)?.testnet === true);
}

function renderNetworkBadge(nameEl: HTMLElement, badgeEl: HTMLElement, networkId: string): void {
  nameEl.textContent = netNameOf(networkId);
  applyNetworkBadge(badgeEl, networkBadgeFor(networkId));
}

function describeAddressCoverage(address: string, assetId: AssetId, networkId: string): string[] {
  if (address.length < 20 || /\s/.test(address)) return [];
  const byNetwork = new Map<string, Set<string>>();
  for (const id of ALL_ASSET_IDS) {
    for (const p of listSupportedPairs(id)) {
      if (id === assetId && p.networkId === networkId) continue;
      if (validateDestination(id, p.networkId, { address }).valid) {
        const set = byNetwork.get(p.networkId) ?? new Set<string>();
        set.add(id);
        byNetwork.set(p.networkId, set);
      }
    }
  }
  const out = Array.from(byNetwork.entries()).map(
    ([netId, coins]) => `${netNameOf(netId)} (${Array.from(coins).join(', ')})`
  );
  return out.length > 4 ? [...out.slice(0, 4), `${out.length - 4} more`] : out;
}

/** Human "what is wrong and what to do" text for a rejected destination address. */
function explainAddressProblem(assetId: AssetId, networkId: string, address: string, raw: string | undefined): string {
  const assetName = getAsset(assetId)?.name ?? assetId;
  const netName = netNameOf(networkId);
  const technical = raw ?? 'Address failed network or checksum validation.';
  let msg: string;
  // A memo carried by a payment link says nothing about the address, so do not call the address wrong.
  if (/^memo\b/i.test(technical)) return technical;
  if (/secret|seed|mnemonic|private key|nsec|recovery/i.test(technical)) {
    msg = `${technical} Delete it now. Paste only the public address from your wallet's Receive screen.`;
  } else if (/destination tag/i.test(technical)) {
    // A bad or missing tag says nothing about the address: do not suggest the address or the network is wrong.
    return `${technical} Enter the tag exactly as your exchange or wallet showed it next to the address${/required/i.test(technical) ? '' : ', or leave the tag empty if you were not given one'}.`;
  } else if (/^this (?:is|looks like) /i.test(technical)) {
    // Validator already names the foreign chain ("This is a Bitcoin mainnet SegWit address, not ..."): show it verbatim, first.
    msg = `${technical} Check the Coin and Network above, or paste the ${assetName} address for ${netName}.`;
  } else if (/network mismatch/i.test(technical)) {
    msg = `This address belongs to a different network than ${netName}. Change "Network" above to match your wallet, or paste the ${assetName} address for ${netName}. (${technical})`;
  } else if (/required/i.test(technical)) {
    msg = 'Paste your public receiving address first.';
  } else {
    msg = `This is not a valid ${assetName} address for ${netName}. Copy it again from your wallet's Receive screen instead of typing it, and check the Coin and Network above. (${technical})`;
  }
  const others = describeAddressCoverage(address, assetId, networkId);
  if (others.length > 0) {
    msg += ` It is a valid address for ${others.join('; ')}. If that is what you want, change Coin or Network above.`;
  }
  return msg;
}

/** Destination tags exist only on the XRP Ledger; a leftover value in the hidden field must never leak into other coins. */
function studioTagFor(assetId: string): string | undefined {
  return assetId === 'XRP' ? $<HTMLInputElement>('studio-tag').value.trim() || undefined : undefined;
}

const CONTRACT_PREFIX = 'Checked against built-in registry (not issuer-verified) — ';
const reqTag = (on: boolean): { requireDestinationTag?: true } => (on ? { requireDestinationTag: true } : {});
/** validateDestination for one receiving target. A false require-tag flag is simply not sent; the memo is checked only when given. */
const checkTarget = (
  t: { assetId: AssetId; networkId: string; address: string; destinationTag?: string | undefined; requireDestinationTag?: boolean | undefined },
  memo?: string
): ReturnType<typeof validateDestination> =>
  validateDestination(t.assetId, t.networkId, {
    address: t.address,
    destinationTag: t.destinationTag,
    memo,
    ...reqTag(t.requireDestinationTag === true),
  });

function parseSafeJson(raw: string, label: string): unknown {
  return JSON.parse(raw, (k, v) => {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
      throw new Error(`Prohibited prototype-pollution key "${k}" in ${label}.`);
    }
    return v;
  });
}

function studioRequireTag(assetId: string): boolean {
  return assetId === 'XRP' && $<HTMLInputElement>('studio-require-tag').checked;
}

type StudioTextFieldId = 'studio-name' | 'studio-bio';

/** Checks #studio-name or #studio-bio for secret material (C26 / W2-21) without echoing the secret. */
function validateStudioTextField(id: StudioTextFieldId): { ok: boolean; error?: string } {
  const input = $<HTMLInputElement | HTMLTextAreaElement>(id);
  const fb = $(id === 'studio-name' ? 'studio-name-feedback' : 'studio-bio-feedback');
  const label = id === 'studio-name' ? 'creator name' : 'bio';
  try {
    refuseSecretText(input.value, label);
    setInvalid(input, false);
    setStatus(fb, 'muted', '');
    return { ok: true };
  } catch (err) {
    const msg =
      (err instanceof Error ? err.message : `Refused potential secret material in ${label}.`) +
      ' Delete it now; this field is published publicly.';
    setInvalid(input);
    setStatus(fb, 'err', msg);
    return { ok: false, error: msg };
  }
}

function validateStudioTextFields(): { ok: boolean; fieldId?: StudioTextFieldId; error?: string } {
  const n = validateStudioTextField('studio-name');
  const b = validateStudioTextField('studio-bio');
  return !n.ok ? { ok: false, fieldId: 'studio-name', error: n.error } : !b.ok ? { ok: false, fieldId: 'studio-bio', error: b.error } : { ok: true };
}

function clearStaleEmbedsSilent(): void {
  state.embeds = null;
  renderActiveEmbedTab();
  resetEmbedPreview();
}

/** Validates #studio-name/#studio-bio; on secret hit clears stale output, focuses field and reports assertively. */
function guardStudioText(statusEl: HTMLElement, onlyName = false): boolean {
  const res: { ok: boolean; fieldId?: StudioTextFieldId; error?: string } = onlyName
    ? (() => { const r = validateStudioTextField('studio-name'); return r.ok ? r : { ...r, fieldId: 'studio-name' as const }; })()
    : validateStudioTextFields();
  if (res.ok) return true;
  clearStaleEmbedsSilent();
  setStatus(statusEl, 'err', res.error ?? 'Refused potential secret material.');
  if (res.fieldId) revealAndFocus(res.fieldId, true);
  return false;
}

/** Handles secret-refusal errors thrown by profile/embed libraries: clears stale output, focuses field, announces assertively. */
function reportSecretRefusal(err: unknown, statusEl: HTMLElement): boolean {
  const raw = err instanceof Error ? err.message : '';
  if (!/^Refused potential secret material in /i.test(raw)) return false;
  const fieldId: StudioTextFieldId | null = /\bin bio\b/i.test(raw) ? 'studio-bio' : /\bin creator name\b/i.test(raw) ? 'studio-name' : null;
  const msg = `${raw} Delete it now; this field is published publicly.`;
  clearStaleEmbedsSilent();
  if (fieldId) {
    setStatus($(fieldId === 'studio-name' ? 'studio-name-feedback' : 'studio-bio-feedback'), 'err', msg);
    revealAndFocus(fieldId, true);
  }
  setStatus(statusEl, 'err', msg);
  return true;
}

function randomSecpScalarHex(): string {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  // Ensure scalar is strictly in [2^248, 2^254 - 1] < secp256k1 order
  buf[0] = (buf[0]! & 0x3f) | 0x01;
  return hex.encode(buf);
}

/** Suggested amounts from the form: the list, or the reason it cannot be used (never a silently altered list). */
function readStudioPresets(): { values?: string[]; error?: string } {
  const parsed = parsePresetList($<HTMLInputElement>('studio-presets').value);
  if (parsed.error) return { error: parsed.error };
  const { assetId, networkId } = menuPair('studio');
  const decimals = decimalsOf(assetId, networkId);
  for (const value of parsed.values) {
    try {
      parseAmountAtomic(value, decimals, assetId, networkId);
    } catch (err) {
      return { error: `Preset ${value.slice(0, 24)}: ${explainAmountProblem(value, decimals, errMsg(err, ''), { assetId, networkId })}` };
    }
  }
  return parsed.values.length > 0 ? { values: parsed.values } : {};
}

function parseStudioPresets(): string[] | undefined {
  return readStudioPresets().values;
}

/** As-you-type checks for the three optional fields; each message sits in the slot the field points to with aria-describedby. */
function validateStudioPresetsLive(): boolean {
  const input = $<HTMLInputElement>('studio-presets');
  const fb = $('studio-presets-feedback');
  setInvalid(input, false);
  const res = readStudioPresets();
  if (res.error) {
    setInvalid(input);
    setStatus(fb, 'err', res.error);
    return false;
  }
  setStatus(fb, 'muted', '');
  return true;
}

function validateStudioAmountLive(): boolean {
  const input = $<HTMLInputElement>('studio-default-amount');
  const fb = $('studio-amount-feedback');
  setInvalid(input, false);
  const raw = input.value.trim();
  const { assetId, networkId } = menuPair('studio');
  const decimals = decimalsOf(assetId, networkId);
  try {
    if (raw) parseAmountAtomic(raw, decimals, assetId, networkId);
    setStatus(fb, 'muted', '');
    return true;
  } catch (err) {
    setInvalid(input);
    setStatus(fb, 'err', explainAmountProblem(raw, decimals, errMsg(err, ''), { assetId, networkId }));
    return false;
  }
}

/** Stops an action that would drop an invalid suggested amount without a word: shows the field message, moves focus and says what did not happen. */
function amountOk(status: HTMLElement, outcome: string): boolean {
  if (validateStudioAmountLive()) return true;
  revealAndFocus('studio-default-amount', true);
  setStatus(status, 'err', `The suggested amount is not valid, so ${outcome}. Fix it, or empty it to leave it out.`);
  return false;
}

const ALL_ASSET_IDS = Object.keys(ASSETS) as AssetId[];

interface PersistedVaultPayload {
  schema: 'ghostip.dashboard.v1';
  receipts: ReceiptRecord[];
  signedProfile: SignedCreatorProfile | null;
  profileTargets: CreatorTarget[];
  replayClaims: Array<[string, string]>;
}

interface AppState {
  locale: string;
  embedTab: keyof Pick<
    GeneratedEmbeds,
    | 'styledHtmlCard'
    | 'plainHtmlButton'
    | 'wordpressBlock'
    | 'markdownReadme'
    | 'hugoJekyllSnippet'
    | 'iframeWidget'
    | 'standaloneHtmlFile'
  >;
  embeds: GeneratedEmbeds | null;
  keys: CreatorKeypair | null;
  signed: SignedCreatorProfile | null;
  targets: CreatorTarget[];
  cred: SupporterCredential | null;
  credKey: string | null;
  vaultRev: number | undefined;
  payee: {
    name: string;
    bio: string;
    assetId: AssetId;
    networkId: string;
    address: string;
    destinationTag?: string;
    requireDestinationTag?: boolean;
    memo?: string;
    /** See `source`. */
    link?: SignedCreatorProfile | null | undefined;
  };
  intent: DonationIntent | null;
  lastReq: PaymentRequest | null;
  sendingWalletTx: boolean;
  sendingMaint: boolean;
  previewCfg: MaintainerConfig | null;
  maintCfg: MaintainerConfig;
  receipts: ReceiptRecord[];
  replayGuard: ReplayGuard;
}

const state: AppState = {
  locale: 'en',
  embedTab: 'styledHtmlCard',
  embeds: null,
  keys: null,
  signed: null,
  targets: [],
  cred: null,
  credKey: null,
  vaultRev: undefined,
  payee: {
    name: 'Independent Creator',
    bio: 'Building open-source, privacy-respecting technology.',
    assetId: 'BTC',
    networkId: BTC_MAINNET,
    address: '',
  },
  intent: null,
  lastReq: null,
  sendingWalletTx: false,
  sendingMaint: false,
  previewCfg: null,
  maintCfg: DEFAULT_MAINTAINER_CONFIG,
  receipts: [],
  replayGuard: new ReplayGuard(),
};

/**
 * A number only means something for the coin it was typed for, so switching coin re-derives the default instead of
 * carrying "100" (USDC) over to "100 ETH" (the widget does the same on a target change). The Studio field remembers
 * which coin its text belongs to because imports and links change the coin without a change event.
 */
let studioAmountCoin: AssetId = 'BTC';

/** The last amount the page itself put into the checkout. Anything else in the field was typed (or picked) by the donor. */
let filledAmount = '0.01';
const amountTyped = (): boolean => $<HTMLInputElement>('donate-amount').value !== filledAmount;

/** Puts `amount`, or else the coin's own default, into the checkout. */
function resetDonateAmount(assetId: AssetId, amount?: string): void {
  const el = $<HTMLInputElement>('donate-amount');
  el.value = filledAmount = amount || (getAsset(assetId)?.isStablecoin ? '10' : assetId === 'DOGE' || assetId === 'XRP' || assetId === 'TRX' ? '5' : '0.01');
  setInvalid(el, false);
}

/**
 * Who gets paid: coin, network, account and destination tag. An XRP X-address is the same payee as the classic address and tag it
 * holds. Two targets that differ here are two payees.
 */
const samePayee = (a: CreatorTarget, b: CreatorTarget): boolean =>
  a.assetId === b.assetId && a.networkId === b.networkId && accountOf(a) === accountOf(b) && payeeTag(a) === payeeTag(b);
const payeeTag = (t: CreatorTarget): string =>
  t.assetId === 'XRP' && t.address ? String(checkTarget(t).embeddedDestinationTag ?? t.destinationTag?.trim() ?? '') : '';

/**
 * Who the CHECKOUT can pay: each payee with the name, description and amount it came with. The coin menu reads only this
 * list, first match first. It is transient: what the creator owns is state.targets and state.signed, and those two alone
 * are published, signed and saved. A payment link somebody sent fills this list (and the form) but never those two.
 * No name means "added by hand": the target belongs to whatever name the form shows.
 * It is always one of two things and never a mix: what an opened link brought, or `own`, the creator's targets with (first) the
 * payee typed into the form and loaded. An opened link leaves `own` alone, and every creator action that moves the checkout goes
 * back to it, so a payee of a link opened before cannot come back through the coin menu.
 * `link` is set only for what an opened link brought without it becoming the creator's: the signed profile the link carried,
 * or null for an unsigned one. The checkout judges such a payee by the link's own signature, never by the creator's.
 */
let source: Array<{ t: CreatorTarget; name?: string; bio?: string; amount?: string | undefined; link?: SignedCreatorProfile | null | undefined }> = [];
const sourceFrom = (targets: readonly CreatorTarget[], name: string, bio: string, amount?: string, link?: SignedCreatorProfile | null): typeof source =>
  targets.map((t, i) => ({ t, name, bio, amount: i ? undefined : amount, link }));
let own = source;

/**
 * The payee an opened link put into the form, kept for its memo alone. It ends when the form shows another payee at any
 * creator action, and when the creator removes a target that holds a memo for it.
 */
let linkForm: CreatorTarget | null = null;

const sameTagRule = (a: CreatorTarget, b: CreatorTarget): boolean => !a.requireDestinationTag === !b.requireDestinationTag;
/** Same payee, memo and require-tag rule: nothing a donor would be told differs. */
const sameTarget = (a: CreatorTarget, b: CreatorTarget): boolean => samePayee(a, b) && (a.memo ?? '') === (b.memo ?? '') && sameTagRule(a, b);

/** True only when the signed profile covers everything shown: name, description, address, tag, tag rule and memo. */
function isTargetSignedVerified(target: CreatorTarget, name: string, bio: string, signed = state.signed): boolean {
  return (
    !!signed &&
    cleanDisplayText(signed.profile.name, 80) === cleanDisplayText(name, 80) &&
    cleanDisplayText(signed.profile.bio, 280) === cleanDisplayText(bio, 280) &&
    signed.profile.targets.some((t) => sameTarget(t, target)) &&
    verifySignedProfile(signed).valid // last: it is by far the slowest check
  );
}

/** False once a target was added to, changed in or removed from the creator's list after signing: the signed copy is then an older list. */
const signedListCurrent = (): boolean => {
  const listed = state.signed?.profile.targets ?? [];
  return listed.length === state.targets.length && listed.every((t) => state.targets.some((o) => sameTarget(o, t)));
};

/** What the Studio pre-fills in the suggested-amount field for a coin. It is a placeholder, not a choice the creator made. */
const autoStudioAmount = (assetId: AssetId): string => (getAsset(assetId)?.isStablecoin ? '10' : '0.01');

/**
 * The suggested amount the creator chose: what they typed or imported, or '' while the field still holds the coin's
 * pre-filled placeholder (or is empty). Only a chosen amount is published (iframe profile, signed profile, share and
 * request links); otherwise the donor-side defaults apply, e.g. 5 for XRP, DOGE and TRX.
 */
function studioSuggestedAmount(): string {
  const el = $<HTMLInputElement>('studio-default-amount');
  const v = el.value.trim();
  return el.dataset.userEdited === '1' || v !== autoStudioAmount($<HTMLSelectElement>('studio-asset').value as AssetId) ? v : '';
}

/** Fingerprint of the signed profile whose "its key is not in this tab" notice was shown; the next Sign press for that same key starts a NEW identity. */
let newIdentityAck = '';

/**
 * The last profile THIS tab signed or rotated, and the only source of a rotation chain: certificates are signed by the OLD key
 * alone and sit outside the profile signature, so anyone can add one to a copy of a creator's profile. A chain found in an
 * imported or linked copy is therefore never carried into a new signature, whoever's key is loaded.
 */
let ownSigned: SignedCreatorProfile | null = null;
const ownChain = (): SignedCreatorProfile['rotations'] =>
  ownSigned && ownSigned.publicKeyHex === state.keys?.publicKeyHex ? ownSigned.rotations : [];

/**
 * The receiving target the Studio form describes, for everything the creator makes from it. The form has no memo field: when the
 * creator's own list holds this payee, its memo there counts, also when there is none. Only for a payee the list does not hold does
 * the memo of the opened link come along (signing leaves even that one out, see there).
 */
function studioTarget(check: { normalizedAddress: string; destinationTag?: number | undefined }): CreatorTarget {
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const target: CreatorTarget = {
    assetId,
    networkId: $<HTMLSelectElement>('studio-network').value,
    address: check.normalizedAddress,
    destinationTag: check.destinationTag?.toString(),
    ...reqTag(studioRequireTag(assetId)),
  };
  if (linkForm && !samePayee(linkForm, target)) linkForm = null;
  const memo = (ownEntry(target) ?? linkForm)?.memo;
  return memo ? { ...target, memo } : target;
}
const ownEntry = (target: CreatorTarget): CreatorTarget | undefined => state.targets.find((t) => samePayee(t, target));

/** Says that the opened link's memo was not used for `target`, and which one was; '' when there is nothing to say. */
const memoNote = (target: CreatorTarget): string =>
  linkForm?.memo && samePayee(linkForm, target) && linkForm.memo !== target.memo
    ? ` The opened link's memo "${linkForm.memo}" was ignored: ${target.memo ? `your own memo "${target.memo}" is used.` : 'your own target list has this address without a memo, so none is used.'}`
    : '';

const describeTarget = (t: CreatorTarget): string =>
  `${t.assetId} (${netNameOf(t.networkId)}): ${t.address}` +
  (t.destinationTag ? ` [Tag ${t.destinationTag}${t.requireDestinationTag ? ', required' : ''}]` : '') +
  (t.memo ? ` [Memo ${t.memo}]` : '');
const describeTargets = (list: readonly CreatorTarget[]): string => list.map(describeTarget).join('; ');

/** Names the creator's other addresses for the same coin and network, which are published next to `target`; '' when there are none. */
function sameCoinWarning(target: CreatorTarget): string {
  const { assetId, networkId } = target;
  const others = state.targets.filter((t) => t.assetId === assetId && t.networkId === networkId && !samePayee(t, target));
  return others.length === 0
    ? ''
    : ` Warning: this lists more than one ${assetId} address on ${netNameOf(networkId)}: your target list also has ${others.map((t) => shortAddress(t.address)).join(', ')}. ` +
        'Donors cannot tell them apart by name, and the checkout uses only one. Remove the old one if you can.';
}

function renderStudioTargetsList(): void {
  const wrap = $('studio-targets-list');
  wrap.replaceChildren();
  for (let i = 0; i < state.targets.length; i++) {
    const tgt = state.targets[i]!;
    const row = mk('div', 'target-chip');
    const label = mk('span', '', describeTarget(tgt));
    const rmBtn = mk('button', 'button small', 'Remove');
    rmBtn.type = 'button';
    onClick(rmBtn, () => {
      state.targets.splice(i, 1);
      // By payee, not by object: "Load into Donor Checkout" puts a copy there. Its memo goes with it, a link's as well.
      const left = (list: typeof source): typeof source => list.filter((o) => !samePayee(o.t, tgt));
      const showsOwn = source === own;
      own = left(own);
      source = showsOwn ? own : left(source);
      if (tgt.memo && linkForm && samePayee(linkForm, tgt)) linkForm = null;
      renderStudioTargetsList();
      withdrawOutputs('You removed a target');
    });
    row.appendChild(label);
    row.appendChild(rmBtn);
    wrap.appendChild(row);
  }
}

function populateNetworksForAsset(assetId: AssetId, networkSelect: HTMLSelectElement): void {
  const pairs = listSupportedPairs(assetId);
  fillSelect(
    networkSelect,
    pairs.map((p) => {
      const net = getNetwork(p.networkId)!;
      return {
        value: p.networkId,
        label: `${net.name}${net.testnet ? ' (Testnet)' : ''}`,
      };
    })
  );
}

function updateStudioContractInfo(): void {
  const { assetId, networkId } = menuPair('studio');
  const pair = getSupportedPair(assetId, networkId);
  const infoEl = $('studio-contract-info');
  const tagWrap = $('studio-tag-wrap');

  infoEl.textContent = pair?.contractOrMint ? `Allowlisted ${pair.namespace.toUpperCase()} contract/mint (${pair.decimals} decimals): ${pair.contractOrMint}` : '';
  hide(infoEl, !pair?.contractOrMint);

  hide(tagWrap, assetId !== 'XRP');
  if (assetId !== 'XRP') {
    // Destination tags exist only on the XRP Ledger: a leftover value must never travel with another coin.
    const tagInput = $<HTMLInputElement>('studio-tag');
    tagInput.value = '';
    setInvalid(tagInput, false);
    $<HTMLInputElement>('studio-require-tag').checked = false;
  }
  renderNetworkBadge($('studio-net-name'), $('studio-network-badge'), networkId);

  const amtInput = $<HTMLInputElement>('studio-default-amount');
  if (studioAmountCoin !== assetId) {
    studioAmountCoin = assetId;
    delete amtInput.dataset.userEdited;
  }
  if (amtInput.dataset.userEdited !== '1') {
    amtInput.value = autoStudioAmount(assetId);
  }
}

/**
 * Address of the folder this page is served from. Widgets made here point back to the same Tor, I2P or https site
 * instead of a fixed clearnet host. Plain-http clearnet hosts and file:// pages cannot be used in embeds, so they get
 * "." (a relative link) and a visible explanation.
 */
function ownHostedBase(): string {
  const { protocol, hostname, origin, pathname } = location;
  const dir = pathname.replace(/[^/]*$/, '').replace(/\/+$/, '');
  const overlay = /\.(?:onion|i2p)$/.test(hostname);
  const local = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
  if (protocol === 'https:' || (protocol === 'http:' && (overlay || local))) return origin + dir;
  return '.';
}

/** Tells the creator, in plain words, where visitors of the generated widget will connect to. */
/** This page's own folder URL, remembered at start-up (a plain variable: it must not depend on DOM dataset support). */
let ownOriginBase = '';

function updateOriginNote(): void {
  const input = $<HTMLInputElement>('studio-origin');
  const note = $('studio-origin-note');
  const own = ownOriginBase;
  const value = input.value.trim();
  let text = '';
  if (value === '' || value === '.') {
    text =
      value === ''
        ? 'The field is empty, so the generator falls back to the public GitHub Pages address (https://djshellshoxxx.github.io/GhosTip). Visitors of your widget would then connect to GitHub, which learns their IP address. Enter your own address or use the Standalone file.'
        : 'This page is not on an https, .onion or .i2p address, so embeds will use a relative link ("."). That only works if the widget sits on the same site as GhosTip. For other sites, enter the https, .onion or .i2p address where GhosTip is hosted, or use the Standalone HTML file, which needs no hosted page.';
  } else if (value !== own) {
    let host = value;
    try {
      host = new URL(value).hostname;
    } catch {
      host = value;
    }
    const overlay = /\.(?:onion|i2p)$/.test(host);
    text =
      `Embeds will load the checkout and widget from ${host}, not from this page. ` +
      (overlay
        ? 'That is a Tor or I2P address, so visitors stay on the overlay network.'
        : 'Whoever runs that server, and anyone watching the connection, can see which visitors open your widget (their IP address and when). ') +
      'Use the Standalone HTML file if you want a copy that loads nothing from any server.';
  }
  note.textContent = text;
  hide(note, text === '');
}

function validateStudioAddressLive(): { valid: boolean; normalizedAddress?: string; destinationTag?: number } {
  const { assetId, networkId } = menuPair('studio');
  const addressInput = $<HTMLInputElement>('studio-address');
  const tagInput = $<HTMLInputElement>('studio-tag');
  const address = addressInput.value.trim();
  const destinationTag = studioTagFor(assetId);
  const requireTag = studioRequireTag(assetId);
  const fb = $('studio-addr-feedback');
  const tagFb = $('studio-tag-feedback');
  setInvalid(addressInput, false);
  setInvalid(tagInput, false);
  setStatus(tagFb, 'muted', '');

  if (!address) {
    setStatus(fb, 'muted', 'Select a coin and paste a public address for an immediate checksum and network check.');
    return { valid: false };
  }

  const res = checkTarget({ assetId, networkId, address, destinationTag, requireDestinationTag: requireTag });
  if (!res.valid) {
    const tagProblem = assetId === 'XRP' && /destination tag/i.test(res.error ?? '');
    setInvalid(tagProblem ? tagInput : addressInput);
    if (tagProblem) {
      // The address itself may be fine: say so, and put the tag message where the tag field's aria-describedby points.
      setStatus(fb, 'muted', 'The address is accepted. The destination tag below needs attention.');
      setStatus(tagFb, 'err', explainAddressProblem(assetId, networkId, address, res.error));
    } else {
      setStatus(fb, 'err', `${state.locale === 'en' ? '' : `${t(state.locale, 'addressInvalid')} `}${explainAddressProblem(assetId, networkId, address, res.error)}`);
    }
    return { valid: false };
  }

  const netName = netNameOf(networkId);
  // The destination-tag warning matters most for XRP; show it ahead of other notes.
  const orderedWarnings = [...res.warnings].sort((a, b) => Number(/destination tag/i.test(b)) - Number(/destination tag/i.test(a)));
  const warnText = orderedWarnings.length > 0 ? ` Note: ${orderedWarnings.slice(0, 2).join(' Note: ')}` : '';
  setStatus(fb, 'ok', `${t(state.locale, 'addressValid')} (${res.addressType ?? 'verified'}). It is a ${getAsset(assetId)?.name ?? assetId} address on ${netName}.${warnText}`);
  return {
    valid: true,
    normalizedAddress: res.normalizedAddress,
    destinationTag: res.embeddedDestinationTag,
  };
}

/** The Studio address when it validates. Otherwise `message` goes to `status`, the field is focused and null is returned. */
function studioAddressOrComplain(
  status: HTMLElement,
  message: string
): { normalizedAddress: string; destinationTag?: number | undefined } | null {
  const check = validateStudioAddressLive();
  if (check.valid && check.normalizedAddress) return { normalizedAddress: check.normalizedAddress, destinationTag: check.destinationTag };
  setStatus(status, 'err', message);
  $<HTMLInputElement>('studio-address').focus();
  return null;
}

const WORDPRESS_ROLE_NOTE =
  'WordPress: post this as an Administrator or Editor. Without the unfiltered_html permission (Author and Contributor roles, ' +
  'multisite site admins, or a host that turns it off), WordPress removes the QR code and iframe and breaks the wallet link. ' +
  'Open the published page and check it.';

function renderActiveEmbedTab(): void {
  const note = state.embedTab === 'wordpressBlock' ? WORDPRESS_ROLE_NOTE : '';
  $('embed-tab-note').textContent = note;
  hide($('embed-tab-note'), !note);
  const out = $<HTMLTextAreaElement>('embed-code-output');
  for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'))) {
    const isSelected = btn.dataset.embedTab === state.embedTab;
    btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    btn.tabIndex = isSelected ? 0 : -1;
    if (isSelected) $('embed-panel').setAttribute('aria-labelledby', btn.id);
  }
  if (!state.embeds) {
    out.value = '';
    return;
  }
  out.value = state.embeds[state.embedTab];
}

const QR_PLACEHOLDER = 'QR code will appear here after validating your public address.';

/** Puts the QR preview, its caption and the warnings back to their empty state. */
function resetEmbedPreview(): void {
  const qrWrap = $('embed-qr-preview');
  qrWrap.replaceChildren(mk('span', 'muted small-text', QR_PLACEHOLDER));
  $('embed-qr-caption').replaceChildren();
  $('embed-warnings').replaceChildren();
  hide($('embed-summary'), true);
  hide($('embed-empty-hint'), false);
}

/**
 * The generated code, QR, summary and downloads describe the form AS IT WAS when "Generate Widget" was pressed. When any
 * input changes they stop being true, so they are removed (and the person is told) instead of staying copyable.
 */
function clearGeneratedOutputs(why = 'You changed the form'): void {
  if (!state.embeds) return;
  state.embeds = null;
  renderActiveEmbedTab();
  resetEmbedPreview();
  setStatus(
    $('embed-status'),
    'info',
    `${why}, so the code, QR code and downloads from before were cleared (they would no longer match). Press "Generate Widget" again.`
  );
}

/** Empties and hides a read-only link field; true when it held a link. */
function clearLinkField(id: 'request-link-output' | 'share-link-output'): boolean {
  const field = $<HTMLInputElement>(id);
  const had = field.value !== '';
  field.value = '';
  hide(field);
  return had;
}

/** Both links describe the form as it was when they were made: any change to what feeds them (typed or loaded) withdraws them, never a stale payee on screen. */
function withdrawLinks(why = 'You changed the form'): void {
  for (const [id, status, name] of [
    ['request-link-output', 'request-link-status', 'Payment Request'],
    ['share-link-output', 'profile-crypto-status', 'Share'],
  ] as const) {
    if (clearLinkField(id)) setStatus($(status), 'info', `${why}, so the link from before was cleared. Press "Copy ${name} Link" again.`);
  }
}

function withdrawOutputs(why: string): void {
  clearGeneratedOutputs(why);
  withdrawLinks(why);
}

class FormProblem extends Error {
  constructor(
    message: string,
    readonly fieldId: string
  ) {
    super(message);
  }
}

function handleGenerateWidget(): void {
  const statusEl = $('embed-status');
  const warningsEl = $('embed-warnings');
  const qrWrap = $('embed-qr-preview');

  const { assetId, networkId } = menuPair('studio');
  const address = $<HTMLInputElement>('studio-address').value.trim();
  const destinationTag = studioTagFor(assetId);
  const requireTag = studioRequireTag(assetId);
  const { name: creatorName, bio } = studioText();
  const defaultAmountDecimal = studioSuggestedAmount();
  const accentColor = $<HTMLInputElement>('studio-accent').value;
  const hostedOrigin = $<HTMLInputElement>('studio-origin').value.trim();
  const themeVal = $<HTMLSelectElement>('theme-select').value;
  const embedTheme = themeVal === 'paper-light' ? 'light' : themeVal === 'high-contrast' ? 'high-contrast' : 'dark';
  const presetRead = readStudioPresets();
  const presets = presetRead.values;

  try {
    const textCheck = validateStudioTextFields();
    if (!textCheck.ok && textCheck.fieldId) {
      throw new FormProblem(textCheck.error ?? 'Refused potential secret material.', textCheck.fieldId);
    }
    if (presetRead.error) {
      validateStudioPresetsLive();
      throw new FormProblem(`Suggested preset amounts: ${presetRead.error}`, 'studio-presets');
    }
    const valCheck = checkTarget({ assetId, networkId, address, destinationTag, requireDestinationTag: requireTag });
    if (!valCheck.valid || !valCheck.normalizedAddress) {
      validateStudioAddressLive();
      const tagProblem = assetId === 'XRP' && /destination tag/i.test(valCheck.error ?? '');
      $<HTMLInputElement>(tagProblem ? 'studio-tag' : 'studio-address').focus();
      throw new Error(
        address
          ? explainAddressProblem(assetId, networkId, address, valCheck.error)
          : 'Paste your public receiving address first. The widget cannot be created without it.'
      );
    }
    const target = studioTarget({ normalizedAddress: valCheck.normalizedAddress, destinationTag: valCheck.embeddedDestinationTag });
    const useSigned = isTargetSignedVerified(target, creatorName, bio) && signedListCurrent();
    const extraTargets = state.targets.filter((t) => !samePayee(t, target));
    const embeds = generateAllEmbeds({
      creatorName,
      bio,
      assetId,
      networkId,
      target,
      defaultAmountDecimal,
      presets,
      accentColor,
      theme: embedTheme,
      hostedOrigin,
      includeQr: true,
      signedProfile: useSigned ? state.signed! : undefined,
      extraTargets,
    });
    state.embeds = embeds;
    renderActiveEmbedTab();
    mountQr(
      qrWrap,
      $('embed-qr-caption'),
      embeds.qrPlan,
      () => embeds.qrSvg,
      embeds.qrPlan.kind === 'payload' ? (embeds.walletUri ?? embeds.normalizedAddress) : embeds.normalizedAddress,
      embeds.destinationTag
    );
    warningsEl.replaceChildren();
    // A memo the network cannot carry is already named by the adapter's own warning in embeds.warnings: say it once.
    for (const w of embeds.warnings) {
      const p = document.createElement('p');
      p.textContent = `• ${w}`;
      warningsEl.appendChild(p);
    }
    const summaryRows: ReviewRow[] = [
      { label: 'Coin', value: `${getAsset(assetId)?.name ?? assetId} (${embeds.assetId})` },
      { label: 'Network', value: embeds.networkName, badge: networkBadgeFor(networkId) },
      { label: 'Receiving address', value: embeds.normalizedAddress, code: true },
    ];
    if (embeds.destinationTag !== undefined) summaryRows.push({ label: 'Destination tag', value: String(embeds.destinationTag) });
    if (embeds.memo) summaryRows.push({ label: 'Memo', value: embeds.memo });
    if (embeds.contractOrMint) summaryRows.push({ label: 'Token contract', value: embeds.contractOrMint, code: true });
    if (extraTargets.length > 0) summaryRows.push({ label: 'Also included', value: describeTargets(extraTargets) });
    summaryRows.push({
      label: 'Suggested amount',
      value: defaultAmountDecimal ? `${defaultAmountDecimal} ${embeds.assetId}` : `None chosen: supporters pick (examples show ${autoStudioAmount(assetId)} ${embeds.assetId})`,
    });
    summaryRows.push({
      label: 'Profile',
      value: useSigned ? 'Ed25519 signed' : 'Unsigned (works fine; supporters should confirm your address another way)',
    });
    const originInput = $<HTMLInputElement>('studio-origin');
    if (originInput.value.trim() !== ownOriginBase) {
      summaryRows.push({
        label: 'Hosted page',
        value: originInput.value.trim() || 'GitHub Pages (default)',
        code: true,
      });
    }
    renderReviewList(
      $('embed-summary-list'),
      summaryRows,
      "Compare the network and address with your wallet's Receive screen. Money sent on the wrong network can be lost for good."
    );
    $('embed-summary').classList.remove('hidden');
    $('embed-empty-hint').classList.add('hidden');
    setStatus(
      statusEl,
      'ok',
      `Validated ${embeds.assetId} on ${embeds.networkName}. All 7 embed formats and offline SVG QR ready` +
        (useSigned ? ' (Ed25519 Signed).' : ' (Unsigned Preview).') +
        ' Review the summary, then copy your code.' +
        memoNote(target) +
        sameCoinWarning(target)
    );
  } catch (err) {
    clearStaleEmbedsSilent();
    if (err instanceof FormProblem) {
      setStatus(statusEl, 'err', err.message);
      revealAndFocus(err.fieldId, true);
      return;
    }
    if (reportSecretRefusal(err, statusEl)) return;
    const raw = err instanceof Error ? err.message : 'Widget generation failed.';
    const failure = /amount|decimal|fractional/i.test(raw)
      ? explainAmountProblem(
          defaultAmountDecimal,
          decimalsOf(assetId, networkId),
          raw,
          { assetId, networkId }
        )
      : raw;
    setStatus(statusEl, 'err', failure);
    if (/amount/i.test(raw)) {
      setStatus($('studio-amount-feedback'), 'err', failure);
      revealAndFocus('studio-default-amount', true);
    }
    else if (/display name/i.test(failure)) revealAndFocus('studio-name', true);
  }
}

function updateCheckoutSummary(): void {
  const { assetId, networkId } = menuPair('donate');
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  const asset = getAsset(assetId);
  if (!pair || !net || !asset) return;

  const amtRaw = $<HTMLInputElement>('donate-amount').value.trim();
  const maintCheckbox = $<HTMLInputElement>('maintainer-checkbox');
  const maintStatus = $('maintainer-status-box');

  const cfgCheck = validateMaintainerConfig(state.maintCfg);
  const maintReady = Boolean(
    cfgCheck.valid && state.maintCfg.enabled && state.maintCfg.recipients[pair.key]
  );
  const econ = getMaintainerEconomicAssessment(assetId, networkId);
  const dustFloor = ASSET_DUST_MIN_ATOMIC[assetId] ?? 0n;
  const belowDust = computeMaintainerAtomicUnits(pair.decimals) < dustFloor;

  const maintAllowed = maintReady && !belowDust;
  maintCheckbox.disabled = !maintAllowed;
  if (!maintAllowed) maintCheckbox.checked = false;

  if (belowDust) {
    maintStatus.textContent = econ.note;
  } else if (maintReady) {
    maintStatus.textContent =
      `Owner-verified maintainer address configured for ${assetId} on ${net.name}. Optional +${MAINTAINER_SUGGESTED_UNITS} ${assetId} requires your explicit authorization.` +
      (econ.highUnitValue || econ.feeToDonationWarning ? ` ${econ.note}` : '');
  } else {
    maintStatus.textContent = `Maintainer address is not configured for ${assetId} on ${net.name}. Maintainer contribution is disabled; creator donation remains 100% functional.`;
  }

  const privacyList = $('checkout-privacy-list');
  privacyList.replaceChildren();
  for (const limit of getAdapter(assetId, networkId).describePrivacyLimits(assetId)) {
    const li = document.createElement('li');
    li.textContent = limit;
    privacyList.appendChild(li);
  }

  let creatorAtomic: bigint | null = null;
  try {
    creatorAtomic = parseAmountAtomic(amtRaw, pair.decimals, assetId, networkId);
  } catch {
    creatorAtomic = null;
  }

  const maintAtomic = maintCheckbox.checked && maintAllowed ? computeMaintainerAtomicUnits(pair.decimals) : 0n;
  $('sum-creator').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic, pair.decimals)} ${assetId}` : 'Invalid amount';
  $('sum-maintainer').textContent = `${formatAtomicToDecimal(maintAtomic, pair.decimals)} ${assetId}`;
  $('sum-total').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic + maintAtomic, pair.decimals)} ${assetId}` : '—';

  renderNetworkBadge($('donate-net-name'), $('donate-network-badge'), networkId);

  const amountInput = $<HTMLInputElement>('donate-amount');
  const amountFb = $('donate-amount-feedback');
  if (creatorAtomic === null && amtRaw !== '') {
    let technical = 'Enter a positive amount.';
    try {
      parseAmountAtomic(amtRaw, pair.decimals, assetId, networkId);
    } catch (err) {
      technical = err instanceof Error ? err.message : technical;
    }
    setInvalid(amountInput);
    setStatus(amountFb, 'err', explainAmountProblem(amtRaw, pair.decimals, technical, { assetId, networkId }));
  } else if (creatorAtomic === null) {
    setInvalid(amountInput);
    setStatus(amountFb, 'err', 'Enter how much you want to send, for example 0.01');
  } else {
    setInvalid(amountInput, false);
    amountFb.className = 'muted small-text';
    amountFb.textContent = '';
  }

  // Rebuild presets only when the coin changes so a focused preset button is not destroyed by its own click.
  const presetsEl = $('donate-presets');
  if (presetsEl.dataset.forAsset !== assetId) {
    presetsEl.dataset.forAsset = assetId;
    presetsEl.replaceChildren();
    const presets = asset.isStablecoin
      ? ['5', '15', '50', '100']
      : (assetId === 'DOGE' || assetId === 'XRP' || assetId === 'TRX')
        ? ['1', '5', '25', '100']
        : ['0.005', '0.01', '0.05', '0.1'];
    for (const val of presets) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'button small';
      btn.textContent = `${val} ${assetId}`;
      btn.addEventListener('click', () => {
        $<HTMLInputElement>('donate-amount').value = val;
        onCheckoutInputsChanged();
      });
      presetsEl.appendChild(btn);
    }
  }
  updateCheckoutReview();
}

/** Recipient the checkout would pay: the payee it displays, and nobody else. */
function checkoutRecipient(): Omit<CreatorTarget, 'assetId' | 'networkId'> {
  const { assetId, address, memo, destinationTag, requireDestinationTag } = state.payee;
  return { address, memo, ...(assetId === 'XRP' ? { destinationTag, ...reqTag(requireDestinationTag === true) } : {}) };
}

/**
 * "Review before you send": recipient, coin, network (with testnet badge), exact amount and fee note, read from the
 * locked PaymentRequest once prepared, otherwise shown as a draft preview of the current selections.
 */
function updateCheckoutReview(): void {
  const { assetId, networkId } = menuPair('donate');
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  if (!pair || !net) return;

  const locked = state.lastReq;
  const lockedIntent = state.intent;
  const stateEl = $('checkout-review-state');
  const rows: ReviewRow[] = [];
  let atomicNote = '';

  const recipient = locked
    ? {
        address: locked.recipient,
        destinationTag: locked.destinationTag?.toString(),
        memo: locked.memo,
      }
    : checkoutRecipient();

  let amountText: string;
  if (locked) {
    amountText = `${locked.amountDecimal} ${locked.assetId}`;
    atomicNote = `Sent as exactly ${locked.amountAtomic} base units (${pair.decimals} decimal places).`;
  } else {
    try {
      const atomic = parseAmountAtomic($<HTMLInputElement>('donate-amount').value.trim(), pair.decimals, assetId, networkId);
      amountText = `${formatAtomicToDecimal(atomic, pair.decimals)} ${assetId}`;
      atomicNote = `Will be sent as exactly ${atomic.toString()} base units (${pair.decimals} decimal places).`;
    } catch {
      amountText = 'Enter a valid amount above';
    }
  }

  rows.push({ label: 'Creator receives', value: amountText });
  rows.push({ label: 'Coin', value: `${getAsset(assetId)?.name ?? assetId} (${assetId})` });
  rows.push({ label: 'Network', value: net.name, badge: networkBadgeFor(networkId) });
  rows.push({
    label: 'To (recipient)',
    value: recipient.address || 'No creator address loaded yet. Paste one in step 1, then press "Load into Donor Checkout".',
    code: Boolean(recipient.address),
  });
  if (recipient.destinationTag) rows.push({ label: 'Destination tag', value: recipient.destinationTag });
  // A memo the network cannot carry is shown as such in the draft and the locked review alike, never as if it were sent
  // (the locked request has no memo for those networks, so the intent still remembers the one the target listed).
  const carriesMemo = networkCarriesMemo(networkId);
  const memoText = (carriesMemo || !locked) ? recipient.memo : lockedIntent?.creatorRecipient.memo;
  if (memoText) {
    rows.push({
      label: 'Memo',
      value: carriesMemo ? memoText : `Not included (${net.name} payments cannot carry a memo)`,
    });
  }
  if (pair.contractOrMint) rows.push({ label: 'Token contract', value: pair.contractOrMint, code: true });
  if (locked) {
    rows.push({
      label: 'Handoff',
      value: !locked.uri || locked.copyFallbackRequired
        ? 'Copy-and-Verify (no wallet URI for this network)'
        : 'Wallet link (URI) / QR / Copy-and-Verify',
    });
  }
  const maintCheckbox = $<HTMLInputElement>('maintainer-checkbox');
  const maintIncluded = locked && lockedIntent
    ? lockedIntent.maintainerSupport.authorized
    : maintCheckbox.checked && !maintCheckbox.disabled;
  rows.push({
    label: 'Maintainer support',
    value: maintIncluded ? `Included: +${MAINTAINER_SUGGESTED_UNITS} ${assetId} as a separate transfer` : 'Not included',
  });
  rows.push({ label: 'Network fee', value: 'Not included. Your wallet shows the exact fee before you confirm.' });
  renderReviewList($('checkout-review-list'), rows, atomicNote || undefined);

  if (locked) {
    setStatus(stateEl, 'muted', 'Locked. This is exactly what will be handed to your wallet. If anything looks wrong, change it above and prepare again.');
  } else {
    setStatus(stateEl, 'muted', 'Draft. Press "Prepare Verified Payment Request" to lock these details, then confirm them again in your wallet.');
  }
}

/** Any edit to amount or maintainer choice invalidates a previously prepared request (prevents a stale amount being sent). */
function onCheckoutInputsChanged(): void {
  if (state.lastReq) {
    clearCheckoutPaymentState();
    setStatus($('checkout-status'), 'info', 'You changed the amount or options, so the earlier request was cleared. Press "Prepare Verified Payment Request" again.');
  }
  updateCheckoutSummary();
}

function clearCheckoutPaymentState(): void {
  state.intent = null;
  state.lastReq = null;
  const uriBox = $('checkout-uri-box');
  uriBox.textContent = '';
  hide(uriBox);
  const handoffNote = $('checkout-handoff-note');
  handoffNote.textContent = '';
  hide(handoffNote);
  for (const id of ['checkout-warnings', 'maintainer-payment-panel'] as const) {
    $(id).replaceChildren();
    hide($(id));
  }
  $('checkout-qr-box').replaceChildren();
  $('checkout-qr-caption').replaceChildren();
  setStatus($('checkout-status'), 'muted', '');
  const uriLink = $<HTMLAnchorElement>('open-wallet-uri-link');
  uriLink.href = '#';
  for (const el of [
    uriLink,
    $('copy-checkout-tag-btn'),
    $('copy-checkout-amount-btn'),
    $('copy-checkout-contract-btn'),
    $('copy-checkout-memo-btn'),
    $('eip1193-send-btn'),
    $('solana-send-btn'),
    $('tronlink-send-btn'),
  ]) hide(el);
  updateCheckoutReview();
}

function updateCheckoutTagDisplay(tag: string | undefined): void {
  const tagEl = $('checkout-tag-display');
  const has = tag !== undefined && tag !== '';
  tagEl.textContent = has ? `Required XRP Destination Tag: ${tag}` : '';
  hide(tagEl, !has);
}

function setCheckoutContractDisplay(assetId: AssetId, networkId: string): void {
  const pair = getSupportedPair(assetId, networkId);
  const el = $('checkout-contract-display');
  if (pair?.contractOrMint) el.textContent = `${CONTRACT_PREFIX}${pair.namespace.toUpperCase()} contract/mint: ${pair.contractOrMint}`;
  hide(el, !pair?.contractOrMint);
}

/**
 * A profile may list several different addresses for one coin and network, but the checkout pays exactly one. Say so
 * (and name the others) instead of silently using the first, so the donor can ask the creator which one is meant.
 */
function updateCheckoutTargetNote(opts: CreatorTarget): void {
  const noteEl = $('checkout-target-note');
  const same = source.filter((o) => source !== own || state.targets.includes(o.t)).map((o) => o.t).filter((t) => t.assetId === opts.assetId && t.networkId === opts.networkId);
  const isCurrent = (t: CreatorTarget) => samePayee(t, opts);
  const others = same.some(isCurrent) ? same.filter((t) => !isCurrent(t)) : [];
  if (others.length === 0) {
    noteEl.textContent = '';
    hide(noteEl);
    return;
  }
  const label = (t: { address: string; destinationTag?: string }) =>
    shortAddress(t.address) + (t.destinationTag ? ` (tag ${t.destinationTag})` : '');
  const distinct = Array.from(new Set(others.map(label)));
  noteEl.textContent =
    `This profile lists ${distinct.length + 1} different ${opts.assetId} receiving addresses on ${netNameOf(opts.networkId)}. ` +
    `This checkout uses ${label(opts)}; the profile also lists ${distinct.join(', ')}. ` +
    'Ask the creator which address is the right one before you send.';
  hide(noteEl, false);
}

function syncCheckoutTargetFromDropdown(): void {
  const { assetId, networkId } = menuPair('donate');
  if (state.payee.assetId === assetId && state.payee.networkId === networkId) return;
  const typed = amountTyped();
  const o = source.find(({ t }) => t.assetId === assetId && t.networkId === networkId);
  if (!o) loadCheckoutTarget({ assetId, networkId, address: '' }, '', '');
  else if (o.name !== undefined) loadCheckoutTarget(o.t, o.name, o.bio ?? '', o.amount, o.link);
  else {
    const { name, bio } = validateStudioTextFields().ok ? studioText() : { name: '', bio: '' };
    loadCheckoutTarget(o.t, name, bio);
  }
  if (typed) setStatus($('checkout-status'), 'info', `Amount reset to ${filledAmount} ${assetId}: the coin or network changed.`);
}

/**
 * The only way a payee gets into the checkout. Every entry path (link, profile, import, vault, coin and network menus,
 * "Load into Donor Checkout") ends here, so nothing of the previous payee can stay behind:
 * - amount: `amount` when this source carries one for this coin, '' when it carries none; undefined keeps what the donor
 *   typed, but only while the payee stays the same. Everything else gets the coin's default.
 * - the banner about the link before is withdrawn as soon as the checkout shows another payee, name or signature state.
 * - evidence checked for the request before goes with that request.
 * - "verified" is worked out here, from the creator's signed profile or, for a payee of an opened link, from that link's own
 *   (`link`, see `source`); it is never passed in.
 * An empty address means no target is known for this coin and network.
 */
function loadCheckoutTarget(t: CreatorTarget, name: string, bio: string, amount?: string, link?: SignedCreatorProfile | null): void {
  clearCheckoutPaymentState();
  setStatus($('evidence-status'), 'muted', '');
  $('evidence-output').textContent = '';
  hide($('evidence-output'));
  const before = state.payee;
  const reset = amount !== undefined || !samePayee(t, before);
  if (reset) resetDonateAmount(t.assetId, amount);
  const signer = link === undefined ? state.signed : link;
  const signerKey = isTargetSignedVerified(t, name, bio, signer) ? signer!.publicKeyHex : '';
  // Names and bios arrive from links, imported files and signed profiles: clean them once, here, before anything is shown.
  const opts = (state.payee = { ...t, name: cleanDisplayText(name, 80) || 'Creator', bio: cleanDisplayText(bio, 280), link });
  // Hidden, not emptied: a text change here would be spoken before the other messages, and the new banner drowned by them.
  if (reset || opts.name !== before.name || opts.bio !== before.bio || signerKey !== $<HTMLInputElement>('checkout-sig-key').value) hide($('link-loaded'));
  $('checkout-creator-name').textContent = opts.name;
  $('checkout-creator-bio').textContent = opts.bio;
  const fingerprint = signerKey && keyFingerprint(signerKey);
  $('checkout-sig-pill').textContent = signerKey ? `ED25519 VERIFIED · KEY ${fingerprint}` : 'UNSIGNED PREVIEW';
  $('checkout-sig-status').textContent = signerKey
    ? signatureAdvice(fingerprint)
    : t.address
      ? 'Unsigned creator target. Verify the address through an independent channel before sending.'
      : 'No validated target loaded for this asset/network yet.';
  $<HTMLInputElement>('checkout-sig-key').value = signerKey;
  hide($('checkout-sig-key-wrap'), !signerKey);
  $('checkout-sig-key-status').textContent = '';

  $<HTMLSelectElement>('donate-asset').value = opts.assetId;
  populateNetworksForAsset(opts.assetId, $<HTMLSelectElement>('donate-network'));
  $<HTMLSelectElement>('donate-network').value = opts.networkId;

  $('checkout-address-display').textContent = opts.address || `Enter a validated ${opts.assetId} address in Creator Studio or load a creator profile containing ${opts.assetId}.`;
  updateCheckoutTargetNote(opts);
  setCheckoutContractDisplay(opts.assetId, opts.networkId);
  updateCheckoutTagDisplay(payeeTag(opts));
  updateCheckoutSummary();
}

/** After Sign and Rotate: a checkout that says VERIFIED must not keep naming a key or signature that was replaced. */
function refreshSignature(): void {
  const p = state.payee;
  const key = $<HTMLInputElement>('checkout-sig-key').value;
  if (key && !p.link && !(key === state.signed!.publicKeyHex && isTargetSignedVerified(p, p.name, p.bio))) loadCheckoutTarget(p, p.name, p.bio);
}

const UNCONFIRMED_BRIDGE_NOTE =
  'unconfirmed bridge return — NOT confirmed on-chain; verify independent chain evidence before treating as completed';
const SOL_UNSUPPORTED_MSG =
  'Unsupported Solana wallet provider: standard extensions do not implement GhosTip offline signAndSendTransfer() (mock/custom bridge only). Nothing was sent.';
const TRON_UNSUPPORTED_MSG =
  'Unsupported TRON wallet provider: standard extensions do not implement GhosTip offline sendTransfer() (mock/custom bridge only). Nothing was sent.';

async function executeWalletAction(action: PaymentRequest['walletAction']): Promise<{ txHash: string; tag: string }> {
  if (action.kind === 'eip1193') {
    const provider = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
    if (!provider) throw new Error('No EIP-1193 wallet injected.');
    const res = await executeEip1193Payment(provider, action as EvmWalletTxAction);
    return { txHash: res.txHash, tag: 'EIP-1193' };
  }
  if (action.kind === 'solana-wallet-standard') {
    const g = window as unknown as { solana?: SolanaWalletProvider; phantom?: { solana?: SolanaWalletProvider } };
    const provider =
      typeof g.solana?.signAndSendTransfer === 'function'
        ? g.solana
        : typeof g.phantom?.solana?.signAndSendTransfer === 'function'
          ? g.phantom.solana
          : undefined;
    if (!provider) throw new Error(SOL_UNSUPPORTED_MSG);
    const res = await executeSolanaWalletPayment(provider, action as SolanaWalletAction);
    return { txHash: res.signature, tag: 'Solana' };
  }
  if (action.kind === 'tronlink') {
    const g = window as unknown as { tronLink?: TronLinkProvider; tronWeb?: TronLinkProvider };
    const provider =
      typeof g.tronLink?.sendTransfer === 'function'
        ? g.tronLink
        : typeof g.tronWeb?.sendTransfer === 'function'
          ? g.tronWeb
          : undefined;
    if (!provider) throw new Error(TRON_UNSUPPORTED_MSG);
    const res = await executeTronLinkPayment(provider, action as TronWalletAction);
    return { txHash: res.txHash, tag: 'TronLink' };
  }
  throw new Error('Unsupported direct wallet action.');
}

function renderMaintainerPaymentPanel(
  intent: DonationIntent,
  maintReq: PaymentRequest | null,
  supportsDirectSend: boolean
): void {
  const panel = $('maintainer-payment-panel');
  panel.replaceChildren();
  if (!maintReq) {
    hide(panel);
    return;
  }
  hide(panel, false);

  panel.appendChild(mk('h4', '', `Optional Maintainer Support (+${MAINTAINER_SUGGESTED_UNITS} ${intent.assetId})`));
  panel.appendChild(mk('p', 'muted small-text', `Separate non-atomic transfer on ${maintReq.networkName}:`));

  const addrWrap = mk('div', 'mono-box');
  addrWrap.appendChild(mk('code', '', maintReq.recipient));
  panel.appendChild(addrWrap);

  if (maintReq.destinationTag !== undefined) {
    panel.appendChild(mk('div', 'notice small-text', `Required Maintainer XRP Destination Tag: ${maintReq.destinationTag}`));
  }
  if (maintReq.memo) {
    panel.appendChild(mk('div', 'notice small-text', `Maintainer payment memo: ${maintReq.memo}`));
  }

  const econ = getMaintainerEconomicAssessment(intent.assetId, intent.networkId);
  const notes = Array.from(
    new Set(
      [
        intent.maintainerSupport.reason,
        ...(econ.highUnitValue || econ.feeToDonationWarning ? [econ.note] : []),
        ...maintReq.warnings,
      ].filter(Boolean)
    )
  );
  for (const note of notes) panel.appendChild(mk('p', 'muted small-text', `• ${note}`));

  // Same QR rule as the creator payment: a bare address never stands in for a payment that needs a tag, a memo or a
  // mainnet wallet link, and an address-only QR is always captioned as such.
  const qrChoice = selectQrPayload(maintReq);
  const qrPlan = planQr(
    !qrChoice.addressOnly,
    getNetwork(intent.networkId)?.testnet === true,
    maintReq.destinationTag,
    maintReq.networkName,
    maintReq.memo
  );
  const qrWrap = mk('div', 'qr-wrap');
  const qrCaption = mk('div', 'muted small-text');
  qrCaption.id = 'maintainer-qr-caption';
  mountQr(qrWrap, qrCaption, qrPlan, () => generateQrSvg(qrChoice.payload, `Maintainer support ${intent.assetId} QR for ${maintReq.networkName}`), qrChoice.payload, maintReq.destinationTag);
  panel.appendChild(qrWrap);
  panel.appendChild(qrCaption);

  const maintStatus = mk('p', 'muted small-text');
  maintStatus.setAttribute('role', 'status');
  maintStatus.setAttribute('aria-live', 'polite');

  const actions = mk('div', 'stack mt-8');

  const copyBtn = mk('button', 'button small', 'Copy Maintainer Address');
  copyBtn.type = 'button';
  onClick(copyBtn, async () => {
    await copyWithFeedback(
      maintReq.recipient,
      addrWrap,
      maintStatus,
      'Maintainer receiving address copied. Double-check every character in your wallet.',
      'maintainer address'
    );
  });
  actions.appendChild(copyBtn);

  // Everything the wallet needs besides the address gets its own copy button, like the creator payment above.
  const extraCopies: Array<[string | undefined, string, string, string]> = [
    [maintReq.destinationTag?.toString(), 'Copy Maintainer Destination Tag', 'Maintainer destination tag copied. Enter it in the tag field of your wallet, exactly as shown.', 'maintainer destination tag'],
    [maintReq.memo, 'Copy Maintainer Memo', 'Maintainer payment memo copied. Enter it in your wallet.', 'maintainer memo'],
    [maintReq.amountDecimal, `Copy Maintainer Exact Amount (${maintReq.amountDecimal} ${maintReq.assetId})`, `Maintainer exact amount (${maintReq.amountDecimal} ${maintReq.assetId}) copied.`, 'maintainer exact amount'],
  ];
  for (const [value, label, okMsg, subject] of extraCopies) {
    if (!value) continue;
    const btn = mk('button', 'button small', label);
    btn.type = 'button';
    onClick(btn, async () => {
      await copyWithFeedback(value, addrWrap, maintStatus, okMsg, subject);
    });
    actions.appendChild(btn);
  }

  if (maintReq.uri && !maintReq.copyFallbackRequired) {
    const uriLink = mk('a', 'button small', 'Open Maintainer URI in Wallet');
    uriLink.href = maintReq.uri;
    uriLink.rel = 'noopener noreferrer';
    actions.appendChild(uriLink);
  }

  const maintBtnMeta: Record<string, [string, string, string]> = {
    eip1193: ['eip1193-maint-send-btn', 'Authorize Maintainer Support via Injected EVM Wallet (EIP-1193)', notSent('Maintainer wallet')],
    'solana-wallet-standard': ['solana-maint-send-btn', 'Authorize Maintainer Support via Custom/Mock Solana Bridge (Test Bridge Only)', notSent('Maintainer Solana')],
    tronlink: ['tronlink-maint-send-btn', 'Authorize Maintainer Support via Custom/Mock TRON Bridge (Test Bridge Only)', notSent('Maintainer TronLink')],
  };
  const meta = supportsDirectSend ? maintBtnMeta[maintReq.walletAction.kind] : undefined;
  if (meta) {
    const sendBtn = mk('button', 'button small', meta[1]);
    sendBtn.type = 'button';
    sendBtn.id = meta[0];
    onClick(sendBtn, async () => {
      if (state.sendingMaint) {
        setStatus(maintStatus, 'err', 'Maintainer wallet authorization already in progress.');
        return;
      }
      if (sendBtn.dataset.broadcast === '1') {
        setStatus(maintStatus, 'err', `Maintainer support${ALREADY_SENT}`);
        return;
      }
      if (Date.now() > intent.expiresAtMs) {
        setStatus(maintStatus, 'err', 'Payment intent expired; prepare a fresh payment request.');
        return;
      }
      state.sendingMaint = true;
      try {
        const res = await executeWalletAction(maintReq.walletAction);
        sendBtn.dataset.broadcast = '1';
        const statusMsg =
          maintReq.walletAction.kind === 'eip1193'
            ? `Maintainer support signed & broadcast tx ${res.txHash}. Creator donation remains separate.`
            : `Maintainer ${res.tag} bridge returned ${res.txHash} (${UNCONFIRMED_BRIDGE_NOTE}). Creator donation remains separate.`;
        setStatus(maintStatus, 'ok', statusMsg);
      } catch (err) {
        setStatus(maintStatus, 'err', explainWalletError(err, maintReq.networkName, meta[2]));
      } finally {
        state.sendingMaint = false;
      }
    });
    actions.appendChild(sendBtn);
  }

  panel.appendChild(actions);
  panel.appendChild(maintStatus);
}

/** Loads the payee the Studio form shows into the checkout. False, with the reason in the checkout status, when it cannot. */
function loadStudioPayee(): boolean {
  const status = $('checkout-status');
  if (!guardStudioText(status)) return false;
  const check = studioAddressOrComplain(
    status,
    'Fix the receiving address in "Create widget" before loading it into the checkout. The problem is described under the address field.'
  );
  if (!check || !amountOk(status, 'nothing was loaded')) return false;
  // The amount the creator chose in the form comes along, as it does in the request link. With none chosen only a number
  // the donor typed for this very payee stays, never one an earlier load put there.
  const amount = studioSuggestedAmount();
  const t = studioTarget(check);
  const { name: typedName, bio } = studioText();
  const name = typedName || 'Independent Creator';
  // From here on the coin menu offers the creator's own list only. It comes back to this payee, not to an older address for the
  // same coin, unless the form still shows the payee of an opened link: that one is shown now and not offered again.
  own = own.filter((o) => state.targets.includes(o.t));
  if (!linkForm || ownEntry(t)) own.unshift({ t, name, bio, amount });
  source = own;
  loadCheckoutTarget(t, name, bio, amount || (amountTyped() ? undefined : ''));
  return true;
}

function handleBuildPaymentRequest(): void {
  const statusEl = $('checkout-status');
  const uriLink = $<HTMLAnchorElement>('open-wallet-uri-link');
  const eipBtn = $<HTMLButtonElement>('eip1193-send-btn');
  const solBtn = $<HTMLButtonElement>('solana-send-btn');
  const trxBtn = $<HTMLButtonElement>('tronlink-send-btn');
  const uriBox = $('checkout-uri-box');
  const qrBox = $('checkout-qr-box');
  const warningsBox = $('checkout-warnings');

  const { assetId, networkId } = menuPair('donate');
  const amountEl = $<HTMLInputElement>('donate-amount');
  const typed = amountEl.value;
  const form = menuPair('studio');
  if (!state.payee.address && form.assetId === assetId && form.networkId === networkId && $<HTMLInputElement>('studio-address').value.trim()) {
    // Nobody is loaded, but the form names a payee for this coin: it is loaded, and so displayed, before it can be paid. The amount stays as shown.
    if (!loadStudioPayee()) return;
    amountEl.value = typed;
    updateCheckoutSummary();
  }
  const amountDec = typed.trim();
  const recipient = checkoutRecipient();

  if (!recipient.address) {
    setStatus(
      statusEl,
      'err',
      `There is no ${assetId} receiving address to pay yet. Paste the creator's public ${assetId} address in "Create widget" above, then press "Load into Donor Checkout".`
    );
    revealAndFocus('studio-address');
    return;
  }

  try {
    const maintChecked = $<HTMLInputElement>('maintainer-checkbox').checked;
    const intent = createDonationIntent({
      assetId,
      networkId,
      creatorRecipient: recipient,
      creatorAmountDecimal: amountDec,
      includeMaintainerSupport: maintChecked,
      maintainerExplicitConsent: maintChecked,
      maintainerConfig: state.maintCfg,
    });
    const req = createPaymentRequest({
      assetId,
      networkId,
      target: intent.creatorRecipient,
      amountAtomic: BigInt(intent.creatorAmountAtomic),
      label: toSafeUriLabel(state.payee.name),
    });
    const maintReq = createMaintainerPaymentRequest(intent);

    state.intent = intent;
    state.lastReq = req;
    setInvalid(amountEl, false);
    $('checkout-address-display').textContent = req.recipient;
    updateCheckoutTagDisplay(req.destinationTag?.toString());
    const testnetNet = getNetwork(networkId)?.testnet === true;
    const qrChoice = selectQrPayload(req);
    const qrPlan = planQr(!qrChoice.addressOnly, testnetNet, req.destinationTag, req.networkName, req.memo);
    mountQr(qrBox, $('checkout-qr-caption'), qrPlan, () => generateQrSvg(qrChoice.payload, `${assetId} payment QR for ${req.networkName}`), qrChoice.payload, req.destinationTag);
    hide($('copy-checkout-tag-btn'), req.destinationTag === undefined);

    warningsBox.replaceChildren();
    const uniqueWarnings = Array.from(new Set([...intent.warnings, ...req.warnings].filter(Boolean)));
    for (const w of uniqueWarnings) warningsBox.appendChild(mk('p', '', `• ${w}`));
    hide(warningsBox, uniqueWarnings.length === 0);

    const caps = detectWalletCapabilities(assetId, networkId);
    const handoff = describeCopyAndVerify(req, caps);
    const handoffNote = $('checkout-handoff-note');
    handoffNote.textContent = handoff.handoffNotice;
    hide(handoffNote, false);

    const amtBtn = $<HTMLButtonElement>('copy-checkout-amount-btn');
    amtBtn.textContent = `Copy Exact Amount (${req.amountDecimal} ${assetId})`;
    hide(amtBtn, false);
    hide($('copy-checkout-contract-btn'), !req.contractOrMint);
    hide($('copy-checkout-memo-btn'), !req.memo);

    if (req.uri && !req.copyFallbackRequired) {
      uriLink.href = req.uri;
      uriLink.textContent = `Open in ${assetId} Wallet (${req.amountDecimal} ${assetId})`;
      hide(uriLink, false);
      uriBox.textContent = req.uri + (maintReq ? `\nMaintainer (+${MAINTAINER_SUGGESTED_UNITS} ${assetId}): ${maintReq.uri ?? maintReq.recipient}` : '');
    } else {
      hide(uriLink);
      uriBox.textContent =
        (!req.uri ? `${NO_URI_NOTE(req.networkName, qrPlan.kind !== 'none')}\n` : '') +
        `Copy-and-Verify: ${handoff.summaryLine}`;
    }
    hide(uriBox, false);

    hide(eipBtn, !(req.walletAction.kind === 'eip1193' && caps.supportsDirectSend));
    hide(solBtn, !(req.walletAction.kind === 'solana-wallet-standard' && caps.supportsDirectSend));
    hide(trxBtn, !(req.walletAction.kind === 'tronlink' && caps.supportsDirectSend));
    renderMaintainerPaymentPanel(intent, maintReq, caps.supportsDirectSend);
    updateCheckoutReview();

    setStatus(
      statusEl,
      'ok',
      `Payment intent ${intent.intentId} prepared (${req.amountDecimal} ${assetId} on ${req.networkName}${testnetNet ? ', TESTNET' : ''}). ` +
        (req.uri ? 'Confirm recipient in your wallet before signing.' : 'This network has no wallet link: copy the address manually, then confirm the recipient in your wallet before signing.') +
        memoNote(state.payee)
    );
  } catch (err) {
    const msg = errMsg(err, 'Could not build payment request.');
    setStatus(statusEl, 'err', msg);
    if (/amount|decimal|fractional/i.test(msg)) {
      const decimals = decimalsOf(assetId, networkId);
      setStatus(statusEl, 'err', explainAmountProblem(amountDec, decimals, msg, { assetId, networkId }));
      setInvalid(amountEl);
      amountEl.focus();
    }
  }
}

function prepareWalletSendIntent(statusEl: HTMLElement): DonationIntent | null {
  if (state.sendingWalletTx) {
    setStatus(statusEl, 'err', 'Wallet authorization already in progress; finish or cancel the active wallet prompt first.');
    return null;
  }
  const intent = state.intent;
  if (!intent || ['broadcast', 'observed', 'confirmed', 'finalized'].includes(intent.state)) {
    setStatus(statusEl, 'err', `Payment${ALREADY_SENT}`);
    return null;
  }
  if (Date.now() > intent.expiresAtMs || intent.state === 'expired') {
    if (['draft', 'validated', 'reviewed', 'authorized'].includes(intent.state)) {
      state.intent = transitionIntent(intent, 'expired', Date.now(), 'Intent expired before wallet broadcast');
    }
    setStatus(statusEl, 'err', 'Payment intent expired; prepare a fresh payment request.');
    return null;
  }
  if (intent.state === 'failed') {
    setStatus(statusEl, 'err', 'Payment intent failed; prepare a fresh payment request.');
    return null;
  }
  let next = intent;
  if (next.state === 'validated') {
    next = transitionIntent(next, 'reviewed', Date.now(), 'Donor reviewed payment request in checkout');
  }
  if (next.state === 'reviewed') {
    next = transitionIntent(next, 'authorized', Date.now(), 'Donor initiated wallet authorization');
  }
  state.intent = next;
  return next;
}

function renderAccountingTable(): void {
  const tbody = $('accounting-tbody');
  tbody.replaceChildren();
  const rows = summarizeAccounting(state.receipts);
  if (rows.length === 0) {
    const tr = mk('tr');
    const td = mk('td', 'muted', 'No verified receipts recorded in this session yet.');
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = mk('tr');
    const netName = netNameOf(r.networkId);
    for (const c of [
      r.assetId,
      netName,
      `${r.finalizedDecimal} ${r.assetId} (${r.finalizedCount})` +
        (r.sampleCount ? ` + ${r.sampleCount} SAMPLE (fake, not counted)` : ''),
      `${r.confirmedDecimal} ${r.assetId} (${r.confirmedCount})`,
      String(r.reorgedCount),
    ]) tr.appendChild(mk('td', '', c));
    tbody.appendChild(tr);
  }
}

const LOCALE_NODES: ReadonlyArray<readonly [string, Parameters<typeof t>[1]]> = [
  ['hero-tagline', 'tagline'],
  ['hero-desc', 'heroDesc'],
  ['studio-heading', 'studioHeading'],
  ['donate-heading', 'donateHeading'],
  ['dash-heading', 'dashboardHeading'],
  ['eco-heading', 'ecosysHeading'],
  ['priv-heading', 'privacyHeading'],
  ['generate-widget-btn', 'generateWidget'],
  ['copy-embed-btn', 'copyCode'],
  ['download-standalone-btn', 'downloadStandalone'],
  ['studio-config-h', 'studioStep1'],
  ['embed-h', 'studioStep2'],
  ['apply-checkout-btn', 'loadCheckout'],
  ['checkout-prepare-h', 'preparePaymentHeading'],
  ['checkout-review-h', 'reviewBeforeSend'],
  ['build-request-btn', 'preparePaymentBtn'],
  ['copy-checkout-addr-btn', 'copyAddressBtn'],
  ['copy-checkout-tag-btn', 'copyTagBtn'],
  ['checkout-support-label', 'supportCreator'],
];

/** Translated notices shown above the English page text when a language other than English is chosen. */
const LOCALE_NOTICE_KEYS: ReadonlyArray<Parameters<typeof t>[1]> = ['partialTranslation', 'nonCustodialNotice', 'verifyWalletWarning', 'maintainerNote'];

/**
 * Only the nodes above (plus the notices block) are translated; every other word on the page stays English. So the body is
 * declared English and each translated node declares its own language, which keeps screen readers from reading English text
 * with a foreign voice (WCAG 3.1.2), and a visible note says that the translation is partial.
 */
function applyLocale(locale: string): void {
  state.locale = locale;
  document.documentElement.lang = locale;
  document.body.lang = 'en';
  for (const [id, key] of LOCALE_NODES) {
    const el = $(id);
    el.textContent = t(locale, key);
    el.lang = locale;
  }
  const notices = $('locale-notices');
  notices.replaceChildren();
  if (locale !== 'en') {
    for (const key of LOCALE_NOTICE_KEYS) {
      const line = mk('span', 'small-text', `${t(locale, key)} `);
      line.lang = locale;
      notices.appendChild(line);
    }
  }
  hide(notices, locale === 'en');
}

const LINK_BIO =
  'Loaded from a payment link. The address passed its checksum and network check, but the link is not signed: confirm the address with the creator another way before you send.';

/**
 * Switches the Studio form, the links and the checkout to the payee of a link, profile, import or vault. Every field is
 * written, also when this source leaves it out, so nothing of the payee before survives.
 * `linkAmount` is given for a plain payment link only ('' when the link names no amount). `keep`: such a link is somebody else's
 * word, so it leaves the creator's own target list and signed profile alone and can never be published, signed or saved with
 * them. The same goes for a profile link when the creator already holds a list or a signed profile (see hydrateProfileLink).
 * An import, a vault, and a profile link opened where there is nothing to lose are the working copy and replace both.
 * Returns the suggested amount when it applies (for the banner).
 */
function applyImportedProfile(prof: Pick<CreatorProfile, 'name' | 'bio' | 'targets'> & Partial<CreatorProfile>, signed: SignedCreatorProfile | null, linkAmount?: string, keep = linkAmount !== undefined): string {
  const first = prof.targets[0]; // without an address only for a vault whose list was emptied
  if (!first) throw new Error('This profile lists no receiving address.');
  const { assetId, networkId } = first;
  // A profile's suggested amount applies to the preferred coin only and only when it fits that coin, exactly as the hosted widget decides.
  let amount = linkAmount ?? '';
  const a = prof.defaultAmountDecimal;
  try {
    if (a && (prof.preferredAsset ?? assetId) === assetId && parseAmountAtomic(a, getSupportedPair(assetId, networkId)!.decimals, assetId, networkId) >= (ASSET_DUST_MIN_ATOMIC[assetId] ?? 0n)) amount = a;
  } catch {
    // Not an amount for this coin: the profile counts as having none.
  }
  const bio = linkAmount === undefined ? prof.bio : LINK_BIO;
  withdrawOutputs(`A ${keep ? 'payment link' : 'profile'} was loaded into the form`);
  newIdentityAck = '';
  linkForm = keep ? first : null;
  if (!keep) {
    state.signed = signed;
    state.targets = prof.targets.filter((t) => t.address);
    renderStudioTargetsList();
  }
  const link = keep ? signed : undefined;
  source = sourceFrom(keep ? prof.targets : state.targets, prof.name, bio, amount, link);
  if (!keep) own = source;

  $<HTMLInputElement>('studio-name').value = cleanDisplayText(prof.name, 80) || 'Independent Creator';
  $<HTMLTextAreaElement>('studio-bio').value = cleanDisplayText(prof.bio, 280);
  validateStudioTextFields();
  $<HTMLInputElement>('studio-presets').value = (prof.presets ?? []).join(', ');
  $<HTMLSelectElement>('studio-asset').value = assetId;
  populateNetworksForAsset(assetId, $<HTMLSelectElement>('studio-network'));
  $<HTMLSelectElement>('studio-network').value = networkId;
  $<HTMLInputElement>('studio-address').value = first.address;
  $<HTMLInputElement>('studio-tag').value = first.destinationTag ?? '';
  $<HTMLInputElement>('studio-require-tag').checked = first.requireDestinationTag === true;
  const amtInput = $<HTMLInputElement>('studio-default-amount');
  delete amtInput.dataset.userEdited;
  updateStudioContractInfo();
  if (amount) {
    amtInput.value = amount;
    amtInput.dataset.userEdited = '1';
  }
  validateStudioAmountLive();
  validateStudioPresetsLive();
  validateStudioAddressLive();
  loadCheckoutTarget(first, prof.name, bio, amount, link);
  return amount;
}

/** First 10 and last 8 characters, enough to recognise an address at a glance in a sentence. */
function shortAddress(address: string): string {
  return address.length > 24 ? `${address.slice(0, 10)}...${address.slice(-8)}` : address;
}

/**
 * Address that donors can open, for every link the creator hands out: the Hosted Origin field (the same value the
 * embeds use), never `location.href`, which can be a `file://` path with the creator's OS user name or a LAN host.
 * '' means this page has no https, .onion or .i2p address of its own, so only the `#...` part can be produced.
 */
function donorLinkOrigin(): string {
  const origin = sanitizeHostedOrigin($<HTMLInputElement>('studio-origin').value.trim());
  return origin === '.' ? '' : origin;
}

const BARE_LINK_NOTE =
  'This page has no https, .onion or .i2p address of its own, so the link is only the part that starts with "#". Put the address where GhosTip is hosted in front of it, or enter that address under Hosted Origin and press the button again.';

/** Published timestamps carry the UTC day only, not the creator's exact clock (it would help link or date a creator). */
const dayStampIso = (): string => `${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`;

/** Every key a payment link may carry; anything else is ignored and the donor is told (see hydrateFromUrl). */
const LINK_KEYS = new Set(['asset', 'network', 'to', 'tag', 'requireTag', 'require_tag', 'amount', 'name', 'memo']);

/**
 * The banner above the checkout. It says whether the link is signed: a signature proves a key, an unsigned link proves
 * nothing, so a made-up name on an unsigned link must not read like a verified creator. When a link is opened while the
 * page is already showing one (the address bar changed without a reload), the banner says so and names the new payee,
 * so the checkout cannot be silently re-pointed.
 */
function showLinkLoaded(
  name: string,
  assetId: AssetId,
  networkId: string,
  opts: { ignoredTag?: string; changed?: boolean; address?: string; signedKey?: string; amount?: string; extra?: string } = {}
): void {
  const banner = $('link-loaded');
  banner.replaceChildren();
  banner.className = 'notice';
  const net = getNetwork(networkId);
  const coin = getAsset(assetId)?.name ?? assetId;
  const shown = cleanDisplayText(name, 80) || 'Creator';
  const where = `${coin} on ${net?.name ?? networkId}${net?.testnet ? ' (TESTNET, no real value)' : ''}${opts.amount ? `, suggested amount ${opts.amount} ${assetId}` : ''}`;
  const lead = opts.changed
    ? `Payment link changed. The checkout now points to ${shown}: ${where}${opts.address ? `, address ${shortAddress(opts.address)}` : ''}. Check it before you send anything. `
    : `You opened a payment link for ${shown}: ${where}. `;
  banner.appendChild(
    document.createTextNode(
      lead +
        (opts.signedKey
          ? signatureAdvice(opts.signedKey)
          : 'NOT signed: anyone could have written this name and address, so confirm the address with the creator another way before you send.') +
        ' ' +
        (opts.ignoredTag !== undefined
          ? `The link also carried a destination tag (${cleanDisplayText(opts.ignoredTag, 20)}), but ${coin} does not use tags, so it was ignored. Check the address with the creator if you expected a tag. `
          : '') +
        (opts.extra ?? '')
    )
  );
  const a = document.createElement('a');
  a.href = '#donate';
  a.textContent = 'Go to checkout';
  banner.appendChild(a);
}

/** A payment link that cannot be used is reported visibly (and announced), never silently dropped. */
function showLinkProblem(message: string, changed = false): void {
  setStatus(
    $('link-loaded'),
    'err',
    changed ? `Payment link changed, but the new link could not be used. The checkout still shows the previous recipient. ${message}` : message
  );
}

/** Plain-language result of the payment URI inspector, including network-assumed, Solana Pay references, and parser warnings. */
type UriInspection = ReturnType<typeof parsePaymentUri>;

function renderUriInspection(el: HTMLElement, res: UriInspection): void {
  const parts: string[] = [];
  if (!res.valid) {
    setStatus(el, 'err', `Not safe to open. ${res.error ?? 'The payment link could not be understood.'}`);
    return;
  }
  const netName = res.networkId ? netNameOf(res.networkId) : 'an unknown network';
  parts.push(
    `Understood: ${res.assetId ?? 'coin'} on ${netName}${res.networkId && getNetwork(res.networkId)?.testnet ? ' (TESTNET, no real value)' : ''}` +
      (res.amountDecimal ? `, amount ${res.amountDecimal} ${res.assetId ?? ''}`.trimEnd() : ', no amount set')
  );
  if (Array.isArray(res.references) && res.references.length > 0) {
    const shown = res.references.slice(0, 3).join(', ');
    const more = res.references.length > 3 ? ` (+${res.references.length - 3} more)` : '';
    parts.push(`Solana Pay reference${res.references.length === 1 ? '' : 's'} (${res.references.length}): ${shown}${more}.`);
  }
  const extra = res.warnings ?? [];
  if (res.networkAssumed) {
    parts.push(
      `The link does not name a network, so ${netName} was assumed. Open your wallet and check which network it is on before you send.`
    );
  }
  for (const w of extra) {
    if (!(res.networkAssumed && /ASSUMED/.test(w))) parts.push(w);
  }
  setStatus(el, res.networkAssumed || extra.length > 0 ? 'info' : 'ok', parts.join(' '));
}

/** Opens the collapsed advanced section (or details ancestor) that a #hash / nav link points at. */
function openDisclosureForHash(): void {
  const raw = location.hash.slice(1);
  if (!raw || raw.includes('=')) return;
  let id = raw;
  try {
    id = decodeURIComponent(raw);
  } catch {
    // keep raw
  }
  const target = document.getElementById(id);
  if (!target) return;
  openAncestorDetails(target);
  const own = target.matches('section') ? target.querySelector<HTMLDetailsElement>(':scope > details.disclosure') : null;
  if (own) own.open = true;
}

/**
 * Payment-link parameters from `#asset=..&to=..` (preferred: a fragment is never sent to the web server, so the address
 * stays between the donor and the page) or, only when the fragment names no payee, from `?asset=..&to=..` (legacy).
 * The two are never mixed: an amount or name written for one payee must not reach another.
 */
function readLinkParams(): URLSearchParams {
  const params = new URLSearchParams(location.hash.slice(1));
  return ['asset', 'network', 'to'].some((k) => params.has(k)) ? params : new URLSearchParams(location.search);
}

function hydrateFromUrl(changed = false): void {
  // A profile link stands alone: unsigned parameters next to it never influence the request.
  if (/^#(?:profile|p)=/.test(location.hash)) hydrateProfileLink(changed);
  else hydratePaymentLink(readLinkParams(), changed);
}

function hydratePaymentLink(params: URLSearchParams, changed: boolean): void {
  const qAsset = params.get('asset') as AssetId | null;
  const qNetwork = params.get('network');
  const qTo = params.get('to');
  const rawTag = params.get('tag') || undefined;
  // Destination tags exist only on the XRP Ledger. For any other coin the tag is dropped, and the donor is told.
  const qTag = qAsset === 'XRP' ? rawTag : undefined;
  const qRequireTag = qAsset === 'XRP' && /^(?:1|true)$/i.test(params.get('requireTag') ?? params.get('require_tag') ?? '');
  const ignoredTag = rawTag !== undefined && qAsset !== 'XRP' ? rawTag : undefined;
  const qAmount = params.get('amount');
  const qName = params.get('name');
  const qMemo = params.get('memo') || undefined;
  const unknownKeys = Array.from(new Set(Array.from(params.keys()).filter((k) => !LINK_KEYS.has(k))));

  if (qAsset || qNetwork || qTo) {
    if (!(qAsset && qNetwork && qTo)) {
      showLinkProblem('The payment link is incomplete (it needs a coin, a network and an address), so nothing was loaded. Ask the creator for a fresh link.', changed);
    } else {
      let check: ReturnType<typeof validateDestination>;
      try {
        check = validateDestination(qAsset, qNetwork, {
          address: qTo,
          destinationTag: qTag,
          ...(qRequireTag ? { requireDestinationTag: true } : {}),
          ...(qMemo ? { memo: qMemo } : {}),
        });
      } catch {
        check = { valid: false, error: `Unsupported coin or network (${String(qAsset).slice(0, 12)} on ${String(qNetwork).slice(0, 40)}).`, warnings: [] };
      }
      // An amount that does not fit the coin refuses the whole link: a hand-edited or damaged link is not guessed at.
      let amountBad = false;
      if (qAmount && check.valid) {
        try {
          parseAmountAtomic(qAmount, getSupportedPair(qAsset, qNetwork)!.decimals, qAsset, qNetwork);
        } catch {
          amountBad = true;
        }
      }
      if (amountBad) {
        showLinkProblem(
          `This payment link could not be used, so nothing was loaded: its amount is not a valid ${qAsset} amount (a positive number with a dot, within what ${getNetwork(qNetwork)?.name ?? 'the network'} can carry). Ask the creator for a fresh link.`,
          changed
        );
      } else if (check.valid && check.normalizedAddress) {
        // A memo is only used where the adapter puts one into the payment request; elsewhere it is dropped and the donor is told.
        const memo = qMemo && networkCarriesMemo(qNetwork) ? qMemo : undefined;
        const notes =
          (qMemo && !memo ? `The link also carried a memo, but ${getNetwork(qNetwork)?.name ?? 'this network'} does not use memos, so it was ignored. ` : '') +
          (unknownKeys.length > 0
            ? `The link also carried settings GhosTip does not use (${unknownKeys.slice(0, 3).map((k) => cleanDisplayText(k, 20)).join(', ')}${unknownKeys.length > 3 ? ', ...' : ''}); they were ignored. `
            : '') +
          (state.targets.length > 0 ? 'It also fills the Studio form; your own target list and signed profile are unchanged. ' : '');
        const linkName = cleanDisplayText(qName, 80);
        applyImportedProfile(
          {
            name: linkName,
            bio: '',
            targets: [
              {
                assetId: qAsset,
                networkId: qNetwork,
                address: check.normalizedAddress,
                destinationTag: check.embeddedDestinationTag?.toString() ?? qTag,
                ...reqTag(qRequireTag),
                ...(memo ? { memo } : {}),
              },
            ],
          },
          null,
          qAmount ?? ''
        );
        showLinkLoaded(linkName || 'Creator', qAsset, qNetwork, {
          ignoredTag,
          changed,
          address: check.normalizedAddress,
          extra: notes,
          ...(qAmount ? { amount: qAmount } : {}),
        });
      } else {
        showLinkProblem(
          `This payment link could not be used, so nothing was loaded: ${explainAddressProblem(qAsset, qNetwork, qTo, check.error)} Ask the creator for a fresh link.`,
          changed
        );
      }
    }
  }

}

function hydrateProfileLink(changed: boolean): void {
  try {
    const decoded = decodeProfileFromHash(location.hash);
    const signed = decoded.schema === 'ghostip.signed-profile.v1' ? (decoded as SignedCreatorProfile) : null;
    if (signed) {
      const res = verifySignedProfile(signed);
      if (!res.valid) throw new Error(res.error);
    }
    const prof = signed?.profile ?? (decoded as CreatorProfile);
    // Anybody can send a profile link, so it never replaces a list or signed profile the creator already holds in this tab: it
    // then only fills the form and the checkout (every coin of it stays in the coin menu, under the link's own signature), as a
    // plain payment link does. Import is the deliberate way to replace them. With nothing to lose the link is taken over whole.
    const keep = state.targets.length > 0 || state.signed !== null;
    const extra = keep
      ? `It also fills the Studio form; the target list already there (${state.targets.length} address(es)) and your signed profile are unchanged. To work on this profile instead, reload the page with this link (what is not saved is then lost). `
      : '';
    const amount = applyImportedProfile(prof, signed, undefined, keep);
    if (keep) setStatus($('profile-crypto-status'), 'info', `A profile link was opened. ${extra}`);
    const first = prof.targets[0]!;
    showLinkLoaded(prof.name, first.assetId, first.networkId, {
      changed,
      address: first.address,
      amount,
      extra,
      ...(signed ? { signedKey: keyFingerprint(signed.publicKeyHex) } : {}),
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'invalid';
    showLinkProblem(
      `The profile link is damaged or has been altered, so nothing was loaded and no address is shown for payment. Ask the creator for a fresh link. (${cleanDisplayText(reason, 160)})`,
      changed
    );
    setStatus($('profile-crypto-status'), 'err', 'Ignored invalid/tampered URL profile fragment: ' + reason);
  }
}

function buildVaultPayload(): PersistedVaultPayload {
  return {
    schema: 'ghostip.dashboard.v1',
    receipts: state.receipts,
    signedProfile: state.signed,
    profileTargets: state.targets,
    replayClaims: state.replayGuard.exportEntries(),
  };
}

function restoreVaultPayload(raw: unknown): string[] {
  const validated = validateVaultPayload(raw);
  const warnings = [...validated.warnings];
  state.receipts = validated.receipts;
  renderAccountingTable();
  // The guard mirrors the receipts that are now in memory: a transaction whose receipt this restore removed (or that failed
  // validation) is free to be recorded again, instead of staying claimed with no receipt to show for it.
  state.replayGuard = new ReplayGuard();
  state.replayGuard.importEntries(
    state.receipts.filter((r) => !isSampleReceipt(r)).map((r): [string, string] => [canonicalTxKey(r.networkId, r.txHash), r.intentId])
  );
  let appliedSigned = false;
  if (validated.signedProfile && (validated.signedProfile as { schema?: unknown }).schema === 'ghostip.signed-profile.v1') {
    const sp = validated.signedProfile as SignedCreatorProfile;
    const check = verifySignedProfile(sp);
    if (check.valid && sp.profile.targets.length > 0) {
      // The list may have been changed after signing: it comes back as it was saved, next to the signed copy. Saved empty, it
      // stays empty: only the coin of the signed profile goes into the form. A backup without the field predates the list.
      const signedFirst = sp.profile.targets[0]!;
      const saved = (raw as { profileTargets?: unknown }).profileTargets;
      const targets: CreatorTarget[] = Array.isArray(saved) && saved.length === 0
        ? [{ assetId: signedFirst.assetId, networkId: signedFirst.networkId, address: '' }]
        : validated.profileTargets.length > 0 ? validated.profileTargets : sp.profile.targets;
      const first = targets[0]!;
      const { defaultAmountDecimal, presets, ...rest } = sp.profile;
      // The signed amount and presets are numbers for the first signed payee, not for whoever is first now.
      const sameFirst = samePayee(first, signedFirst);
      applyImportedProfile({ ...rest, targets, ...(sameFirst ? { defaultAmountDecimal, presets } : {}) }, sp);
      appliedSigned = true;
      if (state.targets.length === 0) {
        warnings.push(`The target list in this backup is empty, but the signed profile still lists ${sp.profile.targets.length} address(es). Add an address and sign again before you share.`);
      } else if (!signedListCurrent()) {
        warnings.push('The restored target list differs from the signed profile. Sign again before you share it.');
      }
      const dropped = [defaultAmountDecimal && `suggested amount (${defaultAmountDecimal})`, presets?.length && `presets (${presets.join(', ')})`].filter(Boolean);
      if (!sameFirst && dropped.length > 0) {
        warnings.push(`The signed ${dropped.join(' and ')} were meant for ${signedFirst.assetId} to ${shortAddress(signedFirst.address)}, which is no longer first in the list, so they were left out.`);
      }
      // Legacy compatibility: migrate old side requireTagKeys onto active studio/checkout state if signed profile pre-dated it.
      if (
        first.assetId === 'XRP' &&
        !first.requireDestinationTag &&
        validated.legacyRequireTagKeys.includes(`XRP|${first.networkId}|${first.address}`) &&
        checkTarget({ ...first, requireDestinationTag: true }).valid
      ) {
        $<HTMLInputElement>('studio-require-tag').checked = true;
        state.payee = { ...state.payee, requireDestinationTag: true };
      }
    } else {
      warnings.push('Ignored invalid or tampered signed profile in vault.');
    }
  }
  if (!appliedSigned && validated.profileTargets.length > 0) {
    // Only addresses were saved, so they come back without a name and without a signature.
    applyImportedProfile({ name: '', bio: '', targets: validated.profileTargets }, null);
    warnings.push('It holds addresses only, so the name, description and amount in the form were reset.');
  }
  return warnings;
}

const SECURE_CONTEXT = 'a secure context (an https page, localhost, or a .onion address in Tor Browser). This page is not one, which is normal on I2P';

function applyEnvironmentNotices(caps: Capabilities): void {
  const notice = $('env-notice');
  const limits: string[] = [];
  if (!caps.clipboardApi) limits.push('the Copy buttons may only highlight the text for you to copy yourself');
  if (!caps.subtleCrypto) limits.push('the encrypted vault, encrypted backup and encrypted newsletter tools are switched off');
  if (!caps.indexedDb) limits.push('browser-vault storage is unavailable');
  if (limits.length > 0) {
    notice.textContent =
      (caps.secureContext
        ? 'Your browser has turned off some features for this page (for example in a private window). '
        : 'This page is not in a secure context (https), which is normal on I2P and some .onion setups. ') +
      `Creating and copying a widget still works. What changes: ${limits.join('; ')}. ` +
      `To copy by hand, ${copyShortcutHint()}.`;
    notice.classList.remove('hidden');
  }
  if (!caps.subtleCrypto || !caps.indexedDb) {
    const vaultNote = $('vault-env-note');
    vaultNote.textContent = !caps.subtleCrypto
      ? `Encrypted storage needs your browser's WebCrypto, which browsers only turn on in ${SECURE_CONTEXT}. Open GhosTip over https or from a local copy of the files to use the vault. Your widget, QR code and checkout are not affected.`
      : 'This browser has blocked local storage for this page, so the browser vault cannot be used. Your widget, QR code and checkout are not affected.';
    vaultNote.classList.remove('hidden');
    // Buttons stay clickable (pressing one explains what is wrong, in the status line); focusing one reads the reason first.
    const affected = ['save-idb-vault-btn', 'load-idb-vault-btn'];
    if (!caps.indexedDb) affected.push('clear-idb-vault-btn');
    if (!caps.subtleCrypto) affected.push('export-encrypted-vault-btn', 'import-encrypted-vault-input');
    for (const id of affected) describeBy($(id), 'vault-env-note');
  }
  if (!caps.subtleCrypto) describeBy($('encrypt-newsletter-btn'), 'vault-env-note');
}

function describeBy(el: HTMLElement, id: string): void {
  const ids = new Set((el.getAttribute('aria-describedby') ?? '').split(/\s+/).filter(Boolean));
  ids.add(id);
  el.setAttribute('aria-describedby', Array.from(ids).join(' '));
}

/**
 * Calm, actionable text when the browser itself (not the user's data) is the problem: WebCrypto hidden on a
 * non-secure page, or storage blocked. Returns null when the error is something else (wrong passphrase, etc.).
 */
function explainStorageError(err: unknown, action: 'save' | 'load' | 'clear' | 'other' = 'other'): string | null {
  const msg = err instanceof Error ? err.message : '';
  const caps = detectCapabilities();
  if (!caps.subtleCrypto || /subtle|importKey|deriveKey/i.test(msg)) {
    return `Encrypted storage needs ${SECURE_CONTEXT}, so the browser hides its encryption tools. Nothing was saved and nothing was stored unencrypted. Your widget, QR code and checkout still work. To use the vault, open GhosTip over https or from a local copy of the files.`;
  }
  if (action !== 'other' && (!caps.indexedDb || /indexeddb|quota|securityerror|blocked|storage/i.test(msg))) {
    return 'Your browser blocked storage for this page (this is common in private windows). Nothing was saved. Try "Download Encrypted Backup" instead, or allow site storage and try again.';
  }
  if (isBrowserStorageFailure(err)) {
    // Firefox private windows, Tor Browser Safest and sandboxed frames fail with a DOMException whose text is about
    // database internals. Say what it means for the person, and never blame the passphrase.
    const plain = explainVaultError(err);
    return action === 'save' ? plain : plain.replace('Nothing was saved', 'Your vault was not read or changed');
  }
  return null;
}

/** DOMException names that mean "the browser's storage layer refused", as opposed to a wrong passphrase (OperationError). */
function isBrowserStorageFailure(err: unknown): boolean {
  const name = typeof (err as { name?: unknown } | null)?.name === 'string' ? (err as { name: string }).name : '';
  return /^(SecurityError|QuotaExceededError|InvalidStateError|UnknownError|AbortError|NotFoundError|TransactionInactiveError|VersionError|ReadOnlyError)$/.test(name);
}

/** True (after explaining why) when a vault action cannot run in this browser. */
function vaultBlocked(status: HTMLElement, needs: { crypto?: boolean; idb?: boolean }): boolean {
  const caps = detectCapabilities();
  if ((needs.crypto && !caps.subtleCrypto) || (needs.idb && !caps.indexedDb)) {
    setStatus(status, 'info', explainStorageError(null, needs.idb ? 'save' : 'other') ?? 'This browser cannot run this action.');
    return true;
  }
  return false;
}

type ToolOutputId = 'membership-output' | 'campaign-output' | 'privacy-output' | 'zk-output';

const TOOL_LABELS: Readonly<Record<ToolOutputId, string>> = {
  'membership-output': 'Membership tool',
  'campaign-output': 'Campaign tool',
  'privacy-output': 'Privacy tool',
  'zk-output': 'Zero-knowledge tool',
};

/** Yes/no facts from a tool result ("verified: yes"), so the spoken summary says what happened without reading the JSON. */
function toolFacts(value: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 2 || out.length >= 4 || value === null || typeof value !== 'object' || Array.isArray(value)) return out;
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    if (out.length >= 4) break;
    if (typeof v === 'boolean' && /verified|valid|qualified|allowed|matches|accepted|revoked/i.test(key)) {
      out.push(`${key.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase()}: ${v ? 'yes' : 'no'}`);
    } else if (typeof v === 'object') {
      toolFacts(v, depth + 1, out);
    }
  }
  return out;
}

/**
 * Writes a demo tool's result and a short spoken-and-visible summary beside it. The long JSON stays in the focusable result
 * box; the summary slot is a `data-status` region, so it is announced once without moving focus.
 */
function showToolOutput(id: ToolOutputId, text: string, kind: StatusKind = 'ok', samplePrefix = ''): void {
  $(id).textContent = text;
  const label = TOOL_LABELS[id];
  let summary: string;
  if (kind === 'err') {
    summary = `${label} could not finish: ${text.replace(/\s+/g, ' ').slice(0, 200)}`;
  } else if (kind === 'info') {
    summary = text.replace(/\s+/g, ' ').slice(0, 220);
  } else {
    let facts: string[] = [];
    try {
      facts = toolFacts(JSON.parse(text));
    } catch {
      // plain-text result: the first line is the summary
    }
    const firstLine = text.split('\n', 1)[0] ?? '';
    summary = facts.length > 0
      ? `${label} finished. ${facts.join('; ')}. The full result is in the box below.`
      : text.trimStart().startsWith('{') || text.trimStart().startsWith('[')
        ? `${label} finished. The full result is in the box below.`
        : `${label}: ${firstLine.slice(0, 200)}`;
    if (samplePrefix) summary = `${samplePrefix} ${summary}`;
  }
  setStatus($(`${id}-result`), kind === 'err' ? 'err' : 'ok', summary);
}

/** A demo result that runs on fixed example inputs: the JSON says so (SAMPLE_DATA) and so does the spoken summary. */
function showSample(id: ToolOutputId, note: string, body: Record<string, unknown>): void {
  showToolOutput(id, sampleResult(note, body), 'ok', SAMPLE_PREFIX);
}

function showJson(id: ToolOutputId, body: Record<string, unknown>): void {
  showToolOutput(id, pretty(body));
}

/** A demo button: whatever the handler throws is shown as that tool's error output (`fallback` when it is not an Error). */
function toolButton(btnId: string, out: ToolOutputId, fallback: string, run: () => void): void {
  onClick($(btnId), () => {
    try {
      run();
    } catch (err) {
      showToolOutput(out, errMsg(err, fallback), 'err');
    }
  });
}

/** The amount and tier minimum typed into the ZK lab (defaults when empty). Throws on text that is not a whole number. */
function zkInputs(): [bigint, bigint] {
  return [BigInt($<HTMLInputElement>('zk-amount').value.trim() || '1500'), BigInt($<HTMLInputElement>('zk-threshold').value.trim() || '1000')];
}

function init(): void {
  watchStatusRegions();
  registerClipboard({
    available: () => typeof navigator.clipboard?.writeText === 'function',
    write: (text) => navigator.clipboard.writeText(text),
  });
  const caps = detectCapabilities();
  const studioAsset = $<HTMLSelectElement>('studio-asset');
  const studioNetwork = $<HTMLSelectElement>('studio-network');
  const donateAsset = $<HTMLSelectElement>('donate-asset');
  const donateNetwork = $<HTMLSelectElement>('donate-network');

  const assetItems = ALL_ASSET_IDS.map((id) => ({
    value: id,
    label: `${ASSETS[id].name} (${id})${ASSETS[id].isStablecoin ? ' · Stablecoin' : ''}`,
  }));
  fillSelect(studioAsset, assetItems);
  fillSelect(donateAsset, assetItems);
  populateNetworksForAsset('BTC', studioNetwork);
  populateNetworksForAsset('BTC', donateNetwork);
  updateStudioContractInfo();
  updateCheckoutSummary();
  applyEnvironmentNotices(caps);
  const originInput = $<HTMLInputElement>('studio-origin');
  ownOriginBase = ownHostedBase();
  originInput.value = ownOriginBase;
  originInput.addEventListener('input', updateOriginNote);
  updateOriginNote();

  // Initialize Privacy Lab default endpoint with a real cryptographic Tor v3 .onion address
  const sampleOnionKp = generateCreatorKeypair();
  $<HTMLInputElement>('priv-endpoint-input').value =
    `http://${deriveTorV3OnionFromPubkey(hex.decode(sampleOnionKp.publicKeyHex))}/rpc`;

  // Locale & theme switchers
  $<HTMLSelectElement>('locale-select').addEventListener('change', (e) => {
    applyLocale((e.target as HTMLSelectElement).value);
  });
  on($<HTMLSelectElement>('theme-select'), 'change', (e) => {
    document.documentElement.setAttribute('data-theme', (e.target as HTMLSelectElement).value);
  });

  // Studio selectors & live validation
  const revalidateStudio = () => {
    updateStudioContractInfo();
    validateStudioAddressLive();
    validateStudioAmountLive();
    validateStudioPresetsLive();
  };
  on(studioAsset, 'change', () => {
    populateNetworksForAsset(studioAsset.value as AssetId, studioNetwork);
    revalidateStudio();
  });
  on(studioNetwork, 'change', revalidateStudio);
  on($('studio-address'), 'input', validateStudioAddressLive);
  on($('studio-tag'), 'input', validateStudioAddressLive);
  on($('studio-require-tag'), 'change', validateStudioAddressLive);
  on($('studio-default-amount'), 'input', (e) => {
    (e.target as HTMLInputElement).dataset.userEdited = '1';
    studioAmountCoin = studioAsset.value as AssetId;
    validateStudioAmountLive();
  });
  on($('studio-presets'), 'input', validateStudioPresetsLive);
  on($('studio-name'), 'input', () => validateStudioTextField('studio-name'));
  on($('studio-bio'), 'input', () => validateStudioTextField('studio-bio'));
  // Everything that feeds the generated code: when it changes, the code, QR and downloads from before are withdrawn. So are the
  // links, except for the two looks-only fields, which no link depends on.
  for (const id of [
    'studio-asset',
    'studio-network',
    'studio-address',
    'studio-tag',
    'studio-require-tag',
    'studio-name',
    'studio-bio',
    'studio-default-amount',
    'studio-accent',
    'studio-presets',
    'studio-origin',
    'theme-select',
  ]) {
    const changed = (): void => {
      clearGeneratedOutputs();
      if (!/accent|theme/.test(id)) withdrawLinks();
    };
    on($(id), 'input', changed);
    on($(id), 'change', changed);
  }

  onClick($('add-target-btn'), () => {
    const check = studioAddressOrComplain($('profile-crypto-status'), 'Validate a public receiving address in the field above before adding it to your multi-asset profile.');
    if (!check) return;
    const target = studioTarget(check);
    const old = ownEntry(target);
    if (!old || !sameTagRule(old, target)) {
      // Replaced, never edited in place: a signed profile or the checkout may hold the same object.
      if (old) state.targets[state.targets.indexOf(old)] = target;
      else state.targets.push(target);
      const entry = own.find((o) => o.t === old);
      if (entry) entry.t = target;
      else own.push({ t: target });
      renderStudioTargetsList();
      withdrawOutputs('You changed the target list');
    }
    const warning = sameCoinWarning(target);
    setStatus($('profile-crypto-status'), warning ? 'info' : 'ok', `Multi-asset profile now has ${state.targets.length} validated receiving address(es).${!old && target.memo ? ` The one just added has the memo "${target.memo}" from the opened link.` : memoNote(target)}${old && !sameTagRule(old, target) ? ` "Require tag" is now ${target.requireDestinationTag ? 'on' : 'off'} for it.` : ''}${warning}`);
  });

  onClick($('generate-widget-btn'), handleGenerateWidget);
  onClick($('apply-checkout-btn'), () => {
    if (loadStudioPayee()) handleBuildPaymentRequest();
  });

  // Embed format tabs with WAI-ARIA keyboard navigation + roving tabindex
  const embedTabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'));
  for (let idx = 0; idx < embedTabs.length; idx++) {
    const btn = embedTabs[idx]!;
    onClick(btn, () => {
      state.embedTab = btn.dataset.embedTab as AppState['embedTab'];
      renderActiveEmbedTab();
    });
    on(btn, 'keydown', (ev) => {
      const e = ev as KeyboardEvent;
      const nextIdx =
        e.key === 'ArrowRight' ? (idx + 1) % embedTabs.length
          : e.key === 'ArrowLeft' ? (idx - 1 + embedTabs.length) % embedTabs.length
            : e.key === 'Home' ? 0
              : e.key === 'End' ? embedTabs.length - 1
                : -1;
      if (nextIdx < 0) return;
      e.preventDefault();
      const targetBtn = embedTabs[nextIdx]!;
      state.embedTab = targetBtn.dataset.embedTab as AppState['embedTab'];
      renderActiveEmbedTab();
      targetBtn.focus();
    });
  }

  onClick($('copy-embed-btn'), async () => {
    const out = $<HTMLTextAreaElement>('embed-code-output');
    const status = $('embed-status');
    if (!out.value) {
      setStatus(status, 'err', 'There is no code to copy yet. Paste a valid address and press "Generate Widget" first.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    await copyWithFeedback(out.value, out, status, 'Embed code copied to clipboard. Paste it into your website.', 'code');
  });

  for (const [btnId, file, key, okMsg] of [
    ['download-standalone-btn', 'ghostip-standalone-widget.html', 'standaloneHtmlFile', 'Downloaded standalone self-contained HTML widget (zero external resources).'],
    ['download-poster-btn', 'ghostip-qr-poster.html', 'printableQrPosterHtml', 'Downloaded printable offline QR poster HTML.'],
  ] as const) {
    onClick($(btnId), () => {
      if (!state.embeds) {
        setStatus($('embed-status'), 'err', 'Generate a validated widget first.');
        $<HTMLInputElement>('studio-address').focus();
        return;
      }
      downloadTextFile(file, state.embeds[key], 'text/html;charset=utf-8');
      setStatus($('embed-status'), 'ok', okMsg);
    });
  }

  onClick($('download-badge-btn'), () => {
    const status = $('embed-status');
    if (!guardStudioText(status, true)) return;
    const check = studioAddressOrComplain(status, 'Validate a receiving address first to generate a creator badge SVG.');
    if (!check) return;
    const target = studioTarget(check);
    const { assetId, networkId } = target;
    const netName = netNameOf(networkId);
    const { name, bio } = studioText();
    const creatorName = name || 'Independent Creator';
    const verifiedSigned = isTargetSignedVerified(target, creatorName, bio);
    try {
      const svg = generateSignedBadgeSvg({
        creatorName,
        assetId,
        networkName: netName,
        verifiedSigned,
        accentColor: $<HTMLInputElement>('studio-accent').value,
        ...(verifiedSigned && state.signed ? { keyFingerprint: keyFingerprint(state.signed.publicKeyHex) } : {}),
      });
      downloadTextFile('ghostip-creator-badge.svg', svg, 'image/svg+xml;charset=utf-8');
      setStatus(
        status,
        'ok',
        'Downloaded creator badge SVG. It is only a picture: it carries no signature and anyone can edit it, so it proves nothing by itself.' +
          (verifiedSigned
            ? ' It prints your signer key fingerprint; link it to your signed profile so supporters can compare.'
            : ' No signed profile covers this address, so the badge makes no signature claim.')
      );
    } catch (err) {
      if (reportSecretRefusal(err, status)) return;
      setStatus(status, 'err', errMsg(err, 'Badge generation failed.'));
    }
  });

  // Signed creator profiles & key rotation
  onClick($('gen-keypair-btn'), () => {
    state.keys = generateCreatorKeypair();
    setStatus(
      $('profile-crypto-status'),
      'ok',
      `Generated Ed25519 identity keypair in memory. Public key: ${state.keys.publicKeyHex.slice(0, 20)}... The private key stays in this tab only: it is never saved, exported or put in a profile, and reloading or closing the page loses it.`
    );
  });

  onClick($('sign-profile-btn'), () => {
    const status = $('profile-crypto-status');
    if (!guardStudioText(status)) return;
    const check = studioAddressOrComplain(status, 'Enter a valid public receiving address before signing your profile.');
    if (!check || !amountOk(status, 'nothing was signed')) return;
    // A signed profile whose private key is not in this tab (imported, or signed before a reload) cannot be re-signed by the
    // same identity. Signing now would silently mint a different key (different fingerprint), so say so first and ask again.
    const previousSigner = state.signed && state.keys?.publicKeyHex !== state.signed.publicKeyHex
      ? keyFingerprint(state.signed.publicKeyHex)
      : undefined;
    if (previousSigner && newIdentityAck !== previousSigner) {
      newIdentityAck = previousSigner;
      setStatus(
        status,
        'info',
        `Your current signed profile uses key ${previousSigner}, and that private key is not in this tab. GhosTip keeps signing keys in memory only (never saved or exported), so it cannot be loaded again. ` +
          'Signing now creates a NEW key with a different fingerprint; supporters who trust the old fingerprint will not recognise it and the new profile does not chain to the old one. ' +
          'Press "Sign & Download Profile JSON" again to start a new identity, or do nothing to keep the old profile. See docs/RECOVERY.md in the GhosTip repository.'
      );
      return;
    }
    if (!state.keys) state.keys = generateCreatorKeypair();
    newIdentityAck = '';
    try {
      // A memo is signed only from the creator's own list, never straight from an opened link.
      const shown = studioTarget(check);
      const { memo, ...bare } = shown;
      const unlisted = memo !== undefined && !ownEntry(shown);
      const currentTarget = unlisted ? bare : shown;
      const before = state.signed?.profile;
      const mergedTargets = [currentTarget, ...state.targets.filter((t) => !samePayee(t, currentTarget))];
      const profile: CreatorProfile = {
        schema: 'ghostip.profile.v1',
        id: 'creator-' + state.keys.publicKeyHex.slice(0, 10),
        ...studioText(),
        targets: mergedTargets,
        preferredAsset: currentTarget.assetId,
        presets: parseStudioPresets(),
        defaultAmountDecimal: studioSuggestedAmount(),
        accentColor: $<HTMLInputElement>('studio-accent').value,
        theme: $<HTMLSelectElement>('theme-select').value,
        updatedAtIso: dayStampIso(),
      };
      // Signing again with the key this tab signed with continues the chain this tab made (never one found in an opened copy).
      const chain = ownChain();
      const foreignChain = state.signed && JSON.stringify(state.signed.rotations) !== JSON.stringify(chain);
      state.signed = ownSigned = signCreatorProfile(profile, state.keys.privateKeyHex, chain);
      state.targets = mergedTargets;
      source = own = sourceFrom(mergedTargets, profile.name, profile.bio, profile.defaultAmountDecimal);
      renderStudioTargetsList();
      if (previousSigner) withdrawOutputs('You signed with a new key');
      refreshSignature();
      const { name, bio, presets, defaultAmountDecimal: amount } = profile;
      // Name, description, amount and presets can be leftovers of an opened link, so they are named like the addresses.
      const was = (now = '', old = ''): string => (before && now !== old ? ` (before: ${old || 'none'})` : '');
      const verification = verifySignedProfile(state.signed);
      downloadTextFile('ghostip-signed-profile.v1.json', pretty(state.signed), 'application/json');
      setStatus(
        status,
        'ok',
        `Profile signed with your key ${keyFingerprint(state.signed.publicKeyHex)} (${mergedTargets.length} target(s), digest ${verification.profileDigestHex?.slice(0, 16)}...). Downloaded public signed JSON. Share this key through a second channel so supporters can check it.` +
          ` It lists ${describeTargets(mergedTargets)}.` +
          ` It carries the name "${name}"${was(name, before?.name)}, suggested amount ${amount ? `${amount} ${currentTarget.assetId}` : 'none'}${was(amount, before?.defaultAmountDecimal)}` +
          (bio !== (before?.bio ?? '') ? `, description ${bio ? `"${bio}"` : 'none'}` : '') +
          (presets || before?.presets ? `, presets ${presets?.join(', ') ?? 'none'}` : '') +
          '.' +
          (unlisted
            ? ` The opened link's memo "${memo}" is not in your target list, so it was NOT signed. To include it, remove this address from the list, press "Add Address to Multi-Asset Profile" and sign again.`
            : memoNote(currentTarget)) +
          sameCoinWarning(currentTarget) +
          (previousSigner ? ` This is a NEW identity: the previous key ${previousSigner} is not linked to it.` : '') +
          (state.signed.rotations.length > 0 ? ` The chain from your first key (${state.signed.rotations.length} rotation(s)) is kept.` : '') +
          (foreignChain ? ' The open profile\'s rotation chain differs from the one this tab made; only the latter was used.' : '') +
          ' The private key stays in this tab only and is lost on reload.'
      );
    } catch (err) {
      if (reportSecretRefusal(err, status)) return;
      setStatus(status, 'err', errMsg(err, 'Profile signing failed.'));
    }
  });

  onClick($('rotate-key-btn'), () => {
    const status = $('profile-crypto-status');
    if (!state.signed) {
      setStatus(status, 'err', 'Sign a profile first before rotating its Ed25519 key.');
      return;
    }
    if (state.keys?.publicKeyHex !== state.signed.publicKeyHex) {
      setStatus(
        status,
        'err',
        `The signing key for this profile (${keyFingerprint(state.signed.publicKeyHex)}) is not loaded in this session, so it cannot be rotated here. ` +
          'Rotation needs the original private key, which exists only in the tab that generated it and is never saved or exported. See docs/RECOVERY.md in the GhosTip repository.'
      );
      return;
    }
    try {
      const nextKp = generateCreatorKeypair();
      state.signed = ownSigned = rotateCreatorKey(
        { ...state.signed, rotations: ownChain() },
        state.keys.privateKeyHex,
        nextKp.publicKeyHex,
        nextKp.privateKeyHex,
        'Creator-initiated identity key rotation'
      );
      state.keys = nextKp;
      withdrawOutputs('You rotated the key');
      refreshSignature();
      const v = verifySignedProfile(state.signed);
      setStatus(
        status,
        'ok',
        `Key rotated (${v.rotationCount} rotation certs verified). Genesis key ${v.genesisPublicKeyHex?.slice(0, 12)}... -> Active ${v.activePublicKeyHex?.slice(0, 12)}...`
      );
    } catch (err) {
      if (reportSecretRefusal(err, status)) return;
      setStatus(status, 'err', errMsg(err, 'Key rotation failed.'));
    }
  });

  onClick($('share-hash-btn'), async () => {
    const status = $('profile-crypto-status');
    clearLinkField('share-link-output');
    try {
      if (!guardStudioText(status)) return;
      const { normalizedAddress, destinationTag } = validateStudioAddressLive();
      const target = normalizedAddress ? studioTarget({ normalizedAddress, destinationTag }) : undefined;
      let payload: Record<string, unknown>;
      let inside: CreatorTarget[];
      let note = '';
      if (state.signed) {
        // A signed profile is frozen at the moment it was signed. Handing it out while the form shows something else would
        // send supporters to an older address or name than the one the creator is looking at, so refuse and explain.
        const { name, bio } = studioText();
        const stillMatches = target && signedListCurrent() && isTargetSignedVerified(target, name, bio);
        if (!stillMatches) {
          setStatus(
            status,
            'err',
            'The form has changed since you signed this profile (the address, tag, name, description or target list is different, or the address is not valid). ' +
              'A share link would hand out the older signed profile, so none was made. Press "Sign & Download Profile JSON" again to sign what you see now, then copy the link.'
          );
          $('sign-profile-btn').focus();
          return;
        }
        payload = state.signed as unknown as Record<string, unknown>;
        inside = state.signed.profile.targets;
        const signedAmount = state.signed.profile.defaultAmountDecimal ?? '';
        const formAmount = studioSuggestedAmount();
        if (signedAmount !== formAmount) {
          note = ` Its suggested amount is the signed one (${signedAmount || 'none'}), not the form's (${formAmount || 'none'}). Sign again to change it.`;
        }
      } else {
        if (!target) {
          $<HTMLInputElement>('studio-address').focus();
          throw new Error('Validate a public receiving address above before creating a share link.');
        }
        if (!amountOk(status, 'no share link was made')) return;
        inside = [target, ...state.targets.filter((t) => !samePayee(t, target))];
        payload = {
          schema: 'ghostip.profile.v1',
          ...studioText(),
          targets: inside,
          presets: parseStudioPresets(),
          defaultAmountDecimal: studioSuggestedAmount(),
          updatedAtIso: dayStampIso(),
        };
      }
      const encoded = encodeProfileToHash(payload);
      const origin = donorLinkOrigin();
      const url = `${origin ? `${origin}/` : ''}#profile=${encoded}`;
      if (target) note += memoNote(target) + sameCoinWarning(target);
            // Show the link in a read-only field so it can always be copied by hand, then try to copy it automatically.
      const linkField = $<HTMLInputElement>('share-link-output');
      linkField.value = url;
      hide(linkField, false);
      await copyWithFeedback(
        url,
        linkField,
        status,
        `${origin ? 'Share link' : 'Share link without an address'} ready and copied (${url.length} characters, private keys excluded). It is also shown in the field below.`,
        'share link',
        `This ${state.signed ? 'signed' : 'unsigned'} link contains: ${describeTargets(inside)}. ${origin ? `Donors open it at ${origin}.` : BARE_LINK_NOTE}${note}`
      );
    } catch (err) {
      if (reportSecretRefusal(err, status)) return;
      setStatus(status, 'err', errMsg(err, 'Could not create share link.'));
    }
  });

  // A plain, unsigned payment request link (#asset=..&network=..&to=..&amount=..): fragment only, so no server sees it. The
  // donor's page reads it with hydrateFromUrl and shows the recipient, network, coin and amount in "Review before you send".
  onClick($('request-link-btn'), async () => {
    const status = $('request-link-status');
    const field = $<HTMLInputElement>('request-link-output');
    clearLinkField('request-link-output');
    try {
      if (!guardStudioText(status, true)) return;
      const { normalizedAddress, destinationTag } = validateStudioAddressLive();
      if (!normalizedAddress) {
        $<HTMLInputElement>('studio-address').focus();
        throw new Error('Validate a public receiving address above before creating a payment request link.');
      }
      if (!validateStudioAmountLive()) {
        revealAndFocus('studio-default-amount', true);
        throw new Error('The suggested amount above is not valid. Fix it, or empty it so the donor picks the amount.');
      }
      const target = studioTarget({ normalizedAddress, destinationTag });
      const { assetId, networkId, memo, requireDestinationTag } = target;
      const amount = studioSuggestedAmount();
      const origin = donorLinkOrigin();
      // The target's memo travels with its payee, but only where the network carries one; elsewhere the creator is told it was left out.
      const netName = netNameOf(networkId);
      const memoLeftOut = networkCarriesMemo(networkId) ? undefined : memoNotCarriedWarning(netName, memo);
      const url = buildCheckoutLink(origin, {
        asset: assetId,
        network: networkId,
        to: normalizedAddress,
        tag: destinationTag,
        requireTag: requireDestinationTag === true,
        amount,
        ...(memo && !memoLeftOut ? { memo } : {}),
        name: cleanDisplayText($<HTMLInputElement>('studio-name').value, 80),
      });
      field.value = url;
      hide(field, false);
      await copyWithFeedback(
        url,
        field,
        status,
        `${origin ? 'Payment request link' : 'Payment request link without an address'} ready and copied (${url.length} characters). It is also shown in the field below.`,
        'payment request link',
        `It asks for ${amount ? `${amount} ${assetId}` : 'an amount the donor chooses'} on ${netName} to ${shortAddress(normalizedAddress)}${memo && !memoLeftOut ? ` with the memo "${memo}"` : ''}. ` +
          'It is not signed: anyone could swap the address in a copy, so donors should confirm it with you another way. ' +
          (origin ? `Donors open it at ${origin}.` : BARE_LINK_NOTE) +
          (memoLeftOut ? ` ${memoLeftOut}` : '') +
          memoNote(target)
      );
    } catch (err) {
      if (reportSecretRefusal(err, status)) return;
      setStatus(status, 'err', errMsg(err, 'Could not create the payment request link.'));
    }
  });

  on($<HTMLInputElement>('import-profile-input'), 'change', async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    if (!file) return;
    try {
      const parsed = parseSafeJson(await file.text(), 'profile JSON');
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Profile JSON must be a plain object.');
      }
      const rec = parsed as Record<string, unknown>;
      let prof: CreatorProfile;
      let signed: SignedCreatorProfile | null = null;
      if (rec.schema === 'ghostip.signed-profile.v1') {
        signed = rec as unknown as SignedCreatorProfile;
        const res = verifySignedProfile(signed);
        if (!res.valid) throw new Error(`Profile signature invalid: ${res.error}`);
        prof = signed.profile;
      } else if (rec.schema === 'ghostip.profile.v1') {
        prof = sanitizePublicProfile(rec);
      } else {
        throw new Error('Unsupported profile JSON schema.');
      }
      applyImportedProfile(prof, signed);
      handleGenerateWidget();
      setStatus(
        $('profile-crypto-status'),
        signed ? 'ok' : 'info',
        signed
          ? `Imported signed profile (${prof.targets.length} target(s)). ${signatureAdvice(keyFingerprint(signed.publicKeyHex))}`
          : `Imported unsigned profile JSON (${prof.targets.length} target(s)). Its addresses passed their checksums, but nothing proves who wrote it.`
      );
    } catch (err) {
      setStatus($('profile-crypto-status'), 'err', errMsg(err, 'Profile import failed.'));
    }
  });

  // Checkout listeners
  on(donateAsset, 'change', () => {
    populateNetworksForAsset(donateAsset.value as AssetId, donateNetwork);
    syncCheckoutTargetFromDropdown();
  });
  on(donateNetwork, 'change', syncCheckoutTargetFromDropdown);
  on($('donate-amount'), 'input', onCheckoutInputsChanged);
  on($('maintainer-checkbox'), 'change', onCheckoutInputsChanged);
  onClick($('build-request-btn'), handleBuildPaymentRequest);

  for (const [btnId, kind, okLead, okTail, errFallback] of [
    ['eip1193-send-btn', 'eip1193', 'Wallet', 'Verify confirmations with chain evidence before treating as finalized.', notSent('Wallet')],
    ['solana-send-btn', 'solana-wallet-standard', 'Custom/Mock Solana bridge', UNCONFIRMED_BRIDGE_NOTE, notSent('Solana')],
    ['tronlink-send-btn', 'tronlink', 'Custom/Mock TRON bridge', UNCONFIRMED_BRIDGE_NOTE, notSent('TRON')],
  ] as const) {
    onClick($(btnId), async () => {
      const req = state.lastReq;
      const status = $('checkout-status');
      if (!req || req.walletAction.kind !== kind) return;
      const activeIntent = prepareWalletSendIntent(status);
      if (!activeIntent) return;
      state.sendingWalletTx = true;
      try {
        const res = await executeWalletAction(req.walletAction);
        if (state.intent?.intentId === activeIntent.intentId && state.intent.state === 'authorized') {
          state.intent = transitionIntent(state.intent, 'broadcast', Date.now(), `${res.tag} tx ${res.txHash}`);
        }
        setStatus(
          status,
          'ok',
          kind === 'eip1193'
            ? `${okLead} signed & broadcast tx ${res.txHash}. ${okTail}`
            : `${okLead} returned ${res.txHash} (${okTail}).`
        );
      } catch (err) {
        setStatus(status, 'err', explainWalletError(err, req.networkName, errFallback));
      } finally {
        state.sendingWalletTx = false;
      }
    });
  }

  onClick($('copy-checkout-addr-btn'), async () => {
    const addr = state.lastReq?.recipient || state.payee.address;
    const status = $('checkout-status');
    if (!addr) {
      status.textContent = 'No validated address loaded.';
      return;
    }
    await copyWithFeedback(
      addr,
      $('checkout-address-display'),
      status,
      'Receiving address copied. Double-check every character in your wallet.',
      'address'
    );
  });

  onClick($('copy-checkout-tag-btn'), async () => {
    const tag = state.lastReq?.destinationTag ?? state.payee.destinationTag;
    const status = $('checkout-status');
    if (tag === undefined || tag === '') {
      setStatus(status, 'info', 'There is no destination tag for this payment.');
      return;
    }
    await copyWithFeedback(
      String(tag),
      $('checkout-tag-display'),
      status,
      'Destination tag copied. Enter it in the tag field of your wallet or exchange, exactly as shown.',
      'destination tag'
    );
  });

  const copyCheckoutVal = async (val: string | undefined, target: HTMLElement, missing: string, ok: string, subj: string) => {
    const status = $('checkout-status');
    if (!val) { setStatus(status, 'info', missing); return; }
    await copyWithFeedback(val, target, status, ok, subj);
  };
  onClick($('copy-checkout-amount-btn'), () => {
    const r = state.lastReq;
    return copyCheckoutVal(r?.amountDecimal, $('checkout-uri-box'), 'Prepare a payment request first.', `Exact amount (${r?.amountDecimal} ${r?.assetId}) copied.`, 'exact amount');
  });
  onClick($('copy-checkout-contract-btn'), () =>
    copyCheckoutVal(
      state.lastReq?.contractOrMint ?? getSupportedPair(donateAsset.value as AssetId, donateNetwork.value)?.contractOrMint,
      $('checkout-contract-display'),
      'No token contract or mint for this coin.',
      'Token contract / mint copied. Verify against the issuer.',
      'token contract / mint'
    )
  );
  onClick($('copy-checkout-memo-btn'), () =>
    copyCheckoutVal(
      state.lastReq?.memo ?? state.payee.memo,
      $('checkout-uri-box'),
      'No payment memo for this payment.',
      'Payment memo copied. Enter it in your wallet.',
      'payment memo'
    )
  );

  // Chain Evidence verifier & local accounting
  // The sample button never writes state.intent: with no prepared payment request it gets its own Sepolia intent.
  let sampleIntent: DonationIntent | null = null;
  const SAMPLE_RPC_SOURCE = 'ghostip-sample-fixture';
  const NEED_REQUEST = 'Prepare a payment request (or load deterministic fixture) first.';
  const SAMPLE_HASHES = new Set(['0x' + 'a'.repeat(64), '5'.repeat(88), 'a'.repeat(64)]);
  const isSampleEvidence = (ev: ChainEvidence): boolean =>
    ev.rpcSource === SAMPLE_RPC_SOURCE || (typeof ev.txHash === 'string' && SAMPLE_HASHES.has(ev.txHash.trim().toLowerCase()));

  onClick($('fill-sample-evidence-btn'), () => {
    const intent = state.intent ?? (sampleIntent ??= createDonationIntent({
      assetId: 'ETH',
      networkId: 'eip155:11155111',
      creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
      creatorAmountDecimal: '0.01',
    }));
    const net = getNetwork(intent.networkId);
    const sampleHash =
      net?.family === 'evm'
        ? '0x' + 'a'.repeat(64)
        : net?.family === 'solana'
          ? '5'.repeat(88)
          : 'a'.repeat(64);
    const sample: ChainEvidence = {
      txHash: sampleHash,
      networkId: intent.networkId,
      recipient: intent.creatorRecipient.address,
      contractOrMint: intent.contractOrMint,
      destinationTag: intent.creatorRecipient.destinationTag ? Number(intent.creatorRecipient.destinationTag) : undefined,
      amountAtomic: intent.creatorAmountAtomic,
      confirmations: net?.finalityConfirmations ?? 12,
      txSucceeded: true,
      rpcSource: SAMPLE_RPC_SOURCE,
    };
    $<HTMLTextAreaElement>('evidence-json').value = pretty(sample);
    $('evidence-status').textContent =
      `SAMPLE loaded for intent ${intent.intentId}: made-up transaction hash, no chain was consulted. ` +
      'Recording it is a dry run: marked SAMPLE, never counted in totals or CSV/JSON exports (the vault and encrypted backup do keep it).';
  });

  const EVIDENCE_LABEL: Record<string, string> = {
    evm: 'an EVM receipt ({receipt, tx, currentBlockNumber})',
    utxo: 'a Bitcoin-style transaction (vout)',
    xrpl: 'an XRP Ledger transaction (meta)',
    solana: 'a Solana getTransaction result',
    tron: 'TRON transaction info',
    xmr: 'a Monero check_tx_proof result',
  };
  const isPlainObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

  /** The family a pasted object is shaped like, whichever chain it was meant for; undefined for hand-written ChainEvidence. */
  const sniffEvidenceFamily = (parsed: Record<string, unknown>): string | undefined => {
    // TRON transaction info also has a `receipt` object, but with `result` (no transactionHash) and a top-level `id`.
    if (isPlainObj(parsed.receipt)) return typeof parsed.id === 'string' && !('transactionHash' in parsed.receipt) ? 'tron' : 'evm';
    if (Array.isArray(parsed.vout)) return 'utxo';
    if (isPlainObj(parsed.meta) && ('delivered_amount' in parsed.meta || 'TransactionResult' in parsed.meta)) return 'xrpl';
    if (isPlainObj(parsed.transaction) && Array.isArray(parsed.transaction.signatures)) return 'solana';
    if (isPlainObj(parsed.result) && isPlainObj(parsed.result.transaction)) return 'solana';
    if (Array.isArray(parsed.trc20TransferInfo)) return 'tron';
    if (typeof parsed.good === 'boolean' || 'in_pool' in parsed || isPlainObj(parsed.proofResult)) return 'xmr';
    return undefined;
  };

  const normalizeEvidenceInput = (parsed: Record<string, unknown>, intent: DonationIntent): ChainEvidence => {
    const net = getNetwork(intent.networkId);
    const family = net?.family;
    // A pasted RPC/explorer response is parsed by the intent's chain family, never by guessing from its shape.
    const shape = family === 'tron' && typeof parsed.id === 'string' ? 'tron' : sniffEvidenceFamily(parsed);
    if (shape !== undefined && shape !== family) {
      throw new Error(
        `This looks like ${EVIDENCE_LABEL[shape] ?? shape}, but the active payment request is on ${net?.name ?? intent.networkId}` +
          `${family ? ` (${EVIDENCE_LABEL[family] ?? family} expected)` : ''}. Nothing was verified.`
      );
    }
    if (shape === 'evm') {
      const receipt = parsed.receipt as Parameters<typeof parseEvmReceiptEvidence>[0]['receipt'];
      return parseEvmReceiptEvidence({
        networkId: intent.networkId,
        receipt,
        tx: (isPlainObj(parsed.tx) ? parsed.tx : undefined) as Parameters<typeof parseEvmReceiptEvidence>[0]['tx'],
        ...(typeof parsed.chainId === 'string' || typeof parsed.chainId === 'number' ? { chainId: parsed.chainId } : {}),
        // NaN (not 0): a missing block number must read as "cannot count confirmations", not as "0 confirmations".
        currentBlockNumber: typeof parsed.currentBlockNumber === 'number' ? parsed.currentBlockNumber : Number.NaN,
        expectedRecipient: intent.creatorRecipient.address,
        expectedContractOrMint: intent.contractOrMint,
      });
    }
    if (shape === 'utxo') {
      return parseUtxoTxEvidence({
        networkId: intent.networkId,
        tx: parsed as Parameters<typeof parseUtxoTxEvidence>[0]['tx'],
        expectedRecipient: intent.creatorRecipient.address,
      });
    }
    if (shape === 'xrpl') {
      const xrplMeta = parsed.meta as { delivered_amount?: unknown; TransactionResult?: unknown };
      const ev = parseXrplTxEvidence({
        networkId: intent.networkId,
        tx: parsed as Parameters<typeof parseXrplTxEvidence>[0]['tx'],
        currentValidatedLedger: typeof parsed.currentValidatedLedger === 'number' ? parsed.currentValidatedLedger : undefined,
      });
      if (
        xrplMeta.TransactionResult === 'tesSUCCESS' &&
        (xrplMeta.delivered_amount === 'unavailable' ||
          (xrplMeta.delivered_amount !== undefined && typeof xrplMeta.delivered_amount !== 'string'))
      ) {
        return {
          ...ev,
          unverifiableReason:
            'XRPL meta.delivered_amount is unavailable or non-XRP (possible Partial Payment); tx.Amount is never trusted.',
        };
      }
      return ev;
    }
    if (shape === 'solana') {
      // Accepts the getTransaction result itself or the full JSON-RPC response around it.
      const txResponse = (isPlainObj(parsed.result) ? parsed.result : parsed) as Parameters<typeof parseSolanaTxEvidence>[0]['txResponse'];
      const status = parsed.confirmationStatus ?? (txResponse as { confirmationStatus?: unknown }).confirmationStatus;
      const known = status === 'processed' || status === 'confirmed' || status === 'finalized';
      const ev = parseSolanaTxEvidence({
        networkId: intent.networkId,
        txResponse: {
          ...txResponse,
          ...(known ? { confirmationStatus: status } : {}),
          ...(typeof parsed.confirmations === 'number' ? { confirmations: parsed.confirmations } : {}),
        },
        expectedRecipient: intent.creatorRecipient.address,
        expectedMint: intent.contractOrMint,
      });
      // getTransaction does not say how final a transaction is; guessing "0 confirmations" would mislabel mined payments.
      return known || typeof txResponse.confirmations === 'number' || typeof parsed.confirmations === 'number'
        ? ev
        : {
            ...ev,
            unverifiableReason:
              'Solana getTransaction does not say how final the transaction is. Add "confirmationStatus":"finalized" (or "confirmed"/"processed") from getSignatureStatuses at the top level of the pasted JSON.',
          };
    }
    if (shape === 'tron') {
      const ev = parseTronTxEvidence({
        networkId: intent.networkId,
        txInfo: parsed as Parameters<typeof parseTronTxEvidence>[0]['txInfo'],
        expectedRecipient: intent.creatorRecipient.address,
        expectedContractOrMint: intent.contractOrMint,
      });
      return typeof parsed.confirmations === 'number'
        ? ev
        : {
            ...ev,
            unverifiableReason:
              'TRON transaction info carries no "confirmations" number, so finality cannot be judged. Add "confirmations": <count> next to "id".',
          };
    }
    if (family === 'xmr' && !isSampleEvidence(parsed as ChainEvidence)) {
      // Monero hides recipient and amount on chain, and a check_tx_proof result does not name the address it was checked
      // against. Nothing here can be verified without the recipient's view key or the payer's proof, neither of which
      // GhosTip ever handles, so whatever is pasted never produces a verified result (only the marked SAMPLE does).
      return {
        txHash: typeof parsed.txHash === 'string' ? parsed.txHash : undefined,
        networkId: intent.networkId,
        amountAtomic: '0',
        confirmations: 0,
        txSucceeded: false,
        unverifiableReason:
          'Monero payments cannot be verified inside GhosTip: the chain hides recipient and amount, and a check_tx_proof result does not say which address it was checked against. GhosTip never handles view keys or tx keys. Check the payment in your own wallet.',
      };
    }
    delete parsed.caveat; // only parsers may set a caveat: a pasted one would become the receipt note
    return parsed as ChainEvidence;
  };

  onClick($('verify-evidence-btn'), () => {
    const status = $('evidence-status');
    const out = $('evidence-output');
    const showOut = (v: unknown) => { out.textContent = pretty(v); hide(out, false); };
    try {
      if (!state.intent && !sampleIntent) throw new Error(NEED_REQUEST);
      const parsed = parseSafeJson($<HTMLTextAreaElement>('evidence-json').value, 'chain evidence');
      if (!isPlainObj(parsed)) throw new Error('Chain evidence JSON must be a plain object.');
      // The hidden sample intent only judges evidence that names its own (Sepolia) network, i.e. the sample and edits of it.
      const intent = state.intent ?? (parsed.networkId === sampleIntent?.networkId ? sampleIntent : null);
      if (!intent) throw new Error(NEED_REQUEST);
      const evidence = normalizeEvidenceInput(parsed, intent);
      const unverifiable = typeof evidence.unverifiableReason === 'string' ? evidence.unverifiableReason.trim() : '';
      const res = verifyChainEvidence(intent, evidence);
      if (!res.verified) {
        const detail = unverifiable && !res.reason.includes(unverifiable)
          ? `${unverifiable} (${res.reason})`
          : (unverifiable || res.reason);
        setStatus(status, 'err', `Not verified (${res.status})${unverifiable ? ' — Unverifiable evidence' : ''}: ${detail}`);
        showOut({
          verified: false,
          status: res.status,
          reason: res.reason,
          ...(unverifiable ? { unverifiableReason: unverifiable } : {}),
          txHash: res.txHash ?? evidence.txHash,
          confirmations: res.confirmations,
          requiredFinalityConfirmations: res.requiredFinalityConfirmations,
        });
        return;
      }
      // Sample evidence (or any evidence checked against the built-in sample intent) is a dry run: it never claims a
      // replay key and is stored with a SAMPLE note that keeps it out of every total and export.
      const isSample = intent === sampleIntent || isSampleEvidence(evidence);
      const key = canonicalTxKey(intent.networkId, res.txHash!);
      const note = isSample ? SAMPLE_RECEIPT_NOTE : res.caveat;
      const receipt: ReceiptRecord = { ...createReceipt(intent, res), ...(note ? { note } : {}) };
      // One record per transaction, replaced in place only by (1) a real record over a SAMPLE, or (2) chain-bound evidence a PARSER
      // produced for the very same payment (recipient, token, requested and recorded amount) over its caveated record, even after
      // Prepare was pressed again or a backup was restored. Typed-in ChainEvidence is never parsed (normalizeEvidenceInput hands it
      // back as is), so it never replaces a parsed record.
      const at = state.receipts.findIndex(
        (r) => canonicalTxKey(r.networkId, r.txHash) === key && (r.intentId === intent.intentId || (!isSample && !isSampleReceipt(r)))
      );
      const old = state.receipts[at];
      const sampleOld = old && isSampleReceipt(old);
      const better =
        old &&
        (sampleOld
          ? !isSample
          : old.note &&
            !note &&
            evidence !== parsed &&
            (['recipient', 'contractOrMint', 'expectedAmountAtomic', 'verifiedAmountAtomic'] as const).every((k) => old[k] === receipt[k]));
      if (!isSample && !(better && !sampleOld) && !state.replayGuard.claim(key, intent.intentId)) {
        setStatus(status, 'err', 'Replay blocked: this transaction hash was already claimed by another intent.');
        showOut({ verified: false, status: 'replayed', txKey: key });
        return;
      }
      if (old && !better) {
        setStatus(status, 'info', `Already recorded as ${old.receiptId}${sampleOld ? ' (SAMPLE)' : ''}; no duplicate receipt was added.`);
        showOut({ verified: true, alreadyRecorded: true, receipt: old });
        return;
      }
      if (old) {
        receipt.intentId = old.intentId; // the claim stays with the intent that holds it
        state.receipts[at] = receipt;
      } else state.receipts.push(receipt);
      renderAccountingTable();
      setStatus(
        status,
        isSample ? 'info' : 'ok',
        isSample
          ? `SAMPLE ONLY: receipt ${receipt.receiptId} verified & recorded as a fixture (${receipt.status}, ${receipt.confirmations} confirmations). ` +
              'It is not a real transaction, no chain was consulted, and it is not counted in totals or CSV/JSON exports (the vault and encrypted backup do keep it, flagged SAMPLE).'
          : `Receipt ${receipt.receiptId} verified & recorded (${receipt.status}, ${receipt.confirmations} confirmations) ` +
              `from the evidence you pasted; GhosTip did not contact any chain.${res.caveat ? ` Note: ${res.caveat}` : ''}${old ? ' It replaced the earlier record of this transaction.' : ''}`
      );
      showOut({ verified: true, ...(isSample ? { sample: true } : {}), ...(res.caveat ? { caveat: res.caveat } : {}), receipt });
    } catch (err) {
      const msg = errMsg(err, 'Evidence verification failed.');
      setStatus(status, 'err', msg);
      showOut({ verified: false, error: msg });
    }
  });

  const previewOwnerBtn = $<HTMLButtonElement>('preview-owner-config-btn');
  on($('owner-config-json'), 'input', () => {
    state.previewCfg = null;
    previewOwnerBtn.disabled = true;
  });

  onClick($('validate-owner-config-btn'), () => {
    const status = $('owner-config-status');
    try {
      const parsed = parseSafeJson($<HTMLTextAreaElement>('owner-config-json').value, 'owner config') as MaintainerConfig;
      const res = validateMaintainerConfig(parsed);
      if (!res.valid) {
        state.previewCfg = null;
        previewOwnerBtn.disabled = true;
        setStatus(status, 'err', 'Invalid owner config: ' + res.errors.join(' | '));
        return;
      }
      state.previewCfg = parsed;
      previewOwnerBtn.disabled = false;
      setStatus(status, 'ok', `Valid owner maintainer config (${res.verifiedKeys.length} verified network entries). Production activation still requires owner-signed release deployment.`);
    } catch (err) {
      state.previewCfg = null;
      previewOwnerBtn.disabled = true;
      setStatus(status, 'err', errMsg(err, 'Malformed JSON.'));
    }
  });

  onClick(previewOwnerBtn, () => {
    const status = $('owner-config-status');
    const candidate = state.previewCfg;
    if (!candidate) {
      previewOwnerBtn.disabled = true;
      setStatus(status, 'err', 'Validate an owner maintainer config JSON before previewing.');
      return;
    }
    const res = validateMaintainerConfig(candidate);
    if (!res.valid) {
      state.previewCfg = null;
      previewOwnerBtn.disabled = true;
      setStatus(status, 'err', 'Invalid owner config: ' + res.errors.join(' | '));
      return;
    }
    state.maintCfg = candidate;
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    setStatus(status, 'ok', `Session preview active in memory (${res.verifiedKeys.length} verified network entries). Reloading or resetting restores the disabled default.`);
  });

  onClick($('reset-owner-config-btn'), () => {
    state.maintCfg = DEFAULT_MAINTAINER_CONFIG;
    state.previewCfg = null;
    previewOwnerBtn.disabled = true;
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    setStatus($('owner-config-status'), 'info', 'Reset to disabled default maintainer config (enabled: false, recipients: {}).');
  });

  onClick($('copy-sig-key-btn'), async () => {
    const field = $<HTMLInputElement>('checkout-sig-key');
    if (!field.value) return;
    await copyWithFeedback(field.value, field, $('checkout-sig-key-status'), 'Signer key copied. Compare it with the key the creator gives you.', 'signer key');
  });

  onClick($('uri-verify-btn'), () => {
    const res = parsePaymentUri($<HTMLInputElement>('uri-verify-input').value);
    $('uri-verify-output').textContent = pretty(res);
    renderUriInspection($('uri-verify-summary'), res);
  });

  onClick($('export-csv-btn'), () => downloadTextFile('ghostip-receipts.csv', exportReceiptsCsv(state.receipts), 'text/csv;charset=utf-8'));
  onClick($('export-tax-csv-btn'), () => downloadTextFile('ghostip-tax-ledger.csv', exportTaxLedgerCsv(state.receipts), 'text/csv;charset=utf-8'));
  onClick($('export-json-btn'), () => downloadTextFile('ghostip-receipts.json', pretty(state.receipts.filter((r) => !isSampleReceipt(r))), 'application/json'));

  $('save-idb-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (vaultBlocked(status, { crypto: true, idb: true })) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      const expectedRev = state.vaultRev ?? (await vault.peekRevision());
      const res = await vault.save(buildVaultPayload(), pass, expectedRev);
      state.vaultRev = res.revision;
      setStatus(status, 'ok', `Saved encrypted browser vault (revision ${res.revision}, AES-256-GCM + PBKDF2-600k).`);
    } catch (err) {
      const m = errMsg(err, 'Failed to save encrypted browser vault.');
      setStatus(status, 'err', err instanceof VaultConflictError ? err.message : (explainStorageError(err, 'save') ?? m));
      if (/passphrase/i.test(m)) $<HTMLInputElement>('vault-passphrase').focus();
    }
  });

  $('load-idb-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (vaultBlocked(status, { crypto: true, idb: true })) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      const loaded = await vault.load(pass);
      if (!loaded) {
        setStatus(status, 'info', 'No encrypted browser vault exists in IndexedDB yet.');
        return;
      }
      state.vaultRev = loaded.revision;
      const warnings = restoreVaultPayload(loaded.data);
      setStatus(
        status,
        warnings.length > 0 ? 'info' : 'ok',
        `Unlocked browser vault revision ${loaded.revision}: restored ${state.receipts.length} receipt(s).` +
          (warnings.length > 0 ? ` Notice: ${warnings.join(' ')}` : '')
      );
    } catch (err) {
      setStatus(
        status,
        'err',
        explainStorageError(err, 'load') ?? 'Vault unlock failed (wrong passphrase or corrupt vault): ' + errMsg(err, '')
      );
    }
  });

  $('clear-idb-vault-btn').addEventListener('click', async () => {
    const status = $('vault-status');
    if (vaultBlocked(status, { idb: true })) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      await vault.clear();
      state.vaultRev = undefined;
      setStatus(status, 'info', 'Cleared encrypted IndexedDB browser vault.');
    } catch (err) {
      setStatus(status, 'err', explainStorageError(err, 'clear') ?? errMsg(err, 'Failed to clear browser vault.'));
    }
  });

  onClick($('export-encrypted-vault-btn'), async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (vaultBlocked(status, { crypto: true })) return;
    try {
      const enc = await encryptDashboardState(buildVaultPayload(), pass);
      downloadTextFile('ghostip-encrypted-vault.v1.json', pretty(enc), 'application/json');
      setStatus(status, 'ok', 'Downloaded AES-256-GCM encrypted local backup.');
    } catch (err) {
      const m = errMsg(err, 'Encryption failed.');
      setStatus(status, 'err', explainStorageError(err) ?? m);
      if (/passphrase/i.test(m)) $<HTMLInputElement>('vault-passphrase').focus();
    }
  });

  on($<HTMLInputElement>('import-encrypted-vault-input'), 'change', async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (!file || vaultBlocked(status, { crypto: true })) return;
    try {
      const blob = parseSafeJson(await file.text(), 'encrypted backup') as EncryptedDashboardBlob;
      const dec = await decryptDashboardState<unknown>(blob, pass);
      const warnings = restoreVaultPayload(dec);
      setStatus(
        status,
        warnings.length > 0 ? 'info' : 'ok',
        `Restored ${state.receipts.length} receipts from encrypted backup.` +
          (warnings.length > 0 ? ` Notice: ${warnings.join(' ')}` : '')
      );
    } catch (err) {
      setStatus(
        status,
        'err',
        explainStorageError(err) ?? 'Decryption failed (wrong passphrase or tampered backup): ' + errMsg(err, '')
      );
    }
  });

  // Memberships & Campaigns interactive demos
  const MEMBERSHIP_SAMPLE_NOTE =
    'Example credential for a made-up supporter ("supporter-01", USDC on Ethereum, a fake receipt hash). Only the tier name and pass type come from the form. It is signed with this tab\'s session key (the same key Sign Profile uses) and is not real membership data.';
  const issueDemoCred = (kp: CreatorKeypair, passType: 'prepaid' | 'gift' | 'lifetime', perks: string[]): SupporterCredential => {
    const tier = createMembershipTier({
      id: 'tier-1',
      name: $<HTMLInputElement>('tier-name').value || 'Founding Supporter',
      assetId: 'USDC',
      networkId: 'eip155:1',
      minAmountDecimal: '10',
      durationDays: 30,
      perks,
    });
    const cred = issueSupporterCredential({
      tier,
      passType,
      supporterHandle: 'supporter-01',
      publicBadgeOptIn: false,
      receiptTxHash: '0x' + 'e'.repeat(64),
      creatorPrivateKeyHex: kp.privateKeyHex,
    });
    state.cred = cred;
    state.credKey = kp.publicKeyHex;
    return cred;
  };

  onClick($('issue-cred-btn'), () => {
    const kp = (state.keys ??= generateCreatorKeypair());
    const passType = ($<HTMLSelectElement>('tier-pass-type').value || 'prepaid') as 'prepaid' | 'gift' | 'lifetime';
    const cred = issueDemoCred(kp, passType, ['Early downloads', 'Encrypted newsletter']);
    const verified = verifySupporterCredential(cred, kp.publicKeyHex);
    showSample('membership-output', MEMBERSHIP_SAMPLE_NOTE, { verified, credential: cred });
  });

  onClick($('revoke-cred-btn'), () => {
    const kp = (state.keys ??= generateCreatorKeypair());
    const cred =
      state.cred && state.credKey === kp.publicKeyHex
        ? state.cred
        : issueDemoCred(kp, 'prepaid', ['Early downloads']);
    const rev = createRevocationEntry(cred.credentialId, 'Creator-initiated membership revocation', kp.privateKeyHex);
    const reVerified = verifySupporterCredential(cred, kp.publicKeyHex, [rev]);
    showSample('membership-output', MEMBERSHIP_SAMPLE_NOTE, { credentialId: cred.credentialId, revocation: rev, verifiedAfterRevocation: reVerified });
  });

  onClick($('encrypt-newsletter-btn'), async () => {
    if (!detectCapabilities().subtleCrypto) {
      showToolOutput('membership-output', explainStorageError(null) ?? '', 'info');
      return;
    }
    try {
      const supporterKp = generateMessagingKeypair();
      const plaintext = $<HTMLTextAreaElement>('newsletter-secret').value;
      const envelope = await encryptForSupporter(plaintext, supporterKp.publicKeyHex, 'ghostip-newsletter-v1');
      const roundtrip = await decryptBySupporter(envelope, supporterKp.privateKeyHex);
      showToolOutput(
        'membership-output',
        sampleResult(
          'DEMO with a throwaway key: the message was encrypted to a supporter key made just now and discarded after the round-trip check, so nobody can decrypt this envelope. It shows the format only; it does not deliver anything to a real supporter.',
          { cipher: envelope.cipher, decryptedRoundtripMatches: roundtrip === plaintext, envelope }
        ),
        'ok',
        'Demo with a throwaway key.'
      );
    } catch (err) {
      showToolOutput('membership-output', explainStorageError(err) ?? errMsg(err, 'Newsletter encryption failed.'), 'err');
    }
  });

  toolButton('download-ics-btn', 'membership-output', 'Could not build recurring reminder.', () => {
    const nameCheck = validateStudioTextField('studio-name');
    if (!nameCheck.ok) {
      revealAndFocus('studio-name', true);
      showToolOutput('membership-output', nameCheck.error ?? 'Refused potential secret material in creator name.', 'err');
      return;
    }
    const rem = buildManualRecurringReminder({
      creatorName: $<HTMLInputElement>('studio-name').value || 'Creator',
      assetId: studioAsset.value as AssetId,
      networkId: studioNetwork.value,
      amountDecimal: $<HTMLInputElement>('studio-default-amount').value || '0.01',
      cadenceDays: 30,
    });
    downloadTextFile('ghostip-manual-reminder.ics', rem.icsCalendar, 'text/calendar;charset=utf-8');
    showToolOutput('membership-output', `${rem.notice}\nNext due: ${rem.nextDueIso}`);
  });

  toolButton('obs-alert-btn', 'membership-output', 'Could not build OBS alert payload.', () => {
    const alert = createObsAlertPayload({
      relayUrl: 'ws://127.0.0.1:4455',
      supporterLabel: 'PrivacySupporter',
      assetId: studioAsset.value as AssetId,
      amountDecimal: $<HTMLInputElement>('studio-default-amount').value || '0.01',
      message: 'Thanks for shipping open-source privacy tools!',
    });
    showSample('membership-output', 'Example alert with a made-up supporter label and message; only the coin and amount come from the Studio. The relay address is this computer only (localhost): nothing is sent anywhere.', { ...alert });
  });

  const CAMPAIGN_SAMPLE_NOTE =
    'Fixed example (a made-up campaign, recipients, ids and one-off voter keys). Nothing here reads your form and none of it is your campaign. Do not copy these addresses or ids anywhere.';

  toolButton('run-split-btn', 'campaign-output', 'Split failed.', () => {
    const total = BigInt($<HTMLInputElement>('split-amount').value.trim() || '1000000');
    const splits = splitAmountExact(total, [
      { recipient: 'Primary Creator', shareBps: 7000 },
      { recipient: 'Collaborator', shareBps: 3000 },
    ]);
    showSample('campaign-output', 'Example 70/30 split between made-up recipients ("Primary Creator", "Collaborator"); only the total comes from the form.', {
      splits: splits.map((s) => ({ ...s, amountAtomic: s.amountAtomic.toString() })),
    });
  });

  toolButton('run-qf-btn', 'campaign-output', 'QF failed.', () => {
    const pool = BigInt($<HTMLInputElement>('qf-pool').value.trim() || '10000');
    const res = calculateQuadraticFunding({
      matchingPoolAtomic: pool,
      requireVerifiedCredential: true,
      perContributorCapAtomic: 1000n,
      contributions: [
        ...[1, 2, 3, 4].map((n) => ({ projectId: 'Community-Privacy-Tools', contributorId: `u${n}`, amountAtomic: 25n, verifiedCredential: true })),
        { projectId: 'Single-Whale-Campaign', contributorId: 'w1', amountAtomic: 100n, verifiedCredential: true },
        { projectId: 'Single-Whale-Campaign', contributorId: 'sybil-bot', amountAtomic: 100n, verifiedCredential: false },
      ],
    });
    const readable: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.allocations)) readable[k] = v.toString();
    showSample('campaign-output', 'Example matching round with made-up projects and contributors; only the pool size comes from the form.', {
      allocationsAtomic: readable,
      excludedSybilCount: res.excludedSybilCount,
    });
  });

  onClick($('run-campaign-btn'), () => {
    const campaign = createCampaign({
      id: 'camp-audit-2026',
      title: 'Tor & Cryptography Security Review',
      assetId: 'USDC',
      networkId: 'eip155:1',
      goalDecimal: '1000',
      deadlineIso: '2027-06-01T00:00:00Z',
      recipients: [
        { label: 'Core Maintainer', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', shareBps: 7000 },
        { label: 'Security Reviewer', address: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', shareBps: 3000 },
      ],
      milestones: [
        { id: 'm1', title: 'Threat model & fuzzing', targetDecimal: '400' },
        { id: 'm2', title: 'Full external audit report', targetDecimal: '1000' },
      ],
    });
    const progress = evaluateCampaignProgress(campaign, ['450000000', '600000000']);
    showSample('campaign-output', CAMPAIGN_SAMPLE_NOTE, { campaign, progress });
  });

  onClick($('run-vote-btn'), () => {
    const v1 = generateCreatorKeypair();
    const v2 = generateCreatorKeypair();
    const b1 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b1Dup = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'reject-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b2 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v2.privateKeyHex });
    const tally = tallySignedVotes('camp-audit-2026', [b1, b1Dup, b2], [v1.publicKeyHex, v2.publicKeyHex]);
    showSample('campaign-output', CAMPAIGN_SAMPLE_NOTE, { tally });
  });

  onClick($('run-bounty-btn'), () => {
    const b0 = createBounty({
      id: 'bounty-tor-qa',
      title: 'Tor Browser & I2P Eepsite Verification',
      assetId: 'BTC',
      networkId: BTC_MAINNET,
      rewardDecimal: '0.025',
    });
    const b1 = advanceBounty(b0, 'claimed', 'qa-contributor-1');
    const b2 = advanceBounty(b1, 'verified');
    showSample('campaign-output', CAMPAIGN_SAMPLE_NOTE, { initial: b0, verified: b2 });
  });

  onClick($('check-escrow-btn'), () => {
    const sc = createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
    const ms = createEscrowPolicy({
      mode: 'non-custodial-multisig-2of3',
      assetId: 'BTC',
      networkId: BTC_MAINNET,
      signers: ['creator-xpub', 'supporter-rep-xpub', 'independent-arbiter-xpub'],
    });
    showSample('campaign-output', CAMPAIGN_SAMPLE_NOTE, { smartContractPolicy: sc, multisigPolicy: ms });
  });

  // Privacy & ZK Lab
  onClick($('eval-privacy-btn'), () => {
    const profile = $<HTMLSelectElement>('priv-profile-select').value as PrivacyProfileLevel;
    const mode = $<HTMLSelectElement>('priv-transport-mode').value as TransportPolicyMode;
    const endpoint = $<HTMLInputElement>('priv-endpoint-input').value.trim();
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const hostedOnTorOrI2p = isValidTorV3OnionHost(location.hostname) || isValidI2pHost(location.hostname);
    const evalRes = evaluatePrivacyProfile({
      profile,
      assetId,
      networkId,
      // Derived from the page's real address. The Transport Policy menu only describes which RPC endpoints the lab
      // would accept; it cannot make a clearnet page anonymous.
      hostedOnTorOrI2p,
    });
    const endpointRes = validateTransportEndpoint(endpoint, mode);
    showJson('privacy-output', {
      pageHost: { hostname: location.hostname, onionOrI2p: hostedOnTorOrI2p },
      privacyProfile: evalRes,
      endpointPolicy: endpointRes,
    });
  });

  onClick($('gen-nostr-btn'), () => {
    const textCheck = validateStudioTextFields();
    if (!textCheck.ok && textCheck.fieldId) {
      revealAndFocus(textCheck.fieldId, true);
      showToolOutput('privacy-output', textCheck.error ?? 'Refused potential secret material.', 'err');
      return;
    }
    const { event } = createSignedNostrProfileEvent({
      name: $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator',
      about: $<HTMLTextAreaElement>('studio-bio').value.trim(),
      ghostipUrl: $<HTMLInputElement>('studio-origin').value.trim() || ownHostedBase(),
    });
    const verified = verifyNostrEvent(event);
    showToolOutput(
      'privacy-output',
      pretty({
        DEMO: 'Signed with a throwaway Nostr key that was discarded as soon as this event was made. The event is not tied to any identity you hold and cannot be published from this page (it makes no network requests). To publish a real profile, sign with your own key in a Nostr client.',
        bip340SchnorrVerified: verified,
        event,
      }),
      'ok',
      'Demo with a throwaway key.'
    );
  });

  onClick($('check-privacy-contracts-btn'), () => {
    const ghostpay = createGhostPayAdapterV1();
    const pir = describePirDiscoveryInterface();
    showJson('privacy-output', {
      ghostPayAdapter: {
        schema: ghostpay.schema,
        connected: ghostpay.connected,
        isolationPolicy: ghostpay.isolationPolicy,
        boundary: ghostpay.describeIntegrationBoundary(),
      },
      pirDiscovery: pir,
    });
  });

  toolButton('run-zk-threshold-btn', 'zk-output', 'ZK proof failed (amount must be >= threshold).', () => {
    const [amt, min] = zkInputs();
    const commit = createPedersenCommitment(amt);
    const proof = proveTierThreshold(commit, min, 16, 'ghostip-browser-zk-tier');
    const verified = verifyTierThreshold(commit.commitmentHex, min, proof, 'ghostip-browser-zk-tier');
    showJson('zk-output', {
      protocol: 'Pedersen + 16-bit CDS OR Sigma Proof (secp256k1)',
      commitmentHex: commit.commitmentHex,
      tierMinimum: min.toString(),
      zeroKnowledgeVerified: verified,
      revealedSecretAmount: false,
    });
  });

  toolButton('run-zk-balance-btn', 'zk-output', 'Balance ZK proof failed.', () => {
    const [amt, min] = zkInputs();
    const c1 = createPedersenCommitment(amt);
    const c2 = createPedersenCommitment(500n);
    const totalOut1 = createPedersenCommitment(amt + 200n);
    const totalOut2 = createPedersenCommitment(300n);
    const consProof = proveConservation([c1, c2], [totalOut1, totalOut2], 'browser-conservation');
    const consVerified = verifyConservation(
      [c1.commitmentHex, c2.commitmentHex],
      [totalOut1.commitmentHex, totalOut2.commitmentHex],
      consProof,
      'browser-conservation'
    );
    const balProof = proveBalanceThreshold([c1, c2], min, 16, 'browser-balance');
    const balVerified = verifyBalanceThreshold([c1.commitmentHex, c2.commitmentHex], min, balProof, 'browser-balance');
    showJson('zk-output', {
      protocol: 'Homomorphic Pedersen Conservation + Proof-of-Funds Threshold',
      conservationVerified: consVerified,
      balanceThresholdVerified: balVerified,
      commitmentCount: 2,
      minRequiredTotal: min.toString(),
    });
  });

  onClick($('run-zk-vote-btn'), () => {
    const sk1 = randomSecpScalarHex();
    const sk2 = randomSecpScalarHex();
    const sk3 = randomSecpScalarHex();
    const leaves = [sk1, sk2, sk3].map((k) => proveAnonymousVote.deriveMemberLeaf(k));
    const root = buildMerkleRoot(leaves);
    const proof = proveAnonymousVote({
      secretKeyHex: sk2,
      memberLeaves: leaves,
      campaignId: 'campaign-2026-q4',
      choice: 'approve-milestone',
    });
    const verified = verifyAnonymousVote(proof, root, 'campaign-2026-q4');
    showJson('zk-output', {
      protocol: 'Campaign-Scoped LSAG Ring Signature (secp256k1)',
      ringSize: leaves.length,
      merkleRoot: root,
      nullifierHex: proof.nullifierHex,
      verified,
    });
  });

  onClick($('check-fhe-gate-btn'), () => {
    const gate = createFheCapabilityGate();
    showJson('zk-output', {
      schema: gate.schema,
      qualified: gate.qualified,
      status: gate.status,
      note: 'GhosTip fails closed instead of fabricating FHE confidentiality in static browser mode.',
    });
  });

  hydrateFromUrl();
  window.addEventListener('hashchange', () => {
    openDisclosureForHash();
    if (location.hash.includes('=')) hydrateFromUrl(true);
  });
  openDisclosureForHash();
}

init();
