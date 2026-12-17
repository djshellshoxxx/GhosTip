import { hex } from '@scure/base';
import {
  ASSETS,
  ASSET_DUST_MIN_ATOMIC,
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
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
  detectWalletCapabilities,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
  getAdapter,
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
  verifyChainEvidence,
  type ChainEvidence,
} from '../../packages/receipts/index.ts';
import { explainAmountProblem, parseAmountAtomic } from './amounts.ts';
import {
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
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
  generateAllEmbeds,
  generateQrSvg,
  generateSignedBadgeSvg,
  selectQrPayload,
  type GeneratedEmbeds,
} from '../../packages/embed/index.ts';
import {
  EncryptedLocalVault,
  VaultConflictError,
  createIndexedDbVaultStorage,
  decryptDashboardState,
  encryptDashboardState,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
  summarizeAccounting,
  t,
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
  mountSafeSvg,
  networkBadge,
  renderReviewList,
  setQrCaption,
  setStatus,
  showNoQr,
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

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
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
    const opt = document.createElement('option');
    opt.value = item.value;
    opt.textContent = item.label;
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
  if (invalid) el.setAttribute('aria-invalid', 'true');
  el.focus();
}

function networkBadgeFor(networkId: string): NetworkBadge {
  return networkBadge(getNetwork(networkId)?.testnet === true);
}

function renderNetworkBadge(nameEl: HTMLElement, badgeEl: HTMLElement, networkId: string): void {
  nameEl.textContent = getNetwork(networkId)?.name ?? networkId;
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
    ([netId, coins]) => `${getNetwork(netId)?.name ?? netId} (${Array.from(coins).join(', ')})`
  );
  return out.length > 4 ? [...out.slice(0, 4), `${out.length - 4} more`] : out;
}

/** Human "what is wrong and what to do" text for a rejected destination address. */
function explainAddressProblem(assetId: AssetId, networkId: string, address: string, raw: string | undefined): string {
  const assetName = getAsset(assetId)?.name ?? assetId;
  const netName = getNetwork(networkId)?.name ?? networkId;
  const technical = raw ?? 'Address failed network or checksum validation.';
  let msg: string;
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

const targetKey = (assetId: string, networkId: string, address: string): string => `${assetId}|${networkId}|${address}`;

/**
 * W1 adds ReceivingTarget.requireDestinationTag (fail-closed for exchange/custodial XRP deposits). The flag is attached
 * with a spread so this compiles against older packages too; older validators simply ignore it.
 */
function withRequireTag<T extends object>(target: T, required: boolean): T {
  return required ? ({ ...target, requireDestinationTag: true } as T) : target;
}

function studioRequireTag(assetId: string): boolean {
  return assetId === 'XRP' && $<HTMLInputElement>('studio-require-tag').checked;
}

/** Remembers (or forgets) that a receiving address needs a tag. Kept out of signed profile data and saved in the encrypted vault. */
function rememberRequireTag(assetId: string, networkId: string, address: string, required: boolean): void {
  const key = targetKey(assetId, networkId, address);
  if (required) state.requireTagTargets.add(key);
  else state.requireTagTargets.delete(key);
}

const isTagRequired = (assetId: string, networkId: string, address: string): boolean =>
  state.requireTagTargets.has(targetKey(assetId, networkId, address));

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
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const decimals = getSupportedPair(assetId, networkId)?.decimals ?? 8;
  for (const value of parsed.values) {
    try {
      parseAmountAtomic(value, decimals, assetId, networkId);
    } catch (err) {
      return { error: `Preset ${value.slice(0, 24)}: ${explainAmountProblem(value, decimals, err instanceof Error ? err.message : '', { assetId, networkId })}` };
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
  input.removeAttribute('aria-invalid');
  const res = readStudioPresets();
  if (res.error) {
    input.setAttribute('aria-invalid', 'true');
    setStatus(fb, 'err', res.error);
    return false;
  }
  setStatus(fb, 'muted', '');
  return true;
}

function validateStudioAmountLive(): boolean {
  const input = $<HTMLInputElement>('studio-default-amount');
  const fb = $('studio-amount-feedback');
  input.removeAttribute('aria-invalid');
  const raw = input.value.trim();
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  if (raw === '') {
    setStatus(fb, 'muted', '');
    return true;
  }
  const decimals = getSupportedPair(assetId, networkId)?.decimals ?? 8;
  try {
    parseAmountAtomic(raw, decimals, assetId, networkId);
    setStatus(fb, 'muted', '');
    return true;
  } catch (err) {
    input.setAttribute('aria-invalid', 'true');
    setStatus(fb, 'err', explainAmountProblem(raw, decimals, err instanceof Error ? err.message : '', { assetId, networkId }));
    return false;
  }
}

const ALL_ASSET_IDS = Object.keys(ASSETS) as AssetId[];

interface PersistedVaultPayload {
  schema: 'ghostip.dashboard.v1';
  receipts: ReceiptRecord[];
  signedProfile: SignedCreatorProfile | null;
  profileTargets: CreatorTarget[];
  replayClaims: Array<[string, string]>;
  /** Optional (older vaults lack it): XRP receiving addresses flagged "destination tag required". */
  requireTagKeys?: string[];
}

interface AppState {
  locale: string;
  activeEmbedTab: keyof Pick<
    GeneratedEmbeds,
    | 'styledHtmlCard'
    | 'plainHtmlButton'
    | 'wordpressBlock'
    | 'markdownReadme'
    | 'hugoJekyllSnippet'
    | 'iframeWidget'
    | 'standaloneHtmlFile'
  >;
  lastEmbeds: GeneratedEmbeds | null;
  creatorKeypair: CreatorKeypair | null;
  signedProfile: SignedCreatorProfile | null;
  profileTargets: CreatorTarget[];
  lastIssuedCredential: SupporterCredential | null;
  lastCredentialIssuerPubHex: string | null;
  vaultRevision: number | undefined;
  activeCheckoutTarget: {
    name: string;
    bio: string;
    assetId: AssetId;
    networkId: string;
    address: string;
    destinationTag?: string;
    signedVerified: boolean;
  };
  lastIntent: DonationIntent | null;
  lastPaymentReq: PaymentRequest | null;
  sendingWalletTx: boolean;
  sendingMaintainerTx: boolean;
  validatedPreviewMaintainerConfig: MaintainerConfig | null;
  maintainerConfig: MaintainerConfig;
  receipts: ReceiptRecord[];
  replayGuard: ReplayGuard;
  /** targetKey() values of XRP addresses flagged as "destination tag required". */
  requireTagTargets: Set<string>;
}

const state: AppState = {
  locale: 'en',
  activeEmbedTab: 'styledHtmlCard',
  lastEmbeds: null,
  creatorKeypair: null,
  signedProfile: null,
  profileTargets: [],
  lastIssuedCredential: null,
  lastCredentialIssuerPubHex: null,
  vaultRevision: undefined,
  activeCheckoutTarget: {
    name: 'Independent Creator',
    bio: 'Building open-source, privacy-respecting technology.',
    assetId: 'BTC',
    networkId: 'bip122:000000000019d6689c085ae165831e93',
    address: '',
    signedVerified: false,
  },
  lastIntent: null,
  lastPaymentReq: null,
  sendingWalletTx: false,
  sendingMaintainerTx: false,
  validatedPreviewMaintainerConfig: null,
  maintainerConfig: DEFAULT_MAINTAINER_CONFIG,
  receipts: [],
  replayGuard: new ReplayGuard(),
  requireTagTargets: new Set<string>(),
};

function isTargetSignedVerified(
  target: { assetId: AssetId; networkId: string; address: string; destinationTag?: string },
  name?: string,
  bio?: string
): boolean {
  if (!state.signedProfile) return false;
  if (!verifySignedProfile(state.signedProfile).valid) return false;
  if (name !== undefined && cleanDisplayText(state.signedProfile.profile.name, 80) !== cleanDisplayText(name, 80)) return false;
  if (bio !== undefined && cleanDisplayText(state.signedProfile.profile.bio, 280) !== cleanDisplayText(bio, 280)) return false;
  const targetVal = validateDestination(target.assetId, target.networkId, {
    address: target.address,
    destinationTag: target.destinationTag,
  });
  const targetRawTag = targetVal.embeddedDestinationTag ?? target.destinationTag?.trim();
  const targetTag = targetRawTag !== undefined && targetRawTag !== '' ? String(targetRawTag) : undefined;
  return state.signedProfile.profile.targets.some((t) => {
    const tVal = validateDestination(t.assetId, t.networkId, {
      address: t.address,
      destinationTag: t.destinationTag,
      memo: t.memo,
    });
    const tRawTag = tVal.embeddedDestinationTag ?? t.destinationTag;
    const tEffectiveTag = tRawTag !== undefined && tRawTag !== '' ? String(tRawTag) : undefined;
    return (
      t.assetId === target.assetId &&
      t.networkId === target.networkId &&
      t.address === target.address &&
      tEffectiveTag === targetTag
    );
  });
}

function renderStudioTargetsList(): void {
  const wrap = $('studio-targets-list');
  wrap.replaceChildren();
  for (let i = 0; i < state.profileTargets.length; i++) {
    const tgt = state.profileTargets[i]!;
    const row = document.createElement('div');
    row.className = 'target-chip';
    const label = document.createElement('span');
    const netName = getNetwork(tgt.networkId)?.name ?? tgt.networkId;
    label.textContent = `${tgt.assetId} (${netName}): ${tgt.address}${tgt.destinationTag ? ` [Tag ${tgt.destinationTag}]` : ''}`;
    const rmBtn = document.createElement('button');
    rmBtn.type = 'button';
    rmBtn.className = 'button small';
    rmBtn.textContent = 'Remove';
    rmBtn.addEventListener('click', () => {
      state.profileTargets.splice(i, 1);
      renderStudioTargetsList();
      clearGeneratedOutputs();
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
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const pair = getSupportedPair(assetId, networkId);
  const infoEl = $('studio-contract-info');
  const tagWrap = $('studio-tag-wrap');

  if (pair?.contractOrMint) {
    infoEl.textContent = `Allowlisted ${pair.namespace.toUpperCase()} contract/mint (${pair.decimals} decimals): ${pair.contractOrMint}`;
    infoEl.classList.remove('hidden');
  } else {
    infoEl.textContent = '';
    infoEl.classList.add('hidden');
  }

  if (assetId === 'XRP') {
    tagWrap.classList.remove('hidden');
  } else {
    // Destination tags exist only on the XRP Ledger: a leftover value must never travel with another coin.
    tagWrap.classList.add('hidden');
    const tagInput = $<HTMLInputElement>('studio-tag');
    tagInput.value = '';
    tagInput.removeAttribute('aria-invalid');
    $<HTMLInputElement>('studio-require-tag').checked = false;
  }
  renderNetworkBadge($('studio-net-name'), $('studio-network-badge'), networkId);

  const amtInput = $<HTMLInputElement>('studio-default-amount');
  if (amtInput.dataset.userEdited !== '1') {
    amtInput.value = getAsset(assetId)?.isStablecoin ? '10' : '0.01';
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
  note.classList.toggle('hidden', text === '');
}

function validateStudioAddressLive(): { valid: boolean; normalizedAddress?: string; destinationTag?: number } {
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const addressInput = $<HTMLInputElement>('studio-address');
  const tagInput = $<HTMLInputElement>('studio-tag');
  const address = addressInput.value.trim();
  const destinationTag = studioTagFor(assetId);
  const requireTag = studioRequireTag(assetId);
  const fb = $('studio-addr-feedback');
  const tagFb = $('studio-tag-feedback');
  addressInput.removeAttribute('aria-invalid');
  tagInput.removeAttribute('aria-invalid');
  setStatus(tagFb, 'muted', '');

  if (!address) {
    setStatus(fb, 'muted', 'Select a coin and paste a public address for an immediate checksum and network check.');
    return { valid: false };
  }

  const res = validateDestination(assetId, networkId, withRequireTag({ address, destinationTag }, requireTag));
  if (!res.valid) {
    const tagProblem = assetId === 'XRP' && /destination tag/i.test(res.error ?? '');
    (tagProblem ? tagInput : addressInput).setAttribute('aria-invalid', 'true');
    if (tagProblem) {
      // The address itself may be fine: say so, and put the tag message where the tag field's aria-describedby points.
      setStatus(fb, 'muted', 'The address is accepted. The destination tag below needs attention.');
      setStatus(tagFb, 'err', explainAddressProblem(assetId, networkId, address, res.error));
    } else {
      setStatus(fb, 'err', explainAddressProblem(assetId, networkId, address, res.error));
    }
    return { valid: false };
  }

  const netName = getNetwork(networkId)?.name ?? networkId;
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

function renderActiveEmbedTab(): void {
  const out = $<HTMLTextAreaElement>('embed-code-output');
  for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'))) {
    const isSelected = btn.dataset.embedTab === state.activeEmbedTab;
    btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
    btn.tabIndex = isSelected ? 0 : -1;
    if (isSelected) $('embed-panel').setAttribute('aria-labelledby', btn.id);
  }
  if (!state.lastEmbeds) {
    out.value = '';
    return;
  }
  out.value = state.lastEmbeds[state.activeEmbedTab];
}

const QR_PLACEHOLDER = 'QR code will appear here after validating your public address.';

/** Puts the QR preview, its caption and the warnings back to their empty state. */
function resetEmbedPreview(): void {
  const qrWrap = $('embed-qr-preview');
  qrWrap.replaceChildren();
  const hint = document.createElement('span');
  hint.className = 'muted small-text';
  hint.textContent = QR_PLACEHOLDER;
  qrWrap.appendChild(hint);
  $('embed-qr-caption').replaceChildren();
  $('embed-warnings').replaceChildren();
  $('embed-summary').classList.add('hidden');
  $('embed-empty-hint').classList.remove('hidden');
}

/**
 * The generated code, QR, summary and downloads describe the form AS IT WAS when "Generate Widget" was pressed. When any
 * input changes they stop being true, so they are removed (and the person is told) instead of staying copyable.
 */
function clearGeneratedOutputs(why = 'You changed the form'): void {
  if (!state.lastEmbeds) return;
  state.lastEmbeds = null;
  renderActiveEmbedTab();
  resetEmbedPreview();
  setStatus(
    $('embed-status'),
    'info',
    `${why}, so the code, QR code and downloads from before were cleared (they would no longer match). Press "Generate Widget" again.`
  );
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

  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const address = $<HTMLInputElement>('studio-address').value.trim();
  const destinationTag = studioTagFor(assetId);
  const requireTag = studioRequireTag(assetId);
  const creatorName = $<HTMLInputElement>('studio-name').value.trim();
  const bio = $<HTMLTextAreaElement>('studio-bio').value.trim();
  const defaultAmountDecimal = $<HTMLInputElement>('studio-default-amount').value.trim();
  const accentColor = $<HTMLInputElement>('studio-accent').value;
  const hostedOrigin = $<HTMLInputElement>('studio-origin').value.trim();
  const themeVal = $<HTMLSelectElement>('theme-select').value;
  const embedTheme = themeVal === 'paper-light' ? 'light' : themeVal === 'high-contrast' ? 'high-contrast' : 'dark';
  const presetRead = readStudioPresets();
  const presets = presetRead.values;

  try {
    if (presetRead.error) {
      validateStudioPresetsLive();
      throw new FormProblem(`Suggested preset amounts: ${presetRead.error}`, 'studio-presets');
    }
    const valCheck = validateDestination(assetId, networkId, withRequireTag({ address, destinationTag }, requireTag));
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
    const normTag = valCheck.embeddedDestinationTag !== undefined ? String(valCheck.embeddedDestinationTag) : destinationTag;
    rememberRequireTag(assetId, networkId, valCheck.normalizedAddress, requireTag);
    const useSigned = isTargetSignedVerified(
      { assetId, networkId, address: valCheck.normalizedAddress, destinationTag: normTag },
      creatorName,
      bio
    );
    const extraTargets = state.profileTargets.filter(
      (t) =>
        !(
          t.assetId === assetId &&
          t.networkId === networkId &&
          t.address === valCheck.normalizedAddress &&
          (t.destinationTag ?? undefined) === (normTag ?? undefined)
        )
    );

    const embeds = generateAllEmbeds({
      creatorName,
      bio,
      assetId,
      networkId,
      target: withRequireTag({ address: valCheck.normalizedAddress, destinationTag: normTag }, requireTag),
      defaultAmountDecimal,
      presets,
      accentColor,
      theme: embedTheme,
      hostedOrigin,
      includeQr: true,
      signedProfile: useSigned ? state.signedProfile! : undefined,
      extraTargets: extraTargets.map((t) => withRequireTag(t, isTagRequired(t.assetId, t.networkId, t.address))),
    });
    state.lastEmbeds = embeds;
    renderActiveEmbedTab();
    const qrPlan = planQr(!embeds.qrAddressOnly && embeds.walletUri !== undefined, getNetwork(networkId)?.testnet === true, embeds.destinationTag, embeds.networkName);
    if (qrPlan.kind === 'none') {
      showNoQr(qrWrap, $('embed-qr-caption'), qrPlan.reason);
    } else {
      mountSafeSvg(qrWrap, embeds.qrSvg);
      qrWrap.querySelector('svg')?.setAttribute('aria-describedby', 'embed-qr-caption');
      setQrCaption($('embed-qr-caption'), qrPlan.kind === 'payload' ? (embeds.walletUri ?? embeds.normalizedAddress) : embeds.normalizedAddress, {
        addressOnly: qrPlan.kind === 'address-only',
        destinationTag: embeds.destinationTag,
      });
    }
    warningsEl.replaceChildren();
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
    if (embeds.contractOrMint) summaryRows.push({ label: 'Token contract', value: embeds.contractOrMint, code: true });
    summaryRows.push({
      label: 'Suggested amount',
      value: `${defaultAmountDecimal || (getAsset(assetId)?.isStablecoin ? '10' : '0.01')} ${embeds.assetId}`,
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
        ' Review the summary, then copy your code.'
    );
  } catch (err) {
    state.lastEmbeds = null;
    renderActiveEmbedTab();
    resetEmbedPreview();
    if (err instanceof FormProblem) {
      setStatus(statusEl, 'err', err.message);
      revealAndFocus(err.fieldId, true);
      return;
    }
    const raw = err instanceof Error ? err.message : 'Widget generation failed.';
    const failure = /amount|decimal|fractional/i.test(raw)
      ? explainAmountProblem(
          defaultAmountDecimal,
          getSupportedPair(assetId, networkId)?.decimals ?? 8,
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
  const assetId = $<HTMLSelectElement>('donate-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('donate-network').value;
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  const asset = getAsset(assetId);
  if (!pair || !net || !asset) return;

  const amtRaw = $<HTMLInputElement>('donate-amount').value.trim();
  const maintCheckbox = $<HTMLInputElement>('maintainer-checkbox');
  const maintStatus = $('maintainer-status-box');

  const cfgCheck = validateMaintainerConfig(state.maintainerConfig);
  const maintReady = Boolean(
    cfgCheck.valid && state.maintainerConfig.enabled && state.maintainerConfig.recipients[pair.key]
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
    amountInput.setAttribute('aria-invalid', 'true');
    setStatus(amountFb, 'err', explainAmountProblem(amtRaw, pair.decimals, technical, { assetId, networkId }));
  } else if (creatorAtomic === null) {
    amountInput.setAttribute('aria-invalid', 'true');
    setStatus(amountFb, 'err', 'Enter how much you want to send, for example 0.01');
  } else {
    amountInput.removeAttribute('aria-invalid');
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

/** Recipient the checkout would pay for the currently selected coin and network. */
function resolveCheckoutRecipient(
  assetId: AssetId,
  networkId: string
): { address: string; destinationTag: string | undefined; requireDestinationTag: boolean } {
  // Only fall back to studio-address if studio currently targets the exact same asset+network
  const studioMatches =
    $<HTMLSelectElement>('studio-asset').value === assetId &&
    $<HTMLSelectElement>('studio-network').value === networkId;
  const usingActiveTarget = Boolean(state.activeCheckoutTarget.address);
  const address = usingActiveTarget
    ? state.activeCheckoutTarget.address
    : (studioMatches ? $<HTMLInputElement>('studio-address').value.trim() : '');
  const destinationTag =
    assetId !== 'XRP'
      ? undefined
      : usingActiveTarget
        ? state.activeCheckoutTarget.destinationTag
        : (studioMatches ? studioTagFor(assetId) : undefined);
  const requireDestinationTag = assetId === 'XRP' && Boolean(address) && (isTagRequired(assetId, networkId, address) || (studioMatches && studioRequireTag(assetId)));
  return { address, destinationTag, requireDestinationTag };
}

/**
 * "Review before you send": recipient, coin, network (with testnet badge), exact amount and fee note, read from the
 * locked PaymentRequest once prepared, otherwise shown as a draft preview of the current selections.
 */
function updateCheckoutReview(): void {
  const assetId = $<HTMLSelectElement>('donate-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('donate-network').value;
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  if (!pair || !net) return;

  const locked = state.lastPaymentReq;
  const lockedIntent = state.lastIntent;
  const stateEl = $('checkout-review-state');
  const rows: ReviewRow[] = [];
  let atomicNote = '';

  const recipient: { address: string; destinationTag: string | undefined } = locked
    ? { address: locked.recipient, destinationTag: locked.destinationTag !== undefined ? String(locked.destinationTag) : undefined }
    : resolveCheckoutRecipient(assetId, networkId);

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
  if (pair.contractOrMint) rows.push({ label: 'Token contract', value: pair.contractOrMint, code: true });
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
  if (state.lastPaymentReq) {
    clearCheckoutPaymentState();
    setStatus($('checkout-status'), 'info', 'You changed the amount or options, so the earlier request was cleared. Press "Prepare Verified Payment Request" again.');
  }
  updateCheckoutSummary();
}

function clearCheckoutPaymentState(): void {
  state.lastIntent = null;
  state.lastPaymentReq = null;
  const uriBox = $('checkout-uri-box');
  uriBox.textContent = '';
  uriBox.classList.add('hidden');
  const warningsBox = $('checkout-warnings');
  warningsBox.replaceChildren();
  warningsBox.classList.add('hidden');
  const maintPanel = $('maintainer-payment-panel');
  maintPanel.replaceChildren();
  maintPanel.classList.add('hidden');
  $('checkout-qr-box').replaceChildren();
  $('checkout-qr-caption').replaceChildren();
  $('copy-checkout-tag-btn').classList.add('hidden');
  const statusEl = $('checkout-status');
  statusEl.textContent = '';
  statusEl.className = 'muted small-text';
  const uriLink = $<HTMLAnchorElement>('open-wallet-uri-link');
  uriLink.href = '#';
  uriLink.classList.add('hidden');
  $('eip1193-send-btn').classList.add('hidden');
  $('solana-send-btn').classList.add('hidden');
  $('tronlink-send-btn').classList.add('hidden');
  updateCheckoutReview();
}

function updateCheckoutTagDisplay(tag: string | undefined): void {
  const tagEl = $('checkout-tag-display');
  if (tag !== undefined && tag !== '') {
    tagEl.textContent = `Required XRP Destination Tag: ${tag}`;
    tagEl.classList.remove('hidden');
  } else {
    tagEl.textContent = '';
    tagEl.classList.add('hidden');
  }
}

function syncCheckoutTargetFromDropdown(): void {
  const assetId = $<HTMLSelectElement>('donate-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('donate-network').value;
  if (state.activeCheckoutTarget.assetId === assetId && state.activeCheckoutTarget.networkId === networkId) {
    return;
  }
  const matched = state.profileTargets.find((t) => t.assetId === assetId && t.networkId === networkId);
  if (matched) {
    loadCheckoutTarget({
      name: state.activeCheckoutTarget.name,
      bio: state.activeCheckoutTarget.bio,
      assetId: matched.assetId,
      networkId: matched.networkId,
      address: matched.address,
      destinationTag: matched.destinationTag,
      signedVerified: isTargetSignedVerified(matched, state.activeCheckoutTarget.name, state.activeCheckoutTarget.bio),
    });
  } else {
    state.activeCheckoutTarget = {
      ...state.activeCheckoutTarget,
      assetId,
      networkId,
      address: '',
      destinationTag: undefined,
      signedVerified: false,
    };
    clearCheckoutPaymentState();
    $('checkout-sig-pill').textContent = 'UNSIGNED PREVIEW';
    $('checkout-sig-status').textContent = 'No validated target loaded for this asset/network yet.';
    $('checkout-address-display').textContent = `Enter a validated ${assetId} address in Creator Studio or load a creator profile containing ${assetId}.`;
    const pair = getSupportedPair(assetId, networkId);
    const contractEl = $('checkout-contract-display');
    if (pair?.contractOrMint) {
      contractEl.textContent = `Verified ${pair.namespace.toUpperCase()} contract/mint: ${pair.contractOrMint}`;
      contractEl.classList.remove('hidden');
    } else {
      contractEl.classList.add('hidden');
    }
    updateCheckoutTagDisplay(undefined);
    updateCheckoutSummary();
  }
}

function loadCheckoutTarget(opts: AppState['activeCheckoutTarget']): void {
  clearCheckoutPaymentState();
  // Names and bios arrive from links, imported files and signed profiles: clean them once, here, before anything is shown.
  opts = { ...opts, name: cleanDisplayText(opts.name, 80) || 'Creator', bio: cleanDisplayText(opts.bio, 280) };
  state.activeCheckoutTarget = opts;
  $('checkout-creator-name').textContent = opts.name;
  $('checkout-creator-bio').textContent = opts.bio;
  const signerKey = opts.signedVerified ? state.signedProfile?.publicKeyHex : undefined;
  const fingerprint = signerKey ? keyFingerprint(signerKey) : '';
  $('checkout-sig-pill').textContent = opts.signedVerified
    ? fingerprint
      ? `ED25519 VERIFIED · KEY ${fingerprint}`
      : 'ED25519 VERIFIED'
    : 'UNSIGNED PREVIEW';
  $('checkout-sig-status').textContent = opts.signedVerified
    ? fingerprint
      ? signatureAdvice(fingerprint)
      : 'Ed25519 signature verified locally, but the signer key could not be read. Verify the creator address through an independent channel.'
    : 'Unsigned creator target. Verify the address through an independent channel before sending.';
  const keyWrap = $('checkout-sig-key-wrap');
  if (signerKey) {
    $<HTMLInputElement>('checkout-sig-key').value = signerKey;
    keyWrap.classList.remove('hidden');
  } else {
    $<HTMLInputElement>('checkout-sig-key').value = '';
    keyWrap.classList.add('hidden');
  }

  $<HTMLSelectElement>('donate-asset').value = opts.assetId;
  populateNetworksForAsset(opts.assetId, $<HTMLSelectElement>('donate-network'));
  $<HTMLSelectElement>('donate-network').value = opts.networkId;

  $('checkout-address-display').textContent = opts.address || 'No validated address loaded yet.';
  const pair = getSupportedPair(opts.assetId, opts.networkId);
  const contractEl = $('checkout-contract-display');
  if (pair?.contractOrMint) {
    contractEl.textContent = `Verified ${pair.namespace.toUpperCase()} contract/mint: ${pair.contractOrMint}`;
    contractEl.classList.remove('hidden');
  } else {
    contractEl.classList.add('hidden');
  }
  const tagVal = opts.address
    ? validateDestination(opts.assetId, opts.networkId, {
        address: opts.address,
        destinationTag: opts.destinationTag,
      })
    : undefined;
  const effectiveTag =
    tagVal?.embeddedDestinationTag !== undefined
      ? String(tagVal.embeddedDestinationTag)
      : (opts.destinationTag?.trim() || undefined);
  updateCheckoutTagDisplay(effectiveTag);
  updateCheckoutSummary();
}

function renderMaintainerPaymentPanel(
  intent: DonationIntent,
  maintReq: PaymentRequest | null,
  supportsDirectSend: boolean
): void {
  const panel = $('maintainer-payment-panel');
  panel.replaceChildren();
  if (!maintReq) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');

  const heading = document.createElement('h4');
  heading.textContent = `Optional Maintainer Support (+${MAINTAINER_SUGGESTED_UNITS} ${intent.assetId})`;
  panel.appendChild(heading);

  const label = document.createElement('p');
  label.className = 'muted small-text';
  label.textContent = `Separate non-atomic transfer on ${maintReq.networkName}:`;
  panel.appendChild(label);

  const addrWrap = document.createElement('div');
  addrWrap.className = 'mono-box';
  const addrCode = document.createElement('code');
  addrCode.textContent = maintReq.recipient;
  addrWrap.appendChild(addrCode);
  panel.appendChild(addrWrap);

  if (maintReq.destinationTag !== undefined) {
    const tagDiv = document.createElement('div');
    tagDiv.className = 'notice small-text';
    tagDiv.textContent = `Required Maintainer XRP Destination Tag: ${maintReq.destinationTag}`;
    panel.appendChild(tagDiv);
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
  for (const note of notes) {
    const p = document.createElement('p');
    p.className = 'muted small-text';
    p.textContent = `• ${note}`;
    panel.appendChild(p);
  }

  const qrWrap = document.createElement('div');
  qrWrap.className = 'qr-wrap';
  mountSafeSvg(
    qrWrap,
    generateQrSvg(
      maintReq.uri ?? maintReq.recipient,
      `Maintainer support ${intent.assetId} QR for ${maintReq.networkName}`
    )
  );
  panel.appendChild(qrWrap);

  const maintStatus = document.createElement('p');
  maintStatus.className = 'muted small-text';
  maintStatus.setAttribute('role', 'status');
  maintStatus.setAttribute('aria-live', 'polite');

  const actions = document.createElement('div');
  actions.className = 'stack mt-8';

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'button small';
  copyBtn.textContent = 'Copy Maintainer Address';
  copyBtn.addEventListener('click', async () => {
    await copyWithFeedback(
      maintReq.recipient,
      addrWrap,
      maintStatus,
      'Maintainer receiving address copied. Double-check every character in your wallet.',
      'maintainer address'
    );
  });
  actions.appendChild(copyBtn);

  if (maintReq.uri && !maintReq.copyFallbackRequired) {
    const uriLink = document.createElement('a');
    uriLink.className = 'button small';
    uriLink.href = maintReq.uri;
    uriLink.rel = 'noopener noreferrer';
    uriLink.textContent = 'Open Maintainer URI in Wallet';
    actions.appendChild(uriLink);
  }

  if (supportsDirectSend) {
    if (maintReq.walletAction.kind === 'eip1193') {
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.id = 'eip1193-maint-send-btn';
      sendBtn.className = 'button small';
      sendBtn.textContent = 'Authorize Maintainer Support via Injected EVM Wallet (EIP-1193)';
      sendBtn.addEventListener('click', async () => {
        if (state.sendingMaintainerTx) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer wallet authorization already in progress.';
          return;
        }
        if (sendBtn.dataset.broadcast === '1') {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer support already broadcast for this intent; prepare a new payment request to avoid duplicate transfers.';
          return;
        }
        if (Date.now() > intent.expiresAtMs) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Payment intent expired; prepare a fresh payment request.';
          return;
        }
        state.sendingMaintainerTx = true;
        try {
          const provider = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
          if (!provider) throw new Error('No EIP-1193 wallet injected.');
          const res = await executeEip1193Payment(provider, maintReq.walletAction as EvmWalletTxAction);
          sendBtn.dataset.broadcast = '1';
          maintStatus.className = 'banner-ok small-text';
          maintStatus.textContent = `Maintainer support signed & broadcast tx ${res.txHash}. Creator donation remains separate.`;
        } catch (err) {
          setStatus(maintStatus, 'err', explainWalletError(err, maintReq.networkName, 'Maintainer wallet authorization cancelled or failed. Nothing was sent.'));
        } finally {
          state.sendingMaintainerTx = false;
        }
      });
      actions.appendChild(sendBtn);
    } else if (maintReq.walletAction.kind === 'solana-wallet-standard') {
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.id = 'solana-maint-send-btn';
      sendBtn.className = 'button small';
      sendBtn.textContent = 'Authorize Maintainer Support via Injected Solana Wallet';
      sendBtn.addEventListener('click', async () => {
        if (state.sendingMaintainerTx) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer wallet authorization already in progress.';
          return;
        }
        if (sendBtn.dataset.broadcast === '1') {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer support already broadcast for this intent; prepare a new payment request to avoid duplicate transfers.';
          return;
        }
        if (Date.now() > intent.expiresAtMs) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Payment intent expired; prepare a fresh payment request.';
          return;
        }
        state.sendingMaintainerTx = true;
        try {
          const g = window as unknown as { solana?: SolanaWalletProvider; phantom?: { solana?: SolanaWalletProvider } };
          const provider =
            typeof g.solana?.signAndSendTransfer === 'function'
              ? g.solana
              : typeof g.phantom?.solana?.signAndSendTransfer === 'function'
                ? g.phantom.solana
                : (g.solana ?? g.phantom?.solana);
          if (!provider) throw new Error('No Solana wallet provider injected.');
          const res = await executeSolanaWalletPayment(provider, maintReq.walletAction as SolanaWalletAction);
          sendBtn.dataset.broadcast = '1';
          maintStatus.className = 'banner-ok small-text';
          maintStatus.textContent = `Maintainer support signed & broadcast tx ${res.signature}. Creator donation remains separate.`;
        } catch (err) {
          setStatus(maintStatus, 'err', explainWalletError(err, maintReq.networkName, 'Maintainer Solana authorization cancelled or failed. Nothing was sent.'));
        } finally {
          state.sendingMaintainerTx = false;
        }
      });
      actions.appendChild(sendBtn);
    } else if (maintReq.walletAction.kind === 'tronlink') {
      const sendBtn = document.createElement('button');
      sendBtn.type = 'button';
      sendBtn.id = 'tronlink-maint-send-btn';
      sendBtn.className = 'button small';
      sendBtn.textContent = 'Authorize Maintainer Support via Injected TronLink Wallet';
      sendBtn.addEventListener('click', async () => {
        if (state.sendingMaintainerTx) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer wallet authorization already in progress.';
          return;
        }
        if (sendBtn.dataset.broadcast === '1') {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Maintainer support already broadcast for this intent; prepare a new payment request to avoid duplicate transfers.';
          return;
        }
        if (Date.now() > intent.expiresAtMs) {
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = 'Payment intent expired; prepare a fresh payment request.';
          return;
        }
        state.sendingMaintainerTx = true;
        try {
          const g = window as unknown as { tronLink?: TronLinkProvider; tronWeb?: TronLinkProvider };
          const provider =
            typeof g.tronLink?.sendTransfer === 'function'
              ? g.tronLink
              : typeof g.tronWeb?.sendTransfer === 'function'
                ? g.tronWeb
                : (g.tronLink ?? g.tronWeb);
          if (!provider) throw new Error('No TronLink wallet provider injected.');
          const res = await executeTronLinkPayment(provider, maintReq.walletAction as TronWalletAction);
          sendBtn.dataset.broadcast = '1';
          maintStatus.className = 'banner-ok small-text';
          maintStatus.textContent = `Maintainer support signed & broadcast tx ${res.txHash}. Creator donation remains separate.`;
        } catch (err) {
          setStatus(maintStatus, 'err', explainWalletError(err, maintReq.networkName, 'Maintainer TronLink authorization cancelled or failed. Nothing was sent.'));
        } finally {
          state.sendingMaintainerTx = false;
        }
      });
      actions.appendChild(sendBtn);
    }
  }

  panel.appendChild(actions);
  panel.appendChild(maintStatus);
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

  const assetId = $<HTMLSelectElement>('donate-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('donate-network').value;
  const amountDec = $<HTMLInputElement>('donate-amount').value.trim();
  const { address, destinationTag, requireDestinationTag } = resolveCheckoutRecipient(assetId, networkId);

  if (!address) {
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
      creatorRecipient: withRequireTag({ address, destinationTag }, requireDestinationTag),
      creatorAmountDecimal: amountDec,
      includeMaintainerSupport: maintChecked,
      maintainerExplicitConsent: maintChecked,
      maintainerConfig: state.maintainerConfig,
    });
    const req = createPaymentRequest({
      assetId,
      networkId,
      target: intent.creatorRecipient,
      amountAtomic: BigInt(intent.creatorAmountAtomic),
      label: toSafeUriLabel(state.activeCheckoutTarget.name),
    });
    const maintReq = createMaintainerPaymentRequest(intent);

    state.lastIntent = intent;
    state.lastPaymentReq = req;
    $<HTMLInputElement>('donate-amount').removeAttribute('aria-invalid');
    $('checkout-address-display').textContent = req.recipient;
    updateCheckoutTagDisplay(req.destinationTag !== undefined ? String(req.destinationTag) : undefined);
    const testnetNet = getNetwork(networkId)?.testnet === true;
    const qrChoice = selectQrPayload(req);
    const qrPlan = planQr(!qrChoice.addressOnly, testnetNet, req.destinationTag, req.networkName);
    if (qrPlan.kind === 'none') {
      showNoQr(qrBox, $('checkout-qr-caption'), qrPlan.reason);
    } else {
      mountSafeSvg(qrBox, generateQrSvg(qrChoice.payload, `${assetId} payment QR for ${req.networkName}`));
      qrBox.querySelector('svg')?.setAttribute('aria-describedby', 'checkout-qr-caption');
      setQrCaption($('checkout-qr-caption'), qrChoice.payload, {
        addressOnly: qrChoice.addressOnly,
        destinationTag: req.destinationTag,
      });
    }
    $('copy-checkout-tag-btn').classList.toggle('hidden', req.destinationTag === undefined);

    warningsBox.replaceChildren();
    const uniqueWarnings = Array.from(new Set([...intent.warnings, ...req.warnings].filter(Boolean)));
    if (uniqueWarnings.length > 0) {
      for (const w of uniqueWarnings) {
        const p = document.createElement('p');
        p.textContent = `• ${w}`;
        warningsBox.appendChild(p);
      }
      warningsBox.classList.remove('hidden');
    } else {
      warningsBox.classList.add('hidden');
    }

    if (req.uri && !req.copyFallbackRequired) {
      uriLink.href = req.uri;
      uriLink.textContent = `Open in ${assetId} Wallet (${req.amountDecimal} ${assetId})`;
      uriLink.classList.remove('hidden');
      uriBox.textContent = req.uri + (maintReq ? `\nMaintainer (+${MAINTAINER_SUGGESTED_UNITS} ${assetId}): ${maintReq.uri ?? maintReq.recipient}` : '');
      uriBox.classList.remove('hidden');
    } else {
      uriLink.classList.add('hidden');
      uriBox.textContent =
        (!req.uri ? `${NO_URI_NOTE(req.networkName, qrPlan.kind !== 'none')}\n` : '') +
        `Copy-and-Verify: ${req.recipient}${req.destinationTag !== undefined ? ` | Destination Tag: ${req.destinationTag}` : ''} | Amount: ${req.amountDecimal} ${assetId}`;
      uriBox.classList.remove('hidden');
    }

    const caps = detectWalletCapabilities(assetId, networkId);
    eipBtn.classList.toggle('hidden', !(req.walletAction.kind === 'eip1193' && caps.supportsDirectSend));
    solBtn.classList.toggle('hidden', !(req.walletAction.kind === 'solana-wallet-standard' && caps.supportsDirectSend));
    trxBtn.classList.toggle('hidden', !(req.walletAction.kind === 'tronlink' && caps.supportsDirectSend));
    renderMaintainerPaymentPanel(intent, maintReq, caps.supportsDirectSend);
    updateCheckoutReview();

    setStatus(
      statusEl,
      'ok',
      `Payment intent ${intent.intentId} prepared (${req.amountDecimal} ${assetId} on ${req.networkName}${getNetwork(networkId)?.testnet ? ', TESTNET' : ''}). ` +
        (req.uri ? 'Confirm recipient in your wallet before signing.' : 'This network has no wallet link: copy the address manually, then confirm the recipient in your wallet before signing.')
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Could not build payment request.';
    setStatus(statusEl, 'err', msg);
    if (/amount|decimal|fractional/i.test(msg)) {
      const decimals = getSupportedPair(assetId, networkId)?.decimals ?? 8;
      setStatus(statusEl, 'err', explainAmountProblem(amountDec, decimals, msg, { assetId, networkId }));
      const amountInput = $<HTMLInputElement>('donate-amount');
      amountInput.setAttribute('aria-invalid', 'true');
      amountInput.focus();
    }
  }
}

function prepareWalletSendIntent(statusEl: HTMLElement): DonationIntent | null {
  if (state.sendingWalletTx) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = 'Wallet authorization already in progress; finish or cancel the active wallet prompt first.';
    return null;
  }
  const intent = state.lastIntent;
  if (!intent || ['broadcast', 'observed', 'confirmed', 'finalized'].includes(intent.state)) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = 'Payment already broadcast for this intent; prepare a new payment request to avoid duplicate transfers.';
    return null;
  }
  if (Date.now() > intent.expiresAtMs || intent.state === 'expired') {
    if (['draft', 'validated', 'reviewed', 'authorized'].includes(intent.state)) {
      state.lastIntent = transitionIntent(intent, 'expired', Date.now(), 'Intent expired before wallet broadcast');
    }
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = 'Payment intent expired; prepare a fresh payment request.';
    return null;
  }
  if (intent.state === 'failed') {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = 'Payment intent failed; prepare a fresh payment request.';
    return null;
  }
  let next = intent;
  if (next.state === 'validated') {
    next = transitionIntent(next, 'reviewed', Date.now(), 'Donor reviewed payment request in checkout');
  }
  if (next.state === 'reviewed') {
    next = transitionIntent(next, 'authorized', Date.now(), 'Donor initiated wallet authorization');
  }
  state.lastIntent = next;
  return next;
}

function renderAccountingTable(): void {
  const tbody = $('accounting-tbody');
  tbody.replaceChildren();
  const rows = summarizeAccounting(state.receipts);
  if (rows.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'muted';
    td.textContent = 'No verified receipts recorded in this session yet.';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = document.createElement('tr');
    const netName = getNetwork(r.networkId)?.name ?? r.networkId;
    const cells = [
      r.assetId,
      netName,
      `${r.finalizedDecimal} ${r.assetId} (${r.finalizedCount})`,
      `${r.confirmedDecimal} ${r.assetId} (${r.confirmedCount})`,
      String(r.reorgedCount),
    ];
    for (const c of cells) {
      const td = document.createElement('td');
      td.textContent = c;
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

function applyLocale(locale: string): void {
  state.locale = locale;
  document.documentElement.lang = locale;
  $('hero-tagline').textContent = t(locale, 'tagline');
  $('hero-desc').textContent = t(locale, 'heroDesc');
  $('studio-heading').textContent = t(locale, 'studioHeading');
  $('donate-heading').textContent = t(locale, 'donateHeading');
  $('dash-heading').textContent = t(locale, 'dashboardHeading');
  $('eco-heading').textContent = t(locale, 'ecosysHeading');
  $('priv-heading').textContent = t(locale, 'privacyHeading');
  $('generate-widget-btn').textContent = t(locale, 'generateWidget');
  $('copy-embed-btn').textContent = t(locale, 'copyCode');
  $('download-standalone-btn').textContent = t(locale, 'downloadStandalone');
}

function applyImportedProfile(prof: CreatorProfile, verified: boolean): void {
  $<HTMLInputElement>('studio-name').value = cleanDisplayText(prof.name, 80);
  $<HTMLTextAreaElement>('studio-bio').value = cleanDisplayText(prof.bio, 280);
  if (prof.presets && prof.presets.length > 0) {
    $<HTMLInputElement>('studio-presets').value = prof.presets.join(', ');
  }
  state.profileTargets = [...prof.targets];
  renderStudioTargetsList();

  const first = prof.targets[0];
  if (first) {
    $<HTMLSelectElement>('studio-asset').value = first.assetId;
    populateNetworksForAsset(first.assetId, $<HTMLSelectElement>('studio-network'));
    $<HTMLSelectElement>('studio-network').value = first.networkId;
    $<HTMLInputElement>('studio-address').value = first.address;
    if (first.destinationTag) $<HTMLInputElement>('studio-tag').value = first.destinationTag;
    updateStudioContractInfo();
    validateStudioAddressLive();
    loadCheckoutTarget({
      name: cleanDisplayText(prof.name, 80),
      bio: cleanDisplayText(prof.bio, 280),
      assetId: first.assetId,
      networkId: first.networkId,
      address: first.address,
      destinationTag: first.destinationTag,
      signedVerified: verified,
    });
  }
}

/** First 10 and last 8 characters, enough to recognise an address at a glance in a sentence. */
function shortAddress(address: string): string {
  return address.length > 24 ? `${address.slice(0, 10)}...${address.slice(-8)}` : address;
}

/**
 * The banner above the checkout. When a link is opened while the page is already showing one (the address bar changed
 * without a reload), the banner says so and names the new payee, so the checkout cannot be silently re-pointed.
 */
function showLinkLoaded(
  name: string,
  assetId: AssetId,
  networkId: string,
  opts: { ignoredTag?: string; changed?: boolean; address?: string } = {}
): void {
  const banner = $('link-loaded');
  banner.replaceChildren();
  banner.className = 'notice';
  const net = getNetwork(networkId);
  const coin = getAsset(assetId)?.name ?? assetId;
  const shown = cleanDisplayText(name, 80) || 'Creator';
  const where = `${coin} on ${net?.name ?? networkId}${net?.testnet ? ' (TESTNET, no real value)' : ''}`;
  const lead = opts.changed
    ? `Payment link changed. The checkout now points to ${shown}: ${where}${opts.address ? `, address ${shortAddress(opts.address)}` : ''}. Check it before you send anything. `
    : `You opened a payment link for ${shown}: ${where}. `;
  banner.appendChild(
    document.createTextNode(
      lead +
        (opts.ignoredTag !== undefined
          ? `The link also carried a destination tag (${cleanDisplayText(opts.ignoredTag, 20)}), but ${coin} does not use tags, so it was ignored. Check the address with the creator if you expected a tag. `
          : '')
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

/** Plain-language result of the payment URI inspector, including the "network was guessed" and parser warnings. */
type UriInspection = ReturnType<typeof parsePaymentUri> & { networkAssumed?: boolean; warnings?: string[] };

function renderUriInspection(el: HTMLElement, res: UriInspection): void {
  const parts: string[] = [];
  if (!res.valid) {
    setStatus(el, 'err', `Not safe to open. ${res.error ?? 'The payment link could not be understood.'}`);
    return;
  }
  const netName = res.networkId ? (getNetwork(res.networkId)?.name ?? res.networkId) : 'an unknown network';
  parts.push(
    `Understood: ${res.assetId ?? 'coin'} on ${netName}${res.networkId && getNetwork(res.networkId)?.testnet ? ' (TESTNET, no real value)' : ''}` +
      (res.amountDecimal ? `, amount ${res.amountDecimal} ${res.assetId ?? ''}`.trimEnd() : ', no amount set')
  );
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
 * Payment-link parameters from `?asset=..&to=..` (legacy) and `#asset=..&to=..` (preferred: a fragment is never sent
 * to the web server, so the address stays between the donor and the page). The fragment wins when both are present.
 * `#profile=` / `#p=` fragments are a different format handled separately.
 */
function readLinkParams(): URLSearchParams {
  const params = new URLSearchParams(location.search);
  const hash = location.hash.slice(1);
  if (hash.includes('=') && !/^(?:profile|p)=/.test(hash)) {
    for (const [k, v] of new URLSearchParams(hash)) params.set(k, v);
  }
  return params;
}

function hydrateFromUrl(changed = false): void {
  const params = readLinkParams();
  const qAsset = params.get('asset') as AssetId | null;
  const qNetwork = params.get('network');
  const qTo = params.get('to');
  const rawTag = params.get('tag') || undefined;
  // Destination tags exist only on the XRP Ledger. For any other coin the tag is dropped, and the donor is told.
  const qTag = qAsset === 'XRP' ? rawTag : undefined;
  const ignoredTag = rawTag !== undefined && qAsset !== 'XRP' ? rawTag : undefined;
  const qAmount = params.get('amount');
  const qName = params.get('name');

  if (qAsset || qNetwork || qTo) {
    if (!(qAsset && qNetwork && qTo)) {
      showLinkProblem('The payment link is incomplete (it needs a coin, a network and an address), so nothing was loaded. Ask the creator for a fresh link.', changed);
    } else {
      let check: ReturnType<typeof validateDestination>;
      try {
        check = validateDestination(qAsset, qNetwork, { address: qTo, destinationTag: qTag });
      } catch {
        check = { valid: false, error: `Unsupported coin or network (${String(qAsset).slice(0, 12)} on ${String(qNetwork).slice(0, 40)}).`, warnings: [] };
      }
      if (check.valid && check.normalizedAddress) {
        $<HTMLSelectElement>('studio-asset').value = qAsset;
        populateNetworksForAsset(qAsset, $<HTMLSelectElement>('studio-network'));
        $<HTMLSelectElement>('studio-network').value = qNetwork;
        $<HTMLInputElement>('studio-address').value = check.normalizedAddress;
        $<HTMLInputElement>('studio-tag').value = qTag ?? '';
        const linkName = cleanDisplayText(qName, 80);
        if (linkName) $<HTMLInputElement>('studio-name').value = linkName;
        clearGeneratedOutputs();
        if (qAmount) $<HTMLInputElement>('donate-amount').value = qAmount;
        updateStudioContractInfo();
        if (qTag) $<HTMLInputElement>('studio-tag').value = qTag;
        validateStudioAddressLive();
        loadCheckoutTarget({
          name: linkName || 'Creator',
          bio: 'Loaded from a payment link. The address passed its checksum and network check, but the link is not signed: confirm the address with the creator another way before you send.',
          assetId: qAsset,
          networkId: qNetwork,
          address: check.normalizedAddress,
          destinationTag: check.embeddedDestinationTag !== undefined ? String(check.embeddedDestinationTag) : qTag,
          signedVerified: false,
        });
        showLinkLoaded(linkName || 'Creator', qAsset, qNetwork, { ignoredTag, changed, address: check.normalizedAddress });
      } else {
        showLinkProblem(
          `This payment link could not be used, so nothing was loaded: ${explainAddressProblem(qAsset, qNetwork, qTo, check.error)} Ask the creator for a fresh link.`,
          changed
        );
      }
    }
  }

  if (location.hash.startsWith('#profile=') || location.hash.startsWith('#p=')) {
    try {
      const decoded = decodeProfileFromHash(location.hash);
      let prof: CreatorProfile;
      let verified = false;
      if (decoded.schema === 'ghostip.signed-profile.v1') {
        const res = verifySignedProfile(decoded as SignedCreatorProfile);
        if (!res.valid) throw new Error(res.error);
        state.signedProfile = decoded as SignedCreatorProfile;
        prof = state.signedProfile.profile;
        verified = true;
      } else {
        prof = decoded as CreatorProfile;
      }
      clearGeneratedOutputs();
      applyImportedProfile(prof, verified);
      const first = prof.targets[0];
      if (first) showLinkLoaded(prof.name, first.assetId, first.networkId, { changed, address: first.address });
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'invalid';
      showLinkProblem(
        `The profile link is damaged or has been altered, so nothing was loaded and no address is shown for payment. Ask the creator for a fresh link. (${cleanDisplayText(reason, 160)})`,
        changed
      );
      setStatus($('profile-crypto-status'), 'err', 'Ignored invalid/tampered URL profile fragment: ' + reason);
    }
  }
}

function buildVaultPayload(): PersistedVaultPayload {
  return {
    schema: 'ghostip.dashboard.v1',
    receipts: state.receipts,
    signedProfile: state.signedProfile,
    profileTargets: state.profileTargets,
    replayClaims: state.replayGuard.exportEntries(),
    requireTagKeys: Array.from(state.requireTagTargets),
  };
}

function restoreVaultPayload(dec: Partial<PersistedVaultPayload>): void {
  if (Array.isArray(dec.receipts)) {
    state.receipts = dec.receipts;
    renderAccountingTable();
  }
  if (Array.isArray(dec.replayClaims)) {
    state.replayGuard.importEntries(dec.replayClaims);
  }
  if (Array.isArray(dec.requireTagKeys)) {
    state.requireTagTargets = new Set(dec.requireTagKeys.filter((k): k is string => typeof k === 'string' && k.length < 300));
  }
  if (dec.signedProfile && dec.signedProfile.schema === 'ghostip.signed-profile.v1') {
    const check = verifySignedProfile(dec.signedProfile);
    if (check.valid) {
      state.signedProfile = dec.signedProfile;
      applyImportedProfile(dec.signedProfile.profile, true);
    }
  } else if (Array.isArray(dec.profileTargets) && dec.profileTargets.length > 0) {
    state.profileTargets = dec.profileTargets;
    renderStudioTargetsList();
  }
}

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
      ? 'Encrypted storage needs your browser\'s WebCrypto, which browsers only turn on in a secure context (an https page, localhost, or a .onion address in Tor Browser). This page is not one, which is normal on I2P. Open GhosTip over https or from a local copy of the files to use the vault. Your widget, QR code and checkout are not affected.'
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
    return 'Encrypted storage needs a secure context (an https page, localhost, or a .onion address in Tor Browser). This page is not one, which is normal on I2P, so the browser hides its encryption tools. Nothing was saved and nothing was stored unencrypted. Your widget, QR code and checkout still work. To use the vault, open GhosTip over https or from a local copy of the files.';
  }
  if (!caps.indexedDb || /indexeddb|quota|securityerror|blocked|storage/i.test(msg)) {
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
    setStatus(status, 'info', explainStorageError(null) ?? 'This browser cannot run this action.');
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
function showToolOutput(id: ToolOutputId, text: string, kind: StatusKind = 'ok'): void {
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
  }
  setStatus($(`${id}-result`), kind === 'err' ? 'err' : 'ok', summary);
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
  $<HTMLSelectElement>('theme-select').addEventListener('change', (e) => {
    document.documentElement.setAttribute('data-theme', (e.target as HTMLSelectElement).value);
  });

  // Studio selectors & live validation
  studioAsset.addEventListener('change', () => {
    populateNetworksForAsset(studioAsset.value as AssetId, studioNetwork);
    updateStudioContractInfo();
    validateStudioAddressLive();
    validateStudioAmountLive();
    validateStudioPresetsLive();
  });
  studioNetwork.addEventListener('change', () => {
    updateStudioContractInfo();
    validateStudioAddressLive();
    validateStudioAmountLive();
    validateStudioPresetsLive();
  });
  $<HTMLInputElement>('studio-address').addEventListener('input', validateStudioAddressLive);
  $<HTMLInputElement>('studio-tag').addEventListener('input', validateStudioAddressLive);
  $<HTMLInputElement>('studio-require-tag').addEventListener('change', validateStudioAddressLive);
  $<HTMLInputElement>('studio-default-amount').addEventListener('input', (e) => {
    (e.target as HTMLInputElement).dataset.userEdited = '1';
    validateStudioAmountLive();
  });
  $<HTMLInputElement>('studio-presets').addEventListener('input', validateStudioPresetsLive);
  $<HTMLInputElement>('studio-name').addEventListener('input', (e) => {
    (e.target as HTMLInputElement).removeAttribute('aria-invalid');
  });
  // Everything that feeds the generated code: when it changes, the code, QR and downloads from before are withdrawn.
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
    $(id).addEventListener('input', () => clearGeneratedOutputs());
    $(id).addEventListener('change', () => clearGeneratedOutputs());
  }

  $('add-target-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      setStatus($('profile-crypto-status'), 'err', 'Validate a public receiving address in the field above before adding it to your multi-asset profile.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const tagStr = check.destinationTag !== undefined ? String(check.destinationTag) : undefined;
    const exists = state.profileTargets.some(
      (t) => t.assetId === assetId && t.networkId === networkId && t.address === check.normalizedAddress && t.destinationTag === tagStr
    );
    rememberRequireTag(assetId, networkId, check.normalizedAddress, studioRequireTag(assetId));
    if (!exists) {
      state.profileTargets.push({
        assetId,
        networkId,
        address: check.normalizedAddress,
        destinationTag: tagStr,
      });
      renderStudioTargetsList();
      clearGeneratedOutputs();
    }
    setStatus($('profile-crypto-status'), 'ok', `Multi-asset profile now has ${state.profileTargets.length} validated receiving address(es).`);
  });

  $('generate-widget-btn').addEventListener('click', handleGenerateWidget);
  $('apply-checkout-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      setStatus(
        $('checkout-status'),
        'err',
        'Fix the receiving address in "Create widget" before loading it into the checkout. The problem is described under the address field.'
      );
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const name = $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator';
    const bio = $<HTMLTextAreaElement>('studio-bio').value.trim();
    const destinationTag = check.destinationTag !== undefined ? String(check.destinationTag) : undefined;
    rememberRequireTag(assetId, networkId, check.normalizedAddress, studioRequireTag(assetId));
    const verified = isTargetSignedVerified(
      { assetId, networkId, address: check.normalizedAddress, destinationTag },
      name,
      bio
    );
    loadCheckoutTarget({
      name,
      bio,
      assetId,
      networkId,
      address: check.normalizedAddress,
      destinationTag,
      signedVerified: verified,
    });
    handleBuildPaymentRequest();
  });

  // Embed format tabs with WAI-ARIA keyboard navigation + roving tabindex
  const embedTabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'));
  for (let idx = 0; idx < embedTabs.length; idx++) {
    const btn = embedTabs[idx]!;
    btn.addEventListener('click', () => {
      state.activeEmbedTab = btn.dataset.embedTab as AppState['activeEmbedTab'];
      renderActiveEmbedTab();
    });
    btn.addEventListener('keydown', (e) => {
      let nextIdx = -1;
      if (e.key === 'ArrowRight') {
        nextIdx = (idx + 1) % embedTabs.length;
      } else if (e.key === 'ArrowLeft') {
        nextIdx = (idx - 1 + embedTabs.length) % embedTabs.length;
      } else if (e.key === 'Home') {
        nextIdx = 0;
      } else if (e.key === 'End') {
        nextIdx = embedTabs.length - 1;
      } else {
        return;
      }
      e.preventDefault();
      const targetBtn = embedTabs[nextIdx]!;
      state.activeEmbedTab = targetBtn.dataset.embedTab as AppState['activeEmbedTab'];
      renderActiveEmbedTab();
      targetBtn.focus();
    });
  }

  $('copy-embed-btn').addEventListener('click', async () => {
    const out = $<HTMLTextAreaElement>('embed-code-output');
    const status = $('embed-status');
    if (!out.value) {
      setStatus(status, 'err', 'There is no code to copy yet. Paste a valid address and press "Generate Widget" first.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    await copyWithFeedback(out.value, out, status, 'Embed code copied to clipboard. Paste it into your website.', 'code');
  });

  $('download-standalone-btn').addEventListener('click', () => {
    if (!state.lastEmbeds) {
      setStatus($('embed-status'), 'err', 'Generate a validated widget first.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    downloadTextFile('ghostip-standalone-widget.html', state.lastEmbeds.standaloneHtmlFile, 'text/html;charset=utf-8');
    setStatus($('embed-status'), 'ok', 'Downloaded standalone self-contained HTML widget (zero external resources).');
  });

  $('download-poster-btn').addEventListener('click', () => {
    if (!state.lastEmbeds) {
      setStatus($('embed-status'), 'err', 'Generate a validated widget first.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    downloadTextFile('ghostip-qr-poster.html', state.lastEmbeds.printableQrPosterHtml, 'text/html;charset=utf-8');
    setStatus($('embed-status'), 'ok', 'Downloaded printable offline QR poster HTML.');
  });

  $('download-badge-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      setStatus($('embed-status'), 'err', 'Validate a receiving address first to generate a creator badge SVG.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const netName = getNetwork(networkId)?.name ?? networkId;
    const creatorName = $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator';
    const bio = $<HTMLTextAreaElement>('studio-bio').value.trim();
    const destinationTag = check.destinationTag !== undefined ? String(check.destinationTag) : undefined;
    const verifiedSigned = isTargetSignedVerified(
      { assetId, networkId, address: check.normalizedAddress, destinationTag },
      creatorName,
      bio
    );
    const svg = generateSignedBadgeSvg({
      creatorName,
      assetId,
      networkName: netName,
      verifiedSigned,
      accentColor: $<HTMLInputElement>('studio-accent').value,
    });
    downloadTextFile('ghostip-creator-badge.svg', svg, 'image/svg+xml;charset=utf-8');
    setStatus($('embed-status'), 'ok', `Downloaded ${verifiedSigned ? 'Ed25519 signed' : 'unsigned'} creator SVG badge.`);
  });

  // Signed creator profiles & key rotation
  $('gen-keypair-btn').addEventListener('click', () => {
    state.creatorKeypair = generateCreatorKeypair();
    setStatus(
      $('profile-crypto-status'),
      'ok',
      `Generated Ed25519 identity keypair in memory. Public key: ${state.creatorKeypair.publicKeyHex.slice(0, 20)}... (private key is never exported to public profiles).`
    );
  });

  $('sign-profile-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      setStatus($('profile-crypto-status'), 'err', 'Enter a valid public receiving address before signing your profile.');
      $<HTMLInputElement>('studio-address').focus();
      return;
    }
    if (!state.creatorKeypair) state.creatorKeypair = generateCreatorKeypair();
    rememberRequireTag(studioAsset.value, studioNetwork.value, check.normalizedAddress, studioRequireTag(studioAsset.value));
    try {
      const currentTarget: CreatorTarget = {
        assetId: studioAsset.value as AssetId,
        networkId: studioNetwork.value,
        address: check.normalizedAddress,
        destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
      };
      const mergedTargets: CreatorTarget[] = [currentTarget];
      for (const t of state.profileTargets) {
        if (!(t.assetId === currentTarget.assetId && t.networkId === currentTarget.networkId && t.address === currentTarget.address && t.destinationTag === currentTarget.destinationTag)) {
          mergedTargets.push(t);
        }
      }
      state.profileTargets = mergedTargets;
      renderStudioTargetsList();

      const profile: CreatorProfile = {
        schema: 'ghostip.profile.v1',
        id: 'creator-' + state.creatorKeypair.publicKeyHex.slice(0, 10),
        name: $<HTMLInputElement>('studio-name').value.trim(),
        bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
        targets: mergedTargets,
        preferredAsset: studioAsset.value as AssetId,
        presets: parseStudioPresets(),
        accentColor: $<HTMLInputElement>('studio-accent').value,
        theme: $<HTMLSelectElement>('theme-select').value,
        updatedAtIso: new Date().toISOString(),
      };
      state.signedProfile = signCreatorProfile(profile, state.creatorKeypair.privateKeyHex);
      const verification = verifySignedProfile(state.signedProfile);
      downloadTextFile('ghostip-signed-profile.v1.json', JSON.stringify(state.signedProfile, null, 2), 'application/json');
      setStatus(
        $('profile-crypto-status'),
        'ok',
        `Profile signed with your key ${keyFingerprint(state.signedProfile.publicKeyHex)} (${mergedTargets.length} target(s), digest ${verification.profileDigestHex?.slice(0, 16)}...). Downloaded public signed JSON. Share this key through a second channel so supporters can check it.`
      );
    } catch (err) {
      setStatus($('profile-crypto-status'), 'err', err instanceof Error ? err.message : 'Profile signing failed.');
    }
  });

  $('rotate-key-btn').addEventListener('click', () => {
    if (!state.signedProfile || !state.creatorKeypair) {
      setStatus($('profile-crypto-status'), 'err', 'Sign a profile first before rotating its Ed25519 key.');
      return;
    }
    const nextKp = generateCreatorKeypair();
    state.signedProfile = rotateCreatorKey(
      state.signedProfile,
      state.creatorKeypair.privateKeyHex,
      nextKp.publicKeyHex,
      nextKp.privateKeyHex,
      'Creator-initiated identity key rotation'
    );
    state.creatorKeypair = nextKp;
    const v = verifySignedProfile(state.signedProfile);
    setStatus(
      $('profile-crypto-status'),
      'ok',
      `Key rotated (${v.rotationCount} rotation certs verified). Genesis key ${v.genesisPublicKeyHex?.slice(0, 12)}... -> Active ${v.activePublicKeyHex?.slice(0, 12)}...`
    );
  });

  $('share-hash-btn').addEventListener('click', async () => {
    const status = $('profile-crypto-status');
    try {
      const check = validateStudioAddressLive();
      let payload: Record<string, unknown>;
      let inside: Array<{ assetId: string; networkId: string; address: string; destinationTag?: string }>;
      if (state.signedProfile) {
        // A signed profile is frozen at the moment it was signed. Handing it out while the form shows something else would
        // send supporters to an older address or name than the one the creator is looking at, so refuse and explain.
        const stillMatches =
          check.valid &&
          !!check.normalizedAddress &&
          isTargetSignedVerified(
            {
              assetId: studioAsset.value as AssetId,
              networkId: studioNetwork.value,
              address: check.normalizedAddress,
              destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
            },
            $<HTMLInputElement>('studio-name').value,
            $<HTMLTextAreaElement>('studio-bio').value
          );
        if (!stillMatches) {
          setStatus(
            status,
            'err',
            'The form has changed since you signed this profile (the address, tag, name or description is different, or the address is not valid). ' +
              'A share link would hand out the older signed profile, so none was made. Press "Sign & Download Profile JSON" again to sign what you see now, then copy the link.'
          );
          const stale = $<HTMLInputElement>('share-link-output');
          stale.value = '';
          stale.classList.add('hidden');
          $('sign-profile-btn').focus();
          return;
        }
        payload = state.signedProfile as unknown as Record<string, unknown>;
        inside = state.signedProfile.profile.targets;
      } else {
        if (!check.valid || !check.normalizedAddress) {
          $<HTMLInputElement>('studio-address').focus();
          throw new Error('Validate a public receiving address above before creating a share link.');
        }
        inside = [
          {
            assetId: studioAsset.value,
            networkId: studioNetwork.value,
            address: check.normalizedAddress,
            destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
          },
          ...state.profileTargets.filter(
            (t) => !(t.assetId === studioAsset.value && t.networkId === studioNetwork.value && t.address === check.normalizedAddress)
          ),
        ];
        payload = {
          schema: 'ghostip.profile.v1',
          name: $<HTMLInputElement>('studio-name').value.trim(),
          bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
          targets: inside,
          presets: parseStudioPresets(),
          updatedAtIso: new Date().toISOString(),
        };
      }
      const encoded = encodeProfileToHash(payload);
      const baseUrl = location.href.split('#')[0]!.split('?')[0]!;
      const url = `${baseUrl}#profile=${encoded}`;
      const contents = inside.map((t) => `${t.assetId} ${t.address}${t.destinationTag ? ` (tag ${t.destinationTag})` : ''}`).join('; ');
      const kindNote = state.signedProfile ? 'signed' : 'unsigned';
      // Show the link in a read-only field so it can always be copied by hand, then try to copy it automatically.
      const linkField = $<HTMLInputElement>('share-link-output');
      linkField.value = url;
      linkField.classList.remove('hidden');
      await copyWithFeedback(
        url,
        linkField,
        status,
        `Share link ready and copied (${url.length} characters, private keys excluded). It is also shown in the field below.`,
        'share link',
        `This ${kindNote} link contains: ${contents}.`
      );
    } catch (err) {
      setStatus(status, 'err', err instanceof Error ? err.message : 'Could not create share link.');
    }
  });

  $<HTMLInputElement>('import-profile-input').addEventListener('change', async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text(), (k, v) => {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
          throw new Error('Prohibited prototype-pollution key.');
        }
        return v;
      }) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Profile JSON must be a plain object.');
      }
      const rec = parsed as Record<string, unknown>;
      let prof: CreatorProfile;
      let verified = false;
      if (rec.schema === 'ghostip.signed-profile.v1') {
        const res = verifySignedProfile(rec as unknown as SignedCreatorProfile);
        if (!res.valid) throw new Error(`Profile signature invalid: ${res.error}`);
        state.signedProfile = rec as unknown as SignedCreatorProfile;
        prof = state.signedProfile.profile;
        verified = true;
      } else if (rec.schema === 'ghostip.profile.v1') {
        state.signedProfile = null;
        prof = sanitizePublicProfile(rec);
      } else {
        throw new Error('Unsupported profile JSON schema.');
      }
      applyImportedProfile(prof, verified);
      if (prof.targets?.[0]) {
        handleGenerateWidget();
      }
      setStatus(
        $('profile-crypto-status'),
        verified ? 'ok' : 'info',
        verified
          ? `Imported signed profile (${prof.targets.length} target(s)). ${signatureAdvice(keyFingerprint(state.signedProfile?.publicKeyHex ?? ''))}`
          : `Imported unsigned profile JSON (${prof.targets.length} target(s)). Its addresses passed their checksums, but nothing proves who wrote it.`
      );
    } catch (err) {
      setStatus($('profile-crypto-status'), 'err', err instanceof Error ? err.message : 'Profile import failed.');
    }
  });

  // Checkout listeners
  donateAsset.addEventListener('change', () => {
    populateNetworksForAsset(donateAsset.value as AssetId, donateNetwork);
    syncCheckoutTargetFromDropdown();
  });
  donateNetwork.addEventListener('change', syncCheckoutTargetFromDropdown);
  $<HTMLInputElement>('donate-amount').addEventListener('input', onCheckoutInputsChanged);
  $<HTMLInputElement>('maintainer-checkbox').addEventListener('change', onCheckoutInputsChanged);
  $('build-request-btn').addEventListener('click', handleBuildPaymentRequest);

  $('eip1193-send-btn').addEventListener('click', async () => {
    const req = state.lastPaymentReq;
    const status = $('checkout-status');
    if (!req || req.walletAction.kind !== 'eip1193') return;
    const activeIntent = prepareWalletSendIntent(status);
    if (!activeIntent) return;
    state.sendingWalletTx = true;
    try {
      const provider = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
      if (!provider) throw new Error('No EIP-1193 wallet injected.');
      const res = await executeEip1193Payment(provider, req.walletAction as EvmWalletTxAction);
      if (state.lastIntent?.intentId === activeIntent.intentId && state.lastIntent.state === 'authorized') {
        state.lastIntent = transitionIntent(state.lastIntent, 'broadcast', Date.now(), `EIP-1193 tx ${res.txHash}`);
      }
      status.className = 'banner-ok small-text';
      status.textContent = `Wallet signed & broadcast tx ${res.txHash}. Verify confirmations with chain evidence before treating as finalized.`;
    } catch (err) {
      setStatus(status, 'err', explainWalletError(err, req.networkName, 'Wallet authorization cancelled or failed. Nothing was sent.'));
    } finally {
      state.sendingWalletTx = false;
    }
  });

  $('solana-send-btn').addEventListener('click', async () => {
    const req = state.lastPaymentReq;
    const status = $('checkout-status');
    if (!req || req.walletAction.kind !== 'solana-wallet-standard') return;
    const activeIntent = prepareWalletSendIntent(status);
    if (!activeIntent) return;
    state.sendingWalletTx = true;
    try {
      const g = window as unknown as { solana?: SolanaWalletProvider; phantom?: { solana?: SolanaWalletProvider } };
      const provider =
        typeof g.solana?.signAndSendTransfer === 'function'
          ? g.solana
          : typeof g.phantom?.solana?.signAndSendTransfer === 'function'
            ? g.phantom.solana
            : (g.solana ?? g.phantom?.solana);
      if (!provider) throw new Error('No Solana wallet provider injected.');
      const res = await executeSolanaWalletPayment(provider, req.walletAction as SolanaWalletAction);
      if (state.lastIntent?.intentId === activeIntent.intentId && state.lastIntent.state === 'authorized') {
        state.lastIntent = transitionIntent(state.lastIntent, 'broadcast', Date.now(), `Solana tx ${res.signature}`);
      }
      status.className = 'banner-ok small-text';
      status.textContent = `Solana wallet signed & broadcast tx ${res.signature}. Verify finalized commitment before recording receipt.`;
    } catch (err) {
      setStatus(status, 'err', explainWalletError(err, req.networkName, 'Solana wallet authorization cancelled or failed. Nothing was sent.'));
    } finally {
      state.sendingWalletTx = false;
    }
  });

  $('tronlink-send-btn').addEventListener('click', async () => {
    const req = state.lastPaymentReq;
    const status = $('checkout-status');
    if (!req || req.walletAction.kind !== 'tronlink') return;
    const activeIntent = prepareWalletSendIntent(status);
    if (!activeIntent) return;
    state.sendingWalletTx = true;
    try {
      const g = window as unknown as { tronLink?: TronLinkProvider; tronWeb?: TronLinkProvider };
      const provider =
        typeof g.tronLink?.sendTransfer === 'function'
          ? g.tronLink
          : typeof g.tronWeb?.sendTransfer === 'function'
            ? g.tronWeb
            : (g.tronLink ?? g.tronWeb);
      if (!provider) throw new Error('No TronLink wallet provider injected.');
      const res = await executeTronLinkPayment(provider, req.walletAction as TronWalletAction);
      if (state.lastIntent?.intentId === activeIntent.intentId && state.lastIntent.state === 'authorized') {
        state.lastIntent = transitionIntent(state.lastIntent, 'broadcast', Date.now(), `TronLink tx ${res.txHash}`);
      }
      status.className = 'banner-ok small-text';
      status.textContent = `TronLink wallet signed & broadcast tx ${res.txHash}. Verify solidity finality before recording receipt.`;
    } catch (err) {
      setStatus(status, 'err', explainWalletError(err, req.networkName, 'TronLink authorization cancelled or failed. Nothing was sent.'));
    } finally {
      state.sendingWalletTx = false;
    }
  });

  $('copy-checkout-addr-btn').addEventListener('click', async () => {
    const addr = state.lastPaymentReq?.recipient || state.activeCheckoutTarget.address;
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

  $('copy-checkout-tag-btn').addEventListener('click', async () => {
    const tag = state.lastPaymentReq?.destinationTag ?? state.activeCheckoutTarget.destinationTag;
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

  // Chain Evidence verifier & local accounting
  $('fill-sample-evidence-btn').addEventListener('click', () => {
    const intent = state.lastIntent ?? createDonationIntent({
      assetId: 'ETH',
      networkId: 'eip155:11155111',
      creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' },
      creatorAmountDecimal: '0.01',
    });
    state.lastIntent = intent;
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
    };
    $<HTMLTextAreaElement>('evidence-json').value = JSON.stringify(sample, null, 2);
    $('evidence-status').textContent = `Loaded deterministic evidence fixture for intent ${intent.intentId}.`;
  });

  $('verify-evidence-btn').addEventListener('click', () => {
    const status = $('evidence-status');
    try {
      if (!state.lastIntent) throw new Error('Prepare a payment request (or load deterministic fixture) first.');
      const evidence = JSON.parse($<HTMLTextAreaElement>('evidence-json').value) as ChainEvidence;
      const res = verifyChainEvidence(state.lastIntent, evidence);
      if (!res.verified) {
        status.className = 'banner-err small-text';
        status.textContent = `Not verified (${res.status}): ${res.reason}`;
        return;
      }
      const key = canonicalTxKey(state.lastIntent.networkId, res.txHash!);
      if (!state.replayGuard.claim(key, state.lastIntent.intentId)) {
        status.className = 'banner-err small-text';
        status.textContent = 'Replay blocked: this transaction hash was already claimed by another intent.';
        return;
      }
      const receipt = createReceipt(state.lastIntent, res);
      state.receipts.push(receipt);
      renderAccountingTable();
      status.className = 'banner-ok small-text';
      status.textContent = `Receipt ${receipt.receiptId} verified & recorded (${receipt.status}, ${receipt.confirmations} confirmations).`;
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Evidence verification failed.';
    }
  });

  const previewOwnerBtn = $<HTMLButtonElement>('preview-owner-config-btn');
  $<HTMLTextAreaElement>('owner-config-json').addEventListener('input', () => {
    state.validatedPreviewMaintainerConfig = null;
    previewOwnerBtn.disabled = true;
  });

  $('validate-owner-config-btn').addEventListener('click', () => {
    const status = $('owner-config-status');
    try {
      const parsed = JSON.parse($<HTMLTextAreaElement>('owner-config-json').value, (k, v) => {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
          throw new Error(`Prohibited prototype-pollution key "${k}" in owner config.`);
        }
        return v;
      }) as MaintainerConfig;
      const res = validateMaintainerConfig(parsed);
      if (!res.valid) {
        state.validatedPreviewMaintainerConfig = null;
        previewOwnerBtn.disabled = true;
        status.className = 'banner-err small-text';
        status.textContent = 'Invalid owner config: ' + res.errors.join(' | ');
        return;
      }
      state.validatedPreviewMaintainerConfig = parsed;
      previewOwnerBtn.disabled = false;
      status.className = 'banner-ok small-text';
      status.textContent = `Valid owner maintainer config (${res.verifiedKeys.length} verified network entries). Production activation still requires owner-signed release deployment.`;
    } catch (err) {
      state.validatedPreviewMaintainerConfig = null;
      previewOwnerBtn.disabled = true;
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Malformed JSON.';
    }
  });

  previewOwnerBtn.addEventListener('click', () => {
    const status = $('owner-config-status');
    const candidate = state.validatedPreviewMaintainerConfig;
    if (!candidate) {
      previewOwnerBtn.disabled = true;
      status.className = 'banner-err small-text';
      status.textContent = 'Validate an owner maintainer config JSON before previewing.';
      return;
    }
    const res = validateMaintainerConfig(candidate);
    if (!res.valid) {
      state.validatedPreviewMaintainerConfig = null;
      previewOwnerBtn.disabled = true;
      status.className = 'banner-err small-text';
      status.textContent = 'Invalid owner config: ' + res.errors.join(' | ');
      return;
    }
    state.maintainerConfig = candidate;
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    status.className = 'banner-ok small-text';
    status.textContent = `Session preview active in memory (${res.verifiedKeys.length} verified network entries). Reloading or resetting restores the disabled default.`;
  });

  $('reset-owner-config-btn').addEventListener('click', () => {
    state.maintainerConfig = DEFAULT_MAINTAINER_CONFIG;
    state.validatedPreviewMaintainerConfig = null;
    previewOwnerBtn.disabled = true;
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    const status = $('owner-config-status');
    status.className = 'notice small-text';
    status.textContent = 'Reset to disabled default maintainer config (enabled: false, recipients: {}).';
  });

  $('copy-sig-key-btn').addEventListener('click', async () => {
    const field = $<HTMLInputElement>('checkout-sig-key');
    if (!field.value) return;
    await copyWithFeedback(field.value, field, $('checkout-sig-key-status'), 'Signer key copied. Compare it with the key the creator gives you.', 'signer key');
  });

  $('uri-verify-btn').addEventListener('click', () => {
    const raw = $<HTMLInputElement>('uri-verify-input').value;
    const res = parsePaymentUri(raw);
    $('uri-verify-output').textContent = JSON.stringify(res, null, 2);
    renderUriInspection($('uri-verify-summary'), res);
  });

  $('export-csv-btn').addEventListener('click', () => {
    downloadTextFile('ghostip-receipts.csv', exportReceiptsCsv(state.receipts), 'text/csv;charset=utf-8');
  });
  $('export-tax-csv-btn').addEventListener('click', () => {
    downloadTextFile('ghostip-tax-ledger.csv', exportTaxLedgerCsv(state.receipts), 'text/csv;charset=utf-8');
  });
  $('export-json-btn').addEventListener('click', () => {
    downloadTextFile('ghostip-receipts.json', JSON.stringify(state.receipts, null, 2), 'application/json');
  });

  $('save-idb-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (vaultBlocked(status, { crypto: true, idb: true })) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      const expectedRev = state.vaultRevision ?? (await vault.peekRevision());
      const res = await vault.save(buildVaultPayload(), pass, expectedRev);
      state.vaultRevision = res.revision;
      status.className = 'banner-ok small-text';
      status.textContent = `Saved encrypted browser vault (revision ${res.revision}, AES-256-GCM + PBKDF2-600k).`;
    } catch (err) {
      setStatus(
        status,
        'err',
        err instanceof VaultConflictError
          ? err.message
          : (explainStorageError(err, 'save') ?? (err instanceof Error ? err.message : 'Failed to save encrypted browser vault.'))
      );
      if (/passphrase/i.test(err instanceof Error ? err.message : '')) $<HTMLInputElement>('vault-passphrase').focus();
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
        status.className = 'notice small-text';
        status.textContent = 'No encrypted browser vault exists in IndexedDB yet.';
        return;
      }
      state.vaultRevision = loaded.revision;
      restoreVaultPayload(loaded.data);
      status.className = 'banner-ok small-text';
      status.textContent = `Unlocked browser vault revision ${loaded.revision}: restored ${state.receipts.length} receipt(s).`;
    } catch (err) {
      setStatus(
        status,
        'err',
        explainStorageError(err, 'load') ??
          'Vault unlock failed (wrong passphrase or corrupt vault): ' + (err instanceof Error ? err.message : '')
      );
    }
  });

  $('clear-idb-vault-btn').addEventListener('click', async () => {
    const status = $('vault-status');
    if (vaultBlocked(status, { idb: true })) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      await vault.clear();
      state.vaultRevision = undefined;
      status.className = 'notice small-text';
      status.textContent = 'Cleared encrypted IndexedDB browser vault.';
    } catch (err) {
      setStatus(status, 'err', explainStorageError(err, 'clear') ?? (err instanceof Error ? err.message : 'Failed to clear browser vault.'));
    }
  });

  $('export-encrypted-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (vaultBlocked(status, { crypto: true })) return;
    try {
      const enc = await encryptDashboardState(buildVaultPayload(), pass);
      downloadTextFile('ghostip-encrypted-vault.v1.json', JSON.stringify(enc, null, 2), 'application/json');
      status.className = 'banner-ok small-text';
      status.textContent = 'Downloaded AES-256-GCM encrypted local backup.';
    } catch (err) {
      setStatus(status, 'err', explainStorageError(err) ?? (err instanceof Error ? err.message : 'Encryption failed.'));
      if (/passphrase/i.test(err instanceof Error ? err.message : '')) $<HTMLInputElement>('vault-passphrase').focus();
    }
  });

  $<HTMLInputElement>('import-encrypted-vault-input').addEventListener('change', async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (!file) return;
    if (vaultBlocked(status, { crypto: true })) return;
    try {
      const blob = JSON.parse(await file.text()) as EncryptedDashboardBlob;
      const dec = await decryptDashboardState<Partial<PersistedVaultPayload>>(blob, pass);
      restoreVaultPayload(dec);
      status.className = 'banner-ok small-text';
      status.textContent = `Restored ${state.receipts.length} receipts from encrypted backup.`;
    } catch (err) {
      setStatus(
        status,
        'err',
        explainStorageError(err) ?? 'Decryption failed (wrong passphrase or tampered backup): ' + (err instanceof Error ? err.message : '')
      );
    }
  });

  // Memberships & Campaigns interactive demos
  $('issue-cred-btn').addEventListener('click', () => {
    const kp = state.creatorKeypair ?? generateCreatorKeypair();
    state.creatorKeypair = kp;
    const tier = createMembershipTier({
      id: 'tier-1',
      name: $<HTMLInputElement>('tier-name').value || 'Founding Supporter',
      assetId: 'USDC',
      networkId: 'eip155:1',
      minAmountDecimal: '10',
      durationDays: 30,
      perks: ['Early downloads', 'Encrypted newsletter'],
    });
    const passType = $<HTMLSelectElement>('tier-pass-type').value as 'prepaid' | 'gift' | 'lifetime';
    const cred = issueSupporterCredential({
      tier,
      passType,
      supporterHandle: 'supporter-01',
      publicBadgeOptIn: false,
      receiptTxHash: '0x' + 'e'.repeat(64),
      creatorPrivateKeyHex: kp.privateKeyHex,
    });
    state.lastIssuedCredential = cred;
    state.lastCredentialIssuerPubHex = kp.publicKeyHex;
    const verified = verifySupporterCredential(cred, kp.publicKeyHex);
    showToolOutput('membership-output', JSON.stringify({ verified, credential: cred }, null, 2));
  });

  $('revoke-cred-btn').addEventListener('click', () => {
    const kp = state.creatorKeypair ?? generateCreatorKeypair();
    state.creatorKeypair = kp;
    let cred = state.lastIssuedCredential;
    if (!cred || state.lastCredentialIssuerPubHex !== kp.publicKeyHex) {
      const tier = createMembershipTier({
        id: 'tier-1',
        name: $<HTMLInputElement>('tier-name').value || 'Founding Supporter',
        assetId: 'USDC',
        networkId: 'eip155:1',
        minAmountDecimal: '10',
        durationDays: 30,
        perks: ['Early downloads'],
      });
      cred = issueSupporterCredential({
        tier,
        passType: 'prepaid',
        supporterHandle: 'supporter-01',
        publicBadgeOptIn: false,
        receiptTxHash: '0x' + 'e'.repeat(64),
        creatorPrivateKeyHex: kp.privateKeyHex,
      });
      state.lastIssuedCredential = cred;
      state.lastCredentialIssuerPubHex = kp.publicKeyHex;
    }
    const rev = createRevocationEntry(cred.credentialId, 'Creator-initiated membership revocation', kp.privateKeyHex);
    const reVerified = verifySupporterCredential(cred, kp.publicKeyHex, [rev]);
    showToolOutput('membership-output', JSON.stringify(
      { credentialId: cred.credentialId, revocation: rev, verifiedAfterRevocation: reVerified },
      null,
      2
    ));
  });

  $('encrypt-newsletter-btn').addEventListener('click', async () => {
    if (!detectCapabilities().subtleCrypto) {
      showToolOutput('membership-output', explainStorageError(null) ?? '', 'info');
      return;
    }
    try {
      const supporterKp = generateMessagingKeypair();
      const plaintext = $<HTMLTextAreaElement>('newsletter-secret').value;
      const envelope = await encryptForSupporter(plaintext, supporterKp.publicKeyHex, 'ghostip-newsletter-v1');
      const roundtrip = await decryptBySupporter(envelope, supporterKp.privateKeyHex);
      showToolOutput('membership-output', JSON.stringify(
        { cipher: envelope.cipher, decryptedRoundtripMatches: roundtrip === plaintext, envelope },
        null,
        2
      ));
    } catch (err) {
      showToolOutput('membership-output', explainStorageError(err) ?? (err instanceof Error ? err.message : 'Newsletter encryption failed.'), 'err');
    }
  });

  $('download-ics-btn').addEventListener('click', () => {
    try {
      const rem = buildManualRecurringReminder({
        creatorName: $<HTMLInputElement>('studio-name').value || 'Creator',
        assetId: studioAsset.value as AssetId,
        networkId: studioNetwork.value,
        amountDecimal: $<HTMLInputElement>('studio-default-amount').value || '0.01',
        cadenceDays: 30,
      });
      downloadTextFile('ghostip-manual-reminder.ics', rem.icsCalendar, 'text/calendar;charset=utf-8');
      showToolOutput('membership-output', `${rem.notice}\nNext due: ${rem.nextDueIso}`);
    } catch (err) {
      showToolOutput('membership-output', err instanceof Error ? err.message : 'Could not build recurring reminder.', 'err');
    }
  });

  $('obs-alert-btn').addEventListener('click', () => {
    try {
      const alert = createObsAlertPayload({
        relayUrl: 'ws://127.0.0.1:4455',
        supporterLabel: 'PrivacySupporter',
        assetId: studioAsset.value as AssetId,
        amountDecimal: $<HTMLInputElement>('studio-default-amount').value || '0.01',
        message: 'Thanks for shipping open-source privacy tools!',
      });
      showToolOutput('membership-output', JSON.stringify(alert, null, 2));
    } catch (err) {
      showToolOutput('membership-output', err instanceof Error ? err.message : 'Could not build OBS alert payload.', 'err');
    }
  });

  $('run-split-btn').addEventListener('click', () => {
    try {
      const total = BigInt($<HTMLInputElement>('split-amount').value.trim() || '1000000');
      const splits = splitAmountExact(total, [
        { recipient: 'Primary Creator', shareBps: 7000 },
        { recipient: 'Collaborator', shareBps: 3000 },
      ]);
      showToolOutput('campaign-output', JSON.stringify(
        splits.map((s) => ({ ...s, amountAtomic: s.amountAtomic.toString() })),
        null,
        2
      ));
    } catch (err) {
      showToolOutput('campaign-output', err instanceof Error ? err.message : 'Split failed.', 'err');
    }
  });

  $('run-qf-btn').addEventListener('click', () => {
    try {
      const pool = BigInt($<HTMLInputElement>('qf-pool').value.trim() || '10000');
      const res = calculateQuadraticFunding({
        matchingPoolAtomic: pool,
        requireVerifiedCredential: true,
        perContributorCapAtomic: 1000n,
        contributions: [
          { projectId: 'Community-Privacy-Tools', contributorId: 'u1', amountAtomic: 25n, verifiedCredential: true },
          { projectId: 'Community-Privacy-Tools', contributorId: 'u2', amountAtomic: 25n, verifiedCredential: true },
          { projectId: 'Community-Privacy-Tools', contributorId: 'u3', amountAtomic: 25n, verifiedCredential: true },
          { projectId: 'Community-Privacy-Tools', contributorId: 'u4', amountAtomic: 25n, verifiedCredential: true },
          { projectId: 'Single-Whale-Campaign', contributorId: 'w1', amountAtomic: 100n, verifiedCredential: true },
          { projectId: 'Single-Whale-Campaign', contributorId: 'sybil-bot', amountAtomic: 100n, verifiedCredential: false },
        ],
      });
      const readable: Record<string, string> = {};
      for (const [k, v] of Object.entries(res.allocations)) readable[k] = v.toString();
      showToolOutput('campaign-output', JSON.stringify(
        { allocationsAtomic: readable, excludedSybilCount: res.excludedSybilCount },
        null,
        2
      ));
    } catch (err) {
      showToolOutput('campaign-output', err instanceof Error ? err.message : 'QF failed.', 'err');
    }
  });

  $('run-campaign-btn').addEventListener('click', () => {
    const campaign = createCampaign({
      id: 'camp-audit-2026',
      title: 'Tor & Cryptography Security Review',
      assetId: 'USDC',
      networkId: 'eip155:1',
      goalDecimal: '1000',
      deadlineIso: '2027-06-01T00:00:00Z',
      recipients: [
        { label: 'Core Maintainer', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', shareBps: 7000 },
        { label: 'Security Reviewer', address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', shareBps: 3000 },
      ],
      milestones: [
        { id: 'm1', title: 'Threat model & fuzzing', targetDecimal: '400' },
        { id: 'm2', title: 'Full external audit report', targetDecimal: '1000' },
      ],
    });
    const progress = evaluateCampaignProgress(campaign, ['450000000', '600000000']);
    showToolOutput('campaign-output', JSON.stringify({ campaign, progress }, null, 2));
  });

  $('run-vote-btn').addEventListener('click', () => {
    const v1 = generateCreatorKeypair();
    const v2 = generateCreatorKeypair();
    const b1 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b1Dup = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'reject-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b2 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v2.privateKeyHex });
    const tally = tallySignedVotes('camp-audit-2026', [b1, b1Dup, b2], [v1.publicKeyHex, v2.publicKeyHex]);
    showToolOutput('campaign-output', JSON.stringify({ tally }, null, 2));
  });

  $('run-bounty-btn').addEventListener('click', () => {
    const b0 = createBounty({
      id: 'bounty-tor-qa',
      title: 'Tor Browser & I2P Eepsite Verification',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      rewardDecimal: '0.025',
    });
    const b1 = advanceBounty(b0, 'claimed', 'qa-contributor-1');
    const b2 = advanceBounty(b1, 'verified');
    showToolOutput('campaign-output', JSON.stringify({ initial: b0, verified: b2 }, null, 2));
  });

  $('check-escrow-btn').addEventListener('click', () => {
    const sc = createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
    const ms = createEscrowPolicy({
      mode: 'non-custodial-multisig-2of3',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      signers: ['creator-xpub', 'supporter-rep-xpub', 'independent-arbiter-xpub'],
    });
    showToolOutput('campaign-output', JSON.stringify({ smartContractPolicy: sc, multisigPolicy: ms }, null, 2));
  });

  // Privacy & ZK Lab
  $('eval-privacy-btn').addEventListener('click', () => {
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
    showToolOutput('privacy-output', JSON.stringify(
      {
        pageHost: { hostname: location.hostname, onionOrI2p: hostedOnTorOrI2p },
        privacyProfile: evalRes,
        endpointPolicy: endpointRes,
      },
      null,
      2
    ));
  });

  $('gen-nostr-btn').addEventListener('click', () => {
    const { event } = createSignedNostrProfileEvent({
      name: $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator',
      about: $<HTMLTextAreaElement>('studio-bio').value.trim(),
      ghostipUrl: $<HTMLInputElement>('studio-origin').value.trim() || ownHostedBase(),
    });
    const verified = verifyNostrEvent(event);
    showToolOutput('privacy-output', JSON.stringify({ bip340SchnorrVerified: verified, event }, null, 2));
  });

  $('check-privacy-contracts-btn').addEventListener('click', () => {
    const ghostpay = createGhostPayAdapterV1();
    const pir = describePirDiscoveryInterface();
    showToolOutput('privacy-output', JSON.stringify(
      {
        ghostPayAdapter: {
          schema: ghostpay.schema,
          connected: ghostpay.connected,
          isolationPolicy: ghostpay.isolationPolicy,
          boundary: ghostpay.describeIntegrationBoundary(),
        },
        pirDiscovery: pir,
      },
      null,
      2
    ));
  });

  $('run-zk-threshold-btn').addEventListener('click', () => {
    try {
      const amt = BigInt($<HTMLInputElement>('zk-amount').value.trim() || '1500');
      const min = BigInt($<HTMLInputElement>('zk-threshold').value.trim() || '1000');
      const commit = createPedersenCommitment(amt);
      const proof = proveTierThreshold(commit, min, 16, 'ghostip-browser-zk-tier');
      const verified = verifyTierThreshold(commit.commitmentHex, min, proof, 'ghostip-browser-zk-tier');
      showToolOutput('zk-output', JSON.stringify(
        {
          protocol: 'Pedersen + 16-bit CDS OR Sigma Proof (secp256k1)',
          commitmentHex: commit.commitmentHex,
          tierMinimum: min.toString(),
          zeroKnowledgeVerified: verified,
          revealedSecretAmount: false,
        },
        null,
        2
      ));
    } catch (err) {
      showToolOutput('zk-output', err instanceof Error ? err.message : 'ZK proof failed (amount must be >= threshold).', 'err');
    }
  });

  $('run-zk-balance-btn').addEventListener('click', () => {
    try {
      const amt = BigInt($<HTMLInputElement>('zk-amount').value.trim() || '1500');
      const min = BigInt($<HTMLInputElement>('zk-threshold').value.trim() || '1000');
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
      const balVerified = verifyBalanceThreshold(
        [c1.commitmentHex, c2.commitmentHex],
        min,
        balProof,
        'browser-balance'
      );
      showToolOutput('zk-output', JSON.stringify(
        {
          protocol: 'Homomorphic Pedersen Conservation + Proof-of-Funds Threshold',
          conservationVerified: consVerified,
          balanceThresholdVerified: balVerified,
          commitmentCount: 2,
          minRequiredTotal: min.toString(),
        },
        null,
        2
      ));
    } catch (err) {
      showToolOutput('zk-output', err instanceof Error ? err.message : 'Balance ZK proof failed.', 'err');
    }
  });

  $('run-zk-vote-btn').addEventListener('click', () => {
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
    showToolOutput('zk-output', JSON.stringify(
      {
        protocol: 'Campaign-Scoped LSAG Ring Signature (secp256k1)',
        ringSize: leaves.length,
        merkleRoot: root,
        nullifierHex: proof.nullifierHex,
        verified,
      },
      null,
      2
    ));
  });

  $('check-fhe-gate-btn').addEventListener('click', () => {
    const gate = createFheCapabilityGate();
    showToolOutput('zk-output', JSON.stringify(
      {
        schema: gate.schema,
        qualified: gate.qualified,
        status: gate.status,
        note: 'GhosTip fails closed instead of fabricating FHE confidentiality in static browser mode.',
      },
      null,
      2
    ));
  });

  hydrateFromUrl();
  window.addEventListener('hashchange', () => {
    openDisclosureForHash();
    if (location.hash.includes('=')) hydrateFromUrl(true);
  });
  openDisclosureForHash();
}

init();
