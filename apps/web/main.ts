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
  parseDecimalToAtomic,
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

function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

function mountSafeSvg(container: HTMLElement, svgMarkup: string): void {
  container.replaceChildren();
  const cleanMarkup = svgMarkup.replace(/\sstyle="[^"]*"/gi, '');
  const doc = new DOMParser().parseFromString(cleanMarkup, 'image/svg+xml');
  const root = doc.documentElement;
  if (!root || root.nodeName.toLowerCase() !== 'svg') return;
  root.removeAttribute('style');
  for (const el of Array.from(root.querySelectorAll('*'))) {
    if (el.tagName.toLowerCase() === 'script') {
      el.remove();
      continue;
    }
    el.removeAttribute('style');
    for (const attr of Array.from(el.attributes)) {
      if (attr.name.toLowerCase().startsWith('on')) el.removeAttribute(attr.name);
    }
  }
  container.appendChild(document.importNode(root, true));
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

async function copyTextWithRangeFallback(
  text: string,
  selectEl: HTMLElement,
  statusEl: HTMLElement,
  okMsg: string,
  fallbackMsg: string
): Promise<void> {
  const selectFallback = () => {
    try {
      const range = document.createRange();
      range.selectNodeContents(selectEl);
      const sel = window.getSelection();
      sel?.removeAllRanges();
      sel?.addRange(range);
    } catch {
      // Ignore selection errors in restricted environments
    }
    statusEl.className = 'notice small-text';
    statusEl.textContent = fallbackMsg;
  };

  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      statusEl.className = 'banner-ok small-text';
      statusEl.textContent = okMsg;
      return;
    } catch {
      selectFallback();
      return;
    }
  }
  selectFallback();
}

function randomSecpScalarHex(): string {
  const buf = new Uint8Array(32);
  globalThis.crypto.getRandomValues(buf);
  // Ensure scalar is strictly in [2^248, 2^254 - 1] < secp256k1 order
  buf[0] = (buf[0]! & 0x3f) | 0x01;
  return hex.encode(buf);
}

function parseStudioPresets(): string[] | undefined {
  const raw = $<HTMLInputElement>('studio-presets').value.trim();
  if (!raw) return undefined;
  const parts = raw
    .split(',')
    .map((p) => p.trim())
    .filter((p) => /^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(p) && Number(p) > 0)
    .slice(0, 6);
  return parts.length > 0 ? parts : undefined;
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
};

function isTargetSignedVerified(
  target: { assetId: AssetId; networkId: string; address: string; destinationTag?: string },
  name?: string,
  bio?: string
): boolean {
  if (!state.signedProfile) return false;
  if (!verifySignedProfile(state.signedProfile).valid) return false;
  if (name !== undefined && state.signedProfile.profile.name !== name.trim().slice(0, 80)) return false;
  if (bio !== undefined && state.signedProfile.profile.bio !== bio.trim().slice(0, 280)) return false;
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
    tagWrap.classList.add('hidden');
  }

  const amtInput = $<HTMLInputElement>('studio-default-amount');
  if (amtInput.dataset.userEdited !== '1') {
    amtInput.value = getAsset(assetId)?.isStablecoin ? '10' : '0.01';
  }
}

function validateStudioAddressLive(): { valid: boolean; normalizedAddress?: string; destinationTag?: number } {
  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const address = $<HTMLInputElement>('studio-address').value.trim();
  const destinationTag = $<HTMLInputElement>('studio-tag').value.trim() || undefined;
  const fb = $('studio-addr-feedback');

  if (!address) {
    fb.className = 'muted small-text';
    fb.textContent = 'Paste a public receiving address for immediate cryptographic checksum and network validation.';
    return { valid: false };
  }

  const res = validateDestination(assetId, networkId, { address, destinationTag });
  if (!res.valid) {
    fb.className = 'banner-err small-text';
    fb.textContent = res.error ?? t(state.locale, 'addressInvalid');
    return { valid: false };
  }

  fb.className = 'banner-ok small-text';
  const warnText = res.warnings.length > 0 ? ` Note: ${res.warnings[0]}` : '';
  fb.textContent = `${t(state.locale, 'addressValid')} (${res.addressType ?? 'verified'}).${warnText}`;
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
  }
  if (!state.lastEmbeds) {
    out.value = '';
    return;
  }
  out.value = state.lastEmbeds[state.activeEmbedTab];
}

function handleGenerateWidget(): void {
  const statusEl = $('embed-status');
  const warningsEl = $('embed-warnings');
  const qrWrap = $('embed-qr-preview');

  const assetId = $<HTMLSelectElement>('studio-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('studio-network').value;
  const address = $<HTMLInputElement>('studio-address').value.trim();
  const destinationTag = $<HTMLInputElement>('studio-tag').value.trim() || undefined;
  const creatorName = $<HTMLInputElement>('studio-name').value.trim();
  const bio = $<HTMLTextAreaElement>('studio-bio').value.trim();
  const defaultAmountDecimal = $<HTMLInputElement>('studio-default-amount').value.trim();
  const accentColor = $<HTMLInputElement>('studio-accent').value;
  const hostedOrigin = $<HTMLInputElement>('studio-origin').value.trim();
  const themeVal = $<HTMLSelectElement>('theme-select').value;
  const embedTheme = themeVal === 'paper-light' ? 'light' : themeVal === 'high-contrast' ? 'high-contrast' : 'dark';
  const presets = parseStudioPresets();

  try {
    const valCheck = validateDestination(assetId, networkId, { address, destinationTag });
    if (!valCheck.valid || !valCheck.normalizedAddress) {
      throw new Error(valCheck.error ?? 'Invalid receiving address.');
    }
    const normTag = valCheck.embeddedDestinationTag !== undefined ? String(valCheck.embeddedDestinationTag) : destinationTag;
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
      target: { address: valCheck.normalizedAddress, destinationTag: normTag },
      defaultAmountDecimal,
      presets,
      accentColor,
      theme: embedTheme,
      hostedOrigin,
      includeQr: true,
      signedProfile: useSigned ? state.signedProfile! : undefined,
      extraTargets,
    });
    state.lastEmbeds = embeds;
    renderActiveEmbedTab();
    mountSafeSvg(qrWrap, embeds.qrSvg);
    warningsEl.replaceChildren();
    for (const w of embeds.warnings) {
      const p = document.createElement('p');
      p.textContent = `• ${w}`;
      warningsEl.appendChild(p);
    }
    statusEl.className = 'banner-ok small-text';
    statusEl.textContent =
      `Validated ${embeds.assetId} on ${embeds.networkName}. All 7 embed formats and offline SVG QR ready` +
      (useSigned ? ' (Ed25519 Signed).' : ' (Unsigned Preview).');
  } catch (err) {
    state.lastEmbeds = null;
    renderActiveEmbedTab();
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = err instanceof Error ? err.message : 'Widget generation failed.';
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
    creatorAtomic = parseDecimalToAtomic(amtRaw, pair.decimals);
  } catch {
    creatorAtomic = null;
  }

  const maintAtomic = maintCheckbox.checked && maintAllowed ? computeMaintainerAtomicUnits(pair.decimals) : 0n;
  $('sum-creator').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic, pair.decimals)} ${assetId}` : 'Invalid amount';
  $('sum-maintainer').textContent = `${formatAtomicToDecimal(maintAtomic, pair.decimals)} ${assetId}`;
  $('sum-total').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic + maintAtomic, pair.decimals)} ${assetId}` : '—';

  const presetsEl = $('donate-presets');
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
      updateCheckoutSummary();
    });
    presetsEl.appendChild(btn);
  }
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
  const statusEl = $('checkout-status');
  statusEl.textContent = '';
  statusEl.className = 'muted small-text';
  const uriLink = $<HTMLAnchorElement>('open-wallet-uri-link');
  uriLink.href = '#';
  uriLink.classList.add('hidden');
  $('eip1193-send-btn').classList.add('hidden');
  $('solana-send-btn').classList.add('hidden');
  $('tronlink-send-btn').classList.add('hidden');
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
  state.activeCheckoutTarget = opts;
  $('checkout-creator-name').textContent = opts.name;
  $('checkout-creator-bio').textContent = opts.bio;
  $('checkout-sig-pill').textContent = opts.signedVerified ? 'ED25519 VERIFIED' : 'UNSIGNED PREVIEW';
  $('checkout-sig-status').textContent = opts.signedVerified
    ? 'Cryptographic Ed25519 signature verified locally against the creator public key.'
    : 'Unsigned creator target. Verify the address through an independent channel before sending.';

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
    await copyTextWithRangeFallback(
      maintReq.recipient,
      addrWrap,
      maintStatus,
      'Maintainer receiving address copied. Double-check every character in your wallet.',
      'Clipboard unavailable; maintainer address selected above for manual Ctrl+C / Cmd+C.'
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
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = err instanceof Error ? err.message : 'Maintainer wallet authorization cancelled or failed.';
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
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = err instanceof Error ? err.message : 'Maintainer Solana authorization cancelled or failed.';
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
          maintStatus.className = 'banner-err small-text';
          maintStatus.textContent = err instanceof Error ? err.message : 'Maintainer TronLink authorization cancelled or failed.';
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

  // Only fall back to studio-address if studio currently targets the exact same asset+network
  const studioMatches =
    $<HTMLSelectElement>('studio-asset').value === assetId &&
    $<HTMLSelectElement>('studio-network').value === networkId;
  const usingActiveTarget = Boolean(state.activeCheckoutTarget.address);
  const address = usingActiveTarget
    ? state.activeCheckoutTarget.address
    : (studioMatches ? $<HTMLInputElement>('studio-address').value.trim() : '');
  const destinationTag = usingActiveTarget
    ? state.activeCheckoutTarget.destinationTag
    : (studioMatches ? $<HTMLInputElement>('studio-tag').value.trim() || undefined : undefined);

  if (!address) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = `Paste a valid ${assetId} receiving address in Creator Studio first, then click Load into Donor Checkout.`;
    return;
  }

  try {
    const maintChecked = $<HTMLInputElement>('maintainer-checkbox').checked;
    const intent = createDonationIntent({
      assetId,
      networkId,
      creatorRecipient: { address, destinationTag },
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
      label: state.activeCheckoutTarget.name,
    });
    const maintReq = createMaintainerPaymentRequest(intent);

    state.lastIntent = intent;
    state.lastPaymentReq = req;
    $('checkout-address-display').textContent = req.recipient;
    updateCheckoutTagDisplay(req.destinationTag !== undefined ? String(req.destinationTag) : undefined);
    mountSafeSvg(qrBox, generateQrSvg(req.uri ?? req.recipient, `${assetId} payment QR for ${req.networkName}`));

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
      uriBox.textContent = `Copy-and-Verify: ${req.recipient}${req.destinationTag !== undefined ? ` | Destination Tag: ${req.destinationTag}` : ''} | Amount: ${req.amountDecimal} ${assetId}`;
      uriBox.classList.remove('hidden');
    }

    const caps = detectWalletCapabilities(assetId, networkId);
    eipBtn.classList.toggle('hidden', !(req.walletAction.kind === 'eip1193' && caps.supportsDirectSend));
    solBtn.classList.toggle('hidden', !(req.walletAction.kind === 'solana-wallet-standard' && caps.supportsDirectSend));
    trxBtn.classList.toggle('hidden', !(req.walletAction.kind === 'tronlink' && caps.supportsDirectSend));
    renderMaintainerPaymentPanel(intent, maintReq, caps.supportsDirectSend);

    statusEl.className = 'banner-ok small-text';
    statusEl.textContent = `Payment intent ${intent.intentId} prepared (${req.amountDecimal} ${assetId} on ${req.networkName}). Confirm recipient in your wallet before signing.`;
  } catch (err) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = err instanceof Error ? err.message : 'Could not build payment request.';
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
  $<HTMLInputElement>('studio-name').value = prof.name;
  $<HTMLTextAreaElement>('studio-bio').value = prof.bio;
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
      name: prof.name,
      bio: prof.bio,
      assetId: first.assetId,
      networkId: first.networkId,
      address: first.address,
      destinationTag: first.destinationTag,
      signedVerified: verified,
    });
  }
}

function hydrateFromUrl(): void {
  const params = new URLSearchParams(location.search);
  const qAsset = params.get('asset') as AssetId | null;
  const qNetwork = params.get('network');
  const qTo = params.get('to');
  const qTag = params.get('tag') || undefined;
  const qAmount = params.get('amount');
  const qName = params.get('name');

  if (qAsset && qNetwork && qTo) {
    const check = validateDestination(qAsset, qNetwork, { address: qTo, destinationTag: qTag });
    if (check.valid && check.normalizedAddress) {
      $<HTMLSelectElement>('studio-asset').value = qAsset;
      populateNetworksForAsset(qAsset, $<HTMLSelectElement>('studio-network'));
      $<HTMLSelectElement>('studio-network').value = qNetwork;
      $<HTMLInputElement>('studio-address').value = check.normalizedAddress;
      if (qTag) $<HTMLInputElement>('studio-tag').value = qTag;
      if (qName) $<HTMLInputElement>('studio-name').value = qName.slice(0, 80);
      if (qAmount) $<HTMLInputElement>('donate-amount').value = qAmount;
      updateStudioContractInfo();
      validateStudioAddressLive();
      loadCheckoutTarget({
        name: (qName || 'Creator').slice(0, 80),
        bio: 'Loaded from verified payment link parameters.',
        assetId: qAsset,
        networkId: qNetwork,
        address: check.normalizedAddress,
        destinationTag: check.embeddedDestinationTag !== undefined ? String(check.embeddedDestinationTag) : qTag,
        signedVerified: false,
      });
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
      applyImportedProfile(prof, verified);
    } catch (err) {
      $('profile-crypto-status').textContent =
        'Ignored invalid/tampered URL profile fragment: ' + (err instanceof Error ? err.message : 'invalid');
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

function init(): void {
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
  });
  studioNetwork.addEventListener('change', () => {
    updateStudioContractInfo();
    validateStudioAddressLive();
  });
  $<HTMLInputElement>('studio-address').addEventListener('input', validateStudioAddressLive);
  $<HTMLInputElement>('studio-tag').addEventListener('input', validateStudioAddressLive);
  $<HTMLInputElement>('studio-default-amount').addEventListener('input', (e) => {
    (e.target as HTMLInputElement).dataset.userEdited = '1';
  });

  $('add-target-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      $('profile-crypto-status').textContent = 'Validate a public receiving address before adding it to your multi-asset profile.';
      return;
    }
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const tagStr = check.destinationTag !== undefined ? String(check.destinationTag) : undefined;
    const exists = state.profileTargets.some(
      (t) => t.assetId === assetId && t.networkId === networkId && t.address === check.normalizedAddress && t.destinationTag === tagStr
    );
    if (!exists) {
      state.profileTargets.push({
        assetId,
        networkId,
        address: check.normalizedAddress,
        destinationTag: tagStr,
      });
      renderStudioTargetsList();
    }
    $('profile-crypto-status').textContent = `Multi-asset profile now has ${state.profileTargets.length} validated receiving address(es).`;
  });

  $('generate-widget-btn').addEventListener('click', handleGenerateWidget);
  $('apply-checkout-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) return;
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const name = $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator';
    const bio = $<HTMLTextAreaElement>('studio-bio').value.trim();
    const destinationTag = check.destinationTag !== undefined ? String(check.destinationTag) : undefined;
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
      status.textContent = 'Generate a validated widget first.';
      return;
    }
    try {
      await navigator.clipboard.writeText(out.value);
      status.className = 'banner-ok small-text';
      status.textContent = 'Embed code copied to clipboard.';
    } catch {
      out.focus();
      out.select();
      status.textContent = 'Clipboard blocked; code is selected for manual Ctrl+C / Cmd+C.';
    }
  });

  $('download-standalone-btn').addEventListener('click', () => {
    if (!state.lastEmbeds) {
      $('embed-status').textContent = 'Generate a validated widget first.';
      return;
    }
    downloadTextFile('ghostip-standalone-widget.html', state.lastEmbeds.standaloneHtmlFile, 'text/html;charset=utf-8');
    $('embed-status').textContent = 'Downloaded standalone self-contained HTML widget (zero external resources).';
  });

  $('download-poster-btn').addEventListener('click', () => {
    if (!state.lastEmbeds) {
      $('embed-status').textContent = 'Generate a validated widget first.';
      return;
    }
    downloadTextFile('ghostip-qr-poster.html', state.lastEmbeds.printableQrPosterHtml, 'text/html;charset=utf-8');
    $('embed-status').textContent = 'Downloaded printable offline QR poster HTML.';
  });

  $('download-badge-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      $('embed-status').textContent = 'Validate a receiving address first to generate a creator badge SVG.';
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
    $('embed-status').className = 'banner-ok small-text';
    $('embed-status').textContent = `Downloaded ${verifiedSigned ? 'Ed25519 signed' : 'unsigned'} creator SVG badge.`;
  });

  // Signed creator profiles & key rotation
  $('gen-keypair-btn').addEventListener('click', () => {
    state.creatorKeypair = generateCreatorKeypair();
    $('profile-crypto-status').textContent =
      `Generated Ed25519 identity keypair in memory. Public key: ${state.creatorKeypair.publicKeyHex.slice(0, 20)}... (private key is never exported to public profiles).`;
  });

  $('sign-profile-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) {
      $('profile-crypto-status').textContent = 'Enter a valid public receiving address before signing your profile.';
      return;
    }
    if (!state.creatorKeypair) state.creatorKeypair = generateCreatorKeypair();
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
      $('profile-crypto-status').textContent =
        `Signed & verified profile (${mergedTargets.length} target(s), digest ${verification.profileDigestHex?.slice(0, 16)}...). Downloaded public signed JSON.`;
    } catch (err) {
      $('profile-crypto-status').textContent = err instanceof Error ? err.message : 'Profile signing failed.';
    }
  });

  $('rotate-key-btn').addEventListener('click', () => {
    if (!state.signedProfile || !state.creatorKeypair) {
      $('profile-crypto-status').textContent = 'Sign a profile first before rotating its Ed25519 key.';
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
    $('profile-crypto-status').textContent =
      `Key rotated (${v.rotationCount} rotation certs verified). Genesis key ${v.genesisPublicKeyHex?.slice(0, 12)}... -> Active ${v.activePublicKeyHex?.slice(0, 12)}...`;
  });

  $('share-hash-btn').addEventListener('click', async () => {
    try {
      const payload = state.signedProfile
        ? (state.signedProfile as unknown as Record<string, unknown>)
        : (() => {
            const check = validateStudioAddressLive();
            if (!check.valid || !check.normalizedAddress) throw new Error('Validate an address first.');
            return {
              schema: 'ghostip.profile.v1',
              name: $<HTMLInputElement>('studio-name').value.trim(),
              bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
              targets: [
                {
                  assetId: studioAsset.value,
                  networkId: studioNetwork.value,
                  address: check.normalizedAddress,
                  destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
                },
                ...state.profileTargets.filter(
                  (t) => !(t.assetId === studioAsset.value && t.networkId === studioNetwork.value && t.address === check.normalizedAddress)
                ),
              ],
              presets: parseStudioPresets(),
              updatedAtIso: new Date().toISOString(),
            };
          })();
      const encoded = encodeProfileToHash(payload);
      const baseUrl = location.href.split('#')[0]!.split('?')[0]!;
      const url = `${baseUrl}#profile=${encoded}`;
      await navigator.clipboard.writeText(url).catch(() => {});
      $('profile-crypto-status').textContent = `Shareable profile link ready (${url.length} chars, private keys excluded).`;
    } catch (err) {
      $('profile-crypto-status').textContent = err instanceof Error ? err.message : 'Could not create share link.';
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
      $('profile-crypto-status').textContent = verified
        ? `Imported & cryptographically verified Ed25519 signed profile (${prof.targets.length} target(s)).`
        : `Imported unsigned profile JSON (${prof.targets.length} target(s)).`;
    } catch (err) {
      $('profile-crypto-status').textContent = err instanceof Error ? err.message : 'Profile import failed.';
    }
  });

  // Checkout listeners
  donateAsset.addEventListener('change', () => {
    populateNetworksForAsset(donateAsset.value as AssetId, donateNetwork);
    syncCheckoutTargetFromDropdown();
  });
  donateNetwork.addEventListener('change', syncCheckoutTargetFromDropdown);
  $<HTMLInputElement>('donate-amount').addEventListener('input', updateCheckoutSummary);
  $<HTMLInputElement>('maintainer-checkbox').addEventListener('change', updateCheckoutSummary);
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
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Wallet authorization cancelled or failed.';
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
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Solana wallet authorization cancelled or failed.';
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
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'TronLink authorization cancelled or failed.';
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
    await copyTextWithRangeFallback(
      addr,
      $('checkout-address-display'),
      status,
      'Verified receiving address copied. Double-check every character in your wallet.',
      'Clipboard unavailable; address selected above for manual Ctrl+C / Cmd+C.'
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

  $('uri-verify-btn').addEventListener('click', () => {
    const raw = $<HTMLInputElement>('uri-verify-input').value;
    const res = parsePaymentUri(raw);
    $('uri-verify-output').textContent = JSON.stringify(res, null, 2);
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
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      const expectedRev = state.vaultRevision ?? (await vault.peekRevision());
      const res = await vault.save(buildVaultPayload(), pass, expectedRev);
      state.vaultRevision = res.revision;
      status.className = 'banner-ok small-text';
      status.textContent = `Saved encrypted browser vault (revision ${res.revision}, AES-256-GCM + PBKDF2-310k).`;
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof VaultConflictError
        ? err.message
        : err instanceof Error
          ? err.message
          : 'Failed to save encrypted browser vault.';
    }
  });

  $('load-idb-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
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
      status.className = 'banner-err small-text';
      status.textContent = 'Vault unlock failed (wrong passphrase or corrupt vault): ' + (err instanceof Error ? err.message : '');
    }
  });

  $('clear-idb-vault-btn').addEventListener('click', async () => {
    const status = $('vault-status');
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      await vault.clear();
      state.vaultRevision = undefined;
      status.className = 'notice small-text';
      status.textContent = 'Cleared encrypted IndexedDB browser vault.';
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Failed to clear browser vault.';
    }
  });

  $('export-encrypted-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    try {
      const enc = await encryptDashboardState(buildVaultPayload(), pass);
      downloadTextFile('ghostip-encrypted-vault.v1.json', JSON.stringify(enc, null, 2), 'application/json');
      status.className = 'banner-ok small-text';
      status.textContent = 'Downloaded AES-256-GCM encrypted local backup.';
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Encryption failed.';
    }
  });

  $<HTMLInputElement>('import-encrypted-vault-input').addEventListener('change', async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    if (!file) return;
    try {
      const blob = JSON.parse(await file.text()) as EncryptedDashboardBlob;
      const dec = await decryptDashboardState<Partial<PersistedVaultPayload>>(blob, pass);
      restoreVaultPayload(dec);
      status.className = 'banner-ok small-text';
      status.textContent = `Restored ${state.receipts.length} receipts from encrypted backup.`;
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = 'Decryption failed (wrong passphrase or tampered backup): ' + (err instanceof Error ? err.message : '');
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
    $('membership-output').textContent = JSON.stringify({ verified, credential: cred }, null, 2);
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
    $('membership-output').textContent = JSON.stringify(
      { credentialId: cred.credentialId, revocation: rev, verifiedAfterRevocation: reVerified },
      null,
      2
    );
  });

  $('encrypt-newsletter-btn').addEventListener('click', async () => {
    try {
      const supporterKp = generateMessagingKeypair();
      const plaintext = $<HTMLTextAreaElement>('newsletter-secret').value;
      const envelope = await encryptForSupporter(plaintext, supporterKp.publicKeyHex, 'ghostip-newsletter-v1');
      const roundtrip = await decryptBySupporter(envelope, supporterKp.privateKeyHex);
      $('membership-output').textContent = JSON.stringify(
        { cipher: envelope.cipher, decryptedRoundtripMatches: roundtrip === plaintext, envelope },
        null,
        2
      );
    } catch (err) {
      $('membership-output').textContent = err instanceof Error ? err.message : 'Newsletter encryption failed.';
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
      $('membership-output').textContent = `${rem.notice}\nNext due: ${rem.nextDueIso}`;
    } catch (err) {
      $('membership-output').textContent = err instanceof Error ? err.message : 'Could not build recurring reminder.';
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
      $('membership-output').textContent = JSON.stringify(alert, null, 2);
    } catch (err) {
      $('membership-output').textContent = err instanceof Error ? err.message : 'Could not build OBS alert payload.';
    }
  });

  $('run-split-btn').addEventListener('click', () => {
    try {
      const total = BigInt($<HTMLInputElement>('split-amount').value.trim() || '1000000');
      const splits = splitAmountExact(total, [
        { recipient: 'Primary Creator', shareBps: 7000 },
        { recipient: 'Collaborator', shareBps: 3000 },
      ]);
      $('campaign-output').textContent = JSON.stringify(
        splits.map((s) => ({ ...s, amountAtomic: s.amountAtomic.toString() })),
        null,
        2
      );
    } catch (err) {
      $('campaign-output').textContent = err instanceof Error ? err.message : 'Split failed.';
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
      $('campaign-output').textContent = JSON.stringify(
        { allocationsAtomic: readable, excludedSybilCount: res.excludedSybilCount },
        null,
        2
      );
    } catch (err) {
      $('campaign-output').textContent = err instanceof Error ? err.message : 'QF failed.';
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
    $('campaign-output').textContent = JSON.stringify({ campaign, progress }, null, 2);
  });

  $('run-vote-btn').addEventListener('click', () => {
    const v1 = generateCreatorKeypair();
    const v2 = generateCreatorKeypair();
    const b1 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b1Dup = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'reject-m1', voterPrivateKeyHex: v1.privateKeyHex });
    const b2 = castSignedVote({ campaignId: 'camp-audit-2026', choice: 'approve-m1', voterPrivateKeyHex: v2.privateKeyHex });
    const tally = tallySignedVotes('camp-audit-2026', [b1, b1Dup, b2], [v1.publicKeyHex, v2.publicKeyHex]);
    $('campaign-output').textContent = JSON.stringify({ tally }, null, 2);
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
    $('campaign-output').textContent = JSON.stringify({ initial: b0, verified: b2 }, null, 2);
  });

  $('check-escrow-btn').addEventListener('click', () => {
    const sc = createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: 'eip155:1' });
    const ms = createEscrowPolicy({
      mode: 'non-custodial-multisig-2of3',
      assetId: 'BTC',
      networkId: 'bip122:000000000019d6689c085ae165831e93',
      signers: ['creator-xpub', 'supporter-rep-xpub', 'independent-arbiter-xpub'],
    });
    $('campaign-output').textContent = JSON.stringify({ smartContractPolicy: sc, multisigPolicy: ms }, null, 2);
  });

  // Privacy & ZK Lab
  $('eval-privacy-btn').addEventListener('click', () => {
    const profile = $<HTMLSelectElement>('priv-profile-select').value as PrivacyProfileLevel;
    const mode = $<HTMLSelectElement>('priv-transport-mode').value as TransportPolicyMode;
    const endpoint = $<HTMLInputElement>('priv-endpoint-input').value.trim();
    const assetId = studioAsset.value as AssetId;
    const networkId = studioNetwork.value;
    const evalRes = evaluatePrivacyProfile({
      profile,
      assetId,
      networkId,
      hostedOnTorOrI2p: mode === 'tor-only' || mode === 'i2p-only',
    });
    const endpointRes = validateTransportEndpoint(endpoint, mode);
    $('privacy-output').textContent = JSON.stringify({ privacyProfile: evalRes, endpointPolicy: endpointRes }, null, 2);
  });

  $('gen-nostr-btn').addEventListener('click', () => {
    const { event } = createSignedNostrProfileEvent({
      name: $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator',
      about: $<HTMLTextAreaElement>('studio-bio').value.trim(),
      ghostipUrl: $<HTMLInputElement>('studio-origin').value.trim() || 'https://djshellshoxxx.github.io/GhosTip',
    });
    const verified = verifyNostrEvent(event);
    $('privacy-output').textContent = JSON.stringify({ bip340SchnorrVerified: verified, event }, null, 2);
  });

  $('check-privacy-contracts-btn').addEventListener('click', () => {
    const ghostpay = createGhostPayAdapterV1();
    const pir = describePirDiscoveryInterface();
    $('privacy-output').textContent = JSON.stringify(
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
    );
  });

  $('run-zk-threshold-btn').addEventListener('click', () => {
    try {
      const amt = BigInt($<HTMLInputElement>('zk-amount').value.trim() || '1500');
      const min = BigInt($<HTMLInputElement>('zk-threshold').value.trim() || '1000');
      const commit = createPedersenCommitment(amt);
      const proof = proveTierThreshold(commit, min, 16, 'ghostip-browser-zk-tier');
      const verified = verifyTierThreshold(commit.commitmentHex, min, proof, 'ghostip-browser-zk-tier');
      $('zk-output').textContent = JSON.stringify(
        {
          protocol: 'Pedersen + 16-bit CDS OR Sigma Proof (secp256k1)',
          commitmentHex: commit.commitmentHex,
          tierMinimum: min.toString(),
          zeroKnowledgeVerified: verified,
          revealedSecretAmount: false,
        },
        null,
        2
      );
    } catch (err) {
      $('zk-output').textContent = err instanceof Error ? err.message : 'ZK proof failed (amount must be >= threshold).';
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
      $('zk-output').textContent = JSON.stringify(
        {
          protocol: 'Homomorphic Pedersen Conservation + Proof-of-Funds Threshold',
          conservationVerified: consVerified,
          balanceThresholdVerified: balVerified,
          commitmentCount: 2,
          minRequiredTotal: min.toString(),
        },
        null,
        2
      );
    } catch (err) {
      $('zk-output').textContent = err instanceof Error ? err.message : 'Balance ZK proof failed.';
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
    $('zk-output').textContent = JSON.stringify(
      {
        protocol: 'Campaign-Scoped LSAG Ring Signature (secp256k1)',
        ringSize: leaves.length,
        merkleRoot: root,
        nullifierHex: proof.nullifierHex,
        verified,
      },
      null,
      2
    );
  });

  $('check-fhe-gate-btn').addEventListener('click', () => {
    const gate = createFheCapabilityGate();
    $('zk-output').textContent = JSON.stringify(
      {
        schema: gate.schema,
        qualified: gate.qualified,
        status: gate.status,
        note: 'GhosTip fails closed instead of fabricating FHE confidentiality in static browser mode.',
      },
      null,
      2
    );
  });

  hydrateFromUrl();
}

init();
