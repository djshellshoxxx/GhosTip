import {
  ASSETS,
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
  getAsset,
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
  type DonationIntent,
} from '../../packages/core/index.ts';
import {
  createPaymentRequest,
  detectWalletCapabilities,
  executeEip1193Payment,
  getAdapter,
  validateDestination,
  type Eip1193Provider,
  type EvmWalletTxAction,
  type PaymentRequest,
} from '../../packages/adapters/index.ts';
import {
  ReplayGuard,
  createReceipt,
  verifyChainEvidence,
  type ChainEvidence,
} from '../../packages/receipts/index.ts';
import {
  decodeProfileFromHash,
  encodeProfileToHash,
  generateCreatorKeypair,
  rotateCreatorKey,
  signCreatorProfile,
  verifySignedProfile,
  type CreatorKeypair,
  type CreatorProfile,
  type SignedCreatorProfile,
} from '../../packages/profile/index.ts';
import {
  generateAllEmbeds,
  generateQrSvg,
  type GeneratedEmbeds,
} from '../../packages/embed/index.ts';
import {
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
  decryptBySupporter,
  encryptForSupporter,
  generateMessagingKeypair,
  issueSupporterCredential,
  verifySupporterCredential,
} from '../../packages/memberships/index.ts';
import {
  calculateQuadraticFunding,
  createEscrowPolicy,
  splitAmountExact,
} from '../../packages/campaigns/index.ts';
import {
  createSignedNostrProfileEvent,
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
  proveTierThreshold,
  verifyAnonymousVote,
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

const ALL_ASSET_IDS = Object.keys(ASSETS) as AssetId[];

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
  maintainerConfig: DEFAULT_MAINTAINER_CONFIG,
  receipts: [],
  replayGuard: new ReplayGuard(),
};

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

  // Update suggested default amount cleanly for stablecoins vs high-value native coins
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
    btn.setAttribute('aria-selected', btn.dataset.embedTab === state.activeEmbedTab ? 'true' : 'false');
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

  try {
    const embeds = generateAllEmbeds({
      creatorName,
      bio,
      assetId,
      networkId,
      target: { address, destinationTag },
      defaultAmountDecimal,
      accentColor,
      theme: embedTheme,
      hostedOrigin,
      includeQr: true,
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
    statusEl.textContent = `Validated ${embeds.assetId} on ${embeds.networkName}. All 7 embed formats and offline SVG QR ready.`;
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
  maintCheckbox.disabled = !maintReady;
  if (!maintReady) maintCheckbox.checked = false;

  maintStatus.textContent = maintReady
    ? `Owner-verified maintainer address configured for ${assetId} on ${net.name}. Optional +${MAINTAINER_SUGGESTED_UNITS} ${assetId} requires your explicit authorization.`
    : `Maintainer address is not configured for ${assetId} on ${net.name}. Maintainer contribution is disabled; creator donation remains 100% functional.`;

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

  const maintAtomic = maintCheckbox.checked && maintReady ? computeMaintainerAtomicUnits(pair.decimals) : 0n;
  $('sum-creator').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic, pair.decimals)} ${assetId}` : 'Invalid amount';
  $('sum-maintainer').textContent = `${formatAtomicToDecimal(maintAtomic, pair.decimals)} ${assetId}`;
  $('sum-total').textContent = creatorAtomic !== null ? `${formatAtomicToDecimal(creatorAtomic + maintAtomic, pair.decimals)} ${assetId}` : '—';

  const presetsEl = $('donate-presets');
  presetsEl.replaceChildren();
  const presets = asset.isStablecoin ? ['5', '15', '50', '100'] : ['0.005', '0.01', '0.05', '0.1'];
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

function loadCheckoutTarget(opts: AppState['activeCheckoutTarget']): void {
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
  updateCheckoutSummary();
}

function handleBuildPaymentRequest(): void {
  const statusEl = $('checkout-status');
  const uriLink = $<HTMLAnchorElement>('open-wallet-uri-link');
  const eipBtn = $<HTMLButtonElement>('eip1193-send-btn');
  const uriBox = $('checkout-uri-box');
  const qrBox = $('checkout-qr-box');

  const assetId = $<HTMLSelectElement>('donate-asset').value as AssetId;
  const networkId = $<HTMLSelectElement>('donate-network').value;
  const amountDec = $<HTMLInputElement>('donate-amount').value.trim();
  const address = state.activeCheckoutTarget.address || $<HTMLInputElement>('studio-address').value.trim();
  const destinationTag = state.activeCheckoutTarget.destinationTag || $<HTMLInputElement>('studio-tag').value.trim() || undefined;

  if (!address) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = 'Paste a valid creator public receiving address in Creator Studio first, then click Load into Donor Checkout.';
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

    state.lastIntent = intent;
    state.lastPaymentReq = req;
    $('checkout-address-display').textContent = req.recipient;
    mountSafeSvg(qrBox, generateQrSvg(req.uri ?? req.recipient, `${assetId} payment QR for ${req.networkName}`));

    if (req.uri && !req.copyFallbackRequired) {
      uriLink.href = req.uri;
      uriLink.textContent = `Open in ${assetId} Wallet (${req.amountDecimal} ${assetId})`;
      uriLink.classList.remove('hidden');
      uriBox.textContent = req.uri;
      uriBox.classList.remove('hidden');
    } else {
      uriLink.classList.add('hidden');
      uriBox.textContent = `Copy-and-Verify: ${req.recipient}${req.destinationTag !== undefined ? ` | Destination Tag: ${req.destinationTag}` : ''} | Amount: ${req.amountDecimal} ${assetId}`;
      uriBox.classList.remove('hidden');
    }

    const caps = detectWalletCapabilities(assetId, networkId);
    if (req.walletAction.kind === 'eip1193' && caps.supportsDirectSend) {
      eipBtn.classList.remove('hidden');
    } else {
      eipBtn.classList.add('hidden');
    }

    statusEl.className = 'banner-ok small-text';
    statusEl.textContent = `Payment intent ${intent.intentId} prepared (${req.amountDecimal} ${assetId} on ${req.networkName}). Confirm recipient in your wallet before signing.`;
  } catch (err) {
    statusEl.className = 'banner-err small-text';
    statusEl.textContent = err instanceof Error ? err.message : 'Could not build payment request.';
  }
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
  $('hero-tagline').textContent = t(locale, 'tagline');
  $('generate-widget-btn').textContent = t(locale, 'generateWidget');
  $('copy-embed-btn').textContent = t(locale, 'copyCode');
  $('download-standalone-btn').textContent = t(locale, 'downloadStandalone');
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
        destinationTag: qTag,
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
      $<HTMLInputElement>('studio-name').value = prof.name;
      $<HTMLTextAreaElement>('studio-bio').value = prof.bio;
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
    } catch (err) {
      $('profile-crypto-status').textContent =
        'Ignored invalid/tampered URL profile fragment: ' + (err instanceof Error ? err.message : 'invalid');
    }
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

  $('generate-widget-btn').addEventListener('click', handleGenerateWidget);
  $('apply-checkout-btn').addEventListener('click', () => {
    const check = validateStudioAddressLive();
    if (!check.valid || !check.normalizedAddress) return;
    loadCheckoutTarget({
      name: $<HTMLInputElement>('studio-name').value.trim() || 'Independent Creator',
      bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
      assetId: studioAsset.value as AssetId,
      networkId: studioNetwork.value,
      address: check.normalizedAddress,
      destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
      signedVerified: Boolean(state.signedProfile && verifySignedProfile(state.signedProfile).valid),
    });
    handleBuildPaymentRequest();
  });

  // Embed format tabs
  for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'))) {
    btn.addEventListener('click', () => {
      state.activeEmbedTab = btn.dataset.embedTab as AppState['activeEmbedTab'];
      renderActiveEmbedTab();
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
      const profile: CreatorProfile = {
        schema: 'ghostip.profile.v1',
        id: 'creator-' + state.creatorKeypair.publicKeyHex.slice(0, 10),
        name: $<HTMLInputElement>('studio-name').value.trim(),
        bio: $<HTMLTextAreaElement>('studio-bio').value.trim(),
        targets: [
          {
            assetId: studioAsset.value as AssetId,
            networkId: studioNetwork.value,
            address: check.normalizedAddress,
            destinationTag: check.destinationTag !== undefined ? String(check.destinationTag) : undefined,
          },
        ],
        preferredAsset: studioAsset.value as AssetId,
        accentColor: $<HTMLInputElement>('studio-accent').value,
        theme: $<HTMLSelectElement>('theme-select').value,
        updatedAtIso: new Date().toISOString(),
      };
      state.signedProfile = signCreatorProfile(profile, state.creatorKeypair.privateKeyHex);
      const verification = verifySignedProfile(state.signedProfile);
      downloadTextFile('ghostip-signed-profile.v1.json', JSON.stringify(state.signedProfile, null, 2), 'application/json');
      $('profile-crypto-status').textContent =
        `Signed & verified profile (digest ${verification.profileDigestHex?.slice(0, 16)}...). Downloaded public signed JSON.`;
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
              targets: [{ assetId: studioAsset.value, networkId: studioNetwork.value, address: check.normalizedAddress }],
              updatedAtIso: new Date().toISOString(),
            };
          })();
      const encoded = encodeProfileToHash(payload);
      const url = `${location.origin}${location.pathname}#profile=${encoded}`;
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
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
      let prof: CreatorProfile;
      let verified = false;
      if (parsed.schema === 'ghostip.signed-profile.v1') {
        const res = verifySignedProfile(parsed as unknown as SignedCreatorProfile);
        if (!res.valid) throw new Error(`Profile signature invalid: ${res.error}`);
        state.signedProfile = parsed as unknown as SignedCreatorProfile;
        prof = state.signedProfile.profile;
        verified = true;
      } else if (parsed.schema === 'ghostip.profile.v1') {
        prof = parsed as unknown as CreatorProfile;
      } else {
        throw new Error('Unsupported profile JSON schema.');
      }
      $<HTMLInputElement>('studio-name').value = prof.name;
      $<HTMLTextAreaElement>('studio-bio').value = prof.bio;
      const t0 = prof.targets?.[0];
      if (t0) {
        studioAsset.value = t0.assetId;
        populateNetworksForAsset(t0.assetId, studioNetwork);
        studioNetwork.value = t0.networkId;
        $<HTMLInputElement>('studio-address').value = t0.address;
        if (t0.destinationTag) $<HTMLInputElement>('studio-tag').value = t0.destinationTag;
        updateStudioContractInfo();
        validateStudioAddressLive();
        handleGenerateWidget();
      }
      $('profile-crypto-status').textContent = verified
        ? 'Imported & cryptographically verified Ed25519 signed profile.'
        : 'Imported unsigned profile JSON.';
    } catch (err) {
      $('profile-crypto-status').textContent = err instanceof Error ? err.message : 'Profile import failed.';
    }
  });

  // Checkout listeners
  donateAsset.addEventListener('change', () => {
    populateNetworksForAsset(donateAsset.value as AssetId, donateNetwork);
    updateCheckoutSummary();
  });
  donateNetwork.addEventListener('change', updateCheckoutSummary);
  $<HTMLInputElement>('donate-amount').addEventListener('input', updateCheckoutSummary);
  $<HTMLInputElement>('maintainer-checkbox').addEventListener('change', updateCheckoutSummary);
  $('build-request-btn').addEventListener('click', handleBuildPaymentRequest);

  $('eip1193-send-btn').addEventListener('click', async () => {
    const req = state.lastPaymentReq;
    const status = $('checkout-status');
    if (!req || req.walletAction.kind !== 'eip1193') return;
    try {
      const provider = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
      if (!provider) throw new Error('No EIP-1193 wallet injected.');
      const res = await executeEip1193Payment(provider, req.walletAction as EvmWalletTxAction);
      status.className = 'banner-ok small-text';
      status.textContent = `Wallet signed & broadcast tx ${res.txHash}. Verify confirmations with chain evidence before treating as finalized.`;
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Wallet authorization cancelled or failed.';
    }
  });

  $('copy-checkout-addr-btn').addEventListener('click', async () => {
    const addr = state.lastPaymentReq?.recipient || state.activeCheckoutTarget.address;
    if (!addr) {
      $('checkout-status').textContent = 'No validated address loaded.';
      return;
    }
    try {
      await navigator.clipboard.writeText(addr);
      $('checkout-status').textContent = 'Verified receiving address copied. Double-check every character in your wallet.';
    } catch {
      $('checkout-status').textContent = 'Clipboard unavailable; copy the address shown in the box above.';
    }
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
    const sample: ChainEvidence = {
      txHash: '0x' + 'a'.repeat(64),
      networkId: intent.networkId,
      recipient: intent.creatorRecipient.address,
      contractOrMint: intent.contractOrMint,
      amountAtomic: intent.creatorAmountAtomic,
      confirmations: getNetwork(intent.networkId)?.finalityConfirmations ?? 12,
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
      const key = `${state.lastIntent.networkId}:${res.txHash}`;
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

  $('validate-owner-config-btn').addEventListener('click', () => {
    const status = $('owner-config-status');
    try {
      const parsed = JSON.parse($<HTMLTextAreaElement>('owner-config-json').value) as MaintainerConfig;
      const res = validateMaintainerConfig(parsed);
      if (!res.valid) {
        status.className = 'banner-err small-text';
        status.textContent = 'Invalid owner config: ' + res.errors.join(' | ');
        return;
      }
      status.className = 'banner-ok small-text';
      status.textContent = `Valid owner maintainer config (${res.verifiedKeys.length} verified network entries). Production activation still requires owner-signed release deployment.`;
    } catch (err) {
      status.className = 'banner-err small-text';
      status.textContent = err instanceof Error ? err.message : 'Malformed JSON.';
    }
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

  $('export-encrypted-vault-btn').addEventListener('click', async () => {
    const pass = $<HTMLInputElement>('vault-passphrase').value;
    const status = $('vault-status');
    try {
      const enc = await encryptDashboardState(
        { schema: 'ghostip.dashboard.v1', receipts: state.receipts, signedProfile: state.signedProfile },
        pass
      );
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
      const dec = await decryptDashboardState<{ receipts?: ReceiptRecord[] }>(blob, pass);
      if (Array.isArray(dec.receipts)) {
        state.receipts = dec.receipts;
        renderAccountingTable();
      }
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
    const verified = verifySupporterCredential(cred, kp.publicKeyHex);
    $('membership-output').textContent = JSON.stringify({ verified, credential: cred }, null, 2);
  });

  $('encrypt-newsletter-btn').addEventListener('click', async () => {
    const supporterKp = generateMessagingKeypair();
    const plaintext = $<HTMLTextAreaElement>('newsletter-secret').value;
    const envelope = await encryptForSupporter(plaintext, supporterKp.publicKeyHex, 'ghostip-newsletter-v1');
    const roundtrip = await decryptBySupporter(envelope, supporterKp.privateKeyHex);
    $('membership-output').textContent = JSON.stringify(
      { cipher: envelope.cipher, decryptedRoundtripMatches: roundtrip === plaintext, envelope },
      null,
      2
    );
  });

  $('download-ics-btn').addEventListener('click', () => {
    const rem = buildManualRecurringReminder({
      creatorName: $<HTMLInputElement>('studio-name').value || 'Creator',
      assetId: studioAsset.value as AssetId,
      networkId: studioNetwork.value,
      amountDecimal: $<HTMLInputElement>('studio-default-amount').value || '0.01',
      cadenceDays: 30,
    });
    downloadTextFile('ghostip-manual-reminder.ics', rem.icsCalendar, 'text/calendar;charset=utf-8');
    $('membership-output').textContent = `${rem.notice}\nNext due: ${rem.nextDueIso}`;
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

  $('run-zk-vote-btn').addEventListener('click', () => {
    const sk1 = '11'.repeat(32);
    const sk2 = '22'.repeat(32);
    const sk3 = '33'.repeat(32);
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
