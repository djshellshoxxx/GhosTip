import { decodeProfileFromHash, verifySignedProfile, type CreatorProfile, type SignedCreatorProfile } from '../../packages/profile/index.ts';
import { createPaymentRequest, toSafeUriLabel, validateDestination } from '../../packages/adapters/index.ts';
import { generateQrSvg, selectQrPayload } from '../../packages/embed/index.ts';
import { ASSET_DUST_MIN_ATOMIC, getAsset, getNetwork, getSupportedPair } from '../../packages/registry/index.ts';
import { explainAmountProblem, parseAmountAtomic } from './amounts.ts';
import { cleanDisplayText } from './guards.ts';
import {
  applyNetworkBadge,
  copyWithFeedback,
  keyFingerprint,
  planQr,
  registerClipboard,
  signatureAdvice,
  networkBadge,
  renderReviewList,
  mountQr,
  setInvalid,
  setStatus,
  watchStatusRegions,
  type ReviewRow,
} from './ui-helpers.ts';

const WIDGET_THEME_MAP: Readonly<Record<string, string>> = Object.freeze({
  light: 'paper-light',
  'paper-light': 'paper-light',
  dark: 'midnight-cipher',
  'midnight-cipher': 'midnight-cipher',
  'emerald-vault': 'emerald-vault',
  'high-contrast': 'high-contrast',
});

function $(id: string): HTMLElement {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing widget element #${id}`);
  return el;
}

function notifyParentHeight(): void {
  try {
    if (window.parent && window.parent !== window) {
      // Strictly data-only non-sensitive resize hint; never sends secrets or reads parent state
      window.parent.postMessage(
        { type: 'ghostip:widget:resize', height: document.documentElement.scrollHeight },
        '*'
      );
    }
  } catch {
    // Ignore cross-origin sandbox restrictions
  }
}

function initWidget(): void {
  watchStatusRegions();
  // The address bar can change without a page load (a pasted `#profile=` for someone else). Reload so the widget never
  // keeps showing the previous creator's address next to a URL that names another: the new fragment goes through the
  // same checks as a first visit. Registered first so the "no profile" and "rejected" states follow the URL too.
  window.addEventListener('hashchange', () => location.reload());
  registerClipboard({
    available: () => typeof navigator.clipboard?.writeText === 'function',
    write: (text) => navigator.clipboard.writeText(text),
  });
  const nameEl = $('w-name');
  const bioEl = $('w-bio');
  const sigEl = $('w-sig');
  const selectEl = $('w-target-select') as HTMLSelectElement;
  const contractEl = $('w-contract');
  const tagEl = $('w-tag');
  const amountInput = $('w-amount') as HTMLInputElement;
  const presetsEl = $('w-presets');
  const qrEl = $('w-qr');
  const addrEl = $('w-address');
  const copyBtn = $('w-copy-btn') as HTMLButtonElement;
  const copyTagBtn = $('w-copy-tag-btn') as HTMLButtonElement;
  const copyAmountBtn = $('w-copy-amount-btn') as HTMLButtonElement;
  const copyContractBtn = $('w-copy-contract-btn') as HTMLButtonElement;
  const copyMemoBtn = $('w-copy-memo-btn') as HTMLButtonElement;
  const walletLink = $('w-wallet-link') as HTMLAnchorElement;
  const walletHint = $('w-wallet-hint');
  const statusEl = $('w-status');
  const warningsEl = $('w-warnings');
  const reviewEl = $('w-review');
  const reviewList = $('w-review-list');
  const amountFb = $('w-amount-feedback');

  const rawHash = location.hash;
  if (!rawHash || (!rawHash.startsWith('#profile=') && !rawHash.startsWith('#p='))) {
    sigEl.textContent = 'NO PROFILE PROVIDED';
    setStatus(statusEl, 'info', 'This widget needs a payment profile. Open the link from the creator, or generate one in GhosTip Studio (a #profile=... fragment).');
    amountInput.disabled = true;
    selectEl.disabled = true;
    return;
  }

  let profile: CreatorProfile;
  let signedVerified = false;
  let signerKeyHex = '';
  let rotationCount = 0;
  let genesisKeyHex = '';
  try {
    const decoded = decodeProfileFromHash(rawHash);
    if (decoded.schema === 'ghostip.signed-profile.v1') {
      const check = verifySignedProfile(decoded as SignedCreatorProfile);
      if (!check.valid) throw new Error(check.error ?? 'Signature invalid');
      profile = (decoded as SignedCreatorProfile).profile;
      signedVerified = true;
      signerKeyHex = check.activePublicKeyHex ?? (decoded as SignedCreatorProfile).publicKeyHex;
      rotationCount = check.rotationCount;
      genesisKeyHex = check.genesisPublicKeyHex ?? '';
    } else {
      profile = decoded as CreatorProfile;
    }
  } catch (err) {
    sigEl.textContent = 'INVALID / TAMPERED PROFILE';
    addrEl.textContent = 'Refused invalid or tampered profile payload.';
    setStatus(statusEl, 'err', `This payment profile was rejected and nothing is shown to pay. Ask the creator for a fresh link. Reason: ${err instanceof Error ? err.message : 'invalid profile'}`);
    amountInput.disabled = true;
    selectEl.disabled = true;
    return;
  }

  // Names and bios come from the link: clean them once so a BiDi override or invisible character cannot reorder the page.
  const shownName = cleanDisplayText(profile.name, 80) || 'Creator';
  nameEl.textContent = shownName;
  bioEl.textContent = cleanDisplayText(profile.bio, 280);
  if (signedVerified) {
    const fp = keyFingerprint(signerKeyHex);
    const genesisFp = rotationCount > 0 && genesisKeyHex ? keyFingerprint(genesisKeyHex) : '';
    sigEl.textContent = `ED25519 SIGNATURE VERIFIED · KEY ${fp}${genesisFp ? ` · ROTATED x${rotationCount} (GENESIS ${genesisFp})` : ''}`;
    const note = $('w-sig-note');
    note.textContent = signatureAdvice(fp) + (genesisFp ? ` Key rotated ${rotationCount} time(s) from genesis key ${genesisFp}.` : '');
    note.classList.remove('hidden');
    const keyField = $('w-sig-key') as HTMLInputElement;
    keyField.value = signerKeyHex;
    $('w-sig-key-wrap').classList.remove('hidden');
    $('w-sig-copy').addEventListener('click', () => {
      void copyWithFeedback(signerKeyHex, keyField, $('w-sig-key-status'), 'Signer key copied. Compare it with the key the creator gives you.', 'signer key');
    });
  } else {
    sigEl.textContent = 'UNSIGNED PUBLIC PROFILE';
  }
  if (profile.theme && Object.hasOwn(WIDGET_THEME_MAP, profile.theme)) {
    const mappedTheme = WIDGET_THEME_MAP[profile.theme];
    if (mappedTheme) {
      document.documentElement.setAttribute('data-theme', mappedTheme);
    }
  }

  selectEl.replaceChildren();
  const validTargets = profile.targets.filter((t) =>
    validateDestination(t.assetId, t.networkId, {
      address: t.address,
      destinationTag: t.destinationTag,
      memo: t.memo,
      ...(t.requireDestinationTag ? { requireDestinationTag: true } : {}),
    }).valid
  );
  if (validTargets.length === 0) {
    addrEl.textContent = 'No valid receiving addresses in this profile.';
    setStatus(statusEl, 'err', 'None of the addresses in this profile passed validation, so nothing is shown to pay. Ask the creator for a fresh link.');
    amountInput.disabled = true;
    selectEl.disabled = true;
    return;
  }

  validTargets.forEach((t, idx) => {
    const opt = document.createElement('option');
    const net = getNetwork(t.networkId);
    opt.value = String(idx);
    opt.textContent = `${t.assetId} — ${net?.name ?? t.networkId}`;
    selectEl.appendChild(opt);
  });
  if (profile.preferredAsset) {
    const prefIdx = validTargets.findIndex((t) => t.assetId === profile.preferredAsset);
    if (prefIdx >= 0) selectEl.value = String(prefIdx);
  }

  let currentAddress = '';
  // What the copy buttons hand over; set from the request that was just validated, never re-read from the screen.
  let currentAmount = '';
  let currentAmountLabel = '';
  let currentMemo = '';
  let currentContract = '';

  const renderAmountView = () => {
    const target = validTargets[Number(selectEl.value) || 0]!;
    const pair = getSupportedPair(target.assetId, target.networkId)!;
    const net = getNetwork(target.networkId)!;
    if (!currentAddress) return;

    applyNetworkBadge($('w-network-badge'), networkBadge(net.testnet === true));
    $('w-net-name').textContent = net.name;

    const rawAmt = amountInput.value.trim();
    try {
      const atomic = parseAmountAtomic(rawAmt, pair.decimals, target.assetId, target.networkId);
      const req = createPaymentRequest({
        assetId: target.assetId,
        networkId: target.networkId,
        target: {
          address: currentAddress,
          destinationTag: target.destinationTag,
          memo: target.memo,
          ...(target.requireDestinationTag ? { requireDestinationTag: true } : {}),
        },
        amountAtomic: atomic,
        label: toSafeUriLabel(shownName),
      });

      setInvalid(amountInput, false);
      amountFb.className = 'muted small-text';
      amountFb.textContent = '';
      // A wallet URI is only encoded when the adapter says it is safe to hand to a wallet; otherwise address-only.
      const qrChoice = selectQrPayload({ uri: req.uri, copyFallbackRequired: req.copyFallbackRequired, recipient: currentAddress });
      const qrPayload = qrChoice.payload;
      const qrPlan = planQr(!qrChoice.addressOnly, net.testnet === true, req.destinationTag, net.name, req.memo);
      // No wallet URI on a test network, or an address-only QR that would lose the destination tag: text and Copy only.
      mountQr(qrEl, $('w-qr-caption'), qrPlan, () => generateQrSvg(qrPayload, `${target.assetId} QR for ${shownName} on ${net.name}`), qrPayload, req.destinationTag);
      if (req.uri && !req.copyFallbackRequired) {
        walletLink.href = req.uri;
        walletLink.textContent = `Open in ${target.assetId} Wallet (${req.amountDecimal} ${target.assetId})`;
        walletLink.classList.remove('hidden');
        walletHint.classList.remove('hidden');
      } else {
        walletLink.classList.add('hidden');
        walletHint.classList.add('hidden');
      }
      currentAmount = req.amountDecimal;
      currentAmountLabel = `${req.amountDecimal} ${target.assetId}`;
      copyAmountBtn.textContent = `Copy Exact Amount (${currentAmountLabel})`;
      copyAmountBtn.classList.remove('hidden');
      currentMemo = req.memo ?? '';
      copyMemoBtn.classList.toggle('hidden', !currentMemo);
      warningsEl.replaceChildren();
      if (req.warnings.length > 0) {
        warningsEl.classList.remove('hidden');
        for (const w of req.warnings) {
          const p = document.createElement('p');
          p.textContent = '• ' + w;
          warningsEl.appendChild(p);
        }
      } else {
        warningsEl.classList.add('hidden');
      }
      const rows: ReviewRow[] = [
        { label: 'You send', value: `${req.amountDecimal} ${target.assetId}` },
        { label: 'Network', value: net.name, badge: networkBadge(net.testnet === true) },
      ];
      if (req.destinationTag !== undefined) rows.push({ label: 'Destination tag', value: String(req.destinationTag) });
      if (req.memo) rows.push({ label: 'Memo', value: req.memo });
      if (!req.uri) {
        rows.push({
          label: 'Wallet link',
          value: `None for this network (Copy-and-Verify). Copy the address (plus tag/memo/contract if shown) and enter ${req.amountDecimal} ${target.assetId} in your wallet.`,
        });
      }
      rows.push({ label: 'Network fee', value: 'Not included. Your wallet shows it before you confirm.' });
      renderReviewList(reviewList, rows, `Sent as exactly ${req.amountAtomic} base units. Check the address below in your wallet too.`);
      reviewEl.classList.remove('hidden');
      const okMsg = `Validated for ${net.name}${net.testnet ? ' (TESTNET)' : ''} (${req.amountDecimal} ${target.assetId}).`;
      // Only rewrite when it changed, so screen readers are not re-announced on every keystroke.
      if (statusEl.textContent !== okMsg) setStatus(statusEl, 'ok', okMsg);
    } catch (err) {
      walletLink.classList.add('hidden');
      walletHint.classList.add('hidden');
      currentAmount = '';
      currentMemo = '';
      copyAmountBtn.classList.add('hidden');
      copyMemoBtn.classList.add('hidden');
      reviewEl.classList.add('hidden');
      warningsEl.replaceChildren();
      warningsEl.classList.add('hidden');
      if (net.testnet || target.destinationTag !== undefined || target.memo !== undefined) {
        // Until the amount is valid there is no request to scan; an address-only QR would also lose a tag or memo.
        qrEl.replaceChildren();
        $('w-qr-caption').replaceChildren();
      } else {
        mountQr(qrEl, $('w-qr-caption'), { kind: 'address-only' }, () => generateQrSvg(currentAddress, `${target.assetId} QR for ${shownName} on ${net.name}`), currentAddress, target.destinationTag);
      }
      const technical = err instanceof Error ? err.message : 'Enter a valid positive amount.';
      setInvalid(amountInput);
      setStatus(statusEl, 'muted', '');
      setStatus(amountFb, 'err', explainAmountProblem(rawAmt, pair.decimals, technical, { assetId: target.assetId, networkId: target.networkId }));
    }
    notifyParentHeight();
  };

  const renderSelected = (resetAmount: boolean) => {
    const target = validTargets[Number(selectEl.value) || 0]!;
    const pair = getSupportedPair(target.assetId, target.networkId)!;
    const asset = getAsset(target.assetId);
    const validation = validateDestination(target.assetId, target.networkId, target);
    if (!validation.valid || !validation.normalizedAddress) return;

    currentAddress = validation.normalizedAddress;
    addrEl.textContent = currentAddress;
    copyBtn.disabled = false;

    currentContract = pair.contractOrMint ?? '';
    copyContractBtn.classList.toggle('hidden', !currentContract);
    if (pair.contractOrMint) {
      contractEl.textContent = `Checked against built-in registry (not issuer-verified) — ${pair.namespace.toUpperCase()} contract/mint: ${pair.contractOrMint}`;
      contractEl.classList.remove('hidden');
    } else {
      contractEl.classList.add('hidden');
    }

    if (validation.embeddedDestinationTag !== undefined) {
      tagEl.textContent = `Required Destination Tag: ${validation.embeddedDestinationTag}`;
      tagEl.classList.remove('hidden');
      copyTagBtn.classList.remove('hidden');
    } else {
      tagEl.classList.add('hidden');
      copyTagBtn.classList.add('hidden');
    }

    const isPrimaryOrPreferred = profile.preferredAsset
      ? target.assetId === profile.preferredAsset
      : (Number(selectEl.value) || 0) === 0;
    const dustFloor = ASSET_DUST_MIN_ATOMIC[target.assetId] ?? 0n;
    // The creator's suggested amount (when the profile carries one) applies to the preferred coin only, like the presets.
    let creatorAmount: string | undefined;
    if (isPrimaryOrPreferred && profile.defaultAmountDecimal) {
      try {
        if (parseAmountAtomic(profile.defaultAmountDecimal, pair.decimals, target.assetId, target.networkId) >= dustFloor) {
          creatorAmount = profile.defaultAmountDecimal;
        }
      } catch {
        creatorAmount = undefined;
      }
    }
    const defaultDec = creatorAmount ?? (asset?.isStablecoin
      ? '10'
      : (target.assetId === 'DOGE' || target.assetId === 'XRP' || target.assetId === 'TRX')
        ? '5'
        : '0.01');
    if (resetAmount || amountInput.dataset.userEdited !== '1') {
      amountInput.value = defaultDec;
    }

    presetsEl.replaceChildren();
    const defaultPresets = asset?.isStablecoin
      ? ['5', '15', '50', '100']
      : (target.assetId === 'DOGE' || target.assetId === 'XRP' || target.assetId === 'TRX')
        ? ['1', '5', '25', '100']
        : ['0.005', '0.01', '0.05', '0.1'];
    const validProfilePresets = (profile.presets ?? []).filter((p) => {
      try {
        return parseAmountAtomic(p, pair.decimals, target.assetId, target.networkId) >= dustFloor;
      } catch {
        return false;
      }
    });
    const presets = (isPrimaryOrPreferred && validProfilePresets.length > 0)
      ? validProfilePresets
      : defaultPresets;
    for (const p of presets) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'button small';
      btn.textContent = `${p} ${target.assetId}`;
      btn.addEventListener('click', () => {
        amountInput.dataset.userEdited = '1';
        amountInput.value = p;
        renderAmountView();
      });
      presetsEl.appendChild(btn);
    }

    renderAmountView();
  };

  selectEl.addEventListener('change', () => {
    amountInput.dataset.userEdited = '0';
    renderSelected(true);
  });
  amountInput.addEventListener('input', () => {
    amountInput.dataset.userEdited = '1';
    renderAmountView();
  });
  copyTagBtn.addEventListener('click', async () => {
    const tag = tagEl.textContent?.replace(/^.*?:\s*/, '') ?? '';
    if (!tag) return;
    await copyWithFeedback(tag, tagEl, statusEl, 'Destination tag copied. Enter it in the tag field of your wallet or exchange, exactly as shown.', 'destination tag');
  });
  copyAmountBtn.addEventListener('click', async () => {
    if (!currentAmount) return;
    await copyWithFeedback(currentAmount, amountInput, statusEl, `Exact amount (${currentAmountLabel}) copied.`, 'exact amount');
  });
  copyContractBtn.addEventListener('click', async () => {
    if (!currentContract) return;
    await copyWithFeedback(currentContract, contractEl, statusEl, 'Token contract / mint copied. Verify against the issuer.', 'token contract / mint');
  });
  copyMemoBtn.addEventListener('click', async () => {
    if (!currentMemo) return;
    await copyWithFeedback(currentMemo, reviewList, statusEl, 'Payment memo copied. Enter it in your wallet.', 'payment memo');
  });
  copyBtn.addEventListener('click', async () => {
    if (!currentAddress) return;
    await copyWithFeedback(
      currentAddress,
      addrEl,
      statusEl,
      'Address copied. Verify every character in your wallet before sending.',
      'address'
    );
  });

  renderSelected(true);
}

initWidget();
