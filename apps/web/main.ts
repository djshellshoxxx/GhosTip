import {
  ASSETS,
  ASSET_DUST_MIN_ATOMIC,
  DEFAULT_MAINTAINER_CONFIG,
  MAINTAINER_SUGGESTED_UNITS,
  accountOf,
  checkMemoField,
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
  classifyEip1193Error,
  createMaintainerPaymentRequest,
  createPaymentRequest,
  describeCopyAndVerify,
  detectWalletCapabilities,
  discoverEip6963Providers,
  executeEip1193Payment,
  executeSolanaWalletPayment,
  executeTronLinkPayment,
  getAdapter,
  memoNotCarriedWarning,
  networkCarriesMemo,
  parsePaymentUri,
  subscribeEip1193Events,
  toSafeUriLabel,
  validateDestination,
  type DiscoveredEvmProvider,
  type Eip1193Provider,
  type Eip6963EventTargetLike,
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
  createTrackedReceipt,
  parseEvmReceiptEvidence,
  parseSolanaTxEvidence,
  parseTronTxEvidence,
  parseUtxoTxEvidence,
  parseXrplTxEvidence,
  verifyChainEvidence,
  type ChainEvidence,
  type VerificationStatus,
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
  type KeyRevocationCertificate,
  type SignedCreatorProfile,
  type SignedPaymentRequest,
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
  decryptAnyEncryptedBackup,
  encryptDashboardState,
  mergeVaultPayloads,
  migrateVaultPayload,
  SAMPLE_RECEIPT_NOTE,
  exportReceiptsCsv,
  exportTaxLedgerCsv,
  isSampleReceipt,
  summarizeAccounting,
  t,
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
  describePirDiscoveryInterface,
  evaluatePrivacyProfile,
  explainVaultError,
  isValidI2pHost,
  isValidTorV3OnionHost,
  validateRelayEndpoint,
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
  randomSecpScalarHex,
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

// Hoisted prefixes, IDs, classes, MIME types, schemas, and recurring phrases
const PF_S = 'studio-';
const PF_C = 'checkout-';
const PF_E = 'embed-';
const PF_CC = 'copy-checkout-';
const PF_OC = 'owner-config-';
const ID_S_ASSET = PF_S + 'asset';
const ID_S_NET = PF_S + 'network';
const ID_S_ADDR = PF_S + 'address';
const ID_S_TAG = PF_S + 'tag';
const ID_S_REQ_TAG = PF_S + 'require-tag';
const ID_S_NAME = PF_S + 'name';
const ID_S_BIO = PF_S + 'bio';
const ID_S_AMT = PF_S + 'default-amount';
const ID_S_ACCENT = PF_S + 'accent';
const ID_S_PRESETS = PF_S + 'presets';
const ID_S_MEMO = PF_S + 'memo';
const ID_S_ORIGIN = PF_S + 'origin';
const ID_D_ASSET = 'donate-asset';
const ID_D_NET = 'donate-network';
const ID_D_AMT = 'donate-amount';
const ID_MAINT_CB = 'maintainer-checkbox';
const ID_C_STATUS = PF_C + 'status';
const ID_C_URI = PF_C + 'uri-box';
const ID_C_SIG_KEY = PF_C + 'sig-key';
const ID_C_WALLET_EV = PF_C + 'wallet-event';
const ID_P_STATUS = 'profile-crypto-status';
const ID_E_STATUS = PF_E + 'status';
const ID_V_STATUS = 'vault-status';
const ID_V_PASS = 'vault-passphrase';
const ID_EV_STATUS = 'evidence-status';
const ID_EV_OUT = 'evidence-output';
const ID_EV_JSON = 'evidence-json';
const ID_LINK_LOADED = 'link-loaded';
const ID_THEME = 'theme-select';
const ID_BTN_MERGE_V = 'merge-idb-vault-btn';
const ID_BTN_CANCEL_SEND = 'cancel-wallet-send-btn';
const ID_BTN_USE_TX = 'use-broadcast-tx-btn';
const ID_W11_STATUS = 'w11-workbench-status';
const ID_URI_LINK = 'open-wallet-uri-link';
const OUT_MEMB = 'membership-output';
const OUT_CAMP = 'campaign-output';
const OUT_PRIV = 'privacy-output';
const OUT_ZK = 'zk-output';
const CLS_MUTED = 'muted small-text';
const CLS_NOTICE = 'notice small-text';
const CLS_BTN_SM = 'button small';
const SCH_PROF = 'ghostip.profile.v1';
const SCH_SIGNED = 'ghostip.signed-profile.v1';
const DEF_NAME = 'Independent Creator';
const DEF_BIO = 'Building open-source, privacy-respecting technology.';
const BTC_MAINNET = 'bip122:000000000019d6689c085ae165831e93';
const ETH_MAINNET = 'eip155:1';
const SAMPLE_ONION_HOST = '5jfgyy7ctrjavpxvkb5rglwf7gkuo5vox27hxescd3vgsfcg2iwfmxqd.onion';
const MIME_JSON = 'application/json';
const MIME_HTML = 'text/html;charset=utf-8';
const MIME_CSV = 'text/csv;charset=utf-8';
const K_EVM = 'eip1193';
const K_SOL = 'solana-wallet-standard';
const K_TRON = 'tronlink';
const EV_INP = 'input';
const EV_CHG = 'change';
const P_ADDR = 'receiving address';
const P_TAG = 'destination tag';
const P_SECRET = 'Refused potential secret material.';
const P_FRESH = 'prepare a fresh payment request.';
const P_NO_CHAIN = 'GhosTip did not contact any chain.';
const P_SAMPLE_TAIL = 'never counted in totals or CSV/JSON exports (kept in vault and encrypted backup).';
const P_LINK_BAD = 'This payment link could not be used, so nothing was loaded: ';
const P_ASK_FRESH = ' Ask the creator for a fresh link.';
const P_VAL_ADDR = `Validate a public ${P_ADDR} above before `;
const P_VAULT = 'encrypted browser vault';
const P_CONFIRM_OTHER = 'confirm the address with the creator another way before you send.';
const SAMPLE_PREFIX = 'Sample data, not yours.';
const DEMO_THROWAWAY = 'Demo with a throwaway key.';
const ALL_ASSET_IDS = Object.keys(ASSETS) as AssetId[];

function fail(m: string): never { throw new Error(m); }
function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  return el ? (el as T) : fail(`Missing #${id}`);
}
const $s = <T extends HTMLElement = HTMLElement>(k: string): T => $<T>(PF_S + k);
const $c = <T extends HTMLElement = HTMLElement>(k: string): T => $<T>(PF_C + k);
const $e = <T extends HTMLElement = HTMLElement>(k: string): T => $<T>(PF_E + k);
const $cc = <T extends HTMLElement = HTMLElement>(k: string): T => $<T>(PF_CC + k);
const $oc = <T extends HTMLElement = HTMLElement>(k: string): T => $<T>(PF_OC + k);
const val = (id: string): string => $<HTMLInputElement>(id).value;
const trimVal = (id: string): string => val(id).trim();
const setVal = (id: string, v: string): void => { $<HTMLInputElement>(id).value = v; };
const isChecked = (id: string): boolean => $<HTMLInputElement>(id).checked;
const setChecked = (id: string, v: boolean): void => { $<HTMLInputElement>(id).checked = v; };
const txt = (el: HTMLElement, v: string): void => { el.textContent = v; };
const setTxt = (id: string, v: string): void => txt($(id), v);
const sOk = (el: HTMLElement, m: string): void => setStatus(el, 'ok', m);
const sErr = (el: HTMLElement, m: string): void => setStatus(el, 'err', m);
const sInfo = (el: HTMLElement, m: string): void => setStatus(el, 'info', m);
const sMute = (el: HTMLElement, m: string): void => setStatus(el, 'muted', m);
const mk = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] => {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined) txt(el, text);
  return el;
};
const ap = (p: Node, ...nodes: Node[]): void => { for (const n of nodes) p.appendChild(n); };
const clr = (el: Element, ...nodes: Node[]): void => el.replaceChildren(...nodes);
const hide = (el: HTMLElement, hidden = true): void => { el.classList.toggle('hidden', hidden); };
const hideId = (id: string, hidden = true): void => hide($(id), hidden);
const hideIds = (ids: string): void => { for (const id of ids.split(' ')) hideId(id); };
const on = (el: EventTarget, ev: string, fn: (e: Event) => unknown): void => el.addEventListener(ev, fn);
const onClick = (el: HTMLElement, fn: () => unknown): void => on(el, 'click', fn);
const clk = (id: string, fn: () => unknown): void => onClick($(id), fn);
const bClk = (k: string, fn: () => unknown): void => clk(k + '-btn', fn);
const mkBtn = (label: string, fn: () => unknown, id?: string): HTMLButtonElement => {
  const b = mk('button', CLS_BTN_SM, label);
  b.type = 'button';
  if (id) b.id = id;
  onClick(b, fn);
  return b;
};
const rv = (label: string, value: string, code?: boolean, badge?: NetworkBadge): ReviewRow => ({ label, value, ...(code ? { code } : {}), ...(badge ? { badge } : {}) });
const cln = (s: unknown, max = 80): string => cleanDisplayText(s, max);
const pretty = (v: unknown): string => JSON.stringify(v, null, 2);
const sampleResult = (note: string, body: Record<string, unknown>): string => pretty({ SAMPLE_DATA: note, ...body });
const notSent = (who: string): string => `${who} authorization cancelled or failed. Nothing was sent.`;
const ALREADY_SENT = ` already broadcast for this intent; ${P_FRESH}`;
const errMsg = (err: unknown, fallback: string): string => (err instanceof Error ? err.message : fallback);
const isPlainObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const isXrp = (a: string): boolean => a === 'XRP';

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8'): void {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = mk('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 3000);
}

function fillSelect(sel: HTMLSelectElement, items: Array<[string, string]>): void {
  clr(sel);
  for (const [v, l] of items) {
    const o = mk('option', '', l);
    o.value = v;
    sel.appendChild(o);
  }
}

function openAncestorDetails(el: Element | null): void {
  for (let d = el?.closest('details'); d; d = d.parentElement?.closest('details') ?? null) d.open = true;
}

function revealAndFocus(id: string, invalid = false): void {
  const el = document.getElementById(id);
  if (!el) return;
  openAncestorDetails(el);
  if (invalid) setInvalid(el);
  el.focus();
}

const menuPair = (studio: boolean): [AssetId, string] => [val(studio ? ID_S_ASSET : ID_D_ASSET) as AssetId, val(studio ? ID_S_NET : ID_D_NET)];
const studioText = (): [string, string] => [trimVal(ID_S_NAME), trimVal(ID_S_BIO)];
const decimalsOf = (a: AssetId, n: string): number => getSupportedPair(a, n)?.decimals ?? 8;
const netNameOf = (n: string): string => getNetwork(n)?.name ?? n;
const networkBadgeFor = (n: string): NetworkBadge => networkBadge(getNetwork(n)?.testnet === true);
const renderNetworkBadge = (nameId: string, badgeId: string, n: string): void => {
  setTxt(nameId, netNameOf(n));
  applyNetworkBadge($(badgeId), networkBadgeFor(n));
};

function describeAddressCoverage(address: string, assetId: AssetId, networkId: string): string[] {
  if (address.length < 20 || /\s/.test(address)) return [];
  const byNet = new Map<string, Set<string>>();
  for (const id of ALL_ASSET_IDS) {
    for (const p of listSupportedPairs(id)) {
      if ((id === assetId && p.networkId === networkId) || !validateDestination(id, p.networkId, { address }).valid) continue;
      (byNet.get(p.networkId) ?? byNet.set(p.networkId, new Set()).get(p.networkId)!).add(id);
    }
  }
  const out = Array.from(byNet, ([nid, coins]) => `${netNameOf(nid)} (${Array.from(coins).join(', ')})`);
  return out.length > 4 ? [...out.slice(0, 4), `${out.length - 4} more`] : out;
}

function explainAddressProblem(assetId: AssetId, networkId: string, address: string, raw: string | undefined): string {
  const assetName = getAsset(assetId)?.name ?? assetId;
  const netName = netNameOf(networkId);
  const tech = raw ?? 'Address failed checksum check.';
  if (/^memo\b/i.test(tech)) return tech;
  if (/destination tag/i.test(tech)) return `${tech} Enter tag from your wallet${/required/i.test(tech) ? '' : ', or leave empty'}.`;
  const msg = /secret|seed|mnemonic|private key|nsec|recovery/i.test(tech)
    ? `${tech} Delete it now. Paste only a public Receive address.`
    : /^this (?:is|looks like) /i.test(tech)
      ? `${tech} Check Coin and Network above, or paste a ${assetName} address for ${netName}.`
      : /network mismatch/i.test(tech)
        ? `This address belongs to a different network than ${netName}. Change Network or paste a ${assetName} address for ${netName}. (${tech})`
        : /required/i.test(tech)
          ? `Paste your public ${P_ADDR} first.`
          : `Not a valid ${assetName} address for ${netName}. Check Coin and Network above. (${tech})`;
  const others = describeAddressCoverage(address, assetId, networkId);
  return others.length ? `${msg} Valid for ${others.join('; ')}.` : msg;
}

const studioTagFor = (a: string): string | undefined => (isXrp(a) ? trimVal(ID_S_TAG) || undefined : undefined);
const studioRequireTag = (a: string): boolean => isXrp(a) && isChecked(ID_S_REQ_TAG);
const CONTRACT_PREFIX = 'Checked against built-in registry (not issuer-verified) — ';
const reqTag = (flag: boolean): { requireDestinationTag?: true } => (flag ? { requireDestinationTag: true } : {});
const checkTarget = (
  t: { assetId: AssetId; networkId: string; address: string; destinationTag?: string | undefined; requireDestinationTag?: boolean | undefined },
  memo?: string
): ReturnType<typeof validateDestination> =>
  validateDestination(t.assetId, t.networkId, { address: t.address, destinationTag: t.destinationTag, memo, ...reqTag(t.requireDestinationTag === true) });

const parseSafeJson = (raw: string, label: string): unknown =>
  JSON.parse(raw, (k, v) => (k === '__proto__' || k === 'constructor' || k === 'prototype' ? fail(`Prohibited prototype-pollution key "${k}" in ${label}.`) : v));

type StudioTextFieldId = typeof ID_S_NAME | typeof ID_S_BIO;

function validateStudioTextField(id: StudioTextFieldId): [boolean, string?] {
  const input = $<HTMLInputElement | HTMLTextAreaElement>(id);
  const isName = id === ID_S_NAME;
  const fb = $s(isName ? 'name-feedback' : 'bio-feedback');
  const label = isName ? 'creator name' : 'bio';
  try {
    refuseSecretText(input.value, label);
    setInvalid(input, false);
    sMute(fb, '');
    return [true];
  } catch (err) {
    const msg = `${errMsg(err, `Refused potential secret material in ${label}.`)} Delete it now; this field is published publicly.`;
    setInvalid(input);
    sErr(fb, msg);
    return [false, msg];
  }
}

function validateStudioTextFields(): [boolean, StudioTextFieldId?, string?] {
  const n = validateStudioTextField(ID_S_NAME);
  const b = validateStudioTextField(ID_S_BIO);
  return !n[0] ? [false, ID_S_NAME, n[1]] : !b[0] ? [false, ID_S_BIO, b[1]] : [true];
}

function validateStudioMemoLive(): [boolean, string?] {
  const input = $<HTMLInputElement>(ID_S_MEMO);
  const raw = input.value.trim();
  const err = raw ? checkMemoField(raw) : undefined;
  setInvalid(input, Boolean(err));
  setStatus($s('memo-feedback'), err ? 'err' : 'muted', err ?? '');
  return err ? [false, err] : [true];
}

function clearStaleEmbedsSilent(): void {
  curEmbeds = null;
  renderActiveEmbedTab();
  resetEmbedPreview();
}

function guardStudioText(statusEl: HTMLElement, onlyName = false): boolean {
  const res: [boolean, StudioTextFieldId?, string?] = onlyName
    ? (() => { const r = validateStudioTextField(ID_S_NAME); return r[0] ? [true] : [false, ID_S_NAME, r[1]]; })()
    : validateStudioTextFields();
  if (res[0]) return true;
  clearStaleEmbedsSilent();
  sErr(statusEl, res[2] ?? P_SECRET);
  if (res[1]) revealAndFocus(res[1], true);
  return false;
}

function guardStudioMemo(statusEl: HTMLElement): boolean {
  const res = validateStudioMemoLive();
  if (res[0]) return true;
  clearStaleEmbedsSilent();
  sErr(statusEl, res[1] ?? 'Invalid payment memo.');
  revealAndFocus(ID_S_MEMO, true);
  return false;
}

function reportSecretRefusal(err: unknown, statusEl: HTMLElement): boolean {
  const raw = err instanceof Error ? err.message : '';
  if (!/^Refused potential secret material in /i.test(raw)) return false;
  const fid: StudioTextFieldId | null = /\bin bio\b/i.test(raw) ? ID_S_BIO : /\bin creator name\b/i.test(raw) ? ID_S_NAME : null;
  const msg = `${raw} Delete it now; this field is published publicly.`;
  clearStaleEmbedsSilent();
  if (fid) { sErr($s(fid === ID_S_NAME ? 'name-feedback' : 'bio-feedback'), msg); revealAndFocus(fid, true); }
  sErr(statusEl, msg);
  return true;
}

function readStudioPresets(): [string[] | undefined, string?] {
  const parsed = parsePresetList(val(ID_S_PRESETS));
  if (parsed.error) return [undefined, parsed.error];
  const [a, n] = menuPair(true);
  const d = decimalsOf(a, n);
  for (const v of parsed.values) {
    try { parseAmountAtomic(v, d, a, n); } catch (err) {
      return [undefined, `Preset ${v.slice(0, 24)}: ${explainAmountProblem(v, d, errMsg(err, ''), { assetId: a, networkId: n })}`];
    }
  }
  return [parsed.values.length ? parsed.values : undefined];
}

const parseStudioPresets = (): string[] | undefined => readStudioPresets()[0];

function validateStudioPresetsLive(): boolean {
  const input = $<HTMLInputElement>(ID_S_PRESETS);
  const err = readStudioPresets()[1];
  setInvalid(input, Boolean(err));
  setStatus($s('presets-feedback'), err ? 'err' : 'muted', err ?? '');
  return !err;
}

function validateStudioAmountLive(): boolean {
  const input = $<HTMLInputElement>(ID_S_AMT);
  const fb = $s('amount-feedback');
  const raw = input.value.trim();
  const [a, n] = menuPair(true);
  const d = decimalsOf(a, n);
  try {
    if (raw) parseAmountAtomic(raw, d, a, n);
    setInvalid(input, false);
    sMute(fb, '');
    return true;
  } catch (err) {
    setInvalid(input);
    sErr(fb, explainAmountProblem(raw, d, errMsg(err, ''), { assetId: a, networkId: n }));
    return false;
  }
}

function amountOk(status: HTMLElement, outcome: string): boolean {
  if (validateStudioAmountLive()) return true;
  revealAndFocus(ID_S_AMT, true);
  sErr(status, `The suggested amount is not valid, so ${outcome}. Fix or empty it.`);
  return false;
}

interface PersistedVaultPayload {
  schema: 'ghostip.dashboard.v2';
  receipts: ReceiptRecord[];
  signedProfile: SignedCreatorProfile | null;
  profileTargets: CreatorTarget[];
  replayClaims: Array<[string, string]>;
  profileMeta: { name: string; bio: string; hostedOrigin: string; presets: string[] };
}

type EmbedTabKey = keyof Pick<
  GeneratedEmbeds,
  'styledHtmlCard' | 'plainHtmlButton' | 'wordpressBlock' | 'markdownReadme' | 'hugoJekyllSnippet' | 'iframeWidget' | 'standaloneHtmlFile'
>;

let curLocale = 'en';
let curEmbedTab: EmbedTabKey = 'styledHtmlCard';
let curEmbeds: GeneratedEmbeds | null = null;
let curKeys: CreatorKeypair | null = null;
let curSigned: SignedCreatorProfile | null = null;
let curTargets: CreatorTarget[] = [];
let curCred: SupporterCredential | null = null;
let curCredKey: string | null = null;
let curVaultRev: number | undefined;
let curPayee: CreatorTarget & { name: string; bio: string; link?: SignedCreatorProfile | null | undefined } = {
  name: DEF_NAME, bio: DEF_BIO, assetId: 'BTC', networkId: BTC_MAINNET, address: '',
};
let curIntent: DonationIntent | null = null;
let curLastReq: PaymentRequest | null = null;
let curSendingWallet = false;
let curSendingMaint = false;
let curPreviewCfg: MaintainerConfig | null = null;
let curMaintCfg: MaintainerConfig = DEFAULT_MAINTAINER_CONFIG;
let curReceipts: ReceiptRecord[] = [];
let curReplayGuard = new ReplayGuard();

let studioAmountCoin: AssetId = 'BTC';
let filledAmount = '0.01';
const amountTyped = (): boolean => val(ID_D_AMT) !== filledAmount;
const defaultCoinAmount = (a: AssetId): string =>
  getAsset(a)?.isStablecoin ? '10' : a === 'DOGE' || isXrp(a) || a === 'TRX' ? '5' : '0.01';

function resetDonateAmount(a: AssetId, amount?: string): void {
  const el = $<HTMLInputElement>(ID_D_AMT);
  el.value = filledAmount = amount || defaultCoinAmount(a);
  setInvalid(el, false);
}

const payeeTag = (t: CreatorTarget): string =>
  isXrp(t.assetId) && t.address ? String(checkTarget(t).embeddedDestinationTag ?? t.destinationTag?.trim() ?? '') : '';
const samePayee = (a: CreatorTarget, b: CreatorTarget): boolean =>
  a.assetId === b.assetId && a.networkId === b.networkId && accountOf(a) === accountOf(b) && payeeTag(a) === payeeTag(b);

type SourceEntry = [CreatorTarget, string?, string?, string?, (SignedCreatorProfile | null)?];
let source: SourceEntry[] = [];
const sourceFrom = (ts: readonly CreatorTarget[], n: string, b: string, a?: string, l?: SignedCreatorProfile | null): SourceEntry[] =>
  ts.map((t, i) => [t, n, b, i ? undefined : a, l]);
let own = source;
let linkForm: CreatorTarget | null = null;
let autoFilledMemo = '';
let autoFilledMemoTarget: CreatorTarget | null = null;

const sameTagRule = (a: CreatorTarget, b: CreatorTarget): boolean => !a.requireDestinationTag === !b.requireDestinationTag;
const sameTarget = (a: CreatorTarget, b: CreatorTarget): boolean => samePayee(a, b) && (a.memo ?? '') === (b.memo ?? '') && sameTagRule(a, b);

function verifyTargetSigned(target: CreatorTarget, name: string, bio: string, signed = curSigned): ReturnType<typeof verifySignedProfile> | null {
  if (
    !signed || cln(signed.profile.name) !== cln(name) || cln(signed.profile.bio, 280) !== cln(bio, 280) ||
    !signed.profile.targets.some((t) => sameTarget(t, target))
  ) return null;
  const ck = verifySignedProfile(signed);
  return ck.valid ? ck : null;
}

const isTargetSignedVerified = (t: CreatorTarget, n: string, b: string, s = curSigned): boolean => verifyTargetSigned(t, n, b, s) !== null;
const signedListCurrent = (): boolean => {
  const listed = curSigned?.profile.targets ?? [];
  return listed.length === curTargets.length && listed.every((t) => curTargets.some((o) => sameTarget(o, t)));
};

const autoStudioAmount = (a: AssetId): string => (getAsset(a)?.isStablecoin ? '10' : '0.01');
function studioSuggestedAmount(): string {
  const el = $<HTMLInputElement>(ID_S_AMT);
  const v = el.value.trim();
  return el.dataset.userEdited === '1' || v !== autoStudioAmount(val(ID_S_ASSET) as AssetId) ? v : '';
}

let newIdentityAck = '';
let ownSigned: SignedCreatorProfile | null = null;
const ownChain = (): SignedCreatorProfile['rotations'] =>
  ownSigned && ownSigned.publicKeyHex === curKeys?.publicKeyHex ? ownSigned.rotations : [];
const ownEntry = (target: CreatorTarget): CreatorTarget | undefined => curTargets.find((t) => samePayee(t, target));

function readExplicitStudioMemo(target: CreatorTarget): [boolean, string | undefined] {
  const el = $<HTMLInputElement>(ID_S_MEMO);
  const raw = el.value.trim();
  if (el.dataset.userEdited === '1' || raw !== autoFilledMemo) return [true, raw || undefined];
  if (autoFilledMemo && autoFilledMemoTarget && samePayee(autoFilledMemoTarget, target) && ownEntry(target)) return [false, ownEntry(target)?.memo];
  return [false, undefined];
}

function studioTarget(addr: string, dTag?: number): CreatorTarget {
  const [assetId, networkId] = menuPair(true);
  const target: CreatorTarget = { assetId, networkId, address: addr, destinationTag: dTag?.toString(), ...reqTag(studioRequireTag(assetId)) };
  if (linkForm && !samePayee(linkForm, target)) linkForm = null;
  const [explicit, m] = readExplicitStudioMemo(target);
  const memo = explicit ? m : (ownEntry(target) ?? linkForm)?.memo;
  return memo ? { ...target, memo } : target;
}

const memoNote = (t: CreatorTarget): string =>
  linkForm?.memo && samePayee(linkForm, t) && linkForm.memo !== t.memo
    ? ` The opened link's memo "${linkForm.memo}" was ignored: ${t.memo ? `your own memo "${t.memo}" is used.` : 'your own target list has this address without a memo, so none is used.'}`
    : '';

const describeTarget = (t: CreatorTarget): string =>
  `${t.assetId} (${netNameOf(t.networkId)}): ${t.address}` +
  (t.destinationTag ? ` [Tag ${t.destinationTag}${t.requireDestinationTag ? ', required' : ''}]` : '') +
  (t.memo ? ` [Memo ${t.memo}]` : '');
const describeTargets = (list: readonly CreatorTarget[]): string => list.map(describeTarget).join('; ');

function sameCoinWarning(t: CreatorTarget): string {
  const others = curTargets.filter((o) => o.assetId === t.assetId && o.networkId === t.networkId && !samePayee(o, t));
  return others.length
    ? ` Warning: more than one ${t.assetId} address on ${netNameOf(t.networkId)}: your target list also has ${others.map((o) => shortAddress(o.address)).join(', ')}. Checkout uses only one.`
    : '';
}

function renderStudioTargetsList(): void {
  const wrap = $s('targets-list');
  clr(wrap);
  curTargets.forEach((tgt, i) => {
    const row = mk('div', 'target-chip');
    ap(row, mk('span', '', describeTarget(tgt)), mkBtn('Remove', () => {
      curTargets.splice(i, 1);
      const left = (l: SourceEntry[]): SourceEntry[] => l.filter((o) => !samePayee(o[0], tgt));
      const showsOwn = source === own;
      own = left(own);
      source = showsOwn ? own : left(source);
      if (tgt.memo && linkForm && samePayee(linkForm, tgt)) linkForm = null;
      if (autoFilledMemoTarget && samePayee(autoFilledMemoTarget, tgt)) {
        const mEl = $<HTMLInputElement>(ID_S_MEMO);
        mEl.value = autoFilledMemo = '';
        autoFilledMemoTarget = null;
        delete mEl.dataset.userEdited;
      }
      renderStudioTargetsList();
      withdrawOutputs('You removed a target');
    }));
    wrap.appendChild(row);
  });
}

function populateNetworksForAsset(a: AssetId, sel: HTMLSelectElement): void {
  fillSelect(sel, listSupportedPairs(a).map((p) => {
    const net = getNetwork(p.networkId)!;
    return [p.networkId, `${net.name}${net.testnet ? ' (Testnet)' : ''}`];
  }));
}

function updateStudioContractInfo(): void {
  const [a, n] = menuPair(true);
  const pair = getSupportedPair(a, n);
  const infoEl = $s('contract-info');
  txt(infoEl, pair?.contractOrMint ? `Allowlisted ${pair.namespace.toUpperCase()} contract/mint (${pair.decimals} decimals): ${pair.contractOrMint}` : '');
  hide(infoEl, !pair?.contractOrMint);
  hide($s('tag-wrap'), !isXrp(a));
  if (!isXrp(a)) {
    const tagEl = $<HTMLInputElement>(ID_S_TAG);
    tagEl.value = '';
    setInvalid(tagEl, false);
    setChecked(ID_S_REQ_TAG, false);
  }
  renderNetworkBadge(PF_S + 'net-name', PF_S + 'network-badge', n);
  const amtEl = $<HTMLInputElement>(ID_S_AMT);
  if (studioAmountCoin !== a) { studioAmountCoin = a; delete amtEl.dataset.userEdited; }
  if (amtEl.dataset.userEdited !== '1') amtEl.value = autoStudioAmount(a);
}

function ownHostedBase(): string {
  const { protocol, hostname, origin, pathname } = location;
  const dir = pathname.replace(/[^/]*$/, '').replace(/\/+$/, '');
  return protocol === 'https:' || (protocol === 'http:' && (/\.(?:onion|i2p)$/.test(hostname) || /^(?:localhost|127\.0\.0\.1|\[::1\])$/.test(hostname))) ? origin + dir : '.';
}

let ownOriginBase = '';
function updateOriginNote(): void {
  const note = $s('origin-note');
  const v = trimVal(ID_S_ORIGIN);
  let text = '';
  if (v === '' || v === '.') {
    text = v === ''
      ? 'Empty field falls back to GitHub Pages (https://djshellshoxxx.github.io/GhosTip), which learns visitor IPs. Enter your own origin or use Standalone HTML.'
      : 'Not on https, .onion or .i2p, so embeds use relative link ".". Enter your hosted origin or use Standalone HTML.';
  } else if (v !== ownOriginBase) {
    let host = v;
    try { host = new URL(v).hostname; } catch { /* keep v */ }
    text = `Embeds load from ${host}. ${/\.(?:onion|i2p)$/.test(host) ? 'Visitors stay on Tor/I2P.' : 'That server sees visitor IPs.'} Use Standalone HTML to load nothing externally.`;
  }
  txt(note, text);
  hide(note, !text);
}

function validateStudioAddressLive(): [boolean, string?, number?] {
  const [a, n] = menuPair(true);
  const addrEl = $<HTMLInputElement>(ID_S_ADDR);
  const tagEl = $<HTMLInputElement>(ID_S_TAG);
  const addr = addrEl.value.trim();
  const fb = $s('addr-feedback');
  const tagFb = $s('tag-feedback');
  setInvalid(addrEl, false);
  setInvalid(tagEl, false);
  sMute(tagFb, '');
  if (!addr) { sMute(fb, 'Select a coin and paste a public address for checksum check.'); return [false]; }
  const res = checkTarget({ assetId: a, networkId: n, address: addr, destinationTag: studioTagFor(a), requireDestinationTag: studioRequireTag(a) });
  if (!res.valid) {
    const tagErr = isXrp(a) && /destination tag/i.test(res.error ?? '');
    setInvalid(tagErr ? tagEl : addrEl);
    if (tagErr) { sMute(fb, 'Address accepted; destination tag below needs attention.'); sErr(tagFb, explainAddressProblem(a, n, addr, res.error)); }
    else sErr(fb, `${curLocale === 'en' ? '' : `${t(curLocale, 'addressInvalid')} `}${explainAddressProblem(a, n, addr, res.error)}`);
    return [false];
  }
  const warns = [...res.warnings].sort((x, y) => Number(/destination tag/i.test(y)) - Number(/destination tag/i.test(x)));
  sOk(fb, `${t(curLocale, 'addressValid')} (${res.addressType ?? 'verified'}). ${getAsset(a)?.name ?? a} on ${netNameOf(n)}.${warns.length ? ` Note: ${warns.slice(0, 2).join(' Note: ')}` : ''}`);
  return [true, res.normalizedAddress, res.embeddedDestinationTag];
}

function studioAddressOrComplain(status: HTMLElement, message: string): [string, number?] | null {
  const [ok, addr, tag] = validateStudioAddressLive();
  if (ok && addr) return [addr, tag];
  sErr(status, message);
  $(ID_S_ADDR).focus();
  return null;
}

function renderActiveEmbedTab(): void {
  const note = curEmbedTab === 'wordpressBlock'
    ? 'WordPress: post as Administrator or Editor (unfiltered_html required so WordPress does not strip QR/iframe/wallet links).'
    : '';
  const noteEl = $e('tab-note');
  txt(noteEl, note);
  hide(noteEl, !note);
  for (const btn of Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'))) {
    const sel = btn.dataset.embedTab === curEmbedTab;
    btn.setAttribute('aria-selected', sel ? 'true' : 'false');
    btn.tabIndex = sel ? 0 : -1;
    if (sel) $e('panel').setAttribute('aria-labelledby', btn.id);
  }
  $<HTMLTextAreaElement>(PF_E + 'code-output').value = curEmbeds ? curEmbeds[curEmbedTab] : '';
}

function resetEmbedPreview(): void {
  clr($e('qr-preview'), mk('span', CLS_MUTED, 'QR code appears after validating address.'));
  clr($e('qr-caption'));
  clr($e('warnings'));
  hide($e('summary'), true);
  hide($e('empty-hint'), false);
}

function clearGeneratedOutputs(why = 'You changed the form'): void {
  if (!curEmbeds) return;
  clearStaleEmbedsSilent();
  sInfo($(ID_E_STATUS), `${why}, so prior code/QR/downloads were cleared. Press "Generate Widget" again.`);
}

function clearLinkField(id: 'request-link-output' | 'share-link-output'): boolean {
  const f = $<HTMLInputElement>(id);
  const had = f.value !== '';
  f.value = '';
  hide(f);
  return had;
}

function withdrawLinks(why = 'You changed the form'): void {
  for (const [id, st, name] of [['request-link-output', 'request-link-status', 'Payment Request'], ['share-link-output', ID_P_STATUS, 'Share']] as const) {
    if (clearLinkField(id)) sInfo($(st), `${why}, so the link from before was cleared. Press "Copy ${name} Link" again.`);
  }
}
const withdrawOutputs = (why: string): void => { clearGeneratedOutputs(why); withdrawLinks(why); };

class FormProblem extends Error {
  constructor(message: string, readonly fieldId: string) { super(message); }
}

function handleGenerateWidget(): void {
  const statusEl = $(ID_E_STATUS);
  const [assetId, networkId] = menuPair(true);
  const address = trimVal(ID_S_ADDR);
  const [creatorName, bio] = studioText();
  const defAmt = studioSuggestedAmount();
  const tv = val(ID_THEME);
  const [presets, presetErr] = readStudioPresets();

  try {
    const tc = validateStudioTextFields();
    if (!tc[0] && tc[1]) throw new FormProblem(tc[2] ?? P_SECRET, tc[1]);
    const mc = validateStudioMemoLive();
    if (!mc[0]) throw new FormProblem(mc[1] ?? 'Invalid payment memo.', ID_S_MEMO);
    if (presetErr) { validateStudioPresetsLive(); throw new FormProblem(`Suggested preset amounts: ${presetErr}`, ID_S_PRESETS); }
    const vc = checkTarget({ assetId, networkId, address, destinationTag: studioTagFor(assetId), requireDestinationTag: studioRequireTag(assetId) });
    if (!vc.valid || !vc.normalizedAddress) {
      validateStudioAddressLive();
      $(isXrp(assetId) && /destination tag/i.test(vc.error ?? '') ? ID_S_TAG : ID_S_ADDR).focus();
      fail(address ? explainAddressProblem(assetId, networkId, address, vc.error) : `Paste your public ${P_ADDR} first.`);
    }
    const target = studioTarget(vc.normalizedAddress, vc.embeddedDestinationTag);
    const useSigned = isTargetSignedVerified(target, creatorName, bio) && signedListCurrent();
    const extraTargets = curTargets.filter((t) => !samePayee(t, target));
    const embeds = generateAllEmbeds({
      creatorName, bio, assetId, networkId, target, defaultAmountDecimal: defAmt, presets,
      accentColor: val(ID_S_ACCENT), theme: tv === 'paper-light' ? 'light' : tv === 'high-contrast' ? 'high-contrast' : 'dark',
      hostedOrigin: trimVal(ID_S_ORIGIN), includeQr: true, signedProfile: useSigned ? curSigned! : undefined, extraTargets,
    });
    curEmbeds = embeds;
    renderActiveEmbedTab();
    const { qrPlan, qrSvg, walletUri, normalizedAddress, destinationTag, networkName, contractOrMint, memo } = embeds;
    mountQr($e('qr-preview'), $e('qr-caption'), qrPlan, () => qrSvg, qrPlan.kind === 'payload' ? (walletUri ?? normalizedAddress) : normalizedAddress, destinationTag);
    clr($e('warnings'), ...embeds.warnings.map((w) => mk('p', '', `• ${w}`)));
    const rows: ReviewRow[] = [
      rv('Coin', `${getAsset(assetId)?.name ?? assetId} (${assetId})`),
      rv('Network', networkName, false, networkBadgeFor(networkId)),
      rv('Receiving address', normalizedAddress, true),
    ];
    if (destinationTag !== undefined) rows.push(rv('Destination tag', String(destinationTag)));
    if (memo) rows.push(rv('Memo', memo));
    if (contractOrMint) rows.push(rv('Token contract', contractOrMint, true));
    if (extraTargets.length) rows.push(rv('Also included', describeTargets(extraTargets)));
    rows.push(
      rv('Suggested amount', defAmt ? `${defAmt} ${assetId}` : `None chosen (examples show ${autoStudioAmount(assetId)} ${assetId})`),
      rv('Profile', useSigned ? 'Ed25519 signed' : 'Unsigned (confirm address another way)')
    );
    const curOrigin = trimVal(ID_S_ORIGIN);
    if (curOrigin !== ownOriginBase) rows.push(rv('Hosted page', curOrigin || 'GitHub Pages (default)', true));
    renderReviewList($e('summary-list'), rows, "Compare network and address with your wallet's Receive screen.");
    hide($e('summary'), false);
    hide($e('empty-hint'), true);
    sOk(statusEl, `Validated ${assetId} on ${networkName}. All 7 embed formats and offline SVG QR ready${useSigned ? ' (Ed25519 Signed).' : ' (Unsigned Preview).'}${memoNote(target)}${sameCoinWarning(target)}`);
  } catch (err) {
    clearStaleEmbedsSilent();
    if (err instanceof FormProblem) { sErr(statusEl, err.message); revealAndFocus(err.fieldId, true); return; }
    if (reportSecretRefusal(err, statusEl)) return;
    const raw = errMsg(err, 'Widget generation failed.');
    const failure = /amount|decimal|fractional/i.test(raw) ? explainAmountProblem(defAmt, decimalsOf(assetId, networkId), raw, { assetId, networkId }) : raw;
    sErr(statusEl, failure);
    if (/amount/i.test(raw)) { sErr($s('amount-feedback'), failure); revealAndFocus(ID_S_AMT, true); }
    else if (/display name/i.test(failure)) revealAndFocus(ID_S_NAME, true);
  }
}

function updateCheckoutSummary(): void {
  const [assetId, networkId] = menuPair(false);
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  const asset = getAsset(assetId);
  if (!pair || !net || !asset) return;

  const amtRaw = trimVal(ID_D_AMT);
  const maintCb = $<HTMLInputElement>(ID_MAINT_CB);
  const maintReady = Boolean(validateMaintainerConfig(curMaintCfg).valid && curMaintCfg.enabled && curMaintCfg.recipients[pair.key]);
  const econ = getMaintainerEconomicAssessment(assetId, networkId);
  const belowDust = computeMaintainerAtomicUnits(pair.decimals) < (ASSET_DUST_MIN_ATOMIC[assetId] ?? 0n);
  const maintAllowed = maintReady && !belowDust;
  maintCb.disabled = curSendingWallet || !maintAllowed;
  if (!maintAllowed) maintCb.checked = false;

  setTxt('maintainer-status-box', belowDust ? econ.note : maintReady
    ? `Owner-verified maintainer address for ${assetId} on ${net.name}. Optional +${MAINTAINER_SUGGESTED_UNITS} ${assetId} requires explicit authorization.${econ.highUnitValue || econ.feeToDonationWarning ? ` ${econ.note}` : ''}`
    : `Maintainer address not configured for ${assetId} on ${net.name}; disabled, creator donation remains functional.`);

  clr($c('privacy-list'), ...getAdapter(assetId, networkId).describePrivacyLimits(assetId).map((l) => mk('li', '', l)));

  let cAtomic: bigint | null = null;
  let aErr = '';
  try { cAtomic = parseAmountAtomic(amtRaw, pair.decimals, assetId, networkId); } catch (err) { aErr = errMsg(err, 'Enter a positive amount.'); }

  const mAtomic = maintCb.checked && maintAllowed ? computeMaintainerAtomicUnits(pair.decimals) : 0n;
  setTxt('sum-creator', cAtomic !== null ? `${formatAtomicToDecimal(cAtomic, pair.decimals)} ${assetId}` : 'Invalid amount');
  setTxt('sum-maintainer', `${formatAtomicToDecimal(mAtomic, pair.decimals)} ${assetId}`);
  setTxt('sum-total', cAtomic !== null ? `${formatAtomicToDecimal(cAtomic + mAtomic, pair.decimals)} ${assetId}` : '—');
  renderNetworkBadge('donate-net-name', 'donate-network-badge', networkId);

  const amtEl = $<HTMLInputElement>(ID_D_AMT);
  const amtFb = $('donate-amount-feedback');
  if (cAtomic === null) {
    setInvalid(amtEl);
    sErr(amtFb, amtRaw ? explainAmountProblem(amtRaw, pair.decimals, aErr, { assetId, networkId }) : 'Enter an amount, e.g. 0.01');
  } else {
    setInvalid(amtEl, false);
    amtFb.className = CLS_MUTED;
    txt(amtFb, '');
  }

  const presetsEl = $('donate-presets');
  if (presetsEl.dataset.forAsset !== assetId) {
    presetsEl.dataset.forAsset = assetId;
    clr(presetsEl);
    const list = asset.isStablecoin ? ['5', '15', '50', '100'] : assetId === 'DOGE' || isXrp(assetId) || assetId === 'TRX' ? ['1', '5', '25', '100'] : ['0.005', '0.01', '0.05', '0.1'];
    for (const v of list) presetsEl.appendChild(mkBtn(`${v} ${assetId}`, () => { setVal(ID_D_AMT, v); onCheckoutInputsChanged(); }));
  }
  updateCheckoutReview();
}

function checkoutRecipient(): Omit<CreatorTarget, 'assetId' | 'networkId'> {
  const { assetId, address, memo, destinationTag, requireDestinationTag } = curPayee;
  return { address, memo, ...(isXrp(assetId) ? { destinationTag, ...reqTag(requireDestinationTag === true) } : {}) };
}

function updateCheckoutReview(): void {
  const [assetId, networkId] = menuPair(false);
  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  if (!pair || !net) return;
  const locked = curLastReq;
  const rec = locked ? { address: locked.recipient, destinationTag: locked.destinationTag?.toString(), memo: locked.memo } : checkoutRecipient();
  let amtTxt = 'Enter a valid amount above';
  let fine = '';
  if (locked) {
    amtTxt = `${locked.amountDecimal} ${locked.assetId}`;
    fine = `Sent as ${locked.amountAtomic} base units (${pair.decimals} decimals).`;
  } else {
    try {
      const a = parseAmountAtomic(trimVal(ID_D_AMT), pair.decimals, assetId, networkId);
      amtTxt = `${formatAtomicToDecimal(a, pair.decimals)} ${assetId}`;
      fine = `Will send ${a.toString()} base units (${pair.decimals} decimals).`;
    } catch { /* draft invalid */ }
  }
  const rows: ReviewRow[] = [
    rv('Creator receives', amtTxt),
    rv('Coin', `${getAsset(assetId)?.name ?? assetId} (${assetId})`),
    rv('Network', net.name, false, networkBadgeFor(networkId)),
    rv('To (recipient)', rec.address || 'No creator address loaded yet. Paste one in step 1, then press "Load into Donor Checkout".', Boolean(rec.address)),
  ];
  if (rec.destinationTag) rows.push(rv('Destination tag', rec.destinationTag));
  const carriesMemo = networkCarriesMemo(networkId);
  const mTxt = carriesMemo || !locked ? rec.memo : curIntent?.creatorRecipient.memo;
  if (mTxt) rows.push(rv('Memo', carriesMemo ? mTxt : `Not included (${net.name} payments cannot carry a memo)`));
  if (pair.contractOrMint) rows.push(rv('Token contract', pair.contractOrMint, true));
  if (locked) rows.push(rv('Handoff', !locked.uri || locked.copyFallbackRequired ? 'Copy-and-Verify (no wallet URI for this network)' : 'Wallet link (URI) / QR / Copy-and-Verify'));
  const maintOn = locked && curIntent ? curIntent.maintainerSupport.authorized : isChecked(ID_MAINT_CB) && !$<HTMLInputElement>(ID_MAINT_CB).disabled;
  rows.push(
    rv('Maintainer support', maintOn ? `Included: +${MAINTAINER_SUGGESTED_UNITS} ${assetId} as a separate transfer` : 'Not included'),
    rv('Network fee', 'Not included; your wallet shows exact fee.')
  );
  renderReviewList($c('review-list'), rows, fine || undefined);
  sMute($c('review-state'), locked
    ? 'Locked. Exact details handed to your wallet.'
    : 'Draft. Press "Prepare Verified Payment Request" to lock details.');
}

let discoveredEvmProviders: DiscoveredEvmProvider[] = [];
let activeEvmSub: { unsubscribe(): void } | null = null;
let sendRunSeq = 0;
let sendUncertainIntentId = '';
let sendCancelAck = false;
let lastBroadcastTxHash = '';

function setCheckoutInputsLocked(locked: boolean): void {
  for (const id of [ID_D_AMT, ID_D_ASSET, ID_D_NET, 'build-request-btn']) $<HTMLButtonElement>(id).disabled = locked;
  $<HTMLInputElement>(ID_MAINT_CB).disabled = locked || $<HTMLInputElement>(ID_MAINT_CB).disabled;
  if (!locked) updateCheckoutSummary();
  hideId(ID_BTN_CANCEL_SEND, !(locked || sendUncertainIntentId));
}

function getSelectedEvmProvider(): Eip1193Provider | undefined {
  if (discoveredEvmProviders.length) {
    const sel = val('eip6963-wallet-select');
    const hit = discoveredEvmProviders.find((p) => p.uuid === sel) ?? discoveredEvmProviders[0];
    if (hit) return hit.provider;
  }
  return (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
}

function bindActiveEvmProviderEvents(): void {
  activeEvmSub?.unsubscribe();
  activeEvmSub = null;
  const prov = getSelectedEvmProvider();
  if (!prov) return;
  const evBox = $(ID_C_WALLET_EV);
  const clearIfEvm = () => { if (!curSendingWallet && curLastReq?.walletAction.kind === K_EVM) clearCheckoutPaymentState(); };
  activeEvmSub = subscribeEip1193Events(prov, {
    onAccountsChanged: (accs) => {
      hide(evBox, false);
      if (!accs.length) { sInfo(evBox, 'Wallet disconnected (no account). Reconnect before sending.'); clearIfEvm(); }
      else sInfo(evBox, `Wallet account changed to ${shortAddress(accs[0]!)}.`);
    },
    onChainChanged: (cid) => {
      hide(evBox, false);
      const mis = curLastReq?.walletAction.kind === K_EVM && (curLastReq.walletAction as EvmWalletTxAction).chainId !== cid;
      setStatus(evBox, mis ? 'err' : 'info', `Wallet switched to chain eip155:${cid}.${mis ? ' Does not match prepared payment network.' : ''}`);
    },
    onDisconnect: () => { hide(evBox, false); sErr(evBox, 'Wallet disconnected. Reconnect before authorizing.'); clearIfEvm(); },
  });
}

async function refreshEip6963Providers(): Promise<void> {
  const w = window as unknown as Partial<Eip6963EventTargetLike>;
  if (typeof w.addEventListener === 'function' && typeof w.removeEventListener === 'function' && typeof w.dispatchEvent === 'function') {
    try {
      discoveredEvmProviders = await discoverEip6963Providers(w as Eip6963EventTargetLike, 50);
      fillSelect($<HTMLSelectElement>('eip6963-wallet-select'), discoveredEvmProviders.map((p) => [p.uuid, `${p.name} (${p.rdns})`]));
    } catch { /* fallback to window.ethereum */ }
  }
  bindActiveEvmProviderEvents();
}

function onCheckoutInputsChanged(): void {
  if (curLastReq) {
    clearCheckoutPaymentState();
    sInfo($(ID_C_STATUS), 'Amount or options changed, so prior request was cleared. Press "Prepare Verified Payment Request" again.');
  }
  updateCheckoutSummary();
}

function clearCheckoutPaymentState(): void {
  curIntent = curLastReq = null;
  sendUncertainIntentId = lastBroadcastTxHash = '';
  sendCancelAck = false;
  for (const el of [$(ID_C_URI), $c('handoff-note')]) { txt(el, ''); hide(el); }
  for (const el of [$c('warnings'), $('maintainer-payment-panel')]) { clr(el); hide(el); }
  clr($c('qr-box'));
  clr($c('qr-caption'));
  sMute($(ID_C_STATUS), '');
  $<HTMLAnchorElement>(ID_URI_LINK).href = '#';
  hideIds(`${ID_URI_LINK} ${PF_CC}tag-btn ${PF_CC}amount-btn ${PF_CC}contract-btn ${PF_CC}memo-btn eip1193-send-btn solana-send-btn tronlink-send-btn eip6963-picker-wrap ${ID_BTN_CANCEL_SEND} ${ID_BTN_USE_TX}`);
  updateCheckoutReview();
}

function updateCheckoutTagDisplay(tag: string | undefined): void {
  const el = $c('tag-display');
  txt(el, tag ? `Required XRP Destination Tag: ${tag}` : '');
  hide(el, !tag);
}

function setCheckoutContractDisplay(a: AssetId, n: string): void {
  const pair = getSupportedPair(a, n);
  const el = $c('contract-display');
  if (pair?.contractOrMint) txt(el, `${CONTRACT_PREFIX}${pair.namespace.toUpperCase()} contract/mint: ${pair.contractOrMint}`);
  hide(el, !pair?.contractOrMint);
}

function updateCheckoutTargetNote(opts: CreatorTarget): void {
  const noteEl = $c('target-note');
  const same = source.filter((o) => source !== own || curTargets.includes(o[0])).map((o) => o[0]).filter((t) => t.assetId === opts.assetId && t.networkId === opts.networkId);
  const others = same.some((t) => samePayee(t, opts)) ? same.filter((t) => !samePayee(t, opts)) : [];
  if (!others.length) { txt(noteEl, ''); hide(noteEl); return; }
  const lbl = (t: { address: string; destinationTag?: string }) => shortAddress(t.address) + (t.destinationTag ? ` (tag ${t.destinationTag})` : '');
  const distinct = Array.from(new Set(others.map(lbl)));
  txt(noteEl, `This profile lists ${distinct.length + 1} different ${opts.assetId} ${P_ADDR}es on ${netNameOf(opts.networkId)}. Checkout uses ${lbl(opts)}; profile also lists ${distinct.join(', ')}. Ask the creator which address is right.`);
  hide(noteEl, false);
}

function syncCheckoutTargetFromDropdown(): void {
  const [a, n] = menuPair(false);
  if (curPayee.assetId === a && curPayee.networkId === n) return;
  const typed = amountTyped();
  const o = source.find(([t]) => t.assetId === a && t.networkId === n);
  if (!o) loadCheckoutTarget({ assetId: a, networkId: n, address: '' }, '', '');
  else if (o[1] !== undefined) loadCheckoutTarget(o[0], o[1], o[2] ?? '', o[3], o[4]);
  else { const [nm, bio] = validateStudioTextFields()[0] ? studioText() : ['', '']; loadCheckoutTarget(o[0], nm, bio); }
  if (typed) sInfo($(ID_C_STATUS), `Amount reset to ${filledAmount} ${a}: coin or network changed.`);
}

function loadCheckoutTarget(t: CreatorTarget, name: string, bio: string, amount?: string, link?: SignedCreatorProfile | null): void {
  clearCheckoutPaymentState();
  sMute($(ID_EV_STATUS), '');
  setTxt(ID_EV_OUT, '');
  hideId(ID_EV_OUT);
  const before = curPayee;
  const reset = amount !== undefined || !samePayee(t, before);
  if (reset) resetDonateAmount(t.assetId, amount);
  const signer = link === undefined ? curSigned : link;
  const sc = verifyTargetSigned(t, name, bio, signer);
  const sigKey = sc ? (sc.activePublicKeyHex ?? signer!.publicKeyHex) : '';
  const opts = (curPayee = { ...t, name: cln(name) || 'Creator', bio: cln(bio, 280), link });
  if (reset || opts.name !== before.name || opts.bio !== before.bio || sigKey !== val(ID_C_SIG_KEY)) hideId(ID_LINK_LOADED);
  txt($c('creator-name'), opts.name);
  txt($c('creator-bio'), opts.bio);
  const fp = sigKey && keyFingerprint(sigKey);
  const genFp = sc && sc.rotationCount > 0 && sc.genesisPublicKeyHex ? keyFingerprint(sc.genesisPublicKeyHex) : '';
  txt($c('sig-pill'), sigKey ? `ED25519 VERIFIED · KEY ${fp}${genFp ? ` · ROTATED x${sc!.rotationCount} (GENESIS ${genFp})` : ''}` : 'UNSIGNED PREVIEW');
  txt($c('sig-status'), sigKey
    ? signatureAdvice(fp) + (genFp ? ` Key rotated ${sc!.rotationCount} time(s) from genesis key ${genFp}.` : '')
    : t.address ? 'Unsigned target (address checksum valid, not signed). Verify address independently before sending.' : 'No validated target loaded yet.');
  setVal(ID_C_SIG_KEY, sigKey);
  hide($c('sig-key-wrap'), !sigKey);
  txt($c('sig-key-status'), '');

  const { assetId, networkId, address } = opts;
  setVal(ID_D_ASSET, assetId);
  populateNetworksForAsset(assetId, $<HTMLSelectElement>(ID_D_NET));
  setVal(ID_D_NET, networkId);
  txt($c('address-display'), address || `Enter a validated ${assetId} address in Creator Studio or load a profile.`);
  updateCheckoutTargetNote(opts);
  setCheckoutContractDisplay(assetId, networkId);
  updateCheckoutTagDisplay(payeeTag(opts));
  updateCheckoutSummary();
}

function refreshSignature(): void {
  const p = curPayee;
  const key = val(ID_C_SIG_KEY);
  if (key && !p.link && !(key === curSigned?.publicKeyHex && isTargetSignedVerified(p, p.name, p.bio))) loadCheckoutTarget(p, p.name, p.bio);
}

const UNCONFIRMED_BRIDGE_NOTE = 'unconfirmed bridge return — NOT confirmed on-chain; verify independent chain evidence before treating as completed';
const unsupportedBridge = (chain: string, method: string): string =>
  `Unsupported ${chain} wallet provider: standard extensions do not implement GhosTip offline ${method}() (mock/custom bridge only). Nothing was sent.`;

async function executeWalletAction(action: PaymentRequest['walletAction']): Promise<[string, string]> {
  const k = action.kind;
  if (k === K_EVM) {
    const p = getSelectedEvmProvider() ?? fail('No EIP-1193 wallet injected.');
    return [(await executeEip1193Payment(p, action as EvmWalletTxAction)).txHash, 'EIP-1193'];
  }
  if (k === K_SOL) {
    const g = window as unknown as { solana?: SolanaWalletProvider; phantom?: { solana?: SolanaWalletProvider } };
    const p = typeof g.solana?.signAndSendTransfer === 'function' ? g.solana : typeof g.phantom?.solana?.signAndSendTransfer === 'function' ? g.phantom.solana : fail(unsupportedBridge('Solana', 'signAndSendTransfer'));
    return [(await executeSolanaWalletPayment(p, action as SolanaWalletAction)).signature, 'Solana'];
  }
  if (k === K_TRON) {
    const g = window as unknown as { tronLink?: TronLinkProvider; tronWeb?: TronLinkProvider };
    const p = typeof g.tronLink?.sendTransfer === 'function' ? g.tronLink : typeof g.tronWeb?.sendTransfer === 'function' ? g.tronWeb : fail(unsupportedBridge('TRON', 'sendTransfer'));
    return [(await executeTronLinkPayment(p, action as TronWalletAction)).txHash, 'TronLink'];
  }
  return fail('Unsupported direct wallet action.');
}

function renderMaintainerPaymentPanel(intent: DonationIntent, mReq: PaymentRequest | null, supportsDirect: boolean): void {
  const panel = $('maintainer-payment-panel');
  clr(panel);
  if (!mReq) { hide(panel); return; }
  hide(panel, false);
  const { assetId, networkId } = intent;
  const { recipient, contractOrMint, destinationTag, memo, amountDecimal, networkName, uri, copyFallbackRequired, walletAction } = mReq;
  ap(panel, mk('h4', '', `Optional Maintainer Support (+${MAINTAINER_SUGGESTED_UNITS} ${assetId})`), mk('p', CLS_MUTED, `Separate non-atomic transfer on ${networkName}:`));
  const addrWrap = mk('div', 'mono-box');
  addrWrap.appendChild(mk('code', '', recipient));
  panel.appendChild(addrWrap);
  if (contractOrMint) panel.appendChild(mk('div', CLS_MUTED, `Maintainer token contract/mint: ${contractOrMint}`));
  if (destinationTag !== undefined) panel.appendChild(mk('div', CLS_NOTICE, `Required Maintainer XRP Destination Tag: ${destinationTag}`));
  if (memo) panel.appendChild(mk('div', CLS_NOTICE, `Maintainer payment memo: ${memo}`));

  const econ = getMaintainerEconomicAssessment(assetId, networkId);
  for (const n of new Set([intent.maintainerSupport.reason, ...(econ.highUnitValue || econ.feeToDonationWarning ? [econ.note] : []), ...mReq.warnings].filter(Boolean))) {
    panel.appendChild(mk('p', CLS_MUTED, `• ${n}`));
  }

  const qc = selectQrPayload(mReq);
  const qp = planQr(!qc.addressOnly, getNetwork(networkId)?.testnet === true, destinationTag, networkName, memo);
  const qrWrap = mk('div', 'qr-wrap');
  const qrCap = mk('div', CLS_MUTED);
  qrCap.id = 'maintainer-qr-caption';
  mountQr(qrWrap, qrCap, qp, () => generateQrSvg(qc.payload, `Maintainer support ${assetId} QR for ${networkName}`), qc.payload, destinationTag);
  ap(panel, qrWrap, qrCap);

  const mSt = mk('p', CLS_MUTED);
  mSt.setAttribute('role', 'status');
  mSt.setAttribute('aria-live', 'polite');
  const acts = mk('div', 'stack mt-8');

  for (const [v, lbl, ok, subj] of [
    [recipient, 'Copy Maintainer Address', 'Maintainer address copied.', 'maintainer address'],
    [contractOrMint, 'Copy Maintainer Token Contract / Mint', 'Maintainer token contract / mint copied.', 'maintainer token contract / mint'],
    [destinationTag?.toString(), 'Copy Maintainer Destination Tag', 'Maintainer destination tag copied.', 'maintainer destination tag'],
    [memo, 'Copy Maintainer Memo', 'Maintainer payment memo copied.', 'maintainer memo'],
    [amountDecimal, `Copy Maintainer Exact Amount (${amountDecimal} ${assetId})`, `Maintainer exact amount (${amountDecimal} ${assetId}) copied.`, 'maintainer exact amount'],
  ] as Array<[string | undefined, string, string, string]>) {
    if (v) acts.appendChild(mkBtn(lbl, () => copyWithFeedback(v, addrWrap, mSt, ok, subj)));
  }
  if (uri && !copyFallbackRequired) {
    const a = mk('a', CLS_BTN_SM, 'Open Maintainer URI in Wallet');
    a.href = uri;
    a.rel = 'noopener noreferrer';
    acts.appendChild(a);
  }
  const mMeta: Record<string, [string, string, string]> = {
    [K_EVM]: ['eip1193-maint-send-btn', 'Authorize Maintainer Support via Injected EVM Wallet (EIP-1193)', notSent('Maintainer wallet')],
    [K_SOL]: ['solana-maint-send-btn', 'Authorize Maintainer Support via Custom/Mock Solana Bridge (Test Bridge Only)', notSent('Maintainer Solana')],
    [K_TRON]: ['tronlink-maint-send-btn', 'Authorize Maintainer Support via Custom/Mock TRON Bridge (Test Bridge Only)', notSent('Maintainer TronLink')],
  };
  const meta = supportsDirect ? mMeta[walletAction.kind] : undefined;
  if (meta) {
    const sb = mkBtn(meta[1], async () => {
      if (curSendingMaint) { sErr(mSt, 'Maintainer wallet authorization in progress.'); return; }
      if (sb.dataset.broadcast === '1') { sErr(mSt, `Maintainer support${ALREADY_SENT}`); return; }
      if (Date.now() > intent.expiresAtMs) { sErr(mSt, `Payment intent expired; ${P_FRESH}`); return; }
      curSendingMaint = true;
      try {
        const [txHash, tag] = await executeWalletAction(walletAction);
        sb.dataset.broadcast = '1';
        sOk(mSt, walletAction.kind === K_EVM
          ? `Maintainer support signed & broadcast tx ${txHash}. Creator donation remains separate.`
          : `Maintainer ${tag} bridge returned ${txHash} (${UNCONFIRMED_BRIDGE_NOTE}). Creator donation remains separate.`);
      } catch (err) { sErr(mSt, explainWalletError(err, networkName, meta[2])); }
      finally { curSendingMaint = false; }
    }, meta[0]);
    acts.appendChild(sb);
  }
  ap(panel, acts, mSt);
}

function loadStudioPayee(): boolean {
  const st = $(ID_C_STATUS);
  if (!guardStudioText(st) || !guardStudioMemo(st)) return false;
  const ck = studioAddressOrComplain(st, `Fix the ${P_ADDR} in "Create widget" before loading it into the checkout.`);
  if (!ck || !amountOk(st, 'nothing was loaded')) return false;
  const amount = studioSuggestedAmount();
  const t = studioTarget(ck[0], ck[1]);
  const [typedName, bio] = studioText();
  const name = typedName || DEF_NAME;
  own = own.filter((o) => curTargets.includes(o[0]));
  if (!linkForm || ownEntry(t)) own.unshift([t, name, bio, amount]);
  source = own;
  loadCheckoutTarget(t, name, bio, amount || (amountTyped() ? undefined : ''));
  return true;
}

function handleBuildPaymentRequest(): void {
  const statusEl = $(ID_C_STATUS);
  const uriLink = $<HTMLAnchorElement>(ID_URI_LINK);
  const uriBox = $(ID_C_URI);
  const warningsBox = $c('warnings');
  const [assetId, networkId] = menuPair(false);
  const amtEl = $<HTMLInputElement>(ID_D_AMT);
  const typed = amtEl.value;
  const [fa, fn] = menuPair(true);
  if (!curPayee.address && fa === assetId && fn === networkId && trimVal(ID_S_ADDR)) {
    if (!loadStudioPayee()) return;
    amtEl.value = typed;
    updateCheckoutSummary();
  }
  const amountDec = typed.trim();
  const rec = checkoutRecipient();
  if (!rec.address) {
    sErr(statusEl, `There is no ${assetId} ${P_ADDR} to pay yet. Paste it in "Create widget", then press "Load into Donor Checkout".`);
    revealAndFocus(ID_S_ADDR);
    return;
  }
  try {
    const maintOn = isChecked(ID_MAINT_CB);
    const activeSigner = curPayee.link === undefined ? curSigned : curPayee.link;
    const sc = verifyTargetSigned(curPayee, curPayee.name, curPayee.bio, activeSigner);
    const intent = createDonationIntent({
      assetId, networkId, creatorRecipient: rec, creatorAmountDecimal: amountDec,
      ...(sc?.profileDigestHex ? { creatorProfileDigest: sc.profileDigestHex } : {}),
      includeMaintainerSupport: maintOn, maintainerExplicitConsent: maintOn, maintainerConfig: curMaintCfg,
    });
    const req = createPaymentRequest({
      assetId, networkId, target: intent.creatorRecipient,
      amountAtomic: BigInt(intent.creatorAmountAtomic), label: toSafeUriLabel(curPayee.name),
    });
    const mReq = createMaintainerPaymentRequest(intent);
    curIntent = intent;
    curLastReq = req;
    sendUncertainIntentId = lastBroadcastTxHash = '';
    sendCancelAck = false;
    hideIds(`${ID_BTN_USE_TX} ${ID_BTN_CANCEL_SEND}`);
    setInvalid(amtEl, false);
    const { recipient, destinationTag, networkName, memo, contractOrMint, amountDecimal, uri, copyFallbackRequired, walletAction } = req;
    txt($c('address-display'), recipient);
    updateCheckoutTagDisplay(destinationTag?.toString());
    const isTest = getNetwork(networkId)?.testnet === true;
    const qc = selectQrPayload(req);
    const qp = planQr(!qc.addressOnly, isTest, destinationTag, networkName, memo);
    mountQr($c('qr-box'), $c('qr-caption'), qp, () => generateQrSvg(qc.payload, `${assetId} payment QR for ${networkName}`), qc.payload, destinationTag);
    hide($cc('tag-btn'), destinationTag === undefined);
    const warns = Array.from(new Set([...intent.warnings, ...req.warnings].filter(Boolean)));
    clr(warningsBox, ...warns.map((w) => mk('p', '', `• ${w}`)));
    hide(warningsBox, !warns.length);

    const caps = detectWalletCapabilities(assetId, networkId);
    const handoff = describeCopyAndVerify(req, caps);
    const hn = $c('handoff-note');
    txt(hn, handoff.handoffNotice);
    hide(hn, false);

    const amtBtn = $cc('amount-btn');
    txt(amtBtn, `Copy Exact Amount (${amountDecimal} ${assetId})`);
    hide(amtBtn, false);
    hide($cc('contract-btn'), !contractOrMint);
    hide($cc('memo-btn'), !memo);

    if (uri && !copyFallbackRequired) {
      uriLink.href = uri;
      txt(uriLink, `Open in ${assetId} Wallet (${amountDecimal} ${assetId})`);
      hide(uriLink, false);
      txt(uriBox, uri + (mReq ? `\nMaintainer (+${MAINTAINER_SUGGESTED_UNITS} ${assetId}): ${mReq.uri ?? mReq.recipient}` : ''));
    } else {
      hide(uriLink);
      txt(uriBox, (!uri ? `${NO_URI_NOTE(networkName, qp.kind !== 'none')}\n` : '') + `Copy-and-Verify: ${handoff.summaryLine}`);
    }
    hide(uriBox, false);

    const k = walletAction.kind;
    const hasEvm = k === K_EVM && (caps.supportsDirectSend || discoveredEvmProviders.length > 0);
    hideId('eip1193-send-btn', !hasEvm);
    hideId('eip6963-picker-wrap', !(hasEvm && discoveredEvmProviders.length > 0));
    hideId('solana-send-btn', !(k === K_SOL && caps.supportsDirectSend));
    hideId('tronlink-send-btn', !(k === K_TRON && caps.supportsDirectSend));
    if (hasEvm) bindActiveEvmProviderEvents();
    renderMaintainerPaymentPanel(intent, mReq, caps.supportsDirectSend || hasEvm);
    updateCheckoutReview();
    sOk(statusEl, `Payment intent ${intent.intentId} prepared (${amountDecimal} ${assetId} on ${networkName}${isTest ? ', TESTNET' : ''}). ` +
      (uri ? 'Confirm recipient in your wallet before signing.' : 'No wallet link: copy address manually and confirm in wallet.') + memoNote(curPayee));
  } catch (err) {
    const msg = errMsg(err, 'Could not build payment request.');
    sErr(statusEl, msg);
    if (/amount|decimal|fractional/i.test(msg)) {
      sErr(statusEl, explainAmountProblem(amountDec, decimalsOf(assetId, networkId), msg, { assetId, networkId }));
      setInvalid(amtEl);
      amtEl.focus();
    }
  }
}

function prepareWalletSendIntent(statusEl: HTMLElement): DonationIntent | null {
  if (curSendingWallet) { sErr(statusEl, 'Wallet authorization already in progress.'); return null; }
  const it = curIntent;
  if (!it || ['broadcast', 'observed', 'confirmed', 'finalized'].includes(it.state)) { sErr(statusEl, `Payment${ALREADY_SENT}`); return null; }
  if (sendUncertainIntentId === it.intentId) {
    sErr(statusEl, 'Previous submission state is uncertain; check wallet history and press "Cancel / Reset Hung Wallet Request" before retrying.');
    return null;
  }
  if (Date.now() > it.expiresAtMs || it.state === 'expired') {
    if (['draft', 'validated', 'reviewed', 'authorized'].includes(it.state)) curIntent = transitionIntent(it, 'expired', Date.now(), 'Expired');
    sErr(statusEl, `Payment intent expired; ${P_FRESH}`);
    return null;
  }
  if (it.state === 'failed') { sErr(statusEl, `Payment intent failed; ${P_FRESH}`); return null; }
  let next = it;
  if (next.state === 'validated') next = transitionIntent(next, 'reviewed', Date.now(), 'Reviewed');
  if (next.state === 'reviewed') next = transitionIntent(next, 'authorized', Date.now(), 'Authorized');
  return (curIntent = next);
}

function renderAccountingTable(): void {
  const tbody = $('accounting-tbody');
  clr(tbody);
  const rows = summarizeAccounting(curReceipts);
  if (!rows.length) {
    const tr = mk('tr');
    const td = mk('td', 'muted', 'No verified receipts recorded in this session yet.');
    td.colSpan = 5;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = mk('tr');
    for (const c of [
      r.assetId, netNameOf(r.networkId),
      `${r.finalizedDecimal} ${r.assetId} (${r.finalizedCount})${r.sampleCount ? ` + ${r.sampleCount} SAMPLE (fake, not counted)` : ''}`,
      `${r.confirmedDecimal} ${r.assetId} (${r.confirmedCount})`, String(r.reorgedCount),
    ]) tr.appendChild(mk('td', '', c));
    tbody.appendChild(tr);
  }
}

const LOCALE_NODES: ReadonlyArray<readonly [string, Parameters<typeof t>[1]]> = [
  ['hero-tagline', 'tagline'], ['hero-desc', 'heroDesc'], ['studio-heading', 'studioHeading'],
  ['donate-heading', 'donateHeading'], ['dash-heading', 'dashboardHeading'], ['eco-heading', 'ecosysHeading'],
  ['priv-heading', 'privacyHeading'], ['generate-widget-btn', 'generateWidget'], ['copy-embed-btn', 'copyCode'],
  ['download-standalone-btn', 'downloadStandalone'], ['studio-config-h', 'studioStep1'], ['embed-h', 'studioStep2'],
  ['apply-checkout-btn', 'loadCheckout'], ['checkout-prepare-h', 'preparePaymentHeading'], ['checkout-review-h', 'reviewBeforeSend'],
  ['build-request-btn', 'preparePaymentBtn'], ['copy-checkout-addr-btn', 'copyAddressBtn'], ['copy-checkout-tag-btn', 'copyTagBtn'],
  ['checkout-support-label', 'supportCreator'],
];
const LOCALE_NOTICE_KEYS: ReadonlyArray<Parameters<typeof t>[1]> = ['partialTranslation', 'nonCustodialNotice', 'verifyWalletWarning', 'maintainerNote'];

function applyLocale(locale: string): void {
  curLocale = locale;
  document.documentElement.lang = locale;
  document.body.lang = 'en';
  for (const [id, key] of LOCALE_NODES) {
    const el = $(id);
    txt(el, t(locale, key));
    el.lang = locale;
  }
  const notices = $('locale-notices');
  clr(notices);
  if (locale !== 'en') {
    for (const k of LOCALE_NOTICE_KEYS) {
      const sp = mk('span', 'small-text', `${t(locale, k)} `);
      sp.lang = locale;
      notices.appendChild(sp);
    }
  }
  hide(notices, locale === 'en');
}

const LINK_BIO = `Loaded from a payment link (unsigned): ${P_CONFIRM_OTHER}`;

function applyImportedProfile(prof: Pick<CreatorProfile, 'name' | 'bio' | 'targets'> & Partial<CreatorProfile>, signed: SignedCreatorProfile | null, linkAmount?: string, keep = linkAmount !== undefined): string {
  const first = prof.targets[0] ?? fail(`This profile lists no ${P_ADDR}.`);
  const { assetId, networkId } = first;
  let amount = linkAmount ?? '';
  const a = prof.defaultAmountDecimal;
  try {
    if (a && (prof.preferredAsset ?? assetId) === assetId && parseAmountAtomic(a, getSupportedPair(assetId, networkId)!.decimals, assetId, networkId) >= (ASSET_DUST_MIN_ATOMIC[assetId] ?? 0n)) amount = a;
  } catch { /* ignore out-of-range amount */ }
  const bio = linkAmount === undefined ? prof.bio : LINK_BIO;
  withdrawOutputs(`A ${keep ? 'payment link' : 'profile'} was loaded into the form`);
  newIdentityAck = '';
  linkForm = keep ? first : null;
  if (!keep) {
    curSigned = signed;
    curTargets = prof.targets.filter((t) => t.address);
    renderStudioTargetsList();
  }
  const link = keep ? signed : undefined;
  source = sourceFrom(keep ? prof.targets : curTargets, prof.name, bio, amount, link);
  if (!keep) own = source;

  setVal(ID_S_NAME, cln(prof.name) || DEF_NAME);
  setVal(ID_S_BIO, cln(prof.bio, 280));
  validateStudioTextFields();
  setVal(ID_S_PRESETS, (prof.presets ?? []).join(', '));
  setVal(ID_S_ASSET, assetId);
  populateNetworksForAsset(assetId, $<HTMLSelectElement>(ID_S_NET));
  setVal(ID_S_NET, networkId);
  setVal(ID_S_ADDR, first.address);
  setVal(ID_S_TAG, first.destinationTag ?? '');
  setChecked(ID_S_REQ_TAG, first.requireDestinationTag === true);
  const memoEl = $<HTMLInputElement>(ID_S_MEMO);
  delete memoEl.dataset.userEdited;
  memoEl.value = autoFilledMemo = keep ? '' : (first.memo ?? '');
  autoFilledMemoTarget = !keep && first.memo ? first : null;
  validateStudioMemoLive();
  const amtEl = $<HTMLInputElement>(ID_S_AMT);
  delete amtEl.dataset.userEdited;
  updateStudioContractInfo();
  if (amount) { amtEl.value = amount; amtEl.dataset.userEdited = '1'; }
  validateStudioAmountLive();
  validateStudioPresetsLive();
  validateStudioAddressLive();
  loadCheckoutTarget(first, prof.name, bio, amount, link);
  return amount;
}

const shortAddress = (a: string): string => (a.length > 24 ? `${a.slice(0, 10)}...${a.slice(-8)}` : a);
const donorLinkOrigin = (): string => { const o = sanitizeHostedOrigin(trimVal(ID_S_ORIGIN)); return o === '.' ? '' : o; };
const BARE_LINK_NOTE = 'This page has no https, .onion or .i2p address, so only "#..." was produced. Enter your Hosted Origin and press again.';
const dayStampIso = (): string => `${new Date().toISOString().slice(0, 10)}T00:00:00.000Z`;
const LINK_KEYS = new Set('asset network to tag requireTag require_tag amount name memo'.split(' '));

function showLinkLoaded(
  name: string, assetId: AssetId, networkId: string,
  changed: boolean, address: string, amount: string, extra: string,
  signedKey?: string, ignoredTag?: string
): void {
  const banner = $(ID_LINK_LOADED);
  clr(banner);
  banner.className = 'notice';
  const net = getNetwork(networkId);
  const coin = getAsset(assetId)?.name ?? assetId;
  const shown = cln(name) || 'Creator';
  const where = `${coin} on ${net?.name ?? networkId}${net?.testnet ? ' (TESTNET, no real value)' : ''}${amount ? `, suggested amount ${amount} ${assetId}` : ''}`;
  const lead = changed
    ? `Payment link changed. Checkout now points to ${shown}: ${where}${address ? `, address ${shortAddress(address)}` : ''}. Check before sending. `
    : `You opened a payment link for ${shown}: ${where}. `;
  ap(
    banner,
    document.createTextNode(
      lead +
        (signedKey ? signatureAdvice(signedKey) : `NOT signed: anyone could have written this name and address, so ${P_CONFIRM_OTHER}`) + ' ' +
        (ignoredTag !== undefined ? `The link also carried a ${P_TAG} (${cln(ignoredTag, 20)}), but ${coin} does not use tags, so it was ignored. ` : '') +
        extra
    ),
    Object.assign(mk('a', '', 'Go to checkout'), { href: '#donate' })
  );
}

const showLinkProblem = (m: string, changed = false): void =>
  sErr($(ID_LINK_LOADED), changed ? `Payment link changed, but the new link could not be used. Checkout keeps the previous recipient. ${m}` : m);

function renderUriInspection(el: HTMLElement, res: ReturnType<typeof parsePaymentUri>): void {
  if (!res.valid) { sErr(el, `Not safe to open. ${res.error ?? 'Payment link invalid.'}`); return; }
  const nn = res.networkId ? netNameOf(res.networkId) : 'an unknown network';
  const parts = [`Understood: ${res.assetId ?? 'coin'} on ${nn}${res.networkId && getNetwork(res.networkId)?.testnet ? ' (TESTNET, no real value)' : ''}${res.amountDecimal ? `, amount ${res.amountDecimal} ${res.assetId ?? ''}`.trimEnd() : ', no amount set'}`];
  const refs = res.references;
  if (Array.isArray(refs) && refs.length) parts.push(`Solana Pay reference${refs.length === 1 ? '' : 's'} (${refs.length}): ${refs.slice(0, 3).join(', ')}${refs.length > 3 ? ` (+${refs.length - 3} more)` : ''}.`);
  const extra = res.warnings ?? [];
  if (res.networkAssumed) parts.push(`This link does not name a network, so ${nn} was assumed. Check your wallet network.`);
  for (const w of extra) if (!(res.networkAssumed && /ASSUMED/.test(w))) parts.push(w);
  setStatus(el, res.networkAssumed || extra.length ? 'info' : 'ok', parts.join(' '));
}

function openDisclosureForHash(): void {
  const raw = location.hash.slice(1);
  if (!raw || raw.includes('=')) return;
  let id = raw;
  try { id = decodeURIComponent(raw); } catch { /* keep raw */ }
  const target = document.getElementById(id);
  if (!target) return;
  openAncestorDetails(target);
  const d = target.matches('section') ? target.querySelector<HTMLDetailsElement>(':scope > details.disclosure') : null;
  if (d) d.open = true;
}

function readLinkParams(): URLSearchParams {
  const p = new URLSearchParams(location.hash.slice(1));
  return ['asset', 'network', 'to'].some((k) => p.has(k)) ? p : new URLSearchParams(location.search);
}

const hydrateFromUrl = (changed = false): void =>
  /^#(?:profile|p)=/.test(location.hash) ? hydrateProfileLink(changed) : hydratePaymentLink(readLinkParams(), changed);

function hydratePaymentLink(params: URLSearchParams, changed: boolean): void {
  const qAsset = params.get('asset') as AssetId | null;
  const qNet = params.get('network');
  const qTo = params.get('to');
  if (!(qAsset || qNet || qTo)) return;
  if (!(qAsset && qNet && qTo)) { showLinkProblem('The payment link is incomplete (needs coin, network and address), so nothing was loaded.' + P_ASK_FRESH, changed); return; }
  const rawTag = params.get('tag') || undefined;
  const qTag = isXrp(qAsset) ? rawTag : undefined;
  const qReqTag = isXrp(qAsset) && /^(?:1|true)$/i.test(params.get('requireTag') ?? params.get('require_tag') ?? '');
  const ignoredTag = rawTag !== undefined && !isXrp(qAsset) ? rawTag : undefined;
  const qAmt = params.get('amount');
  const qName = params.get('name');
  const qMemo = params.get('memo') || undefined;
  const unknown = Array.from(new Set(Array.from(params.keys()).filter((k) => !LINK_KEYS.has(k))));

  let check: ReturnType<typeof validateDestination>;
  try {
    check = validateDestination(qAsset, qNet, { address: qTo, destinationTag: qTag, ...reqTag(qReqTag), ...(qMemo ? { memo: qMemo } : {}) });
  } catch {
    check = { valid: false, error: `Unsupported coin or network (${String(qAsset).slice(0, 12)} on ${String(qNet).slice(0, 40)}).`, warnings: [] };
  }
  let badAmt = false;
  if (qAmt && check.valid) {
    try { parseAmountAtomic(qAmt, getSupportedPair(qAsset, qNet)!.decimals, qAsset, qNet); } catch { badAmt = true; }
  }
  if (badAmt) {
    showLinkProblem(`${P_LINK_BAD}amount is not a valid ${qAsset} amount on ${netNameOf(qNet)}.${P_ASK_FRESH}`, changed);
  } else if (check.valid && check.normalizedAddress) {
    const memo = qMemo && networkCarriesMemo(qNet) ? qMemo : undefined;
    const notes =
      (qMemo && !memo ? `The link carried a memo, but ${netNameOf(qNet)} does not use memos, so it was ignored. ` : '') +
      (unknown.length ? `The link also carried settings GhosTip does not use (${unknown.slice(0, 3).map((k) => cln(k, 20)).join(', ')}${unknown.length > 3 ? ', ...' : ''}); they were ignored. ` : '') +
      (curTargets.length ? 'It also fills the Studio form; your own target list and signed profile are unchanged. ' : '');
    const linkName = cln(qName);
    applyImportedProfile(
      { name: linkName, bio: '', targets: [{ assetId: qAsset, networkId: qNet, address: check.normalizedAddress, destinationTag: check.embeddedDestinationTag?.toString() ?? qTag, ...reqTag(qReqTag), ...(memo ? { memo } : {}) }] },
      null, qAmt ?? ''
    );
    showLinkLoaded(linkName || 'Creator', qAsset, qNet, changed, check.normalizedAddress, qAmt ?? '', notes, undefined, ignoredTag);
  } else {
    showLinkProblem(`${P_LINK_BAD}${explainAddressProblem(qAsset, qNet, qTo, check.error)}${P_ASK_FRESH}`, changed);
  }
}

function hydrateProfileLink(changed: boolean): void {
  try {
    const dec = decodeProfileFromHash(location.hash);
    const signed = dec.schema === SCH_SIGNED ? (dec as SignedCreatorProfile) : null;
    if (signed) { const r = verifySignedProfile(signed); if (!r.valid) fail(r.error ?? 'invalid'); }
    const prof = signed?.profile ?? (dec as CreatorProfile);
    const keep = curTargets.length > 0 || curSigned !== null;
    const extra = keep ? `It also fills the Studio form; the target list already there (${curTargets.length} address(es)) and your signed profile are unchanged. Reload to work on it instead. ` : '';
    const amount = applyImportedProfile(prof, signed, undefined, keep);
    if (keep) sInfo($(ID_P_STATUS), `A profile link was opened. ${extra}`);
    const f = prof.targets[0]!;
    showLinkLoaded(prof.name, f.assetId, f.networkId, changed, f.address, amount, extra, signed ? keyFingerprint(signed.publicKeyHex) : undefined);
  } catch (err) {
    const reason = errMsg(err, 'invalid');
    showLinkProblem(`The profile link is damaged or altered, so nothing was loaded and no address is shown. (${cln(reason, 160)})`, changed);
    sErr($(ID_P_STATUS), 'Ignored invalid/tampered URL profile fragment: ' + reason);
  }
}

function buildVaultPayload(): PersistedVaultPayload {
  return {
    schema: 'ghostip.dashboard.v2',
    receipts: curReceipts,
    signedProfile: curSigned,
    profileTargets: curTargets,
    replayClaims: curReplayGuard.exportEntries(),
    profileMeta: { name: trimVal(ID_S_NAME), bio: trimVal(ID_S_BIO), hostedOrigin: trimVal(ID_S_ORIGIN), presets: parseStudioPresets() ?? [] },
  };
}

function restoreVaultPayload(raw: unknown): string[] {
  const valRes = migrateVaultPayload(raw);
  const warnings = [...valRes.warnings];
  curReceipts = valRes.receipts;
  renderAccountingTable();
  curReplayGuard = new ReplayGuard();
  for (const r of curReceipts) {
    if (isSampleReceipt(r)) continue;
    const k = canonicalTxKey(r.networkId, r.txHash);
    if (curReplayGuard.claim(k, r.intentId)) curReplayGuard.updateStatus(k, r.intentId, r.status);
  }
  if (!valRes.skipped.receipts && valRes.replayClaims.length) curReplayGuard.importEntries(valRes.replayClaims);

  let appliedSigned = false;
  if (valRes.signedProfile && (valRes.signedProfile as { schema?: unknown }).schema === SCH_SIGNED) {
    const sp = valRes.signedProfile as SignedCreatorProfile;
    if (verifySignedProfile(sp).valid && sp.profile.targets.length) {
      const sFirst = sp.profile.targets[0]!;
      const saved = (raw as { profileTargets?: unknown }).profileTargets;
      const targets: CreatorTarget[] = Array.isArray(saved) && !saved.length
        ? [{ assetId: sFirst.assetId, networkId: sFirst.networkId, address: '' }]
        : valRes.profileTargets.length ? valRes.profileTargets : sp.profile.targets;
      const first = targets[0]!;
      const { defaultAmountDecimal, presets, ...rest } = sp.profile;
      const sameFirst = samePayee(first, sFirst);
      applyImportedProfile({ ...rest, targets, ...(sameFirst ? { defaultAmountDecimal, presets } : {}) }, sp);
      appliedSigned = true;
      if (!curTargets.length) warnings.push(`The target list in this backup is empty, while the signed profile still lists ${sp.profile.targets.length} address(es). Add an address and sign again.`);
      else if (!signedListCurrent()) warnings.push('The restored target list differs from the signed profile. Sign again before sharing.');
      const dropped = [defaultAmountDecimal && `suggested amount (${defaultAmountDecimal})`, presets?.length && `presets (${presets.join(', ')})`].filter(Boolean);
      if (!sameFirst && dropped.length) {
        warnings.push(`The signed ${dropped.join(' and ')} were meant for ${sFirst.assetId} to ${shortAddress(sFirst.address)}, no longer first in the list, so they were left out.`);
      }
      if (isXrp(first.assetId) && !first.requireDestinationTag && valRes.legacyRequireTagKeys.includes(`XRP|${first.networkId}|${first.address}`) && checkTarget({ ...first, requireDestinationTag: true }).valid) {
        setChecked(ID_S_REQ_TAG, true);
        curPayee = { ...curPayee, requireDestinationTag: true };
      }
    } else warnings.push('Ignored invalid or tampered signed profile in vault.');
  }
  const meta = valRes.profileMeta;
  if (!appliedSigned && valRes.profileTargets.length) {
    if (meta && typeof meta.name === 'string') {
      applyImportedProfile({ name: meta.name, bio: typeof meta.bio === 'string' ? meta.bio : '', presets: Array.isArray(meta.presets) ? meta.presets.filter((p): p is string => typeof p === 'string') : [], targets: valRes.profileTargets }, null);
    } else {
      applyImportedProfile({ name: '', bio: '', targets: valRes.profileTargets }, null);
      warnings.push('It holds addresses only, so the name, description and amount in the form were reset.');
    }
  }
  if (meta && typeof meta.hostedOrigin === 'string' && meta.hostedOrigin.trim()) {
    setVal(ID_S_ORIGIN, meta.hostedOrigin.trim());
    updateOriginNote();
  }
  return warnings;
}

const SECURE_CTX = 'a secure context (https, localhost, or .onion in Tor Browser). This page is not one, which is normal on I2P';

function describeBy(el: HTMLElement, id: string): void {
  const s = new Set((el.getAttribute('aria-describedby') ?? '').split(/\s+/).filter(Boolean));
  s.add(id);
  el.setAttribute('aria-describedby', Array.from(s).join(' '));
}

function applyEnvironmentNotices(caps: Capabilities): void {
  const lim: string[] = [];
  if (!caps.clipboardApi) lim.push('Copy buttons may only highlight text');
  if (!caps.subtleCrypto) lim.push('encrypted vault, backup and newsletter tools are off');
  if (!caps.indexedDb) lim.push('browser-vault storage unavailable');
  if (!caps.randomValues) lim.push('CSPRNG unavailable');
  if (lim.length) {
    const n = $('env-notice');
    txt(n, `${caps.secureContext ? 'Browser disabled features here. ' : 'Not a secure context (https), normal on I2P/some .onion setups. '}Widget creation still works. Changes: ${lim.join('; ')}. Manual copy: ${copyShortcutHint()}.`);
    hide(n, false);
  }
  if (!caps.subtleCrypto || !caps.indexedDb) {
    const vn = $('vault-env-note');
    txt(vn, !caps.subtleCrypto ? `Encrypted storage needs WebCrypto in ${SECURE_CTX}.` : 'Local storage is blocked here.');
    hide(vn, false);
    for (const id of ['save-idb-vault-btn', 'load-idb-vault-btn', ...(!caps.indexedDb ? ['clear-idb-vault-btn'] : []), ...(!caps.subtleCrypto ? ['export-encrypted-vault-btn', 'import-encrypted-vault-input'] : [])]) {
      describeBy($(id), 'vault-env-note');
    }
  }
  if (!caps.subtleCrypto) describeBy($('encrypt-newsletter-btn'), 'vault-env-note');
}

const isBrowserStorageFailure = (err: unknown): boolean =>
  typeof (err as { name?: unknown } | null)?.name === 'string' &&
  /^(SecurityError|QuotaExceededError|InvalidStateError|UnknownError|AbortError|NotFoundError|TransactionInactiveError|VersionError|ReadOnlyError)$/.test((err as { name: string }).name);

function explainStorageError(err: unknown, action: 'save' | 'load' | 'clear' | 'other' = 'other'): string | null {
  const msg = err instanceof Error ? err.message : '';
  const c = detectCapabilities();
  if (!c.subtleCrypto || /subtle|importKey|deriveKey/i.test(msg)) {
    return `Encrypted storage needs ${SECURE_CTX}. Nothing was saved and nothing was stored unencrypted.`;
  }
  if (action !== 'other' && (!c.indexedDb || /indexeddb|quota|securityerror|blocked|storage/i.test(msg))) {
    return 'Your browser blocked storage for this page. Nothing was saved. Try "Download Encrypted Backup" instead.';
  }
  if (isBrowserStorageFailure(err)) {
    const p = explainVaultError(err);
    return action === 'save' ? p : p.replace('Nothing was saved', 'Your vault was not read or changed');
  }
  return null;
}

function vaultBlocked(status: HTMLElement, needCrypto: boolean, needIdb: boolean): boolean {
  const c = detectCapabilities();
  if ((needCrypto && !c.subtleCrypto) || (needIdb && !c.indexedDb)) {
    sInfo(status, explainStorageError(null, needIdb ? 'save' : 'other') ?? 'Unavailable in this browser.');
    return true;
  }
  return false;
}

type ToolOutputId = typeof OUT_MEMB | typeof OUT_CAMP | typeof OUT_PRIV | typeof OUT_ZK;
const TOOL_LABELS: Readonly<Record<ToolOutputId, string>> = {
  [OUT_MEMB]: 'Membership tool', [OUT_CAMP]: 'Campaign tool', [OUT_PRIV]: 'Privacy tool', [OUT_ZK]: 'Zero-knowledge tool',
};

function toolFacts(v: unknown, depth = 0, out: string[] = []): string[] {
  if (depth > 2 || out.length >= 4 || !isPlainObj(v)) return out;
  for (const [k, x] of Object.entries(v)) {
    if (out.length >= 4) break;
    if (typeof x === 'boolean' && /verified|valid|qualified|allowed|matches|accepted|revoked/i.test(k)) {
      out.push(`${k.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase()}: ${x ? 'yes' : 'no'}`);
    } else if (typeof x === 'object') toolFacts(x, depth + 1, out);
  }
  return out;
}

function showToolOutput(id: ToolOutputId, text: string, kind: StatusKind = 'ok', samplePrefix = ''): void {
  setTxt(id, text);
  const lbl = TOOL_LABELS[id];
  let sum: string;
  if (kind === 'err') sum = `${lbl} failed: ${text.replace(/\s+/g, ' ').slice(0, 200)}`;
  else if (kind === 'info') sum = text.replace(/\s+/g, ' ').slice(0, 220);
  else {
    let facts: string[] = [];
    try { facts = toolFacts(JSON.parse(text)); } catch { /* plain text */ }
    sum = facts.length
      ? `${lbl} finished. ${facts.join('; ')}.`
      : /^[{\[]/.test(text.trimStart()) ? `${lbl} finished.` : `${lbl}: ${(text.split('\n', 1)[0] ?? '').slice(0, 200)}`;
    if (samplePrefix) sum = `${samplePrefix} ${sum}`;
  }
  setStatus($(`${id}-result`), kind === 'err' ? 'err' : 'ok', sum);
}

const showSample = (id: ToolOutputId, note: string, body: Record<string, unknown>): void => showToolOutput(id, sampleResult(note, body), 'ok', SAMPLE_PREFIX);
const showJson = (id: ToolOutputId, body: Record<string, unknown>): void => showToolOutput(id, pretty(body));
const toolBtn = (k: string, out: ToolOutputId, fb: string, run: () => void): void =>
  bClk(k, () => { try { run(); } catch (err) { showToolOutput(out, errMsg(err, fb), 'err'); } });
const zkInputs = (): [bigint, bigint] => [BigInt(trimVal('zk-amount') || '1500'), BigInt(trimVal('zk-threshold') || '1000')];

function init(): void {
  watchStatusRegions();
  registerClipboard({
    available: () => typeof navigator.clipboard?.writeText === 'function',
    write: (text) => navigator.clipboard.writeText(text),
  });
  const studioAsset = $<HTMLSelectElement>(ID_S_ASSET);
  const studioNet = $<HTMLSelectElement>(ID_S_NET);
  const donateAsset = $<HTMLSelectElement>(ID_D_ASSET);
  const donateNet = $<HTMLSelectElement>(ID_D_NET);

  const assetItems: Array<[string, string]> = ALL_ASSET_IDS.map((id) => [id, `${ASSETS[id].name} (${id})${ASSETS[id].isStablecoin ? ' · Stablecoin' : ''}`]);
  fillSelect(studioAsset, assetItems);
  fillSelect(donateAsset, assetItems);
  populateNetworksForAsset('BTC', studioNet);
  populateNetworksForAsset('BTC', donateNet);
  updateStudioContractInfo();
  updateCheckoutSummary();
  applyEnvironmentNotices(detectCapabilities());

  const originEl = $<HTMLInputElement>(ID_S_ORIGIN);
  originEl.value = ownOriginBase = ownHostedBase();
  on(originEl, EV_INP, updateOriginNote);
  updateOriginNote();

  // Precomputed valid cryptographic Tor v3 .onion placeholder (zero eager Ed25519 keygen on page load)
  setVal('priv-endpoint-input', ['http:', '', SAMPLE_ONION_HOST, 'rpc'].join('/'));

  void refreshEip6963Providers();
  on($('eip6963-wallet-select'), EV_CHG, bindActiveEvmProviderEvents);
  on($('locale-select'), EV_CHG, (e) => applyLocale((e.target as HTMLSelectElement).value));
  on($(ID_THEME), EV_CHG, (e) => document.documentElement.setAttribute('data-theme', (e.target as HTMLSelectElement).value));

  const revalStudio = () => { updateStudioContractInfo(); validateStudioAddressLive(); validateStudioAmountLive(); validateStudioPresetsLive(); };
  on(studioAsset, EV_CHG, () => { populateNetworksForAsset(studioAsset.value as AssetId, studioNet); revalStudio(); });
  on(studioNet, EV_CHG, revalStudio);
  for (const [id, ev, fn] of [
    [ID_S_ADDR, EV_INP, validateStudioAddressLive], [ID_S_TAG, EV_INP, validateStudioAddressLive],
    [ID_S_REQ_TAG, EV_CHG, validateStudioAddressLive], [ID_S_PRESETS, EV_INP, validateStudioPresetsLive],
    [ID_S_NAME, EV_INP, () => validateStudioTextField(ID_S_NAME)], [ID_S_BIO, EV_INP, () => validateStudioTextField(ID_S_BIO)],
  ] as const) on($(id), ev, fn);
  on($(ID_S_AMT), EV_INP, (e) => { (e.target as HTMLInputElement).dataset.userEdited = '1'; studioAmountCoin = studioAsset.value as AssetId; validateStudioAmountLive(); });
  on($(ID_S_MEMO), EV_INP, (e) => { (e.target as HTMLInputElement).dataset.userEdited = '1'; validateStudioMemoLive(); });

  for (const id of [ID_S_ASSET, ID_S_NET, ID_S_ADDR, ID_S_TAG, ID_S_REQ_TAG, ID_S_NAME, ID_S_BIO, ID_S_AMT, ID_S_ACCENT, ID_S_PRESETS, ID_S_MEMO, ID_S_ORIGIN, ID_THEME]) {
    const ch = () => { clearGeneratedOutputs(); if (!/accent|theme/.test(id)) withdrawLinks(); };
    on($(id), EV_INP, ch);
    on($(id), EV_CHG, ch);
  }

  bClk('add-target', () => {
    const st = $(ID_P_STATUS);
    if (!guardStudioMemo(st)) return;
    const ck = studioAddressOrComplain(st, `${P_VAL_ADDR}adding to multi-asset profile.`);
    if (!ck) return;
    const t = studioTarget(ck[0], ck[1]);
    const old = ownEntry(t);
    if (!old || !sameTarget(old, t)) {
      if (old) curTargets[curTargets.indexOf(old)] = t;
      else curTargets.push(t);
      const entry = own.find((o) => o[0] === old);
      if (entry) entry[0] = t;
      else own.push([t]);
      renderStudioTargetsList();
      withdrawOutputs('You changed the target list');
    }
    const w = sameCoinWarning(t);
    setStatus(st, w ? 'info' : 'ok',
      `Multi-asset profile has ${curTargets.length} validated ${P_ADDR}(es).` +
      (!old && t.memo && !readExplicitStudioMemo(t)[0] ? ` Added target keeps memo "${t.memo}" from the opened link.` : memoNote(t)) +
      (old && !sameTagRule(old, t) ? ` "Require tag" is now ${t.requireDestinationTag ? 'on' : 'off'}.` : '') + w);
  });

  bClk('generate-widget', handleGenerateWidget);
  bClk('apply-checkout', () => { if (loadStudioPayee()) handleBuildPaymentRequest(); });

  const embedTabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-embed-tab]'));
  embedTabs.forEach((btn, idx) => {
    onClick(btn, () => { curEmbedTab = btn.dataset.embedTab as EmbedTabKey; renderActiveEmbedTab(); });
    on(btn, 'keydown', (ev) => {
      const k = (ev as KeyboardEvent).key;
      const n = k === 'ArrowRight' ? (idx + 1) % embedTabs.length : k === 'ArrowLeft' ? (idx - 1 + embedTabs.length) % embedTabs.length : k === 'Home' ? 0 : k === 'End' ? embedTabs.length - 1 : -1;
      if (n < 0) return;
      ev.preventDefault();
      const tb = embedTabs[n]!;
      curEmbedTab = tb.dataset.embedTab as EmbedTabKey;
      renderActiveEmbedTab();
      tb.focus();
    });
  });

  bClk('copy-embed', async () => {
    const out = $<HTMLTextAreaElement>(PF_E + 'code-output');
    const st = $(ID_E_STATUS);
    if (!out.value) { sErr(st, 'Press "Generate Widget" first.'); $(ID_S_ADDR).focus(); return; }
    await copyWithFeedback(out.value, out, st, 'Embed code copied.', 'code');
  });

  for (const [k, file, prop, msg] of [
    ['download-standalone', 'ghostip-standalone-widget.html', 'standaloneHtmlFile', 'Downloaded standalone HTML widget.'],
    ['download-poster', 'ghostip-qr-poster.html', 'printableQrPosterHtml', 'Downloaded offline QR poster HTML.'],
  ] as const) {
    bClk(k, () => {
      if (!curEmbeds) { sErr($(ID_E_STATUS), 'Generate a validated widget first.'); $(ID_S_ADDR).focus(); return; }
      downloadTextFile(file, curEmbeds[prop], MIME_HTML);
      sOk($(ID_E_STATUS), msg);
    });
  }

  bClk('download-badge', () => {
    const st = $(ID_E_STATUS);
    if (!guardStudioText(st, true)) return;
    const ck = studioAddressOrComplain(st, `Validate a ${P_ADDR} first.`);
    if (!ck) return;
    const t = studioTarget(ck[0], ck[1]);
    const [nm, bio] = studioText();
    const creatorName = nm || DEF_NAME;
    const vs = isTargetSignedVerified(t, creatorName, bio);
    try {
      downloadTextFile('ghostip-creator-badge.svg', generateSignedBadgeSvg({
        creatorName, assetId: t.assetId, networkName: netNameOf(t.networkId), verifiedSigned: vs,
        accentColor: val(ID_S_ACCENT), ...(vs && curSigned ? { keyFingerprint: keyFingerprint(curSigned.publicKeyHex) } : {}),
      }), 'image/svg+xml;charset=utf-8');
      sOk(st, 'Downloaded badge SVG. Picture only: carries no signature and anyone can edit it, so it proves nothing by itself.' +
        (vs ? ' Prints signer fingerprint.' : ' No signed profile covers this address.'));
    } catch (err) {
      if (!reportSecretRefusal(err, st)) sErr(st, errMsg(err, 'Badge generation failed.'));
    }
  });

  bClk('gen-keypair', () => {
    curKeys = generateCreatorKeypair();
    sOk($(ID_P_STATUS), `Generated Ed25519 keypair. Public key: ${curKeys.publicKeyHex.slice(0, 20)}... Private key stays in this tab only: never saved or exported, lost on reload.`);
  });

  bClk('sign-profile', () => {
    const st = $(ID_P_STATUS);
    if (!guardStudioText(st) || !guardStudioMemo(st)) return;
    const ck = studioAddressOrComplain(st, `Enter a valid public ${P_ADDR} before signing.`);
    if (!ck || !amountOk(st, 'nothing was signed')) return;
    const prevSig = curSigned && curKeys?.publicKeyHex !== curSigned.publicKeyHex ? keyFingerprint(curSigned.publicKeyHex) : undefined;
    if (prevSig && newIdentityAck !== prevSig) {
      newIdentityAck = prevSig;
      sInfo(st, `Current signed profile uses key ${prevSig}, not in this tab. Signing creates a NEW key with a different fingerprint that does not chain to the old one. Press "Sign & Download Profile JSON" again to start a new identity. See docs/RECOVERY.md.`);
      return;
    }
    if (!curKeys) curKeys = generateCreatorKeypair();
    newIdentityAck = '';
    try {
      const shown = studioTarget(ck[0], ck[1]);
      const { memo, ...bare } = shown;
      const unlisted = memo !== undefined && !ownEntry(shown) && !readExplicitStudioMemo(shown)[0];
      const curT = unlisted ? bare : shown;
      const before = curSigned?.profile;
      const merged = [curT, ...curTargets.filter((t) => !samePayee(t, curT))];
      const [name, bio] = studioText();
      const presets = parseStudioPresets();
      const amount = studioSuggestedAmount();
      const prof: CreatorProfile = {
        schema: SCH_PROF, id: 'creator-' + curKeys.publicKeyHex.slice(0, 10), name, bio, targets: merged,
        preferredAsset: curT.assetId, presets, defaultAmountDecimal: amount, accentColor: val(ID_S_ACCENT), theme: val(ID_THEME), updatedAtIso: dayStampIso(),
      };
      const chain = ownChain();
      const foreign = curSigned && JSON.stringify(curSigned.rotations) !== JSON.stringify(chain);
      curSigned = ownSigned = signCreatorProfile(prof, curKeys.privateKeyHex, chain);
      curTargets = merged;
      source = own = sourceFrom(merged, name, bio, amount);
      renderStudioTargetsList();
      if (prevSig) withdrawOutputs('You signed with a new key');
      refreshSignature();
      const was = (now = '', old = ''): string => (before && now !== old ? ` (before: ${old || 'none'})` : '');
      const v = verifySignedProfile(curSigned);
      downloadTextFile('ghostip-signed-profile.v1.json', pretty(curSigned), MIME_JSON);
      sOk(st,
        `Profile signed with key ${keyFingerprint(curSigned.publicKeyHex)} (${merged.length} target(s), digest ${v.profileDigestHex?.slice(0, 16)}...). Lists ${describeTargets(merged)}. Carries name "${name}"${was(name, before?.name)}, suggested amount ${amount ? `${amount} ${curT.assetId}` : 'none'}${was(amount, before?.defaultAmountDecimal)}` +
        (bio !== (before?.bio ?? '') ? `, description ${bio ? `"${bio}"` : 'none'}` : '') +
        (presets || before?.presets ? `, presets ${presets?.join(', ') ?? 'none'}` : '') + '.' +
        (unlisted ? ` The opened link's memo "${memo}" is not in your target list, so it was NOT signed.` : memoNote(curT)) +
        sameCoinWarning(curT) +
        (prevSig ? ` NEW identity: previous key ${prevSig} is not linked.` : '') +
        (curSigned.rotations.length ? ` The chain from your first key (${curSigned.rotations.length} rotation(s)) is kept.` : '') +
        (foreign ? " The imported rotation chain differs from the one this tab made, so only this tab's chain was used." : '') +
        ' Private key stays in this tab only and is lost on reload.');
    } catch (err) {
      if (!reportSecretRefusal(err, st)) sErr(st, errMsg(err, 'Profile signing failed.'));
    }
  });

  bClk('rotate-key', () => {
    const st = $(ID_P_STATUS);
    if (!curSigned) { sErr(st, 'Sign a profile first before rotating its key.'); return; }
    if (curKeys?.publicKeyHex !== curSigned.publicKeyHex) {
      sErr(st, `The signing key (${keyFingerprint(curSigned.publicKeyHex)}) is not loaded in this session, so it cannot be rotated here (private keys are never saved or exported). See docs/RECOVERY.md.`);
      return;
    }
    try {
      const next = generateCreatorKeypair();
      curSigned = ownSigned = rotateCreatorKey({ ...curSigned, rotations: ownChain() }, curKeys.privateKeyHex, next.publicKeyHex, next.privateKeyHex, 'Creator-initiated identity key rotation');
      curKeys = next;
      withdrawOutputs('You rotated the key');
      refreshSignature();
      const v = verifySignedProfile(curSigned);
      sOk(st, `Key rotated (${v.rotationCount} rotation certs verified). Genesis ${v.genesisPublicKeyHex?.slice(0, 12)}... -> Active ${v.activePublicKeyHex?.slice(0, 12)}...`);
    } catch (err) {
      if (!reportSecretRefusal(err, st)) sErr(st, errMsg(err, 'Key rotation failed.'));
    }
  });

  bClk('share-hash', async () => {
    const st = $(ID_P_STATUS);
    clearLinkField('share-link-output');
    try {
      if (!guardStudioText(st) || !guardStudioMemo(st)) return;
      const [, addr, dTag] = validateStudioAddressLive();
      const target = addr ? studioTarget(addr, dTag) : undefined;
      let payload: Record<string, unknown>;
      let inside: CreatorTarget[];
      let note = '';
      const [name, bio] = studioText();
      if (curSigned) {
        if (!(target && signedListCurrent() && isTargetSignedVerified(target, name, bio))) {
          sErr(st, 'The form has changed since you signed this profile (target list is different or fields changed). Press "Sign & Download Profile JSON" again first.');
          $('sign-profile-btn').focus();
          return;
        }
        payload = curSigned as unknown as Record<string, unknown>;
        inside = curSigned.profile.targets;
        const sa = curSigned.profile.defaultAmountDecimal ?? '';
        const fa = studioSuggestedAmount();
        if (sa !== fa) note = ` Its suggested amount is the signed one (${sa || 'none'}), not the form's (${fa || 'none'}). Sign again to change it.`;
      } else {
        if (!target) { $(ID_S_ADDR).focus(); fail(`${P_VAL_ADDR}creating a share link.`); }
        if (!amountOk(st, 'no share link was made')) return;
        inside = [target, ...curTargets.filter((t) => !samePayee(t, target))];
        payload = { schema: SCH_PROF, name, bio, targets: inside, presets: parseStudioPresets(), defaultAmountDecimal: studioSuggestedAmount(), updatedAtIso: dayStampIso() };
      }
      const origin = donorLinkOrigin();
      const url = `${origin ? `${origin}/` : ''}#profile=${encodeProfileToHash(payload)}`;
      if (target) note += memoNote(target) + sameCoinWarning(target);
      const f = $<HTMLInputElement>('share-link-output');
      f.value = url;
      hide(f, false);
      await copyWithFeedback(url, f, st, `${origin ? 'Share link' : 'Share link without an address'} ready and copied (${url.length} chars, private keys excluded).`, 'share link',
        `This ${curSigned ? 'signed' : 'unsigned'} link contains: ${describeTargets(inside)}. ${origin ? `Donors open it at ${origin}.` : BARE_LINK_NOTE}${note}`);
    } catch (err) {
      if (!reportSecretRefusal(err, st)) sErr(st, errMsg(err, 'Could not create share link.'));
    }
  });

  bClk('request-link', async () => {
    const st = $('request-link-status');
    const f = $<HTMLInputElement>('request-link-output');
    clearLinkField('request-link-output');
    try {
      if (!guardStudioText(st, true) || !guardStudioMemo(st)) return;
      const [, addr, dTag] = validateStudioAddressLive();
      if (!addr) { $(ID_S_ADDR).focus(); fail(`${P_VAL_ADDR}creating a payment request link.`); }
      if (!validateStudioAmountLive()) { revealAndFocus(ID_S_AMT, true); fail('Suggested amount is not valid.'); }
      const t = studioTarget(addr, dTag);
      const { assetId, networkId, memo, requireDestinationTag } = t;
      const amount = studioSuggestedAmount();
      const origin = donorLinkOrigin();
      const nn = netNameOf(networkId);
      const noMemo = networkCarriesMemo(networkId) ? undefined : memoNotCarriedWarning(nn, memo);
      const url = buildCheckoutLink(origin, {
        asset: assetId, network: networkId, to: addr, tag: dTag, requireTag: requireDestinationTag === true, amount,
        ...(memo && !noMemo ? { memo } : {}), name: cln(val(ID_S_NAME)),
      });
      f.value = url;
      hide(f, false);
      await copyWithFeedback(url, f, st, `${origin ? 'Payment request link' : 'Payment request link without an address'} ready and copied (${url.length} chars).`, 'payment request link',
        `Asks for ${amount ? `${amount} ${assetId}` : 'an amount the donor chooses'} on ${nn} to ${shortAddress(addr)}${memo && !noMemo ? ` with the memo "${memo}"` : ''}. Not signed: confirm address another way. ${origin ? `Donors open it at ${origin}.` : BARE_LINK_NOTE}${noMemo ? ` ${noMemo}` : ''}${memoNote(t)}`);
    } catch (err) {
      if (!reportSecretRefusal(err, st)) sErr(st, errMsg(err, 'Could not create payment request link.'));
    }
  });

  on($<HTMLInputElement>('import-profile-input'), EV_CHG, async (e) => {
    const inp = e.target as HTMLInputElement;
    const file = inp.files?.[0];
    if (!file) return;
    try {
      const p = parseSafeJson(await file.text(), 'profile JSON');
      if (!isPlainObj(p)) fail('Profile JSON must be a plain object.');
      let prof: CreatorProfile;
      let signed: SignedCreatorProfile | null = null;
      if (p.schema === SCH_SIGNED) {
        signed = p as unknown as SignedCreatorProfile;
        const r = verifySignedProfile(signed);
        if (!r.valid) fail(`Profile signature invalid: ${r.error}`);
        prof = signed.profile;
      } else if (p.schema === SCH_PROF) prof = sanitizePublicProfile(p);
      else fail('Unsupported profile JSON schema.');
      applyImportedProfile(prof, signed);
      handleGenerateWidget();
      setStatus($(ID_P_STATUS), signed ? 'ok' : 'info', signed
        ? `Imported signed profile (${prof.targets.length} target(s)). ${signatureAdvice(keyFingerprint(signed.publicKeyHex))}`
        : `Imported unsigned profile JSON (${prof.targets.length} target(s)). Checksums passed, but nothing proves who wrote it.`);
    } catch (err) { sErr($(ID_P_STATUS), errMsg(err, 'Profile import failed.')); }
    finally { inp.value = ''; }
  });

  on(donateAsset, EV_CHG, () => { populateNetworksForAsset(donateAsset.value as AssetId, donateNet); syncCheckoutTargetFromDropdown(); });
  on(donateNet, EV_CHG, syncCheckoutTargetFromDropdown);
  on($(ID_D_AMT), EV_INP, onCheckoutInputsChanged);
  on($(ID_MAINT_CB), EV_CHG, onCheckoutInputsChanged);
  bClk('build-request', handleBuildPaymentRequest);

  for (const [k, kind, lead, tail, fb] of [
    ['eip1193-send', K_EVM, 'Wallet', 'Verify confirmations with chain evidence before treating as finalized.', notSent('Wallet')],
    ['solana-send', K_SOL, 'Custom/Mock Solana bridge', UNCONFIRMED_BRIDGE_NOTE, notSent('Solana')],
    ['tronlink-send', K_TRON, 'Custom/Mock TRON bridge', UNCONFIRMED_BRIDGE_NOTE, notSent('TRON')],
  ] as const) {
    bClk(k, async () => {
      const req = curLastReq;
      const st = $(ID_C_STATUS);
      if (!req || req.walletAction.kind !== kind) return;
      const active = prepareWalletSendIntent(st);
      if (!active) return;
      const seq = ++sendRunSeq;
      sendCancelAck = false;
      curSendingWallet = true;
      setCheckoutInputsLocked(true);
      try {
        const [txHash, tag] = await executeWalletAction(req.walletAction);
        if (seq !== sendRunSeq) return;
        if (curIntent?.intentId === active.intentId && curIntent.state === 'authorized') {
          curIntent = transitionIntent(curIntent, 'broadcast', Date.now(), `${tag} tx ${txHash}`);
        }
        sendUncertainIntentId = '';
        lastBroadcastTxHash = txHash;
        hideId(ID_BTN_USE_TX, false);
        sOk(st, kind === K_EVM ? `${lead} signed & broadcast tx ${txHash}. ${tail}` : `${lead} returned ${txHash} (${tail}).`);
      } catch (err) {
        if (seq !== sendRunSeq) return;
        const safe = kind === K_EVM ? classifyEip1193Error(err).retrySafe : (err as { code?: unknown } | null)?.code === 4001 || /reject|cancel|unsupported/i.test(errMsg(err, ''));
        if (!safe) sendUncertainIntentId = active.intentId;
        sErr(st, explainWalletError(err, req.networkName, fb));
      } finally {
        if (seq === sendRunSeq) { curSendingWallet = false; setCheckoutInputsLocked(false); }
      }
    });
  }

  clk(ID_BTN_CANCEL_SEND, () => {
    const st = $(ID_C_STATUS);
    if (!curSendingWallet && !sendUncertainIntentId) { hideId(ID_BTN_CANCEL_SEND); return; }
    if (!sendCancelAck) {
      sendCancelAck = true;
      sInfo(st, 'Check your wallet history to confirm nothing was broadcast, then press "Cancel / Reset Hung Wallet Request" again to unlock.');
      return;
    }
    sendRunSeq++;
    curSendingWallet = sendCancelAck = false;
    sendUncertainIntentId = '';
    setCheckoutInputsLocked(false);
    sInfo(st, 'Checkout unlocked after operator confirmation. Verify wallet activity before sending again.');
  });

  clk(ID_BTN_USE_TX, async () => {
    if (!lastBroadcastTxHash || !curIntent) return;
    const evEl = $<HTMLTextAreaElement>(ID_EV_JSON);
    evEl.value = pretty({
      txHash: lastBroadcastTxHash, networkId: curIntent.networkId, recipient: curIntent.creatorRecipient.address,
      ...(curIntent.contractOrMint ? { contractOrMint: curIntent.contractOrMint } : {}),
      amountAtomic: curIntent.creatorAmountAtomic, confirmations: 0, txSucceeded: true,
    });
    revealAndFocus(ID_EV_JSON);
    await copyWithFeedback(lastBroadcastTxHash, evEl, $(ID_C_STATUS), `Broadcast txHash ${shortAddress(lastBroadcastTxHash)} loaded into Evidence Verifier and copied.`, 'transaction hash');
  });

  for (const [sub, getV, targetEl, miss, getOk, subj] of [
    ['addr-btn', () => curLastReq?.recipient || curPayee.address, $c('address-display'), 'No validated address loaded.', () => 'Receiving address copied.', 'address'],
    ['tag-btn', () => { const t = curLastReq?.destinationTag ?? curPayee.destinationTag; return t === undefined || t === '' ? undefined : String(t); }, $c('tag-display'), 'No destination tag for this payment.', () => 'Destination tag copied.', P_TAG],
    ['amount-btn', () => curLastReq?.amountDecimal, $(ID_C_URI), 'Prepare a payment request first.', () => `Exact amount (${curLastReq?.amountDecimal} ${curLastReq?.assetId}) copied.`, 'exact amount'],
    ['contract-btn', () => curLastReq?.contractOrMint ?? getSupportedPair(donateAsset.value as AssetId, donateNet.value)?.contractOrMint, $c('contract-display'), 'No token contract or mint for this coin.', () => 'Token contract / mint copied.', 'token contract / mint'],
    ['memo-btn', () => curLastReq?.memo ?? curPayee.memo, $(ID_C_URI), 'No payment memo for this payment.', () => 'Payment memo copied.', 'payment memo'],
  ] as Array<[string, () => string | undefined, HTMLElement, string, () => string, string]>) {
    onClick($cc(sub), async () => {
      const v = getV();
      const st = $(ID_C_STATUS);
      if (!v) { if (sub === 'addr-btn') txt(st, miss); else sInfo(st, miss); return; }
      await copyWithFeedback(v, targetEl, st, getOk(), subj);
    });
  }
  bClk('copy-sig-key', async () => {
    const f = $<HTMLInputElement>(ID_C_SIG_KEY);
    if (f.value) await copyWithFeedback(f.value, f, $c('sig-key-status'), 'Signer key copied. Compare with creator.', 'signer key');
  });

  // Chain evidence verifier & receipt lifecycle
  let sampleIntent: DonationIntent | null = null;
  const SAMPLE_SRC = 'ghostip-sample-fixture';
  const NEED_REQ = 'Prepare a payment request (or load deterministic fixture) first.';
  const SAMPLE_HASHES = new Set(['0x' + 'a'.repeat(64), '5'.repeat(88), 'a'.repeat(64)]);
  const isSampleEv = (ev: ChainEvidence): boolean => ev.rpcSource === SAMPLE_SRC || (typeof ev.txHash === 'string' && SAMPLE_HASHES.has(ev.txHash.trim().toLowerCase()));

  bClk('fill-sample-evidence', () => {
    const it = curIntent ?? (sampleIntent ??= createDonationIntent({
      assetId: 'ETH', networkId: 'eip155:11155111', creatorRecipient: { address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed' }, creatorAmountDecimal: '0.01',
    }));
    const net = getNetwork(it.networkId);
    setVal(ID_EV_JSON, pretty({
      txHash: net?.family === 'evm' ? '0x' + 'a'.repeat(64) : net?.family === 'solana' ? '5'.repeat(88) : 'a'.repeat(64),
      networkId: it.networkId, recipient: it.creatorRecipient.address, contractOrMint: it.contractOrMint,
      destinationTag: it.creatorRecipient.destinationTag ? Number(it.creatorRecipient.destinationTag) : undefined,
      amountAtomic: it.creatorAmountAtomic, confirmations: net?.finalityConfirmations ?? 12, txSucceeded: true, rpcSource: SAMPLE_SRC,
    }));
    setTxt(ID_EV_STATUS, `SAMPLE loaded for intent ${it.intentId}: made-up hash, no chain consulted. Marked SAMPLE, ${P_SAMPLE_TAIL}`);
  });

  const EV_LBL: Record<string, string> = {
    evm: 'an EVM receipt ({receipt, tx, currentBlockNumber})', utxo: 'a Bitcoin-style tx (vout)', xrpl: 'an XRP Ledger tx (meta)',
    solana: 'a Solana getTransaction result', tron: 'TRON transaction info', xmr: 'a Monero check_tx_proof result',
  };
  const sniffFam = (p: Record<string, unknown>): string | undefined =>
    isPlainObj(p.receipt) ? (typeof p.id === 'string' && !('transactionHash' in p.receipt) ? 'tron' : 'evm')
      : Array.isArray(p.vout) ? 'utxo'
        : isPlainObj(p.meta) && ('delivered_amount' in p.meta || 'TransactionResult' in p.meta) ? 'xrpl'
          : (isPlainObj(p.transaction) && Array.isArray(p.transaction.signatures)) || (isPlainObj(p.result) && isPlainObj(p.result.transaction)) ? 'solana'
            : Array.isArray(p.trc20TransferInfo) ? 'tron'
              : typeof p.good === 'boolean' || 'in_pool' in p || isPlainObj(p.proofResult) ? 'xmr' : undefined;

  const normEv = (p: Record<string, unknown>, it: DonationIntent): ChainEvidence => {
    const net = getNetwork(it.networkId);
    const fam = net?.family;
    const sh = fam === 'tron' && typeof p.id === 'string' ? 'tron' : sniffFam(p);
    if (sh !== undefined && sh !== fam) {
      fail(`This looks like ${EV_LBL[sh] ?? sh}, but active request is on ${net?.name ?? it.networkId}${fam ? ` (${EV_LBL[fam] ?? fam} expected)` : ''}. Nothing was verified.`);
    }
    const { networkId, creatorRecipient: { address: expectedRecipient }, contractOrMint: expectedContractOrMint } = it;
    if (sh === 'evm') {
      return parseEvmReceiptEvidence({
        networkId, receipt: p.receipt as Parameters<typeof parseEvmReceiptEvidence>[0]['receipt'],
        tx: (isPlainObj(p.tx) ? p.tx : undefined) as Parameters<typeof parseEvmReceiptEvidence>[0]['tx'],
        ...(typeof p.chainId === 'string' || typeof p.chainId === 'number' ? { chainId: p.chainId } : {}),
        currentBlockNumber: typeof p.currentBlockNumber === 'number' || typeof p.currentBlockNumber === 'string' ? p.currentBlockNumber : Number.NaN,
        expectedRecipient, expectedContractOrMint,
      });
    }
    if (sh === 'utxo') return parseUtxoTxEvidence({ networkId, tx: p as Parameters<typeof parseUtxoTxEvidence>[0]['tx'], expectedRecipient });
    if (sh === 'xrpl') {
      const m = p.meta as { delivered_amount?: unknown; TransactionResult?: unknown };
      const ev = parseXrplTxEvidence({ networkId, tx: p as Parameters<typeof parseXrplTxEvidence>[0]['tx'], currentValidatedLedger: typeof p.currentValidatedLedger === 'number' ? p.currentValidatedLedger : undefined });
      return m.TransactionResult === 'tesSUCCESS' && (m.delivered_amount === 'unavailable' || (m.delivered_amount !== undefined && typeof m.delivered_amount !== 'string'))
        ? { ...ev, unverifiableReason: 'XRPL meta.delivered_amount is unavailable or non-XRP (possible Partial Payment); tx.Amount is never trusted.' } : ev;
    }
    if (sh === 'solana') {
      const txResp = (isPlainObj(p.result) ? p.result : p) as Parameters<typeof parseSolanaTxEvidence>[0]['txResponse'];
      const st = p.confirmationStatus ?? (txResp as { confirmationStatus?: unknown }).confirmationStatus;
      const known = st === 'processed' || st === 'confirmed' || st === 'finalized';
      const ev = parseSolanaTxEvidence({
        networkId, txResponse: { ...txResp, ...(known ? { confirmationStatus: st } : {}), ...(typeof p.confirmations === 'number' ? { confirmations: p.confirmations } : {}) },
        expectedRecipient, expectedMint: expectedContractOrMint,
      });
      return known || typeof txResp.confirmations === 'number' || typeof p.confirmations === 'number'
        ? ev : { ...ev, unverifiableReason: 'Solana getTransaction lacks confirmationStatus. Add "confirmationStatus":"finalized" (or "confirmed"/"processed").' };
    }
    if (sh === 'tron') {
      const ev = parseTronTxEvidence({ networkId, txInfo: p as Parameters<typeof parseTronTxEvidence>[0]['txInfo'], expectedRecipient, expectedContractOrMint });
      return typeof p.confirmations === 'number' ? ev : { ...ev, unverifiableReason: 'TRON tx info lacks "confirmations". Add "confirmations": <count> next to "id".' };
    }
    if (fam === 'xmr' && !isSampleEv(p as ChainEvidence)) {
      return {
        txHash: typeof p.txHash === 'string' ? p.txHash : undefined, networkId, amountAtomic: '0', confirmations: 0, txSucceeded: false,
        unverifiableReason: 'Monero payments cannot be verified inside GhosTip: chain hides recipient and amount, and GhosTip never handles view/tx keys. Check in your wallet.',
      };
    }
    delete p.caveat;
    return p as ChainEvidence;
  };

  const LIFE_RANK: Record<VerificationStatus, number> = { unverified: 0, failed: 0, reorged: 0, observed: 1, confirmed: 2, finalized: 3 };

  bClk('verify-evidence', () => {
    const st = $(ID_EV_STATUS);
    const out = $(ID_EV_OUT);
    const showOut = (v: unknown) => { txt(out, pretty(v)); hide(out, false); };
    try {
      if (!curIntent && !sampleIntent) fail(NEED_REQ);
      const parsed = parseSafeJson(val(ID_EV_JSON), 'chain evidence');
      if (!isPlainObj(parsed)) fail('Chain evidence JSON must be a plain object.');
      const it = curIntent ?? (parsed.networkId === sampleIntent?.networkId ? sampleIntent : null);
      if (!it) fail(NEED_REQ);
      const ev = normEv(parsed, it);
      const unv = typeof ev.unverifiableReason === 'string' ? ev.unverifiableReason.trim() : '';
      const res = verifyChainEvidence(it, ev);
      const isSample = it === sampleIntent || isSampleEv(ev);
      const key = res.txHash ? canonicalTxKey(it.networkId, res.txHash) : '';
      const at = key ? curReceipts.findIndex((r) => canonicalTxKey(r.networkId, r.txHash) === key && (r.intentId === it.intentId || (!isSample && !isSampleReceipt(r)))) : -1;
      const old = at >= 0 ? curReceipts[at] : undefined;
      const sampleOld = old && isSampleReceipt(old);

      const rr: string[] = [];
      if (old && !sampleOld && !unv) {
        if (res.status === 'reorged' || ev.reorged === true) rr.push('Observation flagged reorged.');
        if (old.blockHash && res.blockHash && old.blockHash.toLowerCase() !== res.blockHash.toLowerCase()) rr.push('Block hash changed.');
        if (old.blockHeight !== undefined && res.blockHeight !== undefined && old.blockHeight !== res.blockHeight) rr.push('Block height shifted.');
        if (res.confirmations < old.confirmations && (ev !== parsed || res.status !== 'finalized')) rr.push(`Confirmations regressed (${old.confirmations} -> ${res.confirmations}).`);
        if (LIFE_RANK[old.status] > 0 && res.status === 'failed' && ev.txSucceeded === false) rr.push('Transaction flipped to failed/reverted.');
      }
      if (old && !sampleOld && rr.length) {
        const upd: ReceiptRecord = {
          ...old, status: 'reorged', confirmations: res.confirmations,
          ...(res.blockHeight !== undefined ? { blockHeight: res.blockHeight } : {}),
          ...(res.blockHash !== undefined ? { blockHash: res.blockHash } : {}),
          updatedAtIso: new Date().toISOString(), reorgReasons: rr, note: `Reorg detected: ${rr.join(' ')}`,
        };
        curReceipts[at] = upd;
        curReplayGuard.updateStatus(key, old.intentId, 'reorged');
        renderAccountingTable();
        sErr(st, `Receipt ${upd.receiptId} marked REORGED (${rr.join(' ')}) — NOT finalized.`);
        showOut({ verified: false, reorged: true, status: 'reorged', reorgReasons: rr, receipt: upd });
        return;
      }

      if (unv || !res.txHash || (!LIFE_RANK[res.status] && res.status !== 'reorged')) {
        const det = unv && !res.reason.includes(unv) ? `${unv} (${res.reason})` : (unv || res.reason);
        sErr(st, `Not verified (${res.status})${unv ? ' — Unverifiable evidence' : ''}: ${det}`);
        showOut({ verified: false, status: res.status, reason: res.reason, ...(unv ? { unverifiableReason: unv } : {}), txHash: res.txHash ?? ev.txHash, confirmations: res.confirmations, requiredFinalityConfirmations: res.requiredFinalityConfirmations });
        return;
      }

      const note = isSample ? SAMPLE_RECEIPT_NOTE : res.caveat;
      const rec: ReceiptRecord = res.verified ? { ...createReceipt(it, res), ...(note ? { note } : {}) } : createTrackedReceipt(it, res, note ? { note } : undefined);
      if (rec.status === 'reorged' && rec.verifiedAmountAtomic === '0') rec.verifiedAmountAtomic = it.creatorAmountAtomic;

      const samePay = (a: ReceiptRecord, b: ReceiptRecord) => (['recipient', 'contractOrMint', 'expectedAmountAtomic', 'verifiedAmountAtomic'] as const).every((k) => a[k] === b[k]);
      const upLife = Boolean(old && !sampleOld && old.status !== 'reorged' && (LIFE_RANK[rec.status] > LIFE_RANK[old.status] || (rec.status === old.status && rec.confirmations > old.confirmations)) && samePay(old, rec));
      const upCav = Boolean(old && !sampleOld && res.verified && old.note && !note && ev !== parsed && samePay(old, rec));
      const better = Boolean(old && (sampleOld ? !isSample : upLife || upCav));

      if (!isSample && !(better && !sampleOld) && !curReplayGuard.claim(key, it.intentId)) {
        sErr(st, 'Replay blocked: tx hash already claimed by another intent.');
        showOut({ verified: false, status: 'replayed', txKey: key });
        return;
      }
      if (old && !better) {
        sInfo(st, `Already recorded as ${old.receiptId}${sampleOld ? ' (SAMPLE)' : ''}; no duplicate receipt was added.`);
        showOut({ verified: old.status === 'finalized', alreadyRecorded: true, receipt: old });
        return;
      }
      if (old) { rec.intentId = old.intentId; curReceipts[at] = rec; } else curReceipts.push(rec);
      if (!isSample) curReplayGuard.updateStatus(key, rec.intentId, rec.status);
      renderAccountingTable();

      if (res.verified) {
        setStatus(st, isSample ? 'info' : 'ok', isSample
          ? `SAMPLE ONLY: receipt ${rec.receiptId} verified & recorded as fixture (${rec.status}, ${rec.confirmations} confirmations). Not a real tx, no chain consulted, ${P_SAMPLE_TAIL}`
          : `Receipt ${rec.receiptId} verified & recorded (${rec.status}, ${rec.confirmations} confirmations) from the evidence you pasted; ${P_NO_CHAIN}${res.caveat ? ` Note: ${res.caveat}` : ''}${old ? ' It replaced the earlier record.' : ''}`);
        showOut({ verified: true, ...(isSample ? { sample: true } : {}), ...(res.caveat ? { caveat: res.caveat } : {}), receipt: rec });
      } else {
        setStatus(st, rec.status === 'reorged' ? 'err' : 'info', rec.status === 'reorged'
          ? `Receipt ${rec.receiptId} recorded as REORGED (${rec.confirmations} confirmations) — NOT finalized.`
          : `Tracked receipt ${rec.receiptId} (${rec.status}, ${rec.confirmations}/${res.requiredFinalityConfirmations} confirmations) — NOT finalized yet; ${P_NO_CHAIN}${old ? ' Updated earlier record.' : ''}`);
        showOut({ verified: false, tracked: true, status: rec.status, receipt: rec });
      }
    } catch (err) {
      const m = errMsg(err, 'Evidence verification failed.');
      sErr(st, m);
      showOut({ verified: false, error: m });
    }
  });

  // Owner maintainer config validator
  const prevOwnerBtn = $<HTMLButtonElement>('preview-owner-config-btn');
  const clearPrevOwner = () => { curPreviewCfg = null; prevOwnerBtn.disabled = true; };
  on($oc('json'), EV_INP, clearPrevOwner);

  bClk('validate-owner-config', () => {
    const st = $oc('status');
    try {
      const p = parseSafeJson(val(PF_OC + 'json'), 'owner config') as MaintainerConfig;
      const r = validateMaintainerConfig(p);
      if (!r.valid) { clearPrevOwner(); sErr(st, 'Invalid owner config: ' + r.errors.join(' | ')); return; }
      curPreviewCfg = p;
      prevOwnerBtn.disabled = false;
      sOk(st, `Valid owner maintainer config (${r.verifiedKeys.length} verified entries). Production requires owner-signed release.`);
    } catch (err) { clearPrevOwner(); sErr(st, errMsg(err, 'Malformed JSON.')); }
  });

  onClick(prevOwnerBtn, () => {
    const st = $oc('status');
    const r = curPreviewCfg ? validateMaintainerConfig(curPreviewCfg) : null;
    if (!curPreviewCfg || !r?.valid) { clearPrevOwner(); sErr(st, r ? 'Invalid owner config: ' + r.errors.join(' | ') : 'Validate an owner config JSON first.'); return; }
    curMaintCfg = curPreviewCfg;
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    sOk(st, `Session preview active (${r.verifiedKeys.length} verified entries). Reload or reset restores disabled default.`);
  });

  bClk('reset-owner-config', () => {
    curMaintCfg = DEFAULT_MAINTAINER_CONFIG;
    clearPrevOwner();
    clearCheckoutPaymentState();
    updateCheckoutSummary();
    sInfo($oc('status'), 'Reset to disabled default maintainer config.');
  });

  bClk('uri-verify', () => {
    const r = parsePaymentUri(val('uri-verify-input'));
    setTxt('uri-verify-output', pretty(r));
    renderUriInspection($('uri-verify-summary'), r);
  });

  for (const [k, fn, gen, mime] of [
    ['export-csv', 'ghostip-receipts.csv', () => exportReceiptsCsv(curReceipts), MIME_CSV],
    ['export-tax-csv', 'ghostip-tax-ledger.csv', () => exportTaxLedgerCsv(curReceipts), MIME_CSV],
    ['export-json', 'ghostip-receipts.json', () => pretty(curReceipts.filter((r) => !isSampleReceipt(r))), MIME_JSON],
  ] as const) bClk(k, () => downloadTextFile(fn, gen(), mime));

  // Encrypted local IndexedDB vault (exact 3 vault storage constructions in save/load/clear click handlers)
  let mergeNextVaultSave = false;
  clk(ID_BTN_MERGE_V, () => { mergeNextVaultSave = true; $('save-idb-vault-btn').click(); });

  $('save-idb-vault-btn').addEventListener('click', async () => {
    const doMerge = mergeNextVaultSave;
    mergeNextVaultSave = false;
    const pass = val(ID_V_PASS);
    const st = $(ID_V_STATUS);
    if (vaultBlocked(st, true, true)) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      if (doMerge) {
        const loaded = await vault.load(pass);
        if (!loaded) {
          const res = await vault.save(buildVaultPayload(), pass, 0);
          curVaultRev = res.revision;
          hideId(ID_BTN_MERGE_V);
          sOk(st, `Saved ${P_VAULT} (revision ${res.revision}, AES-256-GCM + PBKDF2-600k).`);
          return;
        }
        const mr = mergeVaultPayloads(buildVaultPayload(), loaded.data);
        const res = await vault.save(mr.merged as unknown as PersistedVaultPayload, pass, loaded.revision);
        curVaultRev = res.revision;
        restoreVaultPayload(mr.merged);
        hideId(ID_BTN_MERGE_V);
        sOk(st, `Merged & saved ${P_VAULT} (revision ${res.revision}; +${mr.addedReceiptsFromLocal} local, +${mr.addedReceiptsFromRemote} remote receipt(s), ${mr.mergedTargets.length} target(s)).`);
        return;
      }
      const res = await vault.save(buildVaultPayload(), pass, curVaultRev ?? 0);
      curVaultRev = res.revision;
      hideId(ID_BTN_MERGE_V);
      sOk(st, `Saved ${P_VAULT} (revision ${res.revision}, AES-256-GCM + PBKDF2-600k).`);
    } catch (err) {
      const m = errMsg(err, `Failed to save ${P_VAULT}.`);
      if (err instanceof VaultConflictError) {
        hideId(ID_BTN_MERGE_V, false);
        sErr(st, `${err.message} Local unsaved changes kept; press "Merge & Save Conflict" to merge.`);
      } else sErr(st, explainStorageError(err, 'save') ?? m);
      if (/passphrase/i.test(m)) $(ID_V_PASS).focus();
    }
  });

  $('load-idb-vault-btn').addEventListener('click', async () => {
    const st = $(ID_V_STATUS);
    if (vaultBlocked(st, true, true)) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      const loaded = await vault.load(val(ID_V_PASS));
      if (!loaded) { sInfo(st, `No ${P_VAULT} exists in IndexedDB yet.`); return; }
      curVaultRev = loaded.revision;
      hideId(ID_BTN_MERGE_V);
      const w = restoreVaultPayload(loaded.data);
      setStatus(st, w.length ? 'info' : 'ok', `Unlocked browser vault revision ${loaded.revision}: restored ${curReceipts.length} receipt(s).${w.length ? ` Notice: ${w.join(' ')}` : ''}`);
    } catch (err) { sErr(st, explainStorageError(err, 'load') ?? 'Vault unlock failed: ' + errMsg(err, '')); }
  });

  $('clear-idb-vault-btn').addEventListener('click', async () => {
    const st = $(ID_V_STATUS);
    if (vaultBlocked(st, false, true)) return;
    try {
      const vault = new EncryptedLocalVault<PersistedVaultPayload>(createIndexedDbVaultStorage());
      await vault.clear(curVaultRev);
      curVaultRev = undefined;
      hideId(ID_BTN_MERGE_V);
      sInfo(st, 'Cleared encrypted IndexedDB browser vault.');
    } catch (err) {
      sErr(st, err instanceof VaultConflictError ? err.message : (explainStorageError(err, 'clear') ?? errMsg(err, 'Failed to clear vault.')));
    }
  });

  bClk('export-encrypted-vault', async () => {
    const st = $(ID_V_STATUS);
    if (vaultBlocked(st, true, false)) return;
    try {
      downloadTextFile('ghostip-encrypted-vault.v1.json', pretty(await encryptDashboardState(buildVaultPayload(), val(ID_V_PASS))), MIME_JSON);
      sOk(st, 'Downloaded AES-256-GCM encrypted backup.');
    } catch (err) {
      const m = errMsg(err, 'Encryption failed.');
      sErr(st, explainStorageError(err) ?? m);
      if (/passphrase/i.test(m)) $(ID_V_PASS).focus();
    }
  });

  on($<HTMLInputElement>('import-encrypted-vault-input'), EV_CHG, async (e) => {
    const inp = e.target as HTMLInputElement;
    const file = inp.files?.[0];
    const st = $(ID_V_STATUS);
    if (!file || vaultBlocked(st, true, false)) { inp.value = ''; return; }
    try {
      const dec = await decryptAnyEncryptedBackup<unknown>(parseSafeJson(await file.text(), 'encrypted backup'), val(ID_V_PASS));
      const w = restoreVaultPayload(dec.payload);
      setStatus(st, w.length ? 'info' : 'ok', `Restored ${curReceipts.length} receipts from encrypted backup.${w.length ? ` Notice: ${w.join(' ')}` : ''}`);
    } catch (err) { sErr(st, explainStorageError(err) ?? 'Decryption failed (wrong passphrase or tampered backup): ' + errMsg(err, '')); }
    finally { inp.value = ''; }
  });

  // Memberships & Campaigns demos
  const MEMB_NOTE = 'Example credential for made-up supporter ("supporter-01"), signed with this tab\'s session key.';
  const issueDemoCred = (kp: CreatorKeypair, passType: 'prepaid' | 'gift' | 'lifetime', perks: string[]): SupporterCredential => {
    const tier = createMembershipTier({ id: 'tier-1', name: val('tier-name') || 'Founding Supporter', assetId: 'USDC', networkId: ETH_MAINNET, minAmountDecimal: '10', durationDays: 30, perks });
    curCred = issueSupporterCredential({ tier, passType, supporterHandle: 'supporter-01', publicBadgeOptIn: false, receiptTxHash: '0x' + 'e'.repeat(64), creatorPrivateKeyHex: kp.privateKeyHex });
    curCredKey = kp.publicKeyHex;
    return curCred;
  };
  bClk('issue-cred', () => {
    const kp = (curKeys ??= generateCreatorKeypair());
    const c = issueDemoCred(kp, (val('tier-pass-type') || 'prepaid') as 'prepaid' | 'gift' | 'lifetime', ['Early downloads', 'Encrypted newsletter']);
    showSample(OUT_MEMB, MEMB_NOTE, { verified: verifySupporterCredential(c, kp.publicKeyHex), credential: c });
  });
  bClk('revoke-cred', () => {
    const kp = (curKeys ??= generateCreatorKeypair());
    const c = curCred && curCredKey === kp.publicKeyHex ? curCred : issueDemoCred(kp, 'prepaid', ['Early downloads']);
    const rev = createRevocationEntry(c.credentialId, 'Creator-initiated revocation', kp.privateKeyHex);
    showSample(OUT_MEMB, MEMB_NOTE, { credentialId: c.credentialId, revocation: rev, verifiedAfterRevocation: verifySupporterCredential(c, kp.publicKeyHex, [rev]) });
  });
  bClk('encrypt-newsletter', async () => {
    if (!detectCapabilities().subtleCrypto) { showToolOutput(OUT_MEMB, explainStorageError(null) ?? '', 'info'); return; }
    try {
      const kp = generateMessagingKeypair();
      const pt = val('newsletter-secret');
      const env = await encryptForSupporter(pt, kp.publicKeyHex, 'ghostip-newsletter-v1');
      const rt = await decryptBySupporter(env, kp.privateKeyHex);
      showToolOutput(OUT_MEMB, sampleResult('DEMO with a throwaway key discarded immediately; nobody can decrypt this.', { cipher: env.cipher, decryptedRoundtripMatches: rt === pt, envelope: env }), 'ok', DEMO_THROWAWAY);
    } catch (err) { showToolOutput(OUT_MEMB, explainStorageError(err) ?? errMsg(err, 'Encryption failed.'), 'err'); }
  });
  toolBtn('download-ics', OUT_MEMB, 'Could not build reminder.', () => {
    const nc = validateStudioTextField(ID_S_NAME);
    if (!nc[0]) { revealAndFocus(ID_S_NAME, true); showToolOutput(OUT_MEMB, nc[1] ?? P_SECRET, 'err'); return; }
    const r = buildManualRecurringReminder({ creatorName: val(ID_S_NAME) || 'Creator', assetId: studioAsset.value as AssetId, networkId: studioNet.value, amountDecimal: val(ID_S_AMT) || '0.01', cadenceDays: 30 });
    downloadTextFile('ghostip-manual-reminder.ics', r.icsCalendar, 'text/calendar;charset=utf-8');
    showToolOutput(OUT_MEMB, `${r.notice}\nNext due: ${r.nextDueIso}`);
  });
  toolBtn('obs-alert', OUT_MEMB, 'Could not build OBS payload.', () => {
    showSample(OUT_MEMB, 'Example localhost OBS alert; nothing is sent.', {
      ...createObsAlertPayload({ relayUrl: 'ws://127.0.0.1:4455', supporterLabel: 'PrivacySupporter', assetId: studioAsset.value as AssetId, amountDecimal: val(ID_S_AMT) || '0.01', message: 'Thanks!' }),
    });
  });

  const CAMP_NOTE = 'Fixed example (made-up campaign; not your campaign).';
  const CAMP_ID = 'camp-audit-2026';
  toolBtn('run-split', OUT_CAMP, 'Split failed.', () => {
    const sp = splitAmountExact(BigInt(trimVal('split-amount') || '1000000'), [{ recipient: 'Primary Creator', shareBps: 7000 }, { recipient: 'Collaborator', shareBps: 3000 }]);
    showSample(OUT_CAMP, 'Example 70/30 split.', { splits: sp.map((s) => ({ ...s, amountAtomic: s.amountAtomic.toString() })) });
  });
  toolBtn('run-qf', OUT_CAMP, 'QF failed.', () => {
    const res = calculateQuadraticFunding({
      matchingPoolAtomic: BigInt(trimVal('qf-pool') || '10000'), requireVerifiedCredential: true, perContributorCapAtomic: 1000n,
      contributions: [
        ...[1, 2, 3, 4].map((n) => ({ projectId: 'Community-Privacy-Tools', contributorId: `u${n}`, amountAtomic: 25n, verifiedCredential: true })),
        { projectId: 'Single-Whale-Campaign', contributorId: 'w1', amountAtomic: 100n, verifiedCredential: true },
        { projectId: 'Single-Whale-Campaign', contributorId: 'sybil-bot', amountAtomic: 100n, verifiedCredential: false },
      ],
    });
    showSample(OUT_CAMP, 'Example matching round.', { allocationsAtomic: Object.fromEntries(Object.entries(res.allocations).map(([k, v]) => [k, v.toString()])), excludedSybilCount: res.excludedSybilCount });
  });
  bClk('run-campaign', () => {
    const c = createCampaign({
      id: CAMP_ID, title: 'Tor & Cryptography Security Review', assetId: 'USDC', networkId: ETH_MAINNET, goalDecimal: '1000', deadlineIso: '2027-06-01T00:00:00Z',
      recipients: [{ label: 'Core Maintainer', address: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', shareBps: 7000 }, { label: 'Security Reviewer', address: '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', shareBps: 3000 }],
      milestones: [{ id: 'm1', title: 'Threat model', targetDecimal: '400' }, { id: 'm2', title: 'External audit', targetDecimal: '1000' }],
    });
    showSample(OUT_CAMP, CAMP_NOTE, { campaign: c, progress: evaluateCampaignProgress(c, ['450000000', '600000000']) });
  });
  bClk('run-vote', () => {
    const v1 = generateCreatorKeypair();
    const v2 = generateCreatorKeypair();
    const b = [castSignedVote({ campaignId: CAMP_ID, choice: 'approve-m1', voterPrivateKeyHex: v1.privateKeyHex }), castSignedVote({ campaignId: CAMP_ID, choice: 'reject-m1', voterPrivateKeyHex: v1.privateKeyHex }), castSignedVote({ campaignId: CAMP_ID, choice: 'approve-m1', voterPrivateKeyHex: v2.privateKeyHex })];
    showSample(OUT_CAMP, CAMP_NOTE, { tally: tallySignedVotes(CAMP_ID, b, [v1.publicKeyHex, v2.publicKeyHex]) });
  });
  bClk('run-bounty', () => {
    const b = createBounty({ id: 'bounty-tor-qa', title: 'Tor & I2P QA', assetId: 'BTC', networkId: BTC_MAINNET, rewardDecimal: '0.025' });
    showSample(OUT_CAMP, CAMP_NOTE, { initial: b, verified: advanceBounty(advanceBounty(b, 'claimed', 'qa-contributor-1'), 'verified') });
  });
  bClk('check-escrow', () => showSample(OUT_CAMP, CAMP_NOTE, {
    smartContractPolicy: createEscrowPolicy({ mode: 'smart-contract', assetId: 'ETH', networkId: ETH_MAINNET }),
    multisigPolicy: createEscrowPolicy({ mode: 'non-custodial-multisig-2of3', assetId: 'BTC', networkId: BTC_MAINNET, signers: ['creator-xpub', 'supporter-rep-xpub', 'arbiter-xpub'] }),
  }));

  // Privacy & ZK Lab
  bClk('eval-privacy', () => {
    const mode = val('priv-transport-mode') as TransportPolicyMode;
    const ep = trimVal('priv-endpoint-input');
    const assetId = studioAsset.value as AssetId;
    const onOverlay = isValidTorV3OnionHost(location.hostname) || isValidI2pHost(location.hostname);
    showJson(OUT_PRIV, {
      pageHost: { hostname: location.hostname, onionOrI2p: onOverlay },
      privacyProfile: evaluatePrivacyProfile({ profile: val('priv-profile-select') as PrivacyProfileLevel, assetId, networkId: studioNet.value, hostedOnTorOrI2p: onOverlay, ...(assetId === 'XMR' ? { addressType: val('priv-xmr-addr-type') } : {}) }),
      endpointPolicy: /^wss?:/i.test(ep) ? validateRelayEndpoint(ep, mode) : validateTransportEndpoint(ep, mode),
    });
  });
  toolBtn('gen-nostr', OUT_PRIV, 'Could not sign Nostr event (enter a valid https, .onion, or .i2p Hosted Origin first).', () => {
    const tc = validateStudioTextFields();
    if (!tc[0] && tc[1]) { revealAndFocus(tc[1], true); showToolOutput(OUT_PRIV, tc[2] ?? P_SECRET, 'err'); return; }
    const [nm, bio] = studioText();
    const { event } = createSignedNostrProfileEvent({ name: nm || DEF_NAME, about: bio, ghostipUrl: trimVal(ID_S_ORIGIN) || ownHostedBase() });
    showToolOutput(OUT_PRIV, pretty({ DEMO: 'Signed with a throwaway Nostr key discarded immediately; cannot be published from this page.', bip340SchnorrVerified: verifyNostrEvent(event), event }), 'ok', DEMO_THROWAWAY);
  });
  bClk('check-privacy-contracts', () => {
    const gp = createGhostPayAdapterV1();
    showJson(OUT_PRIV, { ghostPayAdapter: { schema: gp.schema, connected: gp.connected, isolationPolicy: gp.isolationPolicy, boundary: gp.describeIntegrationBoundary() }, pirDiscovery: describePirDiscoveryInterface() });
  });

  toolBtn('run-zk-threshold', OUT_ZK, 'ZK proof failed (amount must be >= threshold).', () => {
    const [amt, min] = zkInputs();
    const c = createPedersenCommitment(amt);
    const ctx = 'ghostip-browser-zk-tier';
    showJson(OUT_ZK, { protocol: 'Pedersen + 16-bit CDS OR Sigma Proof', commitmentHex: c.commitmentHex, tierMinimum: min.toString(), zeroKnowledgeVerified: verifyTierThreshold(c.commitmentHex, min, proveTierThreshold(c, min, 16, ctx), ctx), revealedSecretAmount: false });
  });
  toolBtn('run-zk-balance', OUT_ZK, 'Balance ZK proof failed.', () => {
    const [amt, min] = zkInputs();
    const [c1, c2, o1, o2] = [amt, 500n, amt + 200n, 300n].map((x) => createPedersenCommitment(x));
    showJson(OUT_ZK, {
      protocol: 'Pedersen Conservation + Balance Threshold',
      conservationVerified: verifyConservation([c1!.commitmentHex, c2!.commitmentHex], [o1!.commitmentHex, o2!.commitmentHex], proveConservation([c1!, c2!], [o1!, o2!], 'browser-conservation'), 'browser-conservation'),
      balanceThresholdVerified: verifyBalanceThreshold([c1!.commitmentHex, c2!.commitmentHex], min, proveBalanceThreshold([c1!, c2!], min, 16, 'browser-balance'), 'browser-balance'),
      commitmentCount: 2, minRequiredTotal: min.toString(),
    });
  });
  bClk('run-zk-vote', () => {
    const ks = [randomSecpScalarHex(), randomSecpScalarHex(), randomSecpScalarHex()];
    const leaves = ks.map((k) => proveAnonymousVote.deriveMemberLeaf(k));
    const root = buildMerkleRoot(leaves);
    const cid = 'campaign-2026-q4';
    const p = proveAnonymousVote({ secretKeyHex: ks[1]!, memberLeaves: leaves, campaignId: cid, choice: 'approve-milestone' });
    showJson(OUT_ZK, { protocol: 'LSAG Ring Signature (secp256k1)', ringSize: leaves.length, merkleRoot: root, nullifierHex: p.nullifierHex, verified: verifyAnonymousVote(p, root, cid) });
  });
  bClk('check-fhe-gate', () => {
    const g = createFheCapabilityGate();
    showJson(OUT_ZK, { schema: g.schema, qualified: g.qualified, status: g.status, note: 'Fails closed in static browser mode.' });
  });

  // Wave 11 On-Demand Workbench Host Bridge + classic <script> loader
  const keyRevocations: KeyRevocationCertificate[] = [];
  (globalThis as Record<string, unknown>).__ghostipHost = {
    getReceipts: () => curReceipts,
    setReceipts: (list: ReceiptRecord[]) => { curReceipts = list; renderAccountingTable(); },
    addReceipt: (r: ReceiptRecord) => { curReceipts.push(r); renderAccountingTable(); },
    getCreatorTargets: () => curTargets,
    getActiveTarget: () => curPayee,
    getCreatorName: () => trimVal(ID_S_NAME),
    getHostedOrigin: () => trimVal(ID_S_ORIGIN),
    getSignedProfile: () => curSigned,
    getSessionKeypair: () => curKeys,
    ensureSessionKeypair: () => (curKeys ??= generateCreatorKeypair()),
    setSessionKeypair: (kp: CreatorKeypair | null) => { curKeys = kp; },
    getRotations: () => ownChain(),
    setRotations: (rots: SignedCreatorProfile['rotations']) => { if (curSigned) curSigned = ownSigned = { ...curSigned, rotations: rots }; },
    addKeyRevocation: (cert: KeyRevocationCertificate) => { keyRevocations.push(cert); },
    getKeyRevocations: () => [...keyRevocations],
    importBackupState: (raw: unknown) => restoreVaultPayload(raw),
    loadSignedPaymentRequestIntoCheckout: (req: SignedPaymentRequest) => {
      const target: CreatorTarget = {
        assetId: req.assetId, networkId: req.networkId, address: req.address,
        ...(req.destinationTag ? { destinationTag: req.destinationTag } : {}),
        ...reqTag(req.requireDestinationTag === true), ...(req.memo ? { memo: req.memo } : {}),
      };
      const linkSigner = curSigned && curSigned.profileDigestHex === req.profileDigestHex ? curSigned : null;
      applyImportedProfile({ name: req.creatorDisplayName, bio: '', targets: [target] }, linkSigner, req.amountDecimal ?? '', true);
      handleBuildPaymentRequest();
    },
    downloadText: (fn: string, content: string, mime?: string) => downloadTextFile(fn, content, mime),
    setMainStatus: (kind: StatusKind, msg: string) => setStatus($(ID_W11_STATUS), kind, msg),
  };

  let wbState: 0 | 1 | 2 = 0;
  bClk('load-workbench', () => {
    const st = $(ID_W11_STATUS);
    if (wbState === 2) { sInfo(st, 'Wave 11 Advanced Workbench already loaded.'); return; }
    if (wbState === 1) return;
    wbState = 1;
    sInfo(st, 'Loading local Wave 11 Advanced Workbench...');
    const s = document.createElement('script');
    s.src = './assets/ghostip-workbench.js';
    s.defer = true;
    s.onload = () => { wbState = 2; hideId('load-workbench-btn'); sOk(st, 'Wave 11 Advanced Workbench loaded locally.'); };
    s.onerror = () => { wbState = 0; sErr(st, 'Could not load ./assets/ghostip-workbench.js.'); };
    document.head.appendChild(s);
  });

  hydrateFromUrl();
  on(window, 'hashchange', () => { openDisclosureForHash(); if (location.hash.includes('=')) hydrateFromUrl(true); });
  openDisclosureForHash();
}

init();
