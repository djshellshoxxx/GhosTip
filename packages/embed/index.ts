import { sha256 } from '@noble/hashes/sha2.js';
import { base64, utf8 } from '@scure/base';
import { renderSVG } from 'uqr';
import { accountOf, checkMemoField, getAsset, getNetwork, getSupportedPair } from '../registry/index.ts';
import type { AssetId, ReceivingTarget } from '../registry/index.ts';
import { parseDecimalToAtomic } from '../core/index.ts';
import {
  createPaymentRequest,
  encodeRfc3986,
  toSafeUriLabel,
  URI_TEXT_FORBIDDEN,
  validateDestination,
  WALLET_HANDOFF_NETWORK_NOTE,
} from '../adapters/index.ts';
import {
  encodeProfileToHash,
  verifySignedProfile,
  type CreatorTarget,
  type SignedCreatorProfile,
  cleanDisplayTextStrict,
  normalizeInlineText,
  refuseSecretText,
} from '../profile/index.ts';
import { isTrailingDotOverlayHost, isValidI2pHost, isValidTorV3OnionHost } from '../privacy/index.ts';

export interface EmbedGeneratorInput {
  creatorName: string;
  bio?: string;
  assetId: AssetId;
  networkId: string;
  target: ReceivingTarget;
  defaultAmountDecimal?: string;
  presets?: string[];
  accentColor?: string;
  theme?: 'dark' | 'light' | 'high-contrast';
  hostedOrigin?: string;
  includeQr?: boolean;
  minimalButtonLabel?: string;
  signedProfile?: SignedCreatorProfile;
  extraTargets?: CreatorTarget[];
  updatedAtIso?: string;
}

export interface GeneratedEmbeds {
  assetId: AssetId;
  networkId: string;
  networkName: string;
  normalizedAddress: string;
  contractOrMint?: string;
  destinationTag?: number;
  /** The memo every format carries (card, Markdown, standalone, poster, hosted link, iframe profile); absent when the target has none or its network cannot carry one. */
  memo?: string;
  walletUri?: string;
  qrSvg: string;
  /**
   * true when the QR (if one is shown at all) is NOT a payment request: no wallet URI exists or it is unsafe to scan
   * (XRP, TRON, Solana devnet). It is therefore true for both `qrPlan.kind === 'address-only'` and `'none'`.
   */
  qrAddressOnly: boolean;
  /** The single decision every generated format follows (see `planQr`). `qrSvg` is '' when the kind is 'none'. */
  qrPlan: QrPlan;
  warnings: string[];
  plainHtmlButton: string;
  styledHtmlCard: string;
  wordpressBlock: string;
  markdownReadme: string;
  hugoJekyllSnippet: string;
  iframeWidget: string;
  standaloneHtmlFile: string;
  printableQrPosterHtml: string;
}

const DEFAULT_HOSTED_ORIGIN = 'https://djshellshoxxx.github.io/GhosTip';
const HTML_ENT: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const charRef = (ch: string): string => `&#${ch.charCodeAt(0)};`;
const cut = (s: string, n: number): string => [...s].slice(0, n).join('');
const INK_DARK = '#071b16' as const;
const WHITE = '#ffffff' as const;
const FONT_MONO = 'ui-monospace,monospace';
const mkErr = (m: string): Error => new Error(m);

export function escapeHtml(raw: string): string {
  return String(raw ?? '').replace(/[&<>"']/g, (ch) => HTML_ENT[ch]!);
}

/** Everything a creator-supplied display string must never carry: C0/C1 controls, BiDi marks/overrides/isolates, invisible format characters, lone surrogates (ZWNJ/ZWJ are allowed). */
const FORBIDDEN_TEXT_GLOBAL = new RegExp(URI_TEXT_FORBIDDEN.source, 'g');

/**
 * HTML text/attribute-value escaper for GENERATED snippets that creators paste into template-driven sites.
 * Neutralises Hugo/Jekyll (Liquid)/Nunjucks delimiters and WordPress `[shortcode]` brackets and strips BiDi/control/invisible chars.
 */
export function escapeHtmlText(raw: string): string {
  return escapeHtml(String(raw ?? '').replace(FORBIDDEN_TEXT_GLOBAL, '')).replace(/[{}[\]]/g, charRef);
}

/**
 * Escapes text for use INSIDE one line of Markdown in a form that cmark-gfm, marked, markdown-it and micromark render verbatim.
 */
export function escapeMarkdown(raw: string): string {
  return normalizeInlineText(raw)
    .replace(/[&<>{}[\]\\`*_~|!()#$:@]/g, (ch) => HTML_ENT[ch] ?? (/[{}[\]]/.test(ch) ? charRef(ch) : '\\' + ch))
    .replace(/(www)\./gi, '$1\\.');
}

export function sanitizeHexColor(raw: string | undefined, fallback = '#88ebbf'): string {
  const s = String(raw ?? '').trim();
  return /^#[0-9a-f]{6}$/i.test(s) ? s : fallback;
}

function relativeLuminance(hexColor: string): number {
  const s = String(hexColor ?? '').trim();
  if (!/^#[0-9a-f]{6}$/i.test(s)) return 0;
  const lin = (i: number): number => {
    const c = parseInt(s.slice(i, i + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(1) + 0.7152 * lin(3) + 0.0722 * lin(5);
}

const contrastRatio = (a: string, b: string): number => {
  const la = relativeLuminance(a);
  const lb = relativeLuminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
};

export function pickContrastInk(hexColor: string): '#071b16' | '#ffffff' {
  return contrastRatio(hexColor, INK_DARK) >= contrastRatio(hexColor, WHITE) ? INK_DARK : WHITE;
}

export function sanitizeHostedOrigin(raw: string | undefined): string {
  const HO = 'hostedOrigin';
  const s = String(raw ?? DEFAULT_HOSTED_ORIGIN).trim().replace(/\/+$/, '');
  if (!s) return DEFAULT_HOSTED_ORIGIN;
  if (s === '.' || s === './') return '.';
  let parsed: URL;
  try { parsed = new URL(s); } catch { throw mkErr(`Invalid ${HO} URL: "${raw}".`); }
  if (parsed.username || parsed.password) throw mkErr(`Credentials in ${HO} prohibited.`);
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  if (isTrailingDotOverlayHost(host)) throw mkErr(`Trailing-dot .onion/.i2p not permitted in ${HO}.`);
  if (!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/.test(host)) throw mkErr(`${HO} hostname may only contain letters, digits, "." and "-".`);
  const isOnion = host.endsWith('.onion');
  const isI2p = host.endsWith('.i2p');
  if ((isOnion && !isValidTorV3OnionHost(host)) || (isI2p && !isValidI2pHost(host))) throw mkErr(`Invalid overlay host in ${HO}.`);
  if (proto === 'https:' || (proto === 'http:' && (isOnion || isI2p || host === 'localhost' || host === '127.0.0.1' || host === '[::1]'))) {
    if (/[!'()*[\]]/.test(parsed.pathname)) throw mkErr(`${HO} path may not contain ! ' ( ) * [ ].`);
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  throw mkErr(`Unsafe ${HO} protocol "${proto}".`);
}

/**
 * QR quiet zone in modules (ISO/IEC 18004 requires 4).
 */
export const QR_QUIET_ZONE_MODULES = 4;

/** Caption shown next to every QR that does not carry a payment request. */
export const QR_ADDRESS_ONLY_CAPTION =
  'Address only: this QR holds just the receiving address (no amount, destination tag or payment request). Verify the network and every character in your wallet.';

/**
 * Chooses what a QR may encode for a payment request.
 */
export function selectQrPayload(req: { uri?: string; copyFallbackRequired: boolean; recipient: string }): {
  payload: string;
  addressOnly: boolean;
} {
  return req.uri && !req.copyFallbackRequired
    ? { payload: req.uri, addressOnly: false }
    : { payload: req.recipient, addressOnly: true };
}

/** Shown wherever a network has no wallet URI that is safe to hand to a wallet. `qrShown` says whether an address-only QR follows. */
export const NO_URI_NOTE = (networkName: string, qrShown: boolean): string =>
  `${networkName} has no wallet link (${qrShown ? 'QR holds address only; copy or scan it' : 'copy the address'}), switch wallet to ${networkName}, and enter the amount.`;

/**
 * What a QR area may show. A QR must never silently drop something the sender needs.
 */
export type QrPlan = { kind: 'payload' } | { kind: 'address-only' } | { kind: 'none'; reason: string };

export function planQr(
  hasWalletUri: boolean,
  testnet: boolean,
  tag: string | number | undefined,
  networkName: string,
  memo?: string
): QrPlan {
  if (hasWalletUri) return { kind: 'payload' };
  if (testnet) return { kind: 'none', reason: `No QR code for ${networkName}. ${NO_URI_NOTE(networkName, false)}` };
  const noQr = (what: string, val: string, loss: string): QrPlan => ({
    kind: 'none',
    reason: `No QR code is shown for this payment: ${networkName} has no wallet link and an address-only QR would leave out the ${what} (${val}). ${loss} Copy and enter both in your wallet.`,
  });
  if (tag !== undefined && String(tag).trim() !== '') {
    return noQr('destination tag', String(tag), 'Funds sent without a tag can be lost.');
  }
  const memoText = typeof memo === 'string' ? memo.trim() : '';
  return memoText
    ? noQr('memo', cut(memoText, 64), 'Payments without a memo can be lost.')
    : { kind: 'address-only' };
}

export function generateQrSvg(payload: string, ariaLabel = 'Cryptocurrency payment QR code'): string {
  const rawSvg = renderSVG(payload, { border: QR_QUIET_ZONE_MODULES, ecc: 'M', pixelSize: 6 });
  const safeLabel = escapeHtmlText(cut(String(ariaLabel ?? ''), 120));
  return rawSvg.replace(
    /^<svg\s+/,
    `<svg role="img" aria-label="${safeLabel}" style="display:block;width:100%;max-width:208px;height:auto;border-radius:8px" `
  );
}

/**
 * A creator badge as a plain picture. It carries NO signature of its own: anyone can edit the text of an SVG, so it proves
 * nothing by itself.
 */
export function generateSignedBadgeSvg(input: {
  creatorName: string;
  assetId: AssetId;
  networkName: string;
  verifiedSigned: boolean;
  accentColor?: string;
  keyFingerprint?: string;
}): string {
  const { creatorName, assetId, networkName, verifiedSigned, accentColor, keyFingerprint: kfp } = input;
  refuseSecretText(creatorName, 'creator name');
  const name = escapeHtmlText(cut(normalizeInlineText(creatorName ?? 'Creator'), 36));
  const asset = escapeHtmlText(assetId);
  const network = escapeHtmlText(cut(normalizeInlineText(networkName), 28));
  const defAcc = '#88ebbf';
  const accent = sanitizeHexColor(accentColor, defAcc);
  const statusColor = contrastRatio(accent, '#0d1c22') >= 4.5 ? accent : defAcc;
  const fp = verifiedSigned && /^[0-9a-f]{4,20}(?:…[0-9a-f]{4,20})?$/.test(kfp ?? '') ? kfp : undefined;
  const statusLabel = fp ? `ED25519 SIGNED CREATOR · KEY ${fp}` : 'CRYPTO SUPPORT TARGET';
  const f = ' font-family="system-ui,sans-serif"';
  const fw = ' font-weight="700"';
  const txt = (x: number, y: number, sz: number, fill: string, body: string, extra = ''): string =>
    `<text x="${x}" y="${y}" font-size="${sz}"${extra} fill="${fill}">${body}</text>`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="72" viewBox="0 0 380 72" role="img" aria-label="${name} — ${asset} on ${network} (${statusLabel}). Picture only, not verifiable by itself.">` +
    `<desc>This picture carries no signature. Check the key fingerprint against the creator's signed profile.</desc>` +
    `<rect x="1" y="1" width="378" height="70" rx="12" fill="#0d1c22" stroke="${accent}" stroke-width="2"/>` +
    `<rect x="14" y="16" width="40" height="40" rx="10" fill="${accent}"/>` +
    txt(34, 43, 22, pickContrastInk(accent), 'G', ` text-anchor="middle"${f} font-weight="900"`) +
    txt(68, 29, 14, '#e8f2f3', name, f + fw) +
    txt(68, 47, 11, '#a5bec0', `${asset} · ${network}`, f) +
    txt(68, 61, 10, statusColor, statusLabel, ` font-family="${FONT_MONO}"${fw}`) +
    `</svg>`
  );
}

/** The only keys a hosted-checkout link carries. `apps/web/main.ts` (hydrateFromUrl) reads exactly these and nothing else. */
export interface CheckoutLinkParts {
  asset: string;
  network: string;
  to: string;
  tag?: string | number;
  /** Written only together with a tag: the checkout then refuses a link whose tag went missing. */
  requireTag?: boolean;
  amount?: string;
  memo?: string;
  name?: string;
}

export type CheckoutLinkInput = string | { hash?: string; search?: string };

export interface ParsedCheckoutLinkParams {
  found: boolean;
  valid: boolean;
  usedLegacyQuery: boolean;
  asset?: AssetId;
  network?: string;
  to?: string;
  tag?: string;
  requireTag?: boolean;
  ignoredTag?: string;
  amount?: string;
  memo?: string;
  name?: string;
  errors: string[];
}

/**
 * `<origin>/#asset=..&network=..&to=..[&tag=..][&requireTag=1][&amount=..][&memo=..][&name=..]`, every value RFC 3986
 * encoded. It is a fragment, so it is never sent to the web server.
 */
export function buildCheckoutLink(origin: string, p: CheckoutLinkParts): string {
  const q: string[] = [];
  for (const [k, v] of [
    ['asset', p.asset],
    ['network', p.network],
    ['to', p.to],
    ['tag', p.tag !== undefined ? String(p.tag) : undefined],
    ['requireTag', p.tag !== undefined && p.requireTag ? '1' : undefined],
    ['amount', p.amount || undefined],
    ['memo', p.memo || undefined],
    ['name', p.name || undefined],
  ] as Array<[string, string | undefined]>) {
    if (v !== undefined) q.push(`${k}=${encodeRfc3986(v)}`);
  }
  return `${origin ? `${origin}/` : ''}#${q.join('&')}`;
}

const MAX_CHECKOUT_LINK_INPUT = 8192;
const CHECKOUT_LINK_KEYS = ['asset', 'network', 'to'] as const;
const CHECKOUT_DECIMAL_RE = /^(?:0|[1-9]\d{0,29})(?:\.\d{1,18})?$/;

function splitHashAndSearch(input: CheckoutLinkInput): { hash: string; search: string; tooLong?: boolean } | null {
  if (typeof input === 'string') {
    const raw = input.trim();
    if (!raw) return { hash: '', search: '' };
    if (raw.length > MAX_CHECKOUT_LINK_INPUT) return { hash: '', search: '', tooLong: true };
    if (raw.startsWith('#')) return { hash: raw.slice(1), search: '' };
    if (raw.startsWith('?')) {
      const hi = raw.indexOf('#');
      return hi >= 0 ? { hash: raw.slice(hi + 1), search: raw.slice(1, hi) } : { hash: '', search: raw.slice(1) };
    }
    const hi = raw.indexOf('#');
    const beforeHash = hi >= 0 ? raw.slice(0, hi) : raw;
    const hash = hi >= 0 ? raw.slice(hi + 1) : '';
    const qi = beforeHash.indexOf('?');
    const search = qi >= 0 ? beforeHash.slice(qi + 1) : '';
    return hi < 0 && qi < 0 && /^(?:asset|network|to)=/.test(raw) ? { hash: raw, search: '' } : { hash, search };
  }
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    const hash = typeof input.hash === 'string' ? input.hash.trim().replace(/^#/, '') : '';
    const search = typeof input.search === 'string' ? input.search.trim().replace(/^\?/, '') : '';
    return hash.length + search.length > MAX_CHECKOUT_LINK_INPUT ? { hash: '', search: '', tooLong: true } : { hash, search };
  }
  return null;
}

/**
 * Pure parser paired with {@link buildCheckoutLink}. Prefers fragment (`#asset=...`) over legacy query (`?asset=...`)
 * without ever mixing parameters across the two, ignores `#profile=` / `#p=` links, validates every field against the
 * registry/adapters, refuses secret material, and reads only allowlisted keys (zero prototype pollution).
 */
export function parseCheckoutLinkParams(hashOrSearch: CheckoutLinkInput): ParsedCheckoutLinkParams {
  const empty: ParsedCheckoutLinkParams = { found: false, valid: false, usedLegacyQuery: false, errors: [] };
  const split = splitHashAndSearch(hashOrSearch);
  if (!split) return empty;
  if (split.tooLong) return { ...empty, errors: ['Checkout link input exceeds maximum length.'] };
  if (/^(?:profile|p)=/.test(split.hash)) return empty;

  const hp = split.hash ? new URLSearchParams(split.hash) : null;
  const sp = split.search ? new URLSearchParams(split.search) : null;
  const hasH = hp !== null && CHECKOUT_LINK_KEYS.some((k) => hp.has(k));
  const hasS = !hasH && sp !== null && CHECKOUT_LINK_KEYS.some((k) => sp.has(k));
  if (!hasH && !hasS) return empty;

  const params = hasH ? hp! : sp!;
  const errors: string[] = [];
  const get = (k: string): string | undefined => params.get(k) ?? undefined;

  const rawAsset = get('asset')?.trim();
  const rawNetwork = get('network')?.trim();
  const rawTo = get('to')?.trim();
  const rawTag = get('tag')?.trim() || undefined;
  const rawReqTag = (get('requireTag') ?? get('require_tag') ?? '').trim();
  const rawAmount = get('amount')?.trim();
  const rawMemo = get('memo');
  const rawName = get('name');

  for (const [field, val] of [
    ['recipient address', rawTo],
    ['destination tag', rawTag],
    ['amount', rawAmount],
    ['memo', rawMemo],
    ['creator name', rawName],
  ] as const) {
    if (!val) continue;
    try { refuseSecretText(val, field); } catch (err) {
      errors.push(err instanceof Error ? err.message : `Refused secret material in ${field}.`);
    }
  }

  const assetDef = rawAsset ? getAsset(rawAsset) : undefined;
  if (!rawAsset) errors.push('Missing asset parameter.');
  else if (!assetDef) errors.push(`Unsupported asset "${rawAsset.slice(0, 32)}".`);

  const netDef = rawNetwork ? getNetwork(rawNetwork) : undefined;
  if (!rawNetwork) errors.push('Missing network parameter.');
  else if (!netDef) errors.push(`Unsupported network "${rawNetwork.slice(0, 64)}".`);

  const pair = assetDef && netDef ? getSupportedPair(assetDef.id, netDef.id) : undefined;
  if (assetDef && netDef && !pair) errors.push(`Unsupported asset/network pair: ${assetDef.id} on ${netDef.id}.`);

  let tag: string | undefined;
  let requireTag: boolean | undefined;
  let ignoredTag: string | undefined;
  if (assetDef?.id === 'XRP') {
    tag = rawTag;
    if (/^(?:1|true)$/i.test(rawReqTag)) requireTag = true;
  } else if (rawTag !== undefined) {
    try {
      refuseSecretText(rawTag, 'destination tag');
      ignoredTag = normalizeInlineText(rawTag).slice(0, 32) || undefined;
    } catch { /* secret already reported */ }
  }

  let memo: string | undefined;
  if (rawMemo?.trim()) {
    const memoErr = checkMemoField(rawMemo);
    if (memoErr) errors.push(memoErr);
    else memo = rawMemo.trim();
  }

  let name: string | undefined;
  if (rawName?.trim()) {
    try { name = cleanDisplayTextStrict(rawName, 'creator name', 80) || undefined; }
    catch (err) { errors.push(err instanceof Error ? err.message : 'Invalid creator name.'); }
  }

  let normalizedTo: string | undefined;
  if (!rawTo) errors.push('Missing receiving address ("to") parameter.');
  else if (pair) {
    const ck = validateDestination(pair.assetId, pair.networkId, {
      address: rawTo, destinationTag: tag, requireDestinationTag: requireTag === true, memo,
    });
    if (!ck.valid || !ck.normalizedAddress) errors.push(ck.error ?? 'Invalid receiving address.');
    else {
      normalizedTo = ck.normalizedAddress;
      if (ck.embeddedDestinationTag !== undefined) tag = String(ck.embeddedDestinationTag);
    }
  }

  let amount: string | undefined;
  if (rawAmount) {
    if (rawAmount.length > 80 || !CHECKOUT_DECIMAL_RE.test(rawAmount)) errors.push('Invalid suggested amount.');
    else if (pair) {
      try {
        if (parseDecimalToAtomic(rawAmount, pair.decimals) <= 0n) errors.push('Suggested amount must be greater than zero.');
        else amount = rawAmount;
      } catch (err) { errors.push(err instanceof Error ? err.message : 'Invalid suggested amount.'); }
    } else amount = rawAmount;
  }

  const valid = errors.length === 0;
  return {
    found: true,
    valid,
    usedLegacyQuery: hasS,
    ...(assetDef ? { asset: assetDef.id } : {}),
    ...(netDef ? { network: netDef.id } : {}),
    ...(valid && normalizedTo ? { to: normalizedTo } : {}),
    ...(valid && tag !== undefined ? { tag } : {}),
    ...(valid && requireTag ? { requireTag: true } : {}),
    ...(ignoredTag !== undefined ? { ignoredTag } : {}),
    ...(valid && amount !== undefined ? { amount } : {}),
    ...(valid && memo !== undefined ? { memo } : {}),
    ...(valid && name !== undefined ? { name } : {}),
    errors,
  };
}

export function generateAllEmbeds(input: EmbedGeneratorInput): GeneratedEmbeds {
  // Localized helpers & pure static template token table so all internal helpers get 1-char scope names
  // and ghostip-widget.js tree-shakes all embed generation code cleanly.
  const FONT_SANS = 'system-ui,-apple-system,Segoe UI,sans-serif';
  const L_TAG = 'Required Destination Tag';
  const L_MEMO = 'Memo';
  const L_AMT = 'Suggested Amount';
  const LINK_PRIV = 'rel="noopener noreferrer" referrerpolicy="no-referrer"';
  const REG_BASE = 'hecked against built-in registry';
  const NOT_ISSUER = 'not issuer-verified';
  const REG_NOTE = `C${REG_BASE} (${NOT_ISSUER})`;
  const REG_NOTE_LO = `c${REG_BASE}, ${NOT_ISSUER}`;
  const CSP_DENY = 'default base-uri form-action object child frame worker manifest media font connect'
    .split(' ')
    .map((d) => `${d.includes('-') ? d : d + '-src'} 'none'`)
    .join('; ');
  const T_KEYS = 'abcdefghijklmnopqrstuvwxyzABCDEFG';
  const T_DICT = (
    'background:|border-radius:|color:|display:block|display:inline-block|font-size:|font-weight:700|' +
    'padding:|margin:|margin-top:|border:|1px solid |box-sizing:border-box|overflow-wrap:anywhere|max-width:|' +
    'word-break:break-all|text-decoration:|letter-spacing:.1|text-transform:uppercase|text-align:center|' +
    '<strong>|</strong>|<code>|</code>|receiving address|in your wallet|Ed25519 Signed Profile|' +
    'Support |GhosTip|px;|px 0|style="|class="'
  ).split('|');
  const T = (ss: TemplateStringsArray, ...vs: unknown[]): string => {
    let out = '';
    for (let i = 0; i < ss.length; i++) {
      out += ss[i]!.replace(/~([a-zA-G])/g, (_, ch: string) => T_DICT[T_KEYS.indexOf(ch)]!) + (i < vs.length ? String(vs[i]) : '');
    }
    return out;
  };
  const COPY_SCRIPT =
    `document.getElementById('copy-btn')&&document.addEventListener('click',e=>{` +
    `var D=document,g=i=>D.getElementById(i),b=e.target?.closest?.('[data-copy-target]');if(!b)return;` +
    `var d=b.dataset,el=g(d.copyTarget),s=g('copy-status');if(!el||!s)return;` +
    `var a=el.textContent||'',l=d.copyLabel||'Address',c=navigator.clipboard,` +
    `selFail=()=>{try{var r=D.createRange(),w=window.getSelection();r.selectNodeContents(el);w.removeAllRanges();w.addRange(r)}catch{}s.textContent=(l==='Address'?'Clipboard blocked; address selected':'Clipboard blocked; '+l.toLowerCase()+' selected')+' for manual Ctrl+C / Cmd+C.'};` +
    `if(navigator.clipboard&&navigator.clipboard.writeText){c.writeText(a).then(()=>{s.textContent=l+' copied. Verify every character in your wallet.'},selFail)}else{selFail();}});`;

  const defAmt = (a: { id: AssetId; isStablecoin?: boolean }): string =>
    a.isStablecoin ? '10' : a.id === 'DOGE' || a.id === 'XRP' || a.id === 'TRX' ? '5' : '0.01';
  const fmtFp = (hex: string): string => {
    const k = String(hex ?? '').toLowerCase();
    return k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k;
  };
  const cLabel = (ns: string): string => `${escapeHtml(ns.toUpperCase())} contract/mint (${REG_NOTE})`;
  const lRow = (attrs: string, lbl: string, val: string, code = true): string =>
    T`<p ${attrs}>~u${lbl}:~v ${code ? T`~w${val}~x` : val}</p>`;
  const pTag = (cls: string, body: string): string => T`<p ~G${cls}">${body}</p>`;
  const cbtn = (id: string, lbl: string, text: string): string =>
    T` <button type="button" ~Gcbtn" data-copy-target="${id}" data-copy-label="${lbl}">Copy ${text}</button>`;
  const wLink = (u: string, aEsc: string, attrs: string): string =>
    `<a href="${escapeHtml(u)}" ${LINK_PRIV} ${attrs}>Open in ${aEsc} Wallet</a>`;
  const valTgt = (t: CreatorTarget, reqTag: boolean) =>
    validateDestination(t.assetId, t.networkId, {
      address: t.address, destinationTag: t.destinationTag, memo: t.memo,
      ...(reqTag ? { requireDestinationTag: t.requireDestinationTag === true } : {}),
    });
  const mkTgt = (a: AssetId, n: string, addr: string, dt?: string, rt?: boolean, m?: string): CreatorTarget =>
    ({ assetId: a, networkId: n, address: addr, destinationTag: dt, ...(rt === true ? { requireDestinationTag: true } : {}), memo: m });
  const fieldRows = (
    pfx: string, lpfx: string, rCls: string, wCls: string, aEsc: string,
    ns: string, contract?: string, tag?: string, memo?: string, amt?: string
  ): string => {
    const lp = lpfx ? `${lpfx} ` : '';
    let html = '';
    for (const [val, cls, lbl, suf, cLbl, btn, tail] of [
      [contract, rCls, cLabel(ns), 'contract', 'Contract', 'contract', ''],
      [tag, wCls, L_TAG, 'tag', 'Destination tag', 'tag', ''],
      [memo, wCls, L_MEMO, 'memo', L_MEMO, 'memo', ''],
      [amt, rCls, L_AMT, 'amt', 'Amount', 'amount', ` ${aEsc}`],
    ] as Array<[string | undefined, string, string, string, string, string, string]>) {
      if (val === undefined) continue;
      const id = pfx + suf;
      html += T`<p ~G${cls}">~u${lbl}:~v <span id="${id}">~w${val}~x</span>${tail}${cbtn(id, (lp + cLbl).trim(), btn)}</p>`;
    }
    return html;
  };
  const htmlDoc = (csp: string, title: string, css: string, body: string, script = ''): string =>
    T`<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<meta name="referrer" content="no-referrer">\n<meta http-equiv="Content-Security-Policy" content="${csp}">\n<link rel="icon" href="data:,">\n<title>${title}</title>\n<style>body{~i0;font-family:${FONT_SANS}}${css}</style>\n</head>\n<body>\n${body}${script ? `\n<script>${script}</script>` : ''}\n</body>\n</html>`;

  const { assetId, networkId, target, theme, signedProfile } = input;
  const creatorName = cleanDisplayTextStrict(input.creatorName, 'creator name', 80);
  if (!creatorName) throw mkErr('Creator display name is required.');
  const bio = cleanDisplayTextStrict(input.bio, 'bio', 280);
  const customButtonLabel = cleanDisplayTextStrict(input.minimalButtonLabel, 'button label', 80);

  const pair = getSupportedPair(assetId, networkId);
  const net = getNetwork(networkId);
  const asset = getAsset(assetId);
  if (!pair || !net || !asset) throw mkErr(`Unsupported asset/network pair: ${assetId} on ${networkId}`);

  const validation = validateDestination(assetId, networkId, target);
  if (!validation.valid || !validation.normalizedAddress) throw mkErr(validation.error ?? 'Invalid receiving address.');
  const { normalizedAddress, embeddedDestinationTag: destinationTag } = validation;
  const { decimals, contractOrMint, namespace } = pair;
  const { id: netId, name: netName, testnet } = net;
  const aId = asset.id;

  const chosenAmount = input.defaultAmountDecimal?.trim();
  const amountDecimal = chosenAmount || defAmt(asset);
  const amountAtomic = parseDecimalToAtomic(amountDecimal, decimals);

  const { uri, copyFallbackRequired: copyFb, warnings: reqWarns, memo: reqMemo } = createPaymentRequest({
    assetId,
    networkId,
    target: { address: normalizedAddress, destinationTag: destinationTag?.toString(), memo: target.memo },
    amountAtomic,
    label: toSafeUriLabel(creatorName),
  });

  const hostedOrigin = sanitizeHostedOrigin(input.hostedOrigin);
  const accentColor = sanitizeHexColor(input.accentColor, '#88ebbf');
  const buttonInk = pickContrastInk(accentColor);
  const isLight = theme === 'light';
  const isHC = theme === 'high-contrast';
  const bg = isLight ? WHITE : isHC ? '#000000' : '#101d23';
  const fg = isLight ? '#0d1b1e' : WHITE;
  const muted = isLight ? '#3f575b' : isHC ? '#e8f2f3' : '#a5bec0';
  const border = isHC ? WHITE : isLight ? '#b4cbcc' : '#2c464a';
  const codeBg = isLight ? '#eef4f5' : '#081418';
  const bdRule = T`~k~l${border}`;

  const qrChoice = selectQrPayload({ uri, copyFallbackRequired: copyFb, recipient: normalizedAddress });
  const memoText = typeof target.memo === 'string' ? target.memo.trim() : '';
  const renderedMemo = typeof reqMemo === 'string' ? reqMemo.trim() : '';
  const qrPlan = planQr(!qrChoice.addressOnly, testnet === true, destinationTag, netName, memoText || undefined);
  const qrSvg =
    qrPlan.kind === 'none'
      ? ''
      : generateQrSvg(
          qrChoice.payload,
          qrChoice.addressOnly
            ? `Address-only QR code (not a payment request) for ${aId} on ${netName}, ${creatorName}`
            : `QR code to send ${aId} on ${netName} to ${creatorName}`
        );
  const qrCaption = qrPlan.kind === 'address-only' ? escapeHtmlText(QR_ADDRESS_ONLY_CAPTION) : '';
  const qrNotice = qrPlan.kind === 'none' ? escapeHtmlText(qrPlan.reason) : '';
  const qrSection = (wrap: (s: string) => string, cap: (s: string) => string, not: (s: string) => string): string =>
    (qrSvg ? wrap(qrSvg) : '') + (qrCaption ? cap(qrCaption) : '') + (qrNotice ? not(qrNotice) : '');

  const hostedCheckoutUrl = buildCheckoutLink(hostedOrigin, {
    asset: aId, network: netId, to: normalizedAddress, tag: destinationTag,
    requireTag: target.requireDestinationTag === true, amount: amountDecimal, memo: renderedMemo, name: creatorName,
  });

  const safeName = escapeHtmlText(creatorName);
  const safeBio = escapeHtmlText(bio);
  const safeAddr = escapeHtml(normalizedAddress);
  const safeNetName = escapeHtmlText(netName);
  const safeAsset = escapeHtml(aId);
  const safeAmount = escapeHtml(amountDecimal);
  const safeTag = destinationTag !== undefined ? escapeHtml(String(destinationTag)) : undefined;
  const safeMemo = renderedMemo ? escapeHtmlText(renderedMemo) : '';
  const handoffNote = escapeHtmlText(WALLET_HANDOFF_NETWORK_NOTE);
  const safeContract = contractOrMint ? escapeHtml(contractOrMint) : '';
  const showSuggestedAmount = copyFb || Boolean(chosenAmount);
  const buttonLabel = escapeHtmlText(cut(customButtonLabel || `Support ${creatorName} with ${aId}`, 80));
  const hasWalletUri = Boolean(uri && !copyFb);

  // Mode 1: Plain HTML button (zero JS)
  const accentBtnCss = T`~e;~a${accentColor};~c${buttonInk};~qnone`;
  const plainHtmlButton =
    T`<a href="${escapeHtml(hasWalletUri ? uri! : hostedCheckoutUrl)}" ${LINK_PRIV} ~F${accentBtnCss};~h11px 18~D~b9~Dfont:700 15px/1.2 ${FONT_SANS};~k~l#1d4037">${buttonLabel}</a>`;

  // Mode 2: Zero-JS styled HTML donation card
  const mutedP = (m: string, sz: number, body: string, extra = ''): string =>
    T`<p ~F~i${m};~f${sz}~D~c${muted}${extra}">${body}</p>`;
  const tagColor = isLight ? '#7c5200' : '#f0d494';
  const cardRow = (lbl: string, v: string, col = ''): string =>
    lRow(T`~F~i6~E;~f12px${col && `;color:${col}`}"`, lbl, v);

  const styledHtmlCard = T`<aside aria-label="Cryptocurrency creator support for ${safeName}" ~Ffont:14px/1.5 ${FONT_SANS};~c${fg};~a${bg};${bdRule};~b14~D~h18~D~o420~D~m;~n"><strong ~F~d;~f17~Dmargin-bottom:4px">~B${safeName} (${safeAsset})~v${
    safeBio ? mutedP('0 0 8px', 13, safeBio) : ''
  }<p ~F~i4~E;~f13px">~uNetwork:~v ${safeNetName}</p>${
    safeContract ? mutedP('6px 0', 12, T`${cLabel(namespace)}: ~w${safeContract}~x`, T`;~n`) : ''
  }${safeTag !== undefined ? cardRow(L_TAG, safeTag, tagColor) : ''}${
    safeMemo ? cardRow(L_MEMO, safeMemo, tagColor) : ''
  }${showSuggestedAmount ? cardRow(L_AMT, `${safeAmount} ${safeAsset}`) : ''}${
    input.includeQr !== false
      ? qrSection((s) => T`<div ~F~i12~E">${s}</div>`, (s) => mutedP('0 0 8px', 12, s), (s) => mutedP('12px 0 8px', 12, s))
      : ''
  }${mutedP('8px 0 4px', 12, T`Public ~y (verify every character ~z):`)}<code ~F~d;~h10~D~b8~D~a${codeBg};${bdRule};user-select:all;~f12~D~n">${safeAddr}~x${
    hasWalletUri ? T`<p ~F~i12~E 8px">${wLink(uri!, safeAsset, T`~F${accentBtnCss};~h9px 14~D~b8~D~g"`)}</p>` : ''
  }${mutedP('10px 0 0', 11, T`Direct non-custodial crypto transfer (no fiat, no middleman). Verify network and address ~z before signing.`)}${
    mutedP('6px 0 0', 11, handoffNote)
  }</aside>`;

  // Mode 3: WordPress Custom HTML block
  const wordpressBlock = `<!-- wp:html -->\n${styledHtmlCard}\n<!-- /wp:html -->`;

  // Mode 4: Markdown / GitHub README snippet
  const mdName = escapeMarkdown(creatorName);
  const mdNet = escapeMarkdown(netName);
  const mdLines = [
    T`### ~B${mdName} (${aId} on ${mdNet})`,
    '',
    T`**[~B${mdName} with ${aId}](${hostedCheckoutUrl})**`,
    '',
    `- **Network:** ${mdNet} (\`${netId}\`)`,
    `- **Public Address:** \`${normalizedAddress}\``,
  ];
  if (contractOrMint) mdLines.push(`- **${namespace.toUpperCase()} contract/mint (${REG_NOTE_LO}):** \`${contractOrMint}\``);
  if (destinationTag !== undefined) mdLines.push(`- **${L_TAG}:** \`${destinationTag}\``);
  if (renderedMemo) mdLines.push(`- **${L_MEMO}:** ${escapeMarkdown(renderedMemo)}`);
  if (showSuggestedAmount) mdLines.push(`- **${L_AMT}:** \`${amountDecimal} ${aId}\``);
  mdLines.push(T`- *Verify network, contract, and address ~z before sending.*`);
  const markdownReadme = mdLines.join('\n');

  // Mode 5: Hugo / Jekyll static-site partial snippet
  const hugoJekyllSnippet = `<!-- Hugo: layouts/partials/ghostip.html | Jekyll: _includes/ghostip.html -->\n${styledHtmlCard}`;

  // Mode 6: Hosted iframe widget
  const primaryTagStr = destinationTag?.toString();
  const primaryAccount = accountOf({ assetId: aId, networkId: netId, address: normalizedAddress });
  const isPrimary = (t: CreatorTarget): boolean =>
    t.assetId === aId &&
    t.networkId === netId &&
    accountOf(t) === primaryAccount &&
    ((valTgt(t, false).embeddedDestinationTag?.toString() ?? t.destinationTag) ?? undefined) === primaryTagStr;
  let profilePayloadForHash: Record<string, unknown>;
  const extraWarnings: string[] = [];
  if (signedProfile) {
    const check = verifySignedProfile(signedProfile);
    if (!check.valid) throw mkErr(`Supplied signedProfile failed Ed25519 signature verification: ${check.error}`);
    const sp = signedProfile.profile;
    if (!sp.targets.some(isPrimary)) throw mkErr('Supplied signedProfile does not contain the validated receiving address.');
    profilePayloadForHash = signedProfile as unknown as Record<string, unknown>;
    if ((sp.preferredAsset ?? sp.targets[0]?.assetId) === aId) {
      const signedAmt = sp.defaultAmountDecimal;
      let same = false;
      try { same = signedAmt !== undefined && parseDecimalToAtomic(signedAmt, decimals) === amountAtomic; } catch { same = false; }
      if (!same && (chosenAmount || signedAmt !== undefined)) {
        const none = signedAmt === undefined;
        extraWarnings.push(
          `The signed profile carries ${none ? 'no suggested amount' : `a suggested amount of ${signedAmt} ${aId}`}, ` +
          `so the hosted iframe widget ${none ? 'opens with its own built-in default' : 'shows that'} instead of ` +
          `${none ? `${amountDecimal} ${aId}` : chosenAmount ? `${chosenAmount} ${aId}` : 'its own default (no amount chosen)'}. ` +
          `Sign the profile again to ${none ? 'include' : 'change'} it.`
        );
      }
    }
  } else {
    const tKey = (a: AssetId, n: string, addr: string, tag?: string): string => `${a}@${n}@${addr}@${tag ?? ''}`;
    const targets: CreatorTarget[] = [mkTgt(aId, netId, normalizedAddress, primaryTagStr, target.requireDestinationTag, target.memo)];
    const seen = new Set<string>([tKey(aId, netId, normalizedAddress, primaryTagStr)]);
    for (const extra of input.extraTargets ?? []) {
      const { assetId: ea, networkId: en, destinationTag: edt, requireDestinationTag: ert, memo: em } = extra;
      const { valid: ok, normalizedAddress: na, embeddedDestinationTag: etag, error: err } = valTgt(extra, true);
      if (!ok || !na) throw mkErr(`Invalid extra target ${ea}@${en}: ${err}`);
      const normTag = etag?.toString() ?? edt;
      const key = tKey(ea, en, na, normTag);
      if (!seen.has(key)) { seen.add(key); targets.push(mkTgt(ea, en, na, normTag, ert, em)); }
    }
    const safePresets = Array.isArray(input.presets)
      ? input.presets
          .filter((x): x is string => typeof x === 'string')
          .map((x) => (refuseSecretText(x, 'preset'), x.trim()))
          .filter((x) => x.length <= 49 && CHECKOUT_DECIMAL_RE.test(x) && /[1-9]/.test(x))
          .slice(0, 12)
      : undefined;
    const rawUpd = typeof input.updatedAtIso === 'string' ? input.updatedAtIso.trim() : '';
    const safeUpd =
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(rawUpd) && Number.isFinite(Date.parse(rawUpd))
        ? rawUpd
        : '2026-12-09T00:00:00Z';
    profilePayloadForHash = {
      schema: 'ghostip.profile.v1', id: 'embed-profile', name: creatorName, bio, targets,
      preferredAsset: aId, presets: safePresets?.length ? safePresets : undefined,
      defaultAmountDecimal: chosenAmount, accentColor, theme, updatedAtIso: safeUpd,
    };
  }

  const iframeSrc = `${hostedOrigin}/widget.html#profile=${encodeProfileToHash(profilePayloadForHash)}`;
  // Keep literal height:1250px (verified by tests/e2e/run_w10_clipboard_ux.py)
  const iframeWidget = T`<!-- Hosted remotely on ${escapeHtml(hostedOrigin)}/widget.html (loads widget UI remotely; use Standalone HTML for zero-remote self-hosting) -->\n<iframe title="~B${safeName} with ${safeAsset} via ~C" src="${escapeHtml(iframeSrc)}" referrerpolicy="no-referrer" loading="lazy" sandbox="allow-scripts allow-popups" allow="clipboard-write" ~F~k0;width:100%;~o440~Dheight:1250px;~b14px"></iframe>`;

  // Mode 7: Downloadable single-file self-contained standalone HTML widget
  const scriptHashB64 = base64.encode(sha256(utf8.decode(COPY_SCRIPT)));
  const baseDocCsp = `${CSP_DENY}; style-src 'unsafe-inline'; img-src data:`;
  const standaloneCsp = `${baseDocCsp}; script-src 'sha256-${scriptHashB64}'`;

  const allTargets = signedProfile ? signedProfile.profile.targets : (profilePayloadForHash.targets as CreatorTarget[]);
  const otherTargets = allTargets.filter((t) => !isPrimary(t));
  const signedFp = signedProfile ? fmtFp(signedProfile.publicKeyHex) : '';
  const signedNotice = signedProfile
    ? pTag('muted sig', T`~u~A (Key: ${escapeHtml(signedProfile.publicKeyHex.slice(0, 16))}...) · Fingerprint: ~w${escapeHtml(signedFp)}~x~v`)
    : '';
  let extraTargetsHtml = '';
  if (otherTargets.length > 0) {
    const blocks: string[] = [];
    for (const t of otherTargets) {
      const { assetId: ta, networkId: tn, destinationTag: tdt, memo: tm } = t;
      const tPair = getSupportedPair(ta, tn);
      const tNet = getNetwork(tn);
      const tAsset = getAsset(ta);
      if (!tPair || !tNet || !tAsset) continue;
      const { valid: ok, normalizedAddress: na, embeddedDestinationTag: etag } = valTgt(t, true);
      if (!ok || !na) continue;
      const idx = blocks.length;
      const tAEsc = escapeHtml(ta);
      const tTag = etag?.toString() ?? tdt;
      const tDec = defAmt(tAsset);
      const { uri: tu, copyFallbackRequired: tFb, memo: tMemo } = createPaymentRequest({
        assetId: ta, networkId: tn, target: { address: na, destinationTag: tTag, memo: tm },
        amountAtomic: parseDecimalToAtomic(tDec, tPair.decimals), label: toSafeUriLabel(creatorName),
      });
      blocks.push(
        T`<div ~Gxt">${pTag('xh', T`~u${tAEsc}~v &middot; ${escapeHtml(tNet.name)}`)}${
          fieldRows(`x-${idx}-`, tAEsc, 'muted sm', 'muted sm', tAEsc, tPair.namespace,
            tPair.contractOrMint ? escapeHtml(tPair.contractOrMint) : undefined,
            tTag !== undefined ? escapeHtml(tTag) : undefined,
            tMemo ? escapeHtmlText(tMemo) : undefined,
            tFb ? escapeHtml(tDec) : undefined)
        }<code id="x-addr-${idx}" ~Gxc">${escapeHtml(na)}~x${cbtn(`x-addr-${idx}`, `${tAEsc} address`, `${tAEsc} address`)}${
          tu && !tFb ? pTag('sm', wLink(tu, tAEsc, 'class="xl"')) : ''
        }</div>`
      );
    }
    if (blocks.length > 0) {
      extraTargetsHtml = T`<details ~F~j12px"><summary>Additional Supported Cryptocurrencies (${blocks.length})</summary>${blocks.join('')}</details>`;
    }
  }

  const standaloneCss = T`:root{color-scheme:${isLight ? 'light' : 'dark'}}body{min-height:100vh;display:grid;place-items:center;~h20~D~a${isLight ? '#f4f8f8' : '#091317'};~c${fg}}main,.btn{width:100%;~m}main{~o440~D~a${bg};${bdRule};~b16~D~h24px}h1{~f22~D~i0 0 6px}.kicker{~r2em;~s}.kicker,.cbtn{~f11px}.kicker,.xl{~g}.muted,.box,.xh{~f13px}.sig,.sm,.xc,.warn,.xl{~f12px}.muted{~c${muted};~i6~E}.sig{~c${isLight ? '#0b5e3b' : '#88ebbf'}}.sm{~i4~E}.box,.xc{~d;~a${codeBg};${bdRule};~b10~D~h12~D~i12~E;~p;font-family:${FONT_MONO};user-select:all}.xc{~b8~D~h8~D~i6~E}.btn,.cbtn{~e;cursor:pointer;font:700 14px/1.2 inherit}.btn{~t;~h12px 16~D~b10~D~k~l${accentColor};~a${accentColor};~c${buttonInk};~qnone;~j8px}.btn.sec,.cbtn{~atransparent;border-color:${border}}.btn.sec,.cbtn,.xl{~c${fg}}.cbtn{~i4~E 0 4~D~h4px 9~D~b6~D${bdRule};font-weight:600}.warn{border-left:3px solid #b4a35a;~h10px 12~D~a${isLight ? '#fdf9ec' : '#1f251b'};~j12px}.xt{~j10~Dpadding-top:10~Dborder-top:~l${border}}.xh{~i0 0 4px}.xl{~qunderline}`;

  const standaloneBody = T`<main>${pTag('muted kicker', T`~C · Non-Custodial · Offline Standalone`)}<h1>~B${safeName}</h1>${signedNotice}${
    safeBio ? pTag('muted', safeBio) : ''
  }${pTag('muted', T`~uAsset:~v ${safeAsset} &middot; ~uNetwork:~v ${safeNetName}`)}${
    fieldRows('p-', '', 'muted', 'warn', safeAsset, namespace, safeContract || undefined, safeTag, safeMemo || undefined, showSuggestedAmount ? safeAmount : undefined)
  }${qrSection((s) => T`<div ~F~i14~E">${s}</div>`, (s) => pTag('muted', s), (s) => pTag('warn', s))}${
    pTag('muted', T`Public ~y:`)
  }<div id="addr" ~Gbox">${safeAddr}</div><button id="copy-btn" ~Gbtn" type="button" data-copy-target="addr" data-copy-label="Address">Copy public address</button>${
    hasWalletUri ? wLink(uri!, safeAsset, 'class="btn sec"') : ''
  }<p id="copy-status" role="status" ~Gmuted" aria-live="polite"></p><noscript>${
    pTag('warn', `JavaScript is disabled. ${qrSvg ? 'Copy the address above or scan the QR code' : 'Copy the address (and tag/memo if shown) above'}; payment details stay usable without JS.`)
  }</noscript>${extraTargetsHtml}<div ~Gwarn">~uSecurity check:~v Zero remote scripts, trackers, or network calls. Verify network, contract, and every address character ~z before signing. ${handoffNote}</div></main>`;

  const standaloneHtmlFile = htmlDoc(standaloneCsp, T`~B${safeName} (${safeAsset}) — ~C Standalone`, standaloneCss, standaloneBody, COPY_SCRIPT);

  // Mode 8: Printable QR Poster HTML
  const posterCss = T`body{~h32~D~c#111;~a#fff;~t}.poster{~o520~D~iauto;~k2px solid #111;~b16~D~h28px}.k{~r4em;~s}.k,.sig,.cap{~f12px}.bio,.sm,code{~f13px}.bio,.cap{~c#333}.bio{~i6~E 10px}.sig{~c#0b5e3b;~i6~E}.xs{~f11~D~c#444;~j10px}.qr{display:flex;justify-content:center;~i20~E}code{~d;~h12~D~a#f3f5f5;~k~l#bbb;~b8~D~p}p code{display:inline;~h2px 6px}@media print{body{~h0}.poster{border-color:#000}}`;

  const posterBody = T`<main ~Gposter">${pTag('k', 'Direct Non-Custodial Crypto Support')}<h1 ~F~i6~E">${safeName}</h1>${
    safeBio ? pTag('bio', safeBio) : ''
  }${signedFp ? pTag('sig', T`~u~A~v · Key ~w${escapeHtml(signedFp)}~x`) : ''}<p>~u${safeAsset}~v on ~u${safeNetName}~v</p>${
    safeContract ? pTag('cap', T`Contract/mint (${REG_NOTE}): ~w${safeContract}~x`) : ''
  }${safeTag !== undefined ? lRow('class="sm"', L_TAG, safeTag, false) : ''}${
    safeMemo ? lRow('class="sm"', L_MEMO, safeMemo) : ''
  }${showSuggestedAmount ? lRow('class="sm"', L_AMT, `${safeAmount} ${safeAsset}`) : ''}${
    qrSection((s) => T`<div ~Gqr">${s}</div>`, (s) => pTag('cap', s), (s) => pTag('sm', s))
  }~w${safeAddr}~x${pTag('xs', T`Verify network and address ~z before sending. Generated offline with ~C.`)}${pTag('xs', handoffNote)}</main>`;

  const printableQrPosterHtml = htmlDoc(baseDocCsp, `Printable Crypto Support Poster — ${safeName}`, posterCss, posterBody);

  return {
    assetId: aId,
    networkId: netId,
    networkName: netName,
    normalizedAddress,
    contractOrMint,
    destinationTag,
    memo: renderedMemo || undefined,
    walletUri: uri,
    qrSvg,
    qrAddressOnly: qrPlan.kind !== 'payload',
    qrPlan,
    warnings: [...reqWarns, ...extraWarnings],
    plainHtmlButton,
    styledHtmlCard,
    wordpressBlock,
    markdownReadme,
    hugoJekyllSnippet,
    iframeWidget,
    standaloneHtmlFile,
    printableQrPosterHtml,
  };
}
