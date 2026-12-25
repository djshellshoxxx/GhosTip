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

// Every fetch directive that falls back to default-src is also spelled out so that a reader (and the W2 tests)
// can see them. worker-src would otherwise fall back through child-src -> script-src, which is NOT 'none'
// on documents that allow a hashed inline script. frame-ancestors / sandbox / report-uri are intentionally
// absent: browsers ignore them in <meta> CSP (CSP3 section 3.3); hosts must send them as HTTP headers.
const CSP_DENY_FETCH = /*#__PURE__*/ 'default-src base-uri form-action object-src child-src frame-src worker-src manifest-src media-src font-src connect-src'
  .split(' ')
  .map((d) => `${d} 'none'`)
  .join('; ');
/**
 * Stablecoin contract/mint lines say exactly what was checked: the address is one of GhosTip's built-in registry pins
 * (compared in the app). Issuer identity and decimals were NOT independently verified against the issuer (docs/W1_NOTES.md).
 */
const REGISTRY_CHECK_NOTE = 'Checked against built-in registry (not issuer-verified)';
const REGISTRY_CHECK_NOTE_LOWER = 'checked against built-in registry, not issuer-verified';
const REFERRER_META = '<meta name="referrer" content="no-referrer">';
const LINK_PRIVACY_ATTRS = 'rel="noopener noreferrer" referrerpolicy="no-referrer"';
const HTML_ENT: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const MD_ENT: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '{': '&#123;', '}': '&#125;', '[': '&#91;', ']': '&#93;' };

export function escapeHtml(raw: string): string {
  return String(raw ?? '').replace(/[&<>"']/g, (ch) => HTML_ENT[ch] ?? ch);
}

/** Everything a creator-supplied display string must never carry: C0/C1 controls, BiDi marks/overrides/isolates, invisible format characters, lone surrogates (ZWNJ/ZWJ are allowed). */
const FORBIDDEN_TEXT_GLOBAL = new RegExp(URI_TEXT_FORBIDDEN.source, 'g');

/**
 * HTML text/attribute-value escaper for GENERATED snippets that creators paste into template-driven sites.
 * On top of escapeHtml it neutralises Hugo/Jekyll (Liquid)/Nunjucks delimiters `{{ }} {% %} {# #}` and WordPress
 * `[shortcode]` brackets with numeric character references (browsers decode them to the same visible text, but no
 * template engine sees the delimiter), and strips BiDi/control/invisible characters. `<?php` and `<%` are already
 * dead because `<` is escaped.
 */
export function escapeHtmlText(raw: string): string {
  return escapeHtml(String(raw ?? '').replace(FORBIDDEN_TEXT_GLOBAL, '')).replace(/[{}[\]]/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

/**
 * Escapes text for use INSIDE one line of Markdown (headings, emphasis, link text, list items) in a form that
 * cmark-gfm (GitHub), marked, markdown-it and micromark all render as the original characters and nothing else.
 * Method (see docs/PRIVACY_CLAIMS.md W2-10):
 *  - `& < > { } [ ]` become character references (`&amp; &lt; &gt; &#123; &#125; &#91; &#93;`): a reference can never be
 *    structural, so there is no raw `<` for a bare-URL autolink to swallow a backslash from (the GFM bypass), and no
 *    Liquid/Hugo delimiter or WordPress shortcode left in the source text;
 *  - ``\ ` * _ ~ | ! ( ) # $ : @`` are backslash-escaped, which also breaks the GFM autolink triggers `scheme://`,
 *    `mailto:`, e-mail `@`; `www.` is broken by escaping its dot;
 *  - control/BiDi/invisible characters are dropped and all whitespace runs collapse to one space (single line).
 * Block-level syntax (a leading `-`, `+`, `1.`, `>`) is not escaped because callers only use this mid-line.
 */
export function escapeMarkdown(raw: string): string {
  return normalizeInlineText(raw)
    .replace(/[&<>{}[\]\\`*_~|!()#$:@]/g, (ch) => MD_ENT[ch] ?? '\\' + ch)
    .replace(/(www)\./gi, '$1\\.');
}

export function sanitizeHexColor(raw: string | undefined, fallback = '#88ebbf'): string {
  const s = String(raw ?? '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s : fallback;
}

function linearizeSrgbChannel(channel255: number): number {
  const c = channel255 / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

function relativeLuminance(hexColor: string): number {
  const m = /^#([0-9a-fA-F]{2})([0-9a-fA-F]{2})([0-9a-fA-F]{2})$/.exec(String(hexColor ?? '').trim());
  if (!m) return 0;
  const r = linearizeSrgbChannel(parseInt(m[1]!, 16));
  const g = linearizeSrgbChannel(parseInt(m[2]!, 16));
  const b = linearizeSrgbChannel(parseInt(m[3]!, 16));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(hexA: string, hexB: string): number {
  const lumA = relativeLuminance(hexA);
  const lumB = relativeLuminance(hexB);
  return (Math.max(lumA, lumB) + 0.05) / (Math.min(lumA, lumB) + 0.05);
}

export function pickContrastInk(hexColor: string): '#071b16' | '#ffffff' {
  const contrastDark = contrastRatio(hexColor, '#071b16');
  const contrastWhite = contrastRatio(hexColor, '#ffffff');
  return contrastDark >= contrastWhite ? '#071b16' : '#ffffff';
}

/**
 * The URL parser leaves `!'()*[]` raw in a path. Inside the Markdown snippet `(...)` / `![..](..)` would let a crafted
 * origin path end the link early and append a second link or an image (tracking-pixel) destination, and the same
 * path is echoed into HTML comments and attribute values. A legitimate hosting subpath never contains them, so such an
 * origin is refused outright instead of being "repaired" (a repaired path would still carry the attacker's text).
 */
function checkedOriginPath(pathname: string): string {
  if (/[!'()*[\]]/.test(pathname)) {
    throw new Error('hostedOrigin path may not contain ! \' ( ) * [ ] (they break Markdown links); use a plain subpath such as /GhosTip.');
  }
  return pathname.replace(/\/+$/, '');
}

export function sanitizeHostedOrigin(raw: string | undefined): string {
  const s = String(raw ?? DEFAULT_HOSTED_ORIGIN).trim().replace(/\/+$/, '');
  if (!s) return DEFAULT_HOSTED_ORIGIN;
  if (s === '.' || s === './') return '.';
  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    throw new Error(`Invalid hostedOrigin URL: "${raw}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials embedded in hostedOrigin URL are prohibited.');
  }
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const isHttp = proto === 'http:' || proto === 'https:';
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (isTrailingDotOverlayHost(host)) {
    throw new Error('Trailing-dot .onion./.i2p. hostnames are not permitted in hostedOrigin; remove the trailing dot.');
  }
  // The URL parser accepts `( ) ! ' * { } $ ~ ` &` and percent-decoded forms of them in hostnames. They are not valid
  // DNS host characters and would break Markdown `[..](..)` destinations or inject Liquid/Hugo delimiters, so the host
  // must be a plain LDH name (letters, digits, `.`, `-`; punycode for IDNs) or a bracketed IPv6 literal.
  if (!/^(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])$/.test(host)) {
    throw new Error('hostedOrigin hostname may only contain letters, digits, "." and "-" (write IDNs as punycode).');
  }
  const isOnion = host.endsWith('.onion');
  const isI2p = host.endsWith('.i2p');
  if (isOnion && !isValidTorV3OnionHost(host)) {
    throw new Error('Invalid Tor v3 .onion hostname in hostedOrigin.');
  }
  if (isI2p && !isValidI2pHost(host)) {
    throw new Error('Invalid I2P .i2p hostname in hostedOrigin.');
  }
  if (proto === 'https:' || (isHttp && (isOnion || isI2p || isLocal))) {
    return parsed.origin + checkedOriginPath(parsed.pathname);
  }
  throw new Error(
    `Unsafe hostedOrigin protocol "${proto}". Only https://, localhost, valid Tor v3 .onion, or .i2p origins are permitted.`
  );
}

/**
 * QR quiet zone in modules. ISO/IEC 18004 requires 4; the old value 2 failed on busy or dark card backgrounds.
 * The SVG carries its own opaque white background (rect) so the quiet zone is light regardless of the host theme.
 */
export const QR_QUIET_ZONE_MODULES = 4;

/** Caption shown next to every QR that does not carry a payment request. */
export const QR_ADDRESS_ONLY_CAPTION =
  'Address only: this QR holds just the receiving address (no amount, destination tag or payment request). Verify the network and every character in your wallet.';

/**
 * Chooses what a QR may encode for a payment request. A wallet URI is only scanned when the adapter says it is safe to
 * hand to a wallet (`copyFallbackRequired === false`): XRP / TRON have no standard URI, and a Solana devnet/testnet
 * `solana:` URI would be read by a mainnet wallet. In those cases the QR holds the bare address and is labelled so.
 */
export function selectQrPayload(req: { uri?: string; copyFallbackRequired: boolean; recipient: string }): {
  payload: string;
  addressOnly: boolean;
} {
  if (req.uri && !req.copyFallbackRequired) return { payload: req.uri, addressOnly: false };
  return { payload: req.recipient, addressOnly: true };
}

/** Shown wherever a network has no wallet URI that is safe to hand to a wallet. `qrShown` says whether an address-only QR follows. */
export const NO_URI_NOTE = (networkName: string, qrShown: boolean): string =>
  `${networkName} has no wallet link (URI) that is safe to use, so ` +
  (qrShown
    ? 'there is no tap-to-pay button and the QR code cannot carry an amount. The QR code holds only the address. Copy the address (or scan it),'
    : 'there is nothing to tap or scan. Copy the address,') +
  ` switch your wallet to ${networkName}, and type the amount yourself.`;

/**
 * What a QR area may show. A QR must never silently drop something the sender needs. This ONE pure rule is used by every
 * generated format (card, WordPress, Hugo/Jekyll, standalone, poster) and is meant to be imported by the live UI
 * (apps/web) so that the Studio, the widget and the embeds cannot disagree:
 *  - wallet URI available: QR of the URI (address, amount and tag inside);
 *  - no URI on a test network: no QR (a bare address would be read as a mainnet payee);
 *  - no URI and a destination tag or memo: no QR (an address-only QR would lose it; money sent to an exchange without
 *    its tag can be lost);
 *  - no URI otherwise: address-only QR, captioned with QR_ADDRESS_ONLY_CAPTION.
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
    reason:
      `No QR code is shown for this payment. ${networkName} has no wallet link, and a QR code of the address alone would leave out the ${what} (${val}). ` +
      `${loss} Copy the address and the ${what} from this page, then type both into your wallet.`,
  });
  if (tag !== undefined && String(tag).trim() !== '') {
    return noQr('destination tag', String(tag), 'Money sent to an exchange without its tag can be lost.');
  }
  const memoText = typeof memo === 'string' ? memo.trim() : '';
  if (memoText !== '') {
    return noQr(
      'memo',
      Array.from(memoText).slice(0, 64).join(''),
      'A payment without its memo can be lost or credited to the wrong account.'
    );
  }
  return { kind: 'address-only' };
}

export function generateQrSvg(payload: string, ariaLabel = 'Cryptocurrency payment QR code'): string {
  const rawSvg = renderSVG(payload, { border: QR_QUIET_ZONE_MODULES, ecc: 'M', pixelSize: 6 });
  // Strip any unexpected tags defensively and attach accessible role + aria-label
  const safeLabel = escapeHtmlText(Array.from(String(ariaLabel ?? '')).slice(0, 120).join(''));
  return rawSvg.replace(
    /^<svg\s+/,
    `<svg role="img" aria-label="${safeLabel}" style="display:block;width:100%;max-width:208px;height:auto;border-radius:8px" `
  );
}

/**
 * A creator badge as a plain picture. It carries NO signature of its own: anyone can edit the text of an SVG, so it proves
 * nothing by itself. For a verified-signed profile it prints the signer key fingerprint so a reader can compare it with the
 * key the creator publishes elsewhere (`keyFingerprint`, e.g. "ab12cd34…ef56ab78"). The words "SIGNED CREATOR" are printed only
 * together with that fingerprint; without one (unsigned, or no valid fingerprint) the badge says only "CRYPTO SUPPORT TARGET".
 */
export function generateSignedBadgeSvg(input: {
  creatorName: string;
  assetId: AssetId;
  networkName: string;
  verifiedSigned: boolean;
  accentColor?: string;
  keyFingerprint?: string;
}): string {
  refuseSecretText(input.creatorName, 'creator name');
  const name = escapeHtmlText(Array.from(normalizeInlineText(input.creatorName ?? 'Creator')).slice(0, 36).join(''));
  const asset = escapeHtmlText(input.assetId);
  const network = escapeHtmlText(Array.from(normalizeInlineText(input.networkName)).slice(0, 28).join(''));
  const accent = sanitizeHexColor(input.accentColor, '#88ebbf');
  const badgeInk = pickContrastInk(accent);
  const statusColor = contrastRatio(accent, '#0d1c22') >= 4.5 ? accent : '#88ebbf';
  const fingerprint = input.verifiedSigned && /^[0-9a-f]{4,20}(?:…[0-9a-f]{4,20})?$/.test(input.keyFingerprint ?? '') ? input.keyFingerprint : undefined;
  const statusLabel = fingerprint ? `ED25519 SIGNED CREATOR · KEY ${fingerprint}` : 'CRYPTO SUPPORT TARGET';
  const aria = `${name} — ${asset} on ${network} (${statusLabel}). Picture only, not verifiable by itself.`;
  const txt = (x: number, y: number, sz: number, fill: string, body: string, extra = ''): string =>
    `<text x="${x}" y="${y}" font-size="${sz}"${extra} fill="${fill}">${body}</text>`;
  const f = ' font-family="system-ui,sans-serif"';
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="72" viewBox="0 0 380 72" role="img" aria-label="${aria}">` +
    `<desc>This picture carries no signature and can be edited by anyone. Check the key fingerprint against the creator's signed profile.</desc>` +
    `<rect x="1" y="1" width="378" height="70" rx="12" fill="#0d1c22" stroke="${accent}" stroke-width="2"/>` +
    `<rect x="14" y="16" width="40" height="40" rx="10" fill="${accent}"/>` +
    txt(34, 43, 22, badgeInk, 'G', ` text-anchor="middle"${f} font-weight="900"`) +
    txt(68, 29, 14, '#e8f2f3', name, `${f} font-weight="700"`) +
    txt(68, 47, 11, '#a5bec0', `${asset} · ${network}`, f) +
    txt(68, 61, 10, statusColor, statusLabel, ` font-family="${FONT_MONO}" font-weight="700"`) +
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
 * encoded. It is a fragment, so it is never sent to the web server. An empty origin gives the bare `#...` part (for a
 * page that has no public address of its own). The caller passes an already sanitized origin (`sanitizeHostedOrigin`).
 */
export function buildCheckoutLink(origin: string, p: CheckoutLinkParts): string {
  const q = [`asset=${encodeRfc3986(p.asset)}`, `network=${encodeRfc3986(p.network)}`, `to=${encodeRfc3986(p.to)}`];
  if (p.tag !== undefined) {
    q.push(`tag=${encodeRfc3986(String(p.tag))}`);
    if (p.requireTag) q.push('requireTag=1');
  }
  if (p.amount) q.push(`amount=${encodeRfc3986(p.amount)}`);
  if (p.memo) q.push(`memo=${encodeRfc3986(p.memo)}`);
  if (p.name) q.push(`name=${encodeRfc3986(p.name)}`);
  return `${origin ? `${origin}/` : ''}#${q.join('&')}`;
}

const MAX_CHECKOUT_LINK_INPUT = 8192;
const CHECKOUT_LINK_KEYS = ['asset', 'network', 'to'] as const;
const CHECKOUT_DECIMAL_RE = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;

function splitHashAndSearch(input: CheckoutLinkInput): { hash: string; search: string; tooLong?: boolean } | null {
  if (typeof input === 'string') {
    const raw = input.trim();
    if (!raw) return { hash: '', search: '' };
    if (raw.length > MAX_CHECKOUT_LINK_INPUT) return { hash: '', search: '', tooLong: true };
    if (raw.startsWith('#')) return { hash: raw.slice(1), search: '' };
    if (raw.startsWith('?')) {
      const hi = raw.indexOf('#');
      return hi >= 0
        ? { hash: raw.slice(hi + 1), search: raw.slice(1, hi) }
        : { hash: '', search: raw.slice(1) };
    }
    const hi = raw.indexOf('#');
    const beforeHash = hi >= 0 ? raw.slice(0, hi) : raw;
    const hash = hi >= 0 ? raw.slice(hi + 1) : '';
    const qi = beforeHash.indexOf('?');
    const search = qi >= 0 ? beforeHash.slice(qi + 1) : '';
    if (hi < 0 && qi < 0 && /^(?:asset|network|to)=/.test(raw)) {
      return { hash: raw, search: '' };
    }
    return { hash, search };
  }
  if (input && typeof input === 'object' && !Array.isArray(input)) {
    const hash = typeof input.hash === 'string' ? input.hash.trim().replace(/^#/, '') : '';
    const search = typeof input.search === 'string' ? input.search.trim().replace(/^\?/, '') : '';
    if (hash.length + search.length > MAX_CHECKOUT_LINK_INPUT) return { hash: '', search: '', tooLong: true };
    return { hash, search };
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
  if (split.tooLong) {
    return { found: false, valid: false, usedLegacyQuery: false, errors: ['Checkout link input exceeds maximum length.'] };
  }
  if (/^(?:profile|p)=/.test(split.hash)) return empty;

  const hashParams = split.hash ? new URLSearchParams(split.hash) : null;
  const searchParams = split.search ? new URLSearchParams(split.search) : null;
  const hasHashPayee = hashParams !== null && CHECKOUT_LINK_KEYS.some((k) => hashParams.has(k));
  const hasSearchPayee = !hasHashPayee && searchParams !== null && CHECKOUT_LINK_KEYS.some((k) => searchParams.has(k));
  if (!hasHashPayee && !hasSearchPayee) return empty;

  const params = hasHashPayee ? hashParams! : searchParams!;
  const usedLegacyQuery = hasSearchPayee;
  const errors: string[] = [];

  const safeGet = (key: string): string | undefined => {
    const v = params.get(key);
    return v === null ? undefined : v;
  };

  const rawAsset = safeGet('asset')?.trim();
  const rawNetwork = safeGet('network')?.trim();
  const rawTo = safeGet('to')?.trim();
  const rawTag = safeGet('tag')?.trim() || undefined;
  const rawReqTag = (safeGet('requireTag') ?? safeGet('require_tag') ?? '').trim();
  const rawAmount = safeGet('amount')?.trim();
  const rawMemo = safeGet('memo');
  const rawName = safeGet('name');

  for (const [field, val] of [
    ['recipient address', rawTo],
    ['destination tag', rawTag],
    ['amount', rawAmount],
    ['memo', rawMemo],
    ['creator name', rawName],
  ] as const) {
    if (val === undefined || val === '') continue;
    try {
      refuseSecretText(val, field);
    } catch (err) {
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
  if (assetDef && netDef && !pair) {
    errors.push(`Unsupported asset/network pair: ${assetDef.id} on ${netDef.id}.`);
  }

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
    } catch {
      // secret already reported above; never echo it into ignoredTag
    }
  }

  let memo: string | undefined;
  if (rawMemo !== undefined && rawMemo.trim() !== '') {
    const memoErr = checkMemoField(rawMemo);
    if (memoErr) errors.push(memoErr);
    else memo = rawMemo.trim();
  }

  let name: string | undefined;
  if (rawName !== undefined && rawName.trim() !== '') {
    try {
      name = cleanDisplayTextStrict(rawName, 'creator name', 80) || undefined;
    } catch (err) {
      errors.push(err instanceof Error ? err.message : 'Invalid creator name.');
    }
  }

  let normalizedTo: string | undefined;
  if (!rawTo) {
    errors.push('Missing receiving address ("to") parameter.');
  } else if (pair) {
    const check = validateDestination(pair.assetId, pair.networkId, {
      address: rawTo,
      destinationTag: tag,
      requireDestinationTag: requireTag === true,
      memo,
    });
    if (!check.valid || !check.normalizedAddress) {
      errors.push(check.error ?? 'Invalid receiving address.');
    } else {
      normalizedTo = check.normalizedAddress;
      if (check.embeddedDestinationTag !== undefined) {
        tag = String(check.embeddedDestinationTag);
      }
    }
  }

  let amount: string | undefined;
  if (rawAmount !== undefined && rawAmount !== '') {
    if (rawAmount.length > 40 || !CHECKOUT_DECIMAL_RE.test(rawAmount)) {
      errors.push('Invalid suggested amount.');
    } else if (pair) {
      try {
        if (parseDecimalToAtomic(rawAmount, pair.decimals) <= 0n) {
          errors.push('Suggested amount must be greater than zero.');
        } else {
          amount = rawAmount;
        }
      } catch (err) {
        errors.push(err instanceof Error ? err.message : 'Invalid suggested amount.');
      }
    } else {
      amount = rawAmount;
    }
  }

  const valid = errors.length === 0;
  return {
    found: true,
    valid,
    usedLegacyQuery,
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

const FONT_SANS = 'system-ui,-apple-system,Segoe UI,sans-serif';
const FONT_MONO = 'ui-monospace,monospace';
const L_TAG = 'Required Destination Tag';
const L_MEMO = 'Memo';
const L_AMT = 'Suggested Amount';

/** Matches apps/web/widget.ts and apps/web/main.ts per-coin default amounts. */
function defaultAmountForAsset(asset: { id: AssetId; isStablecoin?: boolean }): string {
  return asset.isStablecoin ? '10' : asset.id === 'DOGE' || asset.id === 'XRP' || asset.id === 'TRX' ? '5' : '0.01';
}

function formatKeyFingerprint(keyHex: string): string {
  const k = String(keyHex ?? '').toLowerCase();
  return k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k;
}

function contractLabel(namespace: string): string {
  return `${escapeHtml(namespace.toUpperCase())} contract/mint (${REGISTRY_CHECK_NOTE})`;
}

/** One labelled line of a generated format. `attrs` is the opening <p> attribute text; `valueHtml` must already be escaped. */
function labelledRow(attrs: string, label: string, valueHtml: string, code = true): string {
  return `<p ${attrs}><strong>${label}:</strong> ${code ? `<code>${valueHtml}</code>` : valueHtml}</p>`;
}

/** Single audited inline copy script for standaloneHtmlFile; handles every [data-copy-target] button cleanly. */
const STANDALONE_COPY_SCRIPT =
  `document.getElementById('copy-btn')&&document.addEventListener('click',function(e){` +
  `var b=e.target&&e.target.closest&&e.target.closest('[data-copy-target]');if(!b)return;` +
  `var d=b.dataset,el=document.getElementById(d.copyTarget),s=document.getElementById('copy-status');if(!el||!s)return;` +
  `var a=el.textContent||'',l=d.copyLabel||'Address',` +
  `selFail=function(){try{var r=document.createRange(),w=window.getSelection();r.selectNodeContents(el);w.removeAllRanges();w.addRange(r)}catch(x){}s.textContent=(l==='Address'?'Clipboard blocked; address selected':'Clipboard blocked; '+l.toLowerCase()+' selected')+' for manual Ctrl+C / Cmd+C.'};` +
  `if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(a).then(function(){s.textContent=l+' copied. Verify every character in your wallet.'},selFail)}else{selFail();}});`;

function copyBtnHtml(targetId: string, label: string, text: string): string {
  return ` <button type="button" class="cbtn" data-copy-target="${targetId}" data-copy-label="${label}">${text}</button>`;
}

function renderStandaloneFieldRows(
  idPrefix: string,
  labelPrefix: string,
  rowCls: string,
  warnCls: string,
  assetEsc: string,
  contractNs: string | undefined,
  contract: string | undefined,
  tag: string | undefined,
  memo: string | undefined,
  amount: string | undefined
): string {
  const lp = labelPrefix ? `${labelPrefix} ` : '';
  const items: Array<[string | undefined, string, string, string, string, string, string]> = [
    [contract && contractNs ? contract : undefined, rowCls, contractNs ? contractLabel(contractNs) : '', 'contract', 'Contract', 'Copy contract', ''],
    [tag, warnCls, L_TAG, 'tag', 'Destination tag', 'Copy tag', ''],
    [memo || undefined, warnCls, L_MEMO, 'memo', 'Memo', 'Copy memo', ''],
    [amount, rowCls, L_AMT, 'amt', 'Amount', 'Copy amount', ` ${assetEsc}`],
  ];
  let html = '';
  for (const [val, cls, lbl, idSuf, cLbl, btn, suf] of items) {
    if (val === undefined) continue;
    const id = idPrefix + idSuf;
    html += `<p class="${cls}"><strong>${lbl}:</strong> <span id="${id}"><code>${val}</code></span>${suf}${copyBtnHtml(id, (lp + cLbl).trim(), btn)}</p>`;
  }
  return html;
}

/** Shared standalone HTML document builder used by both the downloadable standalone page and the printable poster. */
function htmlDoc(csp: string, title: string, css: string, body: string, script = ''): string {
  return (
    `<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n` +
    `${REFERRER_META}\n<meta http-equiv="Content-Security-Policy" content="${csp}">\n<link rel="icon" href="data:,">\n<title>${title}</title>\n` +
    `<style>body{margin:0;font-family:${FONT_SANS}}${css}</style>\n</head>\n<body>\n${body}${script ? `\n<script>${script}</script>` : ''}\n</body>\n</html>`
  );
}

const pTag = (cls: string, body: string): string => `<p class="${cls}">${body}</p>`;
const openWalletLink = (uri: string, assetEsc: string, attrs: string): string =>
  `<a href="${escapeHtml(uri)}" ${LINK_PRIVACY_ATTRS} ${attrs}>Open in ${assetEsc} Wallet</a>`;

function validateCreatorTarget(t: CreatorTarget, enforceReqTag: boolean) {
  return validateDestination(t.assetId, t.networkId, {
    address: t.address,
    destinationTag: t.destinationTag,
    memo: t.memo,
    ...(enforceReqTag ? { requireDestinationTag: t.requireDestinationTag === true } : {}),
  });
}

export function generateAllEmbeds(input: EmbedGeneratorInput): GeneratedEmbeds {
  const creatorName = cleanDisplayTextStrict(input.creatorName, 'creator name', 80);
  if (!creatorName) throw new Error('Creator display name is required.');
  const bio = cleanDisplayTextStrict(input.bio, 'bio', 280);
  const customButtonLabel = cleanDisplayTextStrict(input.minimalButtonLabel, 'button label', 80);

  const pair = getSupportedPair(input.assetId, input.networkId);
  const net = getNetwork(input.networkId);
  const asset = getAsset(input.assetId);
  if (!pair || !net || !asset) {
    throw new Error(`Unsupported asset/network pair: ${input.assetId} on ${input.networkId}`);
  }

  const validation = validateDestination(input.assetId, input.networkId, input.target);
  if (!validation.valid || !validation.normalizedAddress) {
    throw new Error(validation.error ?? 'Invalid receiving address.');
  }
  const normalizedAddress = validation.normalizedAddress;
  const destinationTag = validation.embeddedDestinationTag;

  // The amount the creator chose is published in the iframe profile; without one the formats use per-coin defaults matching widget.ts/main.ts.
  const chosenAmount = input.defaultAmountDecimal?.trim();
  const amountDecimal = chosenAmount || defaultAmountForAsset(asset);
  const amountAtomic = parseDecimalToAtomic(amountDecimal, pair.decimals);

  const paymentReq = createPaymentRequest({
    assetId: input.assetId,
    networkId: input.networkId,
    target: {
      address: normalizedAddress,
      destinationTag: destinationTag?.toString(),
      memo: input.target.memo,
    },
    amountAtomic,
    label: toSafeUriLabel(creatorName),
  });

  const hostedOrigin = sanitizeHostedOrigin(input.hostedOrigin);
  const accentColor = sanitizeHexColor(input.accentColor, '#88ebbf');
  const buttonInk = pickContrastInk(accentColor);
  const isLight = input.theme === 'light';
  const isHighContrast = input.theme === 'high-contrast';
  const bg = isLight ? '#ffffff' : isHighContrast ? '#000000' : '#101d23';
  const fg = isLight ? '#0d1b1e' : '#ffffff';
  const muted = isLight ? '#3f575b' : isHighContrast ? '#e8f2f3' : '#a5bec0';
  const border = isHighContrast ? '#ffffff' : isLight ? '#b4cbcc' : '#2c464a';
  const codeBg = isLight ? '#eef4f5' : '#081418';
  const bdRule = `border:1px solid ${border}`;
  // Shared CSS property fragments factored across inline cards, standalone page, and poster
  const fs = (n: number): string => `font-size:${n}px`;
  const br = (n: number): string => `border-radius:${n}px`;
  const pad = (v: string): string => `padding:${v}`;
  const mar = (v: string): string => `margin:${v}`;

  const qrChoice = selectQrPayload({ uri: paymentReq.uri, copyFallbackRequired: paymentReq.copyFallbackRequired, recipient: normalizedAddress });
  const memoText = typeof input.target.memo === 'string' ? input.target.memo.trim() : '';
  const renderedMemo = typeof paymentReq.memo === 'string' ? paymentReq.memo.trim() : '';
  const qrPlan = planQr(
    !qrChoice.addressOnly,
    net.testnet === true,
    destinationTag,
    net.name,
    memoText || undefined
  );
  // qrPlan decides WHETHER a QR exists; selectQrPayload only decides WHAT it encodes when one does.
  const qrSvg =
    qrPlan.kind === 'none'
      ? ''
      : generateQrSvg(
          qrChoice.payload,
          qrChoice.addressOnly
            ? `Address-only QR code (not a payment request) for ${asset.id} on ${net.name}, ${creatorName}`
            : `QR code to send ${asset.id} on ${net.name} to ${creatorName}`
        );
  const qrCaption = qrPlan.kind === 'address-only' ? escapeHtmlText(QR_ADDRESS_ONLY_CAPTION) : '';
  const qrNotice = qrPlan.kind === 'none' ? escapeHtmlText(qrPlan.reason) : '';

  // Fragment form: a `#...` fragment is never sent in the HTTP request line, so the receiving address, amount and name
  // stay between the donor's browser and the page (the hosting server / its logs never see them). The app reads both
  // forms (hydrateFromUrl -> readLinkParams); the legacy `?asset=` query form is still accepted there.
  const hostedCheckoutUrl = buildCheckoutLink(hostedOrigin, {
    asset: asset.id,
    network: net.id,
    to: normalizedAddress,
    tag: destinationTag,
    requireTag: input.target.requireDestinationTag === true,
    amount: amountDecimal,
    memo: renderedMemo,
    name: creatorName,
  });

  const safeName = escapeHtmlText(creatorName);
  const safeBio = escapeHtmlText(bio);
  const safeAddr = escapeHtml(normalizedAddress);
  const safeNetName = escapeHtmlText(net.name);
  const safeAsset = escapeHtml(asset.id);
  const safeAmount = escapeHtml(amountDecimal);
  const safeTag = destinationTag !== undefined ? escapeHtml(String(destinationTag)) : undefined;
  const safeMemo = renderedMemo ? escapeHtmlText(renderedMemo) : '';
  const handoffNote = escapeHtmlText(WALLET_HANDOFF_NETWORK_NOTE);
  const safeContract = pair.contractOrMint ? escapeHtml(pair.contractOrMint) : '';
  const showSuggestedAmount = paymentReq.copyFallbackRequired || Boolean(chosenAmount);
  const buttonLabel = escapeHtmlText(
    Array.from(customButtonLabel || `Support ${creatorName} with ${asset.id}`).slice(0, 80).join('')
  );
  const hasWalletUri = Boolean(paymentReq.uri && !paymentReq.copyFallbackRequired);

  // Mode 1: Universally compatible plain HTML button (zero JavaScript on host)
  const buttonHref = hasWalletUri ? paymentReq.uri! : hostedCheckoutUrl;
  const accentBtnCss = `display:inline-block;background:${accentColor};color:${buttonInk};text-decoration:none`;
  const plainHtmlButton =
    `<a href="${escapeHtml(buttonHref)}" ${LINK_PRIVACY_ATTRS} ` +
    `style="${accentBtnCss};${pad('11px 18px')};${br(9)};font:700 15px/1.2 ${FONT_SANS};border:1px solid #1d4037">` +
    `${buttonLabel}</a>`;

  // Mode 2: Zero-JS styled HTML donation card (optional inline SVG QR, exact network + contract/tag)
  const mutedP = (m: string, sz: number, body: string, extra = ''): string =>
    `<p style="${mar(m)};${fs(sz)};color:${muted}${extra}">${body}</p>`;
  const tagColor = isLight ? '#7c5200' : '#f0d494';
  const cardRow = (label: string, valueHtml: string, color = ''): string =>
    labelledRow(`style="${mar('6px 0')};${fs(12)}${color && `;color:${color}`}"`, label, valueHtml);
  const qrBlock = input.includeQr !== false
    ? (qrSvg ? `<div style="${mar('12px 0')}">${qrSvg}</div>` : '') +
      (qrCaption ? mutedP('0 0 8px', 12, qrCaption) : '') +
      (qrNotice ? mutedP('12px 0 8px', 12, qrNotice) : '')
    : '';
  const walletLinkBlock = hasWalletUri
    ? `<p style="${mar('12px 0 8px')}">${openWalletLink(paymentReq.uri!, safeAsset, `style="${accentBtnCss};${pad('9px 14px')};${br(8)};font-weight:700"`)}</p>`
    : '';
  const wrapCss = 'overflow-wrap:anywhere';

  const styledHtmlCard =
    `<aside aria-label="Cryptocurrency creator support for ${safeName}" ` +
    `style="font:14px/1.5 ${FONT_SANS};color:${fg};background:${bg};${bdRule};${br(14)};${pad('18px')};max-width:420px;box-sizing:border-box;${wrapCss}">` +
    `<strong style="display:block;${fs(17)};margin-bottom:4px">Support ${safeName} (${safeAsset})</strong>` +
    (safeBio ? mutedP('0 0 8px', 13, safeBio) : '') +
    `<p style="${mar('4px 0')};${fs(13)}"><strong>Network:</strong> ${safeNetName}</p>` +
    (safeContract ? mutedP('6px 0', 12, `${contractLabel(pair.namespace)}: <code>${safeContract}</code>`, `;${wrapCss}`) : '') +
    (safeTag !== undefined ? cardRow(L_TAG, safeTag, tagColor) : '') +
    (safeMemo ? cardRow(L_MEMO, safeMemo, tagColor) : '') +
    (showSuggestedAmount ? cardRow(L_AMT, `${safeAmount} ${safeAsset}`) : '') +
    qrBlock +
    mutedP('8px 0 4px', 12, 'Public receiving address (verify every character in your wallet):') +
    `<code style="display:block;${pad('10px')};${br(8)};background:${codeBg};${bdRule};user-select:all;${fs(12)};${wrapCss}">${safeAddr}</code>` +
    walletLinkBlock +
    mutedP('10px 0 0', 11, 'Direct non-custodial crypto transfer. No fiat, no middleman. Verify network and address in your wallet before signing.') +
    mutedP('6px 0 0', 11, handoffNote) +
    `</aside>`;

  // Mode 3: WordPress Custom HTML block
  const wordpressBlock = `<!-- wp:html -->\n${styledHtmlCard}\n<!-- /wp:html -->`;

  // Mode 4: Markdown / GitHub README snippet (zero third-party image/tracker beacons; Markdown-escaped)
  const mdName = escapeMarkdown(creatorName);
  const mdNet = escapeMarkdown(net.name);
  const markdownLines = [
    `### Support ${mdName} (${asset.id} on ${mdNet})`,
    '',
    `**[Support ${mdName} with ${asset.id}](${hostedCheckoutUrl})**`,
    '',
    `- **Network:** ${mdNet} (\`${net.id}\`)`,
    `- **Public Address:** \`${normalizedAddress}\``,
  ];
  if (pair.contractOrMint) {
    markdownLines.push(`- **${pair.namespace.toUpperCase()} contract/mint (${REGISTRY_CHECK_NOTE_LOWER}):** \`${pair.contractOrMint}\``);
  }
  if (destinationTag !== undefined) markdownLines.push(`- **${L_TAG}:** \`${destinationTag}\``);
  if (renderedMemo) markdownLines.push(`- **${L_MEMO}:** ${escapeMarkdown(renderedMemo)}`);
  if (showSuggestedAmount) markdownLines.push(`- **${L_AMT}:** \`${amountDecimal} ${asset.id}\``);
  markdownLines.push('- *Verify network, contract, and address in your wallet before sending.*');
  const markdownReadme = markdownLines.join('\n');

  // Mode 5: Hugo / Jekyll static-site partial snippet
  const hugoJekyllSnippet =
    `<!-- Save as layouts/partials/ghostip.html (Hugo) or _includes/ghostip.html (Jekyll) -->\n${styledHtmlCard}`;

  // Mode 6: Hosted iframe widget (remotely loaded from hostedOrigin/widget.html; disclosed clearly)
  const primaryTagStr = destinationTag?.toString();
  const primaryAccount = accountOf({ assetId: asset.id, networkId: net.id, address: normalizedAddress });
  const isPrimary = (t: CreatorTarget): boolean =>
    t.assetId === asset.id &&
    t.networkId === net.id &&
    accountOf(t) === primaryAccount &&
    ((validateCreatorTarget(t, false).embeddedDestinationTag?.toString() ?? t.destinationTag) ?? undefined) === primaryTagStr;
  let profilePayloadForHash: Record<string, unknown>;
  const extraWarnings: string[] = [];
  if (input.signedProfile) {
    const check = verifySignedProfile(input.signedProfile);
    if (!check.valid) {
      throw new Error(`Supplied signedProfile failed Ed25519 signature verification: ${check.error}`);
    }
    if (!input.signedProfile.profile.targets.some(isPrimary)) {
      throw new Error('Supplied signedProfile does not contain the currently validated receiving address.');
    }
    profilePayloadForHash = input.signedProfile as unknown as Record<string, unknown>;
    // A signed profile is frozen: the hosted widget shows the amount that was signed (or its own default when none was), not the form's.
    const sp = input.signedProfile.profile;
    if ((sp.preferredAsset ?? sp.targets[0]?.assetId) === asset.id) {
      const signedAmount = sp.defaultAmountDecimal;
      let sameAmount = false;
      try {
        sameAmount = signedAmount !== undefined && parseDecimalToAtomic(signedAmount, pair.decimals) === amountAtomic;
      } catch {
        sameAmount = false;
      }
      if (!sameAmount && (chosenAmount || signedAmount !== undefined)) {
        extraWarnings.push(
          `The signed profile carries ${
            signedAmount === undefined
              ? `no suggested amount, so the hosted iframe widget opens with its own built-in default instead of ${amountDecimal} ${asset.id}. Sign the profile again to include it.`
              : `a suggested amount of ${signedAmount} ${asset.id}, so the hosted iframe widget shows that instead of ${chosenAmount ? `${chosenAmount} ${asset.id}` : 'its own default (no amount chosen)'}. Sign the profile again to change it.`
          }`
        );
      }
    }
  } else {
    const targetKey = (a: AssetId, n: string, addr: string, tag?: string): string => `${a}@${n}@${addr}@${tag ?? ''}`;
    const primaryTarget: CreatorTarget = {
      assetId: asset.id,
      networkId: net.id,
      address: normalizedAddress,
      destinationTag: primaryTagStr,
      ...(input.target.requireDestinationTag === true ? { requireDestinationTag: true } : {}),
      memo: input.target.memo,
    };
    const targets: CreatorTarget[] = [primaryTarget];
    const seen = new Set<string>([targetKey(asset.id, net.id, normalizedAddress, primaryTagStr)]);
    for (const extra of input.extraTargets ?? []) {
      const ev = validateCreatorTarget(extra, true);
      if (!ev.valid || !ev.normalizedAddress) {
        throw new Error(`Invalid extra target ${extra.assetId}@${extra.networkId}: ${ev.error}`);
      }
      const normTag = ev.embeddedDestinationTag?.toString() ?? extra.destinationTag;
      const key = targetKey(extra.assetId, extra.networkId, ev.normalizedAddress, normTag);
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({
        assetId: extra.assetId,
        networkId: extra.networkId,
        address: ev.normalizedAddress,
        destinationTag: normTag,
        ...(extra.requireDestinationTag === true ? { requireDestinationTag: true } : {}),
        memo: extra.memo,
      });
    }
    const safePresets = Array.isArray(input.presets)
      ? input.presets
          .filter((x): x is string => typeof x === 'string')
          .map((x) => {
            refuseSecretText(x, 'preset');
            return x.trim();
          })
          .filter((x) => x.length <= 40 && /^\d+(?:\.\d+)?$/.test(x) && /[1-9]/.test(x))
          .slice(0, 12)
      : undefined;
    const rawUpdated = typeof input.updatedAtIso === 'string' ? input.updatedAtIso.trim() : '';
    const safeUpdatedIso =
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(rawUpdated) &&
      Number.isFinite(Date.parse(rawUpdated))
        ? rawUpdated
        : '2026-12-09T00:00:00Z';
    profilePayloadForHash = {
      schema: 'ghostip.profile.v1',
      id: 'embed-profile',
      name: creatorName,
      bio,
      targets,
      preferredAsset: asset.id,
      presets: safePresets && safePresets.length > 0 ? safePresets : undefined,
      defaultAmountDecimal: chosenAmount,
      accentColor,
      theme: input.theme,
      updatedAtIso: safeUpdatedIso,
    };
  }

  const profileFragment = encodeProfileToHash(profilePayloadForHash);
  const iframeSrc = `${hostedOrigin}/widget.html#profile=${profileFragment}`;
  // Fixed height (a zero-JS snippet cannot resize itself): tall enough that the address, every Copy button, Open in
  // Wallet and the status line stay in view for the profiles tests/e2e/run_w10_clipboard_ux.py measures at 320 and 440 px
  // (tallest: signed Solana USDC with a memo, 1209 px at 320 px); other combinations scroll inside the frame.
  const iframeWidget =
    `<!-- Hosted remotely on ${escapeHtml(hostedOrigin)}/widget.html (disclosed: loads widget UI from that origin; use Standalone HTML for 100% self-hosted zero-remote embedding) -->\n` +
    `<iframe title="Support ${safeName} with ${safeAsset} via GhosTip" ` +
    `src="${escapeHtml(iframeSrc)}" referrerpolicy="no-referrer" loading="lazy" ` +
    `sandbox="allow-scripts allow-popups" allow="clipboard-write" ` +
    `style="border:0;width:100%;max-width:440px;height:1250px;${br(14)}"></iframe>`;

  // Mode 7: Downloadable single-file self-contained standalone HTML widget
  // Zero external scripts, zero remote fonts, connect-src 'none', SHA-256 hash-pinned minimal copy script!
  const scriptHashB64 = base64.encode(sha256(utf8.decode(STANDALONE_COPY_SCRIPT)));
  // img-src data: is retained only so the `<link rel="icon" href="data:,">` favicon suppressor is not CSP-blocked.
  const baseDocCsp = `${CSP_DENY_FETCH}; style-src 'unsafe-inline'; img-src data:`;
  const standaloneCsp = `${baseDocCsp}; script-src 'sha256-${scriptHashB64}'`;

  const allTargets = input.signedProfile
    ? input.signedProfile.profile.targets
    : (profilePayloadForHash.targets as CreatorTarget[]);
  const otherTargets = allTargets.filter((t) => !isPrimary(t));
  const signedFingerprint = input.signedProfile ? formatKeyFingerprint(input.signedProfile.publicKeyHex) : '';
  const signedProfileNotice = input.signedProfile
    ? pTag('muted sig', `<strong>Ed25519 Signed Profile (Key: ${escapeHtml(input.signedProfile.publicKeyHex.slice(0, 16))}...) · Fingerprint: <code>${escapeHtml(signedFingerprint)}</code></strong>`)
    : '';
  let extraTargetsHtml = '';
  if (otherTargets.length > 0) {
    const extraBlocks: string[] = [];
    for (const t of otherTargets) {
      const tPair = getSupportedPair(t.assetId, t.networkId);
      const tNet = getNetwork(t.networkId);
      const tAsset = getAsset(t.assetId);
      if (!tPair || !tNet || !tAsset) continue;
      const tv = validateCreatorTarget(t, true);
      if (!tv.valid || !tv.normalizedAddress) continue;
      const idx = extraBlocks.length;
      const tAssetEsc = escapeHtml(t.assetId);
      const tTag = tv.embeddedDestinationTag?.toString() ?? t.destinationTag;
      const tDefaultDec = defaultAmountForAsset(tAsset);
      const tReq = createPaymentRequest({
        assetId: t.assetId,
        networkId: t.networkId,
        target: { address: tv.normalizedAddress, destinationTag: tTag, memo: t.memo },
        amountAtomic: parseDecimalToAtomic(tDefaultDec, tPair.decimals),
        label: toSafeUriLabel(creatorName),
      });
      const uriLine = tReq.uri && !tReq.copyFallbackRequired
        ? pTag('sm', openWalletLink(tReq.uri, tAssetEsc, 'class="xl"'))
        : '';
      extraBlocks.push(
        `<div class="xt">${pTag('xh', `<strong>${tAssetEsc}</strong> &middot; ${escapeHtml(tNet.name)}`)}` +
        renderStandaloneFieldRows(
          `x-${idx}-`,
          tAssetEsc,
          'muted sm',
          'muted sm',
          tAssetEsc,
          tPair.namespace,
          tPair.contractOrMint ? escapeHtml(tPair.contractOrMint) : undefined,
          tTag !== undefined ? escapeHtml(tTag) : undefined,
          tReq.memo ? escapeHtmlText(tReq.memo) : undefined,
          tReq.copyFallbackRequired ? escapeHtml(tDefaultDec) : undefined
        ) +
        `<code id="x-addr-${idx}" class="xc">${escapeHtml(tv.normalizedAddress)}</code>` +
        copyBtnHtml(`x-addr-${idx}`, `${tAssetEsc} address`, `Copy ${tAssetEsc} address`) +
        uriLine +
        `</div>`
      );
    }
    if (extraBlocks.length > 0) {
      extraTargetsHtml = `<details style="margin-top:12px"><summary>Additional Supported Cryptocurrencies (${extraBlocks.length})</summary>${extraBlocks.join('')}</details>`;
    }
  }

  const standaloneCss =
    `:root{color-scheme:${isLight ? 'light' : 'dark'}}` +
    `body{min-height:100vh;display:grid;place-items:center;${pad('20px')};background:${isLight ? '#f4f8f8' : '#091317'};color:${fg}}` +
    `main{width:100%;max-width:440px;background:${bg};${bdRule};${br(16)};${pad('24px')};box-sizing:border-box}` +
    `h1{${fs(22)};${mar('0 0 6px')}}.kicker{letter-spacing:.12em;text-transform:uppercase;${fs(11)};font-weight:700}` +
    `.muted{color:${muted};${fs(13)};${mar('6px 0')}}.sig{${fs(12)};color:${isLight ? '#0b5e3b' : '#88ebbf'}}.sm{${mar('4px 0')};${fs(12)}}` +
    `.box,.xc{display:block;background:${codeBg};${bdRule};${br(10)};${pad('12px')};${mar('12px 0')};word-break:break-all;font-family:${FONT_MONO};${fs(13)};user-select:all}` +
    `.xc{${br(8)};${pad('8px')};${mar('6px 0')};${fs(12)}}` +
    `.btn,.cbtn{display:inline-block;cursor:pointer;font:700 14px/1.2 inherit}` +
    `.btn{width:100%;box-sizing:border-box;text-align:center;${pad('12px 16px')};${br(10)};border:1px solid ${accentColor};background:${accentColor};color:${buttonInk};text-decoration:none;margin-top:8px}` +
    `.btn.sec,.cbtn{background:transparent;color:${fg};border-color:${border}}` +
    `.cbtn{${mar('4px 0 0 4px')};${pad('4px 9px')};${br(6)};${bdRule};${fs(11)};font-weight:600}` +
    `.warn{border-left:3px solid #b4a35a;${pad('10px 12px')};background:${isLight ? '#fdf9ec' : '#1f251b'};${fs(12)};margin-top:12px}` +
    `.xt{margin-top:10px;padding-top:10px;border-top:1px solid ${border}}.xh{${mar('0 0 4px')};${fs(13)}}.xl{color:${fg};${fs(12)};font-weight:700;text-decoration:underline}`;

  const standaloneBody =
    `<main>` +
    pTag('muted kicker', 'GhosTip · Non-Custodial · Offline Standalone') +
    `<h1>Support ${safeName}</h1>${signedProfileNotice}` +
    (safeBio ? pTag('muted', safeBio) : '') +
    pTag('muted', `<strong>Asset:</strong> ${safeAsset} &middot; <strong>Network:</strong> ${safeNetName}`) +
    renderStandaloneFieldRows(
      'p-',
      '',
      'muted',
      'warn',
      safeAsset,
      pair.namespace,
      safeContract || undefined,
      safeTag,
      safeMemo || undefined,
      showSuggestedAmount ? safeAmount : undefined
    ) +
    (qrSvg ? `<div style="${mar('14px 0')}">${qrSvg}</div>` : '') +
    (qrCaption ? pTag('muted', qrCaption) : '') +
    (qrNotice ? pTag('warn', qrNotice) : '') +
    pTag('muted', 'Public receiving address:') +
    `<div id="addr" class="box">${safeAddr}</div>` +
    `<button id="copy-btn" class="btn" type="button" data-copy-target="addr" data-copy-label="Address">Copy public address</button>` +
    (hasWalletUri ? openWalletLink(paymentReq.uri!, safeAsset, 'class="btn sec"') : '') +
    `<p id="copy-status" role="status" class="muted" aria-live="polite"></p>` +
    `<noscript>${pTag('warn', `JavaScript is disabled (e.g., Tor Browser Safest mode). ${qrSvg ? 'Select and copy the address above or scan the QR code' : 'Select and copy the address (and the destination tag or memo, if shown) above'}; all payment details remain usable without JavaScript.`)}</noscript>` +
    `${extraTargetsHtml}` +
    `<div class="warn"><strong>Security check:</strong> Zero remote scripts, zero trackers, zero network calls. Always verify the exact network, contract, and every address character in your own wallet before signing. ${handoffNote}</div>` +
    `</main>`;

  const standaloneHtmlFile = htmlDoc(
    standaloneCsp,
    `Support ${safeName} (${safeAsset}) — GhosTip Standalone`,
    standaloneCss,
    standaloneBody,
    STANDALONE_COPY_SCRIPT
  );

  // Mode 8: Printable QR Poster HTML
  const posterCss =
    `body{${pad('32px')};color:#111;background:#fff;text-align:center}` +
    `.poster{max-width:520px;${mar('auto')};border:2px solid #111;${br(16)};${pad('28px')}}` +
    `.k{letter-spacing:.14em;${fs(12)};text-transform:uppercase}.bio{${fs(13)};color:#333;${mar('6px 0 10px')}}` +
    `.sig{${fs(12)};color:#0b5e3b;${mar('6px 0')}}.sm{${fs(13)}}.xs{${fs(11)};color:#444;margin-top:10px}.cap{${fs(12)};color:#333}` +
    `.qr{display:flex;justify-content:center;${mar('20px 0')}}` +
    `code{display:block;${pad('12px')};background:#f3f5f5;border:1px solid #bbb;${br(8)};word-break:break-all;${fs(13)}}p code{display:inline;${pad('2px 6px')}}` +
    `@media print{body{${pad('0')}}.poster{border:2px solid #000}}`;

  const posterBody =
    `<main class="poster">` +
    pTag('k', 'Direct Non-Custodial Crypto Support') +
    `<h1 style="${mar('6px 0')}">${safeName}</h1>` +
    (safeBio ? pTag('bio', safeBio) : '') +
    (signedFingerprint ? pTag('sig', `<strong>Ed25519 Signed Profile</strong> · Key <code>${escapeHtml(signedFingerprint)}</code>`) : '') +
    `<p><strong>${safeAsset}</strong> on <strong>${safeNetName}</strong></p>` +
    (safeContract ? pTag('cap', `Contract/mint (${REGISTRY_CHECK_NOTE}): <code>${safeContract}</code>`) : '') +
    (safeTag !== undefined ? labelledRow('class="sm"', L_TAG, safeTag, false) : '') +
    (safeMemo ? labelledRow('class="sm"', L_MEMO, safeMemo) : '') +
    (showSuggestedAmount ? labelledRow('class="sm"', L_AMT, `${safeAmount} ${safeAsset}`) : '') +
    (qrSvg ? `<div class="qr">${qrSvg}</div>` : '') +
    (qrCaption ? pTag('cap', qrCaption) : '') +
    (qrNotice ? pTag('sm', qrNotice) : '') +
    `<code>${safeAddr}</code>` +
    pTag('xs', 'Verify the network and address characters in your wallet before sending. Generated offline with GhosTip.') +
    pTag('xs', handoffNote) +
    `</main>`;

  const printableQrPosterHtml = htmlDoc(
    baseDocCsp,
    `Printable Crypto Support Poster — ${safeName}`,
    posterCss,
    posterBody
  );

  return {
    assetId: asset.id,
    networkId: net.id,
    networkName: net.name,
    normalizedAddress,
    contractOrMint: pair.contractOrMint,
    destinationTag,
    memo: renderedMemo || undefined,
    walletUri: paymentReq.uri,
    qrSvg,
    qrAddressOnly: qrPlan.kind !== 'payload',
    qrPlan,
    warnings: [...paymentReq.warnings, ...extraWarnings],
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
