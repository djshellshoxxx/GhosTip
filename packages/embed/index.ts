import { sha256 } from '@noble/hashes/sha2.js';
import { base64, utf8 } from '@scure/base';
import { renderSVG } from 'uqr';
import { getAsset, getNetwork, getSupportedPair } from '../registry/index.ts';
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
const CSP_DENY_FETCH =
  "default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; child-src 'none'; frame-src 'none'; " +
  "worker-src 'none'; manifest-src 'none'; media-src 'none'; font-src 'none'; connect-src 'none'";
/**
 * Stablecoin contract/mint lines say exactly what was checked: the address is one of GhosTip's built-in registry pins
 * (compared in the app). Issuer identity and decimals were NOT independently verified against the issuer (docs/W1_NOTES.md).
 */
const REGISTRY_CHECK_NOTE = 'Checked against built-in registry (not issuer-verified)';
const REGISTRY_CHECK_NOTE_LOWER = 'checked against built-in registry, not issuer-verified';
const REFERRER_META = '<meta name="referrer" content="no-referrer">';
const LINK_PRIVACY_ATTRS = 'rel="noopener noreferrer" referrerpolicy="no-referrer"';

export function escapeHtml(raw: string): string {
  return String(raw ?? '').replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      case "'": return '&#39;';
      default: return ch;
    }
  });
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
    .replace(/[&<>{}[\]\\`*_~|!()#$:@]/g, (ch) => {
      switch (ch) {
        case '&': return '&amp;';
        case '<': return '&lt;';
        case '>': return '&gt;';
        case '{': return '&#123;';
        case '}': return '&#125;';
        case '[': return '&#91;';
        case ']': return '&#93;';
        default: return '\\' + ch;
      }
    })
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
  if (host.endsWith('.onion')) {
    if (!isValidTorV3OnionHost(host)) {
      throw new Error('Invalid Tor v3 .onion hostname in hostedOrigin.');
    }
    if (proto === 'http:' || proto === 'https:') {
      return parsed.origin + checkedOriginPath(parsed.pathname);
    }
  }
  if (host.endsWith('.i2p')) {
    if (!isValidI2pHost(host)) {
      throw new Error('Invalid I2P .i2p hostname in hostedOrigin.');
    }
    if (proto === 'http:' || proto === 'https:') {
      return parsed.origin + checkedOriginPath(parsed.pathname);
    }
  }
  if (proto === 'https:' || (proto === 'http:' && isLocal)) {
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
  qrShown
    ? `${networkName} has no wallet link (URI) that is safe to use, so there is no tap-to-pay button and the QR code cannot carry an amount. ` +
      `The QR code holds only the address. Copy the address (or scan it), switch your wallet to ${networkName}, and type the amount yourself.`
    : `${networkName} has no wallet link (URI) that is safe to use, so there is nothing to tap or scan. ` +
      `Copy the address, switch your wallet to ${networkName}, and type the amount yourself.`;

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
  if (tag !== undefined && String(tag).trim() !== '') {
    return {
      kind: 'none',
      reason:
        `No QR code is shown for this payment. ${networkName} has no wallet link, and a QR code of the address alone would leave out the destination tag (${tag}). ` +
        `Money sent to an exchange without its tag can be lost. Copy the address and the destination tag from this page, then type both into your wallet.`,
    };
  }
  const memoText = typeof memo === 'string' ? memo.trim() : '';
  if (memoText !== '') {
    return {
      kind: 'none',
      reason:
        `No QR code is shown for this payment. ${networkName} has no wallet link, and a QR code of the address alone would leave out the memo (${Array.from(memoText).slice(0, 64).join('')}). ` +
        `A payment without its memo can be lost or credited to the wrong account. Copy the address and the memo from this page, then type both into your wallet.`,
    };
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
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="72" viewBox="0 0 380 72" role="img" aria-label="${aria}">` +
    `<desc>This picture carries no signature and can be edited by anyone. Check the key fingerprint against the creator's signed profile.</desc>` +
    `<rect x="1" y="1" width="378" height="70" rx="12" fill="#0d1c22" stroke="${accent}" stroke-width="2"/>` +
    `<rect x="14" y="16" width="40" height="40" rx="10" fill="${accent}"/>` +
    `<text x="34" y="43" text-anchor="middle" font-family="system-ui,sans-serif" font-size="22" font-weight="900" fill="${badgeInk}">G</text>` +
    `<text x="68" y="29" font-family="system-ui,sans-serif" font-size="14" font-weight="700" fill="#e8f2f3">${name}</text>` +
    `<text x="68" y="47" font-family="system-ui,sans-serif" font-size="11" fill="#a5bec0">${asset} · ${network}</text>` +
    `<text x="68" y="61" font-family="ui-monospace,monospace" font-size="10" font-weight="700" fill="${statusColor}">${statusLabel}</text>` +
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

/** One labelled line of a generated format. `attrs` is the opening <p> attribute text; `valueHtml` must already be escaped. */
function labelledRow(attrs: string, label: string, valueHtml: string, code = true): string {
  return `<p ${attrs}><strong>${label}:</strong> ${code ? `<code>${valueHtml}</code>` : valueHtml}</p>`;
}

/** The start of a standalone HTML file (up to and including <title>), shared by the downloadable page and the poster. */
function htmlHead(csp: string, title: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
${REFERRER_META}
<meta http-equiv="Content-Security-Policy" content="${csp}">
<link rel="icon" href="data:,">
<title>${title}</title>`;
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

  // The amount the creator chose is published in the iframe profile; without one the formats show an example amount and the hosted widget keeps its own per-coin default.
  const chosenAmount = input.defaultAmountDecimal?.trim();
  const amountDecimal = chosenAmount || (asset.isStablecoin ? '10' : '0.01');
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
  const handoffNote = escapeHtmlText(WALLET_HANDOFF_NETWORK_NOTE);
  const safeContract = pair.contractOrMint ? escapeHtml(pair.contractOrMint) : '';
  const buttonLabel = escapeHtmlText(
    Array.from(customButtonLabel || `Support ${creatorName} with ${asset.id}`).slice(0, 80).join('')
  );

  // Mode 1: Universally compatible plain HTML button (zero JavaScript on host)
  const buttonHref = paymentReq.uri && !paymentReq.copyFallbackRequired ? paymentReq.uri : hostedCheckoutUrl;
  const plainHtmlButton =
    `<a href="${escapeHtml(buttonHref)}" ${LINK_PRIVACY_ATTRS} ` +
    `style="display:inline-block;padding:11px 18px;border-radius:9px;background:${accentColor};color:${buttonInk};font:700 15px/1.2 system-ui,-apple-system,sans-serif;text-decoration:none;border:1px solid #1d4037">` +
    `${buttonLabel}</a>`;

  // Mode 2: Zero-JS styled HTML donation card (optional inline SVG QR, exact network + contract/tag)
  const contractRow = safeContract
    ? `<p style="margin:6px 0;font-size:12px;color:${muted};overflow-wrap:anywhere">${escapeHtml(pair.namespace.toUpperCase())} contract/mint (${REGISTRY_CHECK_NOTE}): <code>${safeContract}</code></p>`
    : '';
  const tagColor = isLight ? '#7c5200' : '#f0d494';
  const cardRow = (label: string, valueHtml: string, color = ''): string =>
    labelledRow(`style="margin:6px 0;font-size:12px${color && `;color:${color}`}"`, label, valueHtml);
  const tagRow = destinationTag !== undefined ? cardRow('Required Destination Tag', escapeHtml(String(destinationTag)), tagColor) : '';
  const memoRow = renderedMemo ? cardRow('Memo', escapeHtmlText(renderedMemo), tagColor) : '';
  const suggestedAmountRow = paymentReq.copyFallbackRequired ? cardRow('Suggested Amount', `${escapeHtml(amountDecimal)} ${safeAsset}`) : '';
  const qrBlock = input.includeQr !== false
    ? (qrSvg ? `<div style="margin:12px 0">${qrSvg}</div>` : '') +
      (qrCaption ? `<p style="margin:0 0 8px;font-size:12px;color:${muted}">${qrCaption}</p>` : '') +
      (qrNotice ? `<p style="margin:12px 0 8px;font-size:12px;color:${muted}">${qrNotice}</p>` : '')
    : '';
  const walletLinkBlock = paymentReq.uri && !paymentReq.copyFallbackRequired
    ? `<p style="margin:12px 0 8px"><a href="${escapeHtml(paymentReq.uri)}" ${LINK_PRIVACY_ATTRS} style="display:inline-block;padding:9px 14px;border-radius:8px;background:${accentColor};color:${buttonInk};font-weight:700;text-decoration:none">Open in ${safeAsset} Wallet</a></p>`
    : '';

  const styledHtmlCard =
    `<aside aria-label="Cryptocurrency creator support for ${safeName}" ` +
    `style="font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:${fg};background:${bg};border:1px solid ${border};border-radius:14px;padding:18px;max-width:420px;box-sizing:border-box;overflow-wrap:anywhere">` +
    `<strong style="display:block;font-size:17px;margin-bottom:4px">Support ${safeName} (${safeAsset})</strong>` +
    (safeBio ? `<p style="margin:0 0 8px;color:${muted};font-size:13px">${safeBio}</p>` : '') +
    `<p style="margin:4px 0;font-size:13px"><strong>Network:</strong> ${safeNetName}</p>` +
    contractRow +
    tagRow +
    memoRow +
    suggestedAmountRow +
    qrBlock +
    `<p style="margin:8px 0 4px;font-size:12px;color:${muted}">Public receiving address (verify every character in your wallet):</p>` +
    `<code style="display:block;padding:10px;border-radius:8px;background:${isLight ? '#eef4f5' : '#081418'};border:1px solid ${border};user-select:all;font-size:12px;overflow-wrap:anywhere">${safeAddr}</code>` +
    walletLinkBlock +
    `<p style="margin:10px 0 0;font-size:11px;color:${muted}">Direct non-custodial crypto transfer. No fiat, no middleman. Verify network and address in your wallet before signing.</p>` +
    `<p style="margin:6px 0 0;font-size:11px;color:${muted}">${handoffNote}</p>` +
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
  if (destinationTag !== undefined) {
    markdownLines.push(`- **Required Destination Tag:** \`${destinationTag}\``);
  }
  if (renderedMemo) {
    markdownLines.push(`- **Memo:** ${escapeMarkdown(renderedMemo)}`);
  }
  if (paymentReq.copyFallbackRequired) {
    markdownLines.push(`- **Suggested Amount:** \`${amountDecimal} ${asset.id}\``);
  }
  markdownLines.push('- *Verify network, contract, and address in your wallet before sending.*');
  const markdownReadme = markdownLines.join('\n');

  // Mode 5: Hugo / Jekyll static-site partial snippet
  const hugoJekyllSnippet =
    `<!-- Save as layouts/partials/ghostip.html (Hugo) or _includes/ghostip.html (Jekyll) -->\n` +
    styledHtmlCard;

  // Mode 6: Hosted iframe widget (remotely loaded from hostedOrigin/widget.html; disclosed clearly)
  const primaryTagStr = destinationTag?.toString();
  const resolveEffectiveTag = (t: CreatorTarget): string | undefined => {
    const tv = validateDestination(t.assetId, t.networkId, {
      address: t.address,
      destinationTag: t.destinationTag,
      memo: t.memo,
    });
    return tv.embeddedDestinationTag?.toString() ?? t.destinationTag;
  };
  let profilePayloadForHash: Record<string, unknown>;
  const extraWarnings: string[] = [];
  if (input.signedProfile) {
    const check = verifySignedProfile(input.signedProfile);
    if (!check.valid) {
      throw new Error(`Supplied signedProfile failed Ed25519 signature verification: ${check.error}`);
    }
    const matchesPrimary = input.signedProfile.profile.targets.some(
      (t) =>
        t.assetId === asset.id &&
        t.networkId === net.id &&
        t.address === normalizedAddress &&
        (resolveEffectiveTag(t) ?? undefined) === primaryTagStr
    );
    if (matchesPrimary) {
      profilePayloadForHash = input.signedProfile as unknown as Record<string, unknown>;
      // A signed profile is frozen: the hosted widget shows the amount that was signed (or its own default when none was), not the form's.
      const signedProfileBody = input.signedProfile.profile;
      if ((signedProfileBody.preferredAsset ?? signedProfileBody.targets[0]?.assetId) === asset.id) {
        const signedAmount = signedProfileBody.defaultAmountDecimal;
        let sameAmount = false;
        try {
          sameAmount = signedAmount !== undefined && parseDecimalToAtomic(signedAmount, pair.decimals) === amountAtomic;
        } catch {
          sameAmount = false;
        }
        if (!sameAmount && (chosenAmount || signedAmount !== undefined)) {
          extraWarnings.push(
            signedAmount === undefined
              ? `The signed profile carries no suggested amount, so the hosted iframe widget opens with its own built-in default instead of ${amountDecimal} ${asset.id}. Sign the profile again to include it.`
              : `The signed profile carries a suggested amount of ${signedAmount} ${asset.id}, so the hosted iframe widget shows that instead of ${chosenAmount ? `${chosenAmount} ${asset.id}` : 'its own default (no amount chosen)'}. Sign the profile again to change it.`
          );
        }
      }
    } else {
      throw new Error('Supplied signedProfile does not contain the currently validated receiving address.');
    }
  } else {
    const primaryTarget: CreatorTarget = {
      assetId: asset.id,
      networkId: net.id,
      address: normalizedAddress,
      destinationTag: primaryTagStr,
      ...(input.target.requireDestinationTag === true ? { requireDestinationTag: true } : {}),
      memo: input.target.memo,
    };
    const targets: CreatorTarget[] = [primaryTarget];
    const seen = new Set<string>([
      `${primaryTarget.assetId}@${primaryTarget.networkId}@${primaryTarget.address}@${primaryTarget.destinationTag ?? ''}`,
    ]);
    for (const extra of input.extraTargets ?? []) {
      const ev = validateDestination(extra.assetId, extra.networkId, {
        address: extra.address,
        destinationTag: extra.destinationTag,
        memo: extra.memo,
        requireDestinationTag: extra.requireDestinationTag === true,
      });
      if (!ev.valid || !ev.normalizedAddress) {
        throw new Error(`Invalid extra target ${extra.assetId}@${extra.networkId}: ${ev.error}`);
      }
      const normTag = ev.embeddedDestinationTag?.toString() ?? extra.destinationTag;
      const key = `${extra.assetId}@${extra.networkId}@${ev.normalizedAddress}@${normTag ?? ''}`;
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
    profilePayloadForHash = {
      schema: 'ghostip.profile.v1',
      id: 'embed-profile',
      name: creatorName,
      bio,
      targets,
      preferredAsset: asset.id,
      presets: input.presets,
      defaultAmountDecimal: chosenAmount,
      accentColor,
      theme: input.theme,
      updatedAtIso: input.updatedAtIso ?? '2026-12-09T00:00:00Z',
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
    `src="${escapeHtml(iframeSrc)}" ` +
    `referrerpolicy="no-referrer" loading="lazy" ` +
    `sandbox="allow-scripts allow-popups" allow="clipboard-write" ` +
    `style="border:0;width:100%;max-width:440px;height:1250px;border-radius:14px"></iframe>`;

  // Mode 7: Downloadable single-file self-contained standalone HTML widget
  // Zero external scripts, zero remote fonts, connect-src 'none', SHA-256 hash-pinned minimal copy script!
  const inlineScript =
    `document.getElementById('copy-btn').addEventListener('click',function(){` +
    `var el=document.getElementById('addr'),a=el.textContent,s=document.getElementById('copy-status');` +
    `var selFail=function(){try{var r=document.createRange();r.selectNodeContents(el);var sel=window.getSelection();sel.removeAllRanges();sel.addRange(r);}catch(e){}s.textContent='Clipboard blocked; address selected for manual Ctrl+C / Cmd+C.';};` +
    `if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(a).then(function(){s.textContent='Address copied. Verify every character in your wallet.';},selFail);}` +
    `else{selFail();}});`;
  const scriptHashB64 = base64.encode(sha256(utf8.decode(inlineScript)));
  // img-src data: is retained only so the `<link rel="icon" href="data:,">` favicon suppressor is not CSP-blocked.
  const standaloneCsp =
    `${CSP_DENY_FETCH}; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-${scriptHashB64}'`;

  const allTargets = input.signedProfile
    ? input.signedProfile.profile.targets
    : (profilePayloadForHash.targets as CreatorTarget[]);
  const otherTargets = allTargets.filter(
    (t) =>
      !(
        t.assetId === asset.id &&
        t.networkId === net.id &&
        t.address === normalizedAddress &&
        (resolveEffectiveTag(t) ?? undefined) === primaryTagStr
      )
  );
  const signedProfileNotice = input.signedProfile
    ? `<p class="muted" style="font-size:12px;color:${isLight ? '#0b5e3b' : '#88ebbf'}"><strong>Ed25519 Signed Profile (Key: ${escapeHtml(input.signedProfile.publicKeyHex.slice(0, 16))}...)</strong></p>`
    : '';
  let extraTargetsHtml = '';
  if (otherTargets.length > 0) {
    const extraBlocks: string[] = [];
    for (const t of otherTargets) {
      const tPair = getSupportedPair(t.assetId, t.networkId);
      const tNet = getNetwork(t.networkId);
      const tAsset = getAsset(t.assetId);
      if (!tPair || !tNet || !tAsset) continue;
      const tv = validateDestination(t.assetId, t.networkId, {
        address: t.address,
        destinationTag: t.destinationTag,
        memo: t.memo,
      });
      if (!tv.valid || !tv.normalizedAddress) continue;
      const tTag = tv.embeddedDestinationTag?.toString() ?? t.destinationTag;
      const tDefaultDec = tAsset.isStablecoin ? '10' : '0.01';
      const tReq = createPaymentRequest({
        assetId: t.assetId,
        networkId: t.networkId,
        target: {
          address: tv.normalizedAddress,
          destinationTag: tTag,
          memo: t.memo,
        },
        amountAtomic: parseDecimalToAtomic(tDefaultDec, tPair.decimals),
        label: toSafeUriLabel(creatorName),
      });
      const contractLine = tPair.contractOrMint
        ? `<p class="muted" style="margin:4px 0">${escapeHtml(tPair.namespace.toUpperCase())} contract/mint (${REGISTRY_CHECK_NOTE}): <code>${escapeHtml(tPair.contractOrMint)}</code></p>`
        : '';
      const extraRow = (label: string, valueHtml: string): string => labelledRow('class="muted" style="margin:4px 0"', label, valueHtml);
      const tagLine = tTag !== undefined ? extraRow('Required Destination Tag', escapeHtml(tTag)) : '';
      const memoLine = tReq.memo ? extraRow('Memo', escapeHtmlText(tReq.memo)) : '';
      const amtLine = tReq.copyFallbackRequired ? extraRow('Suggested Amount', `${escapeHtml(tDefaultDec)} ${escapeHtml(t.assetId)}`) : '';
      const uriLine = tReq.uri && !tReq.copyFallbackRequired
        ? `<p style="margin:6px 0 0"><a href="${escapeHtml(tReq.uri)}" ${LINK_PRIVACY_ATTRS} style="color:${fg};font-size:12px;font-weight:700;text-decoration:underline">Open in ${escapeHtml(t.assetId)} Wallet</a></p>`
        : '';
      extraBlocks.push(
        `<div style="margin-top:10px;padding-top:10px;border-top:1px solid ${border}">` +
        `<p style="margin:0 0 4px;font-size:13px"><strong>${escapeHtml(t.assetId)}</strong> &middot; ${escapeHtml(tNet.name)}</p>` +
        contractLine +
        tagLine +
        memoLine +
        amtLine +
        `<code style="display:block;padding:8px;border-radius:8px;background:${isLight ? '#eef4f5' : '#081418'};border:1px solid ${border};user-select:all;word-break:break-all;font-size:12px">${escapeHtml(tv.normalizedAddress)}</code>` +
        uriLine +
        `</div>`
      );
    }
    if (extraBlocks.length > 0) {
      extraTargetsHtml = `<details style="margin-top:12px"><summary>Additional Supported Cryptocurrencies (${extraBlocks.length})</summary>${extraBlocks.join('')}</details>`;
    }
  }

  const standaloneHtmlFile = `${htmlHead(standaloneCsp, `Support ${safeName} (${safeAsset}) — GhosTip Standalone`)}
<style>
:root{color-scheme:${isLight ? 'light' : 'dark'};font-family:system-ui,-apple-system,Segoe UI,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:${isLight ? '#f4f8f8' : '#091317'};color:${fg}}
main{width:100%;max-width:440px;background:${bg};border:1px solid ${border};border-radius:16px;padding:24px;box-sizing:border-box}
h1{font-size:22px;margin:0 0 6px}
.muted{color:${muted};font-size:13px;margin:6px 0}
.box{background:${isLight ? '#eef4f5' : '#081418'};border:1px solid ${border};border-radius:10px;padding:12px;margin:12px 0;word-break:break-all;font-family:ui-monospace,monospace;font-size:13px;user-select:all}
.btn{display:inline-block;width:100%;box-sizing:border-box;text-align:center;padding:12px 16px;border-radius:10px;border:1px solid ${accentColor};background:${accentColor};color:${buttonInk};font:700 14px/1.2 system-ui,sans-serif;text-decoration:none;cursor:pointer;margin-top:8px}
.btn.sec{background:transparent;color:${fg};border-color:${border}}
.warn{border-left:3px solid #b4a35a;padding:10px 12px;background:${isLight ? '#fdf9ec' : '#1f251b'};font-size:12px;margin-top:12px}
</style>
</head>
<body>
<main>
  <p class="muted" style="letter-spacing:.12em;text-transform:uppercase;font-size:11px;font-weight:700">GhosTip · Non-Custodial · Offline Standalone</p>
  <h1>Support ${safeName}</h1>
  ${signedProfileNotice}
  ${safeBio ? `<p class="muted">${safeBio}</p>` : ''}
  <p class="muted"><strong>Asset:</strong> ${safeAsset} &middot; <strong>Network:</strong> ${safeNetName}</p>
  ${safeContract ? labelledRow('class="muted"', `${escapeHtml(pair.namespace.toUpperCase())} contract/mint (${REGISTRY_CHECK_NOTE})`, safeContract) : ''}
  ${destinationTag !== undefined ? labelledRow('class="warn"', 'Required Destination Tag', escapeHtml(String(destinationTag))) : ''}
  ${renderedMemo ? labelledRow('class="warn"', 'Memo', escapeHtmlText(renderedMemo)) : ''}
  ${paymentReq.copyFallbackRequired ? labelledRow('class="muted"', 'Suggested Amount', `${escapeHtml(amountDecimal)} ${safeAsset}`) : ''}
  ${qrSvg ? `<div style="margin:14px 0">${qrSvg}</div>` : ''}
  ${qrCaption ? `<p class="muted">${qrCaption}</p>` : ''}
  ${qrNotice ? `<p class="warn">${qrNotice}</p>` : ''}
  <p class="muted">Public receiving address:</p>
  <div id="addr" class="box">${safeAddr}</div>
  <button id="copy-btn" class="btn" type="button">Copy public address</button>
  ${paymentReq.uri && !paymentReq.copyFallbackRequired ? `<a class="btn sec" href="${escapeHtml(paymentReq.uri)}" ${LINK_PRIVACY_ATTRS}>Open in ${safeAsset} Wallet</a>` : ''}
  <p id="copy-status" role="status" class="muted" aria-live="polite"></p>
  <noscript><p class="warn">JavaScript is disabled (e.g., Tor Browser Safest mode). ${qrSvg ? 'Select and copy the address above or scan the QR code' : 'Select and copy the address (and the destination tag or memo, if shown) above'}; all payment details remain usable without JavaScript.</p></noscript>
  ${extraTargetsHtml}
  <div class="warn"><strong>Security check:</strong> Zero remote scripts, zero trackers, zero network calls. Always verify the exact network, contract, and every address character in your own wallet before signing. ${handoffNote}</div>
</main>
<script>${inlineScript}</script>
</body>
</html>`;

  // Mode 8: Printable QR Poster HTML
  const printableQrPosterHtml = `${htmlHead(`${CSP_DENY_FETCH}; style-src 'unsafe-inline'; img-src data:`, `Printable Crypto Support Poster — ${safeName}`)}
<style>
body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:32px;color:#111;background:#fff;text-align:center}
.poster{max-width:520px;margin:auto;border:2px solid #111;border-radius:16px;padding:28px}
.qr{display:flex;justify-content:center;margin:20px 0}
code{display:block;padding:12px;background:#f3f5f5;border:1px solid #bbb;border-radius:8px;word-break:break-all;font-size:13px}
@media print{body{padding:0}.poster{border:2px solid #000}}
</style>
</head>
<body>
<div class="poster">
  <p style="letter-spacing:.14em;font-size:12px;text-transform:uppercase">Direct Non-Custodial Crypto Support</p>
  <h1 style="margin:6px 0">${safeName}</h1>
  <p><strong>${safeAsset}</strong> on <strong>${safeNetName}</strong></p>
  ${safeContract ? `<p style="font-size:12px">Contract/mint (${REGISTRY_CHECK_NOTE}): <code>${safeContract}</code></p>` : ''}
  ${destinationTag !== undefined ? labelledRow('style="font-size:13px"', 'Required Destination Tag', escapeHtml(String(destinationTag)), false) : ''}
  ${renderedMemo ? labelledRow('style="font-size:13px"', 'Memo', escapeHtmlText(renderedMemo)) : ''}
  ${paymentReq.copyFallbackRequired ? labelledRow('style="font-size:13px"', 'Suggested Amount', `${escapeHtml(amountDecimal)} ${safeAsset}`) : ''}
  ${qrSvg ? `<div class="qr">${qrSvg}</div>` : ''}
  ${qrCaption ? `<p style="font-size:12px;color:#333">${qrCaption}</p>` : ''}
  ${qrNotice ? `<p style="font-size:13px;color:#222">${qrNotice}</p>` : ''}
  <code>${safeAddr}</code>
  <p style="font-size:11px;color:#444;margin-top:14px">Verify the network and address characters in your wallet before sending. Generated offline with GhosTip.</p>
  <p style="font-size:11px;color:#444;margin-top:8px">${handoffNote}</p>
</div>
</body>
</html>`;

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
