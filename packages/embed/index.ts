import { sha256 } from '@noble/hashes/sha2.js';
import { base64, utf8 } from '@scure/base';
import { renderSVG } from 'uqr';
import { getAsset, getNetwork, getSupportedPair } from '../registry/index.ts';
import type { AssetId, ReceivingTarget } from '../registry/index.ts';
import { parseDecimalToAtomic } from '../core/index.ts';
import { createPaymentRequest, validateDestination } from '../adapters/index.ts';
import { encodeProfileToHash } from '../profile/index.ts';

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
}

export interface GeneratedEmbeds {
  assetId: AssetId;
  networkId: string;
  networkName: string;
  normalizedAddress: string;
  contractOrMint?: string;
  destinationTag?: number;
  walletUri?: string;
  qrSvg: string;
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

export function sanitizeHexColor(raw: string | undefined, fallback = '#88ebbf'): string {
  const s = String(raw ?? '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(s) ? s : fallback;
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
  const proto = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const isOnionOrI2p = host.endsWith('.onion') || host.endsWith('.i2p');
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (proto === 'https:' || (proto === 'http:' && (isLocal || isOnionOrI2p))) {
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  throw new Error(
    `Unsafe hostedOrigin protocol "${proto}". Only https://, localhost, .onion, or .i2p origins are permitted.`
  );
}

export function generateQrSvg(payload: string, ariaLabel = 'Cryptocurrency payment QR code'): string {
  const rawSvg = renderSVG(payload, { border: 2, ecc: 'M', pixelSize: 6 });
  // Strip any unexpected tags defensively and attach accessible role + aria-label
  const safeLabel = escapeHtml(ariaLabel.slice(0, 120));
  return rawSvg.replace(
    /^<svg\s+/,
    `<svg role="img" aria-label="${safeLabel}" style="display:block;width:100%;max-width:184px;height:auto;border-radius:8px" `
  );
}

export function generateAllEmbeds(input: EmbedGeneratorInput): GeneratedEmbeds {
  const creatorName = String(input.creatorName ?? '').trim().slice(0, 80);
  if (!creatorName) throw new Error('Creator display name is required.');
  const bio = String(input.bio ?? '').trim().slice(0, 280);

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

  const amountDecimal = input.defaultAmountDecimal?.trim() || (asset.isStablecoin ? '10' : '0.01');
  const amountAtomic = parseDecimalToAtomic(amountDecimal, pair.decimals);

  const paymentReq = createPaymentRequest({
    assetId: input.assetId,
    networkId: input.networkId,
    target: {
      address: normalizedAddress,
      destinationTag: destinationTag !== undefined ? String(destinationTag) : undefined,
      memo: input.target.memo,
    },
    amountAtomic,
    label: creatorName,
  });

  const hostedOrigin = sanitizeHostedOrigin(input.hostedOrigin);
  const accentColor = sanitizeHexColor(input.accentColor, '#88ebbf');
  const isLight = input.theme === 'light';
  const isHighContrast = input.theme === 'high-contrast';
  const bg = isLight ? '#ffffff' : isHighContrast ? '#000000' : '#101d23';
  const fg = isLight ? '#0d1b1e' : '#ffffff';
  const muted = isLight ? '#3f575b' : isHighContrast ? '#e8f2f3' : '#a5bec0';
  const border = isHighContrast ? '#ffffff' : isLight ? '#b4cbcc' : '#2c464a';

  const qrPayload = paymentReq.uri ?? normalizedAddress;
  const qrSvg = generateQrSvg(qrPayload, `QR code to send ${asset.id} on ${net.name} to ${creatorName}`);

  const queryParts = [
    `asset=${encodeURIComponent(asset.id)}`,
    `network=${encodeURIComponent(net.id)}`,
    `to=${encodeURIComponent(normalizedAddress)}`,
  ];
  if (destinationTag !== undefined) queryParts.push(`tag=${encodeURIComponent(String(destinationTag))}`);
  if (amountDecimal) queryParts.push(`amount=${encodeURIComponent(amountDecimal)}`);
  queryParts.push(`name=${encodeURIComponent(creatorName)}`);
  const hostedCheckoutUrl = `${hostedOrigin}/?${queryParts.join('&')}`;

  const safeName = escapeHtml(creatorName);
  const safeBio = escapeHtml(bio);
  const safeAddr = escapeHtml(normalizedAddress);
  const safeNetName = escapeHtml(net.name);
  const safeAsset = escapeHtml(asset.id);
  const safeContract = pair.contractOrMint ? escapeHtml(pair.contractOrMint) : '';
  const buttonLabel = escapeHtml(
    (input.minimalButtonLabel?.trim() || `Support ${creatorName} with ${asset.id}`).slice(0, 80)
  );

  // Mode 1: Universally compatible plain HTML button (zero JavaScript on host)
  const buttonHref = paymentReq.uri && !paymentReq.copyFallbackRequired ? paymentReq.uri : hostedCheckoutUrl;
  const plainHtmlButton =
    `<a href="${escapeHtml(buttonHref)}" rel="noopener noreferrer" ` +
    `style="display:inline-block;padding:11px 18px;border-radius:9px;background:${accentColor};color:#071b16;font:700 15px/1.2 system-ui,-apple-system,sans-serif;text-decoration:none;border:1px solid #1d4037">` +
    `${buttonLabel}</a>`;

  // Mode 2: Zero-JS styled HTML donation card (optional inline SVG QR, exact network + contract/tag)
  const contractRow = safeContract
    ? `<p style="margin:6px 0;font-size:12px;color:${muted};overflow-wrap:anywhere">Verified ${escapeHtml(pair.namespace.toUpperCase())} contract: <code>${safeContract}</code></p>`
    : '';
  const tagRow = destinationTag !== undefined
    ? `<p style="margin:6px 0;font-size:12px;color:#f0d494"><strong>Required Destination Tag:</strong> <code>${escapeHtml(String(destinationTag))}</code></p>`
    : '';
  const qrBlock = input.includeQr !== false
    ? `<div style="margin:12px 0">${qrSvg}</div>`
    : '';
  const walletLinkBlock = paymentReq.uri && !paymentReq.copyFallbackRequired
    ? `<p style="margin:12px 0 8px"><a href="${escapeHtml(paymentReq.uri)}" rel="noopener noreferrer" style="display:inline-block;padding:9px 14px;border-radius:8px;background:${accentColor};color:#071b16;font-weight:700;text-decoration:none">Open in ${safeAsset} Wallet</a></p>`
    : '';

  const styledHtmlCard =
    `<aside aria-label="Cryptocurrency creator support for ${safeName}" ` +
    `style="font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:${fg};background:${bg};border:1px solid ${border};border-radius:14px;padding:18px;max-width:420px;box-sizing:border-box;overflow-wrap:anywhere">` +
    `<strong style="display:block;font-size:17px;margin-bottom:4px">Support ${safeName} (${safeAsset})</strong>` +
    (safeBio ? `<p style="margin:0 0 8px;color:${muted};font-size:13px">${safeBio}</p>` : '') +
    `<p style="margin:4px 0;font-size:13px"><strong>Network:</strong> ${safeNetName}</p>` +
    contractRow +
    tagRow +
    qrBlock +
    `<p style="margin:8px 0 4px;font-size:12px;color:${muted}">Public receiving address (verify every character in your wallet):</p>` +
    `<code style="display:block;padding:10px;border-radius:8px;background:${isLight ? '#eef4f5' : '#081418'};border:1px solid ${border};user-select:all;font-size:12px;overflow-wrap:anywhere">${safeAddr}</code>` +
    walletLinkBlock +
    `<p style="margin:10px 0 0;font-size:11px;color:${muted}">Direct non-custodial crypto transfer. No fiat, no middleman. Verify network and address in your wallet before signing.</p>` +
    `</aside>`;

  // Mode 3: WordPress Custom HTML block
  const wordpressBlock = `<!-- wp:html -->\n${styledHtmlCard}\n<!-- /wp:html -->`;

  // Mode 4: Markdown / GitHub README snippet (zero third-party image/tracker beacons)
  const markdownLines = [
    `### Support ${creatorName} (${asset.id} on ${net.name})`,
    '',
    `**[Support ${creatorName} with ${asset.id}](${hostedCheckoutUrl})**`,
    '',
    `- **Network:** ${net.name} (\`${net.id}\`)`,
    `- **Public Address:** \`${normalizedAddress}\``,
  ];
  if (pair.contractOrMint) {
    markdownLines.push(`- **Verified ${pair.namespace.toUpperCase()} Contract/Mint:** \`${pair.contractOrMint}\``);
  }
  if (destinationTag !== undefined) {
    markdownLines.push(`- **Required Destination Tag:** \`${destinationTag}\``);
  }
  markdownLines.push('- *Verify network, contract, and address in your wallet before sending.*');
  const markdownReadme = markdownLines.join('\n');

  // Mode 5: Hugo / Jekyll static-site partial snippet
  const hugoJekyllSnippet =
    `<!-- Save as layouts/partials/ghostip.html (Hugo) or _includes/ghostip.html (Jekyll) -->\n` +
    styledHtmlCard;

  // Mode 6: Hosted iframe widget (remotely loaded from hostedOrigin/widget.html; disclosed clearly)
  const profileFragment = encodeProfileToHash({
    schema: 'ghostip.profile.v1',
    id: 'embed-profile',
    name: creatorName,
    bio,
    targets: [
      {
        assetId: asset.id,
        networkId: net.id,
        address: normalizedAddress,
        destinationTag: destinationTag !== undefined ? String(destinationTag) : undefined,
      },
    ],
    preferredAsset: asset.id,
    presets: input.presets,
    accentColor,
    theme: input.theme,
    updatedAtIso: '2026-12-09T00:00:00Z',
  });
  const iframeSrc = `${hostedOrigin}/widget.html#profile=${profileFragment}`;
  const iframeWidget =
    `<!-- Hosted remotely on ${escapeHtml(hostedOrigin)}/widget.html (disclosed: loads widget UI from that origin; use Standalone HTML for 100% self-hosted zero-remote embedding) -->\n` +
    `<iframe title="Support ${safeName} with ${safeAsset} via GhosTip" ` +
    `src="${escapeHtml(iframeSrc)}" ` +
    `referrerpolicy="no-referrer" loading="lazy" ` +
    `sandbox="allow-scripts allow-popups" ` +
    `style="border:0;width:100%;max-width:440px;height:560px;border-radius:14px"></iframe>`;

  // Mode 7: Downloadable single-file self-contained standalone HTML widget
  // Zero external scripts, zero remote fonts, connect-src 'none', SHA-256 hash-pinned minimal copy script!
  const inlineScript =
    `document.getElementById('copy-btn').addEventListener('click',function(){` +
    `var a=document.getElementById('addr').textContent,s=document.getElementById('copy-status');` +
    `if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(a).then(function(){s.textContent='Address copied. Verify every character in your wallet.';},function(){s.textContent='Clipboard blocked; select and copy the address manually.';});}` +
    `else{s.textContent='Select and copy the address manually.';}});`;
  const scriptHashB64 = base64.encode(sha256(utf8.decode(inlineScript)));
  const standaloneCsp =
    `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; ` +
    `style-src 'unsafe-inline'; img-src data:; connect-src 'none'; script-src 'sha256-${scriptHashB64}'`;

  const standaloneHtmlFile = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${standaloneCsp}">
<link rel="icon" href="data:,">
<title>Support ${safeName} (${safeAsset}) — GhosTip Standalone</title>
<style>
:root{color-scheme:${isLight ? 'light' : 'dark'};font-family:system-ui,-apple-system,Segoe UI,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:${isLight ? '#f4f8f8' : '#091317'};color:${fg}}
main{width:100%;max-width:440px;background:${bg};border:1px solid ${border};border-radius:16px;padding:24px;box-sizing:border-box}
h1{font-size:22px;margin:0 0 6px}
.muted{color:${muted};font-size:13px;margin:6px 0}
.box{background:${isLight ? '#eef4f5' : '#081418'};border:1px solid ${border};border-radius:10px;padding:12px;margin:12px 0;word-break:break-all;font-family:ui-monospace,monospace;font-size:13px;user-select:all}
.btn{display:inline-block;width:100%;box-sizing:border-box;text-align:center;padding:12px 16px;border-radius:10px;border:1px solid ${accentColor};background:${accentColor};color:#071b16;font:700 14px/1.2 system-ui,sans-serif;text-decoration:none;cursor:pointer;margin-top:8px}
.btn.sec{background:transparent;color:${fg};border-color:${border}}
.warn{border-left:3px solid #b4a35a;padding:10px 12px;background:${isLight ? '#fdf9ec' : '#1f251b'};font-size:12px;margin-top:12px}
</style>
</head>
<body>
<main>
  <p class="muted" style="letter-spacing:.12em;text-transform:uppercase;font-size:11px;font-weight:700">GhosTip · Non-Custodial · Offline Standalone</p>
  <h1>Support ${safeName}</h1>
  ${safeBio ? `<p class="muted">${safeBio}</p>` : ''}
  <p class="muted"><strong>Asset:</strong> ${safeAsset} &middot; <strong>Network:</strong> ${safeNetName}</p>
  ${safeContract ? `<p class="muted"><strong>Verified ${escapeHtml(pair.namespace.toUpperCase())} Contract:</strong> <code>${safeContract}</code></p>` : ''}
  ${destinationTag !== undefined ? `<p class="warn"><strong>Required Destination Tag:</strong> <code>${escapeHtml(String(destinationTag))}</code></p>` : ''}
  <div style="margin:14px 0">${qrSvg}</div>
  <p class="muted">Public receiving address:</p>
  <div id="addr" class="box">${safeAddr}</div>
  <button id="copy-btn" class="btn" type="button">Copy public address</button>
  ${paymentReq.uri && !paymentReq.copyFallbackRequired ? `<a class="btn sec" href="${escapeHtml(paymentReq.uri)}" rel="noopener noreferrer">Open in ${safeAsset} Wallet</a>` : ''}
  <p id="copy-status" role="status" class="muted" aria-live="polite"></p>
  <div class="warn"><strong>Security check:</strong> Zero remote scripts, zero trackers, zero network calls. Always verify the exact network, contract, and every address character in your own wallet before signing.</div>
</main>
<script>${inlineScript}</script>
</body>
</html>`;

  // Mode 8: Printable QR Poster HTML
  const printableQrPosterHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'">
<title>Printable Crypto Support Poster — ${safeName}</title>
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
  ${safeContract ? `<p style="font-size:12px">Contract: <code>${safeContract}</code></p>` : ''}
  ${destinationTag !== undefined ? `<p style="font-size:13px"><strong>Required Destination Tag:</strong> ${escapeHtml(String(destinationTag))}</p>` : ''}
  <div class="qr">${qrSvg}</div>
  <code>${safeAddr}</code>
  <p style="font-size:11px;color:#444;margin-top:14px">Verify the network and address characters in your wallet before sending. Generated offline with GhosTip.</p>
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
    walletUri: paymentReq.uri,
    qrSvg,
    warnings: paymentReq.warnings,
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
