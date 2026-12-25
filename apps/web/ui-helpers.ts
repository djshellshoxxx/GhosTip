/**
 * Shared, dependency-free UI helpers for the studio/checkout app and embeddable widget.
 * Zero network calls, zero innerHTML.
 */
import { QR_ADDRESS_ONLY_CAPTION, type QrPlan } from '../../packages/embed/index.ts';
import { classifyEip1193Error } from '../../packages/adapters/index.ts';
import { assertSafeSvgMarkup } from './guards.ts';

export type StatusKind = 'ok' | 'err' | 'info' | 'muted';

const ST = ' small-text';
const STATUS_CLASS: Readonly<Record<StatusKind, string>> = Object.freeze({
  ok: 'banner-ok' + ST,
  err: 'banner-err' + ST,
  info: 'notice' + ST,
  muted: 'muted' + ST,
});

const mkEl = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};
const setAttr = (e: Element, k: string, v: string): void => e.setAttribute(k, v);
const writeStatus = (el: HTMLElement, kind: StatusKind, text: string): void => {
  el.className = STATUS_CLASS[kind];
  el.textContent = text;
};

const manualBoxes = new WeakMap<HTMLElement, HTMLElement>();

export function clearManualCopy(statusEl: HTMLElement): void {
  manualBoxes.get(statusEl)?.remove();
  manualBoxes.delete(statusEl);
}

export function setInvalid(el: Element, invalid = true): void {
  if (invalid) setAttr(el, 'aria-invalid', 'true');
  else el.removeAttribute('aria-invalid');
}

export function setStatus(el: HTMLElement, kind: StatusKind, text: string): void {
  clearManualCopy(el);
  writeStatus(el, kind, text);
}

interface TrustedTypesLike {
  createPolicy(name: string, rules: { createHTML: (input: string) => string }): { createHTML(input: string): unknown };
}
let svgPolicy: { createHTML(input: string): unknown } | null | undefined;

function toParserInput(markup: string): string {
  if (svgPolicy === undefined) {
    svgPolicy = null;
    const tt = (globalThis as unknown as { trustedTypes?: TrustedTypesLike }).trustedTypes;
    if (tt?.createPolicy) {
      try {
        svgPolicy = tt.createPolicy('ghostip-svg', {
          createHTML: (input: string) => { assertSafeSvgMarkup(input); return input; },
        });
      } catch {
        svgPolicy = null;
      }
    }
  }
  return svgPolicy ? (svgPolicy.createHTML(markup) as unknown as string) : markup;
}

export function mountSafeSvg(container: HTMLElement, svgMarkup: string): void {
  container.replaceChildren();
  const clean = svgMarkup.replace(/\sstyle="[^"]*"/gi, '');
  let doc: Document;
  try {
    assertSafeSvgMarkup(clean);
    doc = new DOMParser().parseFromString(toParserInput(clean), 'image/svg+xml');
  } catch {
    return;
  }
  const root = doc.documentElement;
  if (!root || root.nodeName.toLowerCase() !== 'svg') return;
  root.removeAttribute('style');
  for (const el of Array.from(root.querySelectorAll('*'))) {
    if (el.tagName.toLowerCase() === 'script') { el.remove(); continue; }
    el.removeAttribute('style');
    for (const attr of Array.from(el.attributes)) {
      if (attr.name.toLowerCase().startsWith('on')) el.removeAttribute(attr.name);
    }
  }
  container.appendChild(document.importNode(root, true));
}

export interface Capabilities {
  secureContext: boolean;
  clipboardApi: boolean;
  subtleCrypto: boolean;
  randomValues: boolean;
  indexedDb: boolean;
}

function probe<T>(read: () => T, fallback: T): T {
  try { return read(); } catch { return fallback; }
}

interface ClipboardAdapter {
  available(): boolean;
  write(text: string): Promise<void>;
}
let clipboardAdapter: ClipboardAdapter | undefined;

export function registerClipboard(adapter: ClipboardAdapter): void {
  clipboardAdapter = adapter;
}

export function detectCapabilities(): Capabilities {
  const secure = probe(() => typeof window !== 'undefined' && window.isSecureContext === true, false);
  return {
    secureContext: secure,
    clipboardApi: secure && probe(() => clipboardAdapter?.available() === true, false),
    subtleCrypto: probe(() => typeof globalThis.crypto?.subtle?.importKey === 'function', false),
    randomValues: probe(() => typeof globalThis.crypto?.getRandomValues === 'function', false),
    indexedDb: probe(() => Reflect.get(globalThis, 'indexedDB') != null, false),
  };
}

export const copyShortcutHint = (): string =>
  'press Ctrl+C (Cmd+C on a Mac) to copy; on a phone, long-press the selected text and tap Copy';

export function selectElementText(el: HTMLElement): void {
  try {
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      el.focus({ preventScroll: false });
      el.select();
      el.setSelectionRange?.(0, el.value.length);
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(range);
  } catch { /* locked-down browser */ }
}

const legacyExecCopy = (): boolean => probe(() => typeof document.execCommand === 'function' && document.execCommand('copy'), false);

export type CopyResult = 'copied' | 'fallback' | 'selected';

function showManualCopy(after: HTMLElement, text: string, subject: string): void {
  clearManualCopy(after);
  const box = mkEl(/[\r\n]/.test(text) ? 'textarea' : 'input', 'mono-input');
  if (box instanceof HTMLInputElement) box.type = 'text';
  box.readOnly = true;
  box.value = text;
  for (const [k, v] of [['data-copy-manual', ''], ['aria-label', `${subject} to copy`], ['spellcheck', 'false'], ['autocomplete', 'off']] as const) {
    setAttr(box, k, v);
  }
  after.after(box);
  manualBoxes.set(after, box);
  selectElementText(box);
}

export async function copyText(
  text: string,
  selectTarget: HTMLElement,
  manualAfter: HTMLElement = selectTarget,
  subject = 'text'
): Promise<CopyResult> {
  if (detectCapabilities().clipboardApi) {
    try { await clipboardAdapter?.write(text); return 'copied'; } catch { /* fall through */ }
  }
  selectElementText(selectTarget);
  const sel = window.getSelection?.()?.toString() ?? '';
  const match =
    selectTarget instanceof HTMLInputElement || selectTarget instanceof HTMLTextAreaElement
      ? selectTarget.value === text
      : sel.replace(/\s+/g, '') === text.replace(/\s+/g, '');
  if (match) return legacyExecCopy() ? 'fallback' : 'selected';
  const before = document.activeElement;
  const scratch = mkEl('textarea', 'sr-only');
  scratch.value = text;
  setAttr(scratch, 'readonly', '');
  setAttr(scratch, 'aria-hidden', 'true');
  scratch.tabIndex = -1;
  document.body.appendChild(scratch);
  scratch.select();
  const ok = legacyExecCopy();
  scratch.remove();
  if (before instanceof HTMLElement) before.focus({ preventScroll: true });
  showManualCopy(manualAfter, text, subject);
  return ok ? 'fallback' : 'selected';
}

export async function copyWithFeedback(
  text: string,
  selectTarget: HTMLElement,
  statusEl: HTMLElement,
  okMsg: string,
  subject = 'text',
  extra = ''
): Promise<CopyResult> {
  clearManualCopy(statusEl);
  const result = await copyText(text, selectTarget, statusEl, subject);
  const tail = extra ? ` ${extra}` : '';
  if (result === 'copied') { writeStatus(statusEl, 'ok', okMsg + tail); return result; }
  const why = detectCapabilities().secureContext
    ? 'Your browser blocked automatic copying.'
    : 'This page is not in a secure context (https), so the browser blocks the Copy button. That is normal on I2P.';
  writeStatus(
    statusEl,
    'info',
    `Clipboard blocked; ${subject} selected${manualBoxes.has(statusEl) ? ' in the box below' : ''}. ${why}${result === 'fallback' ? ' A fallback copy was also sent, so it may already be on your clipboard.' : ''} If pasting gives nothing: ${copyShortcutHint()}.${tail}`
  );
  return result;
}

let politeRegion: HTMLElement | null = null;
let assertiveRegion: HTMLElement | null = null;

function makeRegion(id: string, role: 'status' | 'alert'): HTMLElement {
  const existing = document.getElementById(id);
  if (existing) return existing;
  const d = mkEl('div', 'sr-only');
  d.id = id;
  setAttr(d, 'role', role);
  setAttr(d, 'aria-atomic', 'true');
  document.body.appendChild(d);
  return d;
}

export function announce(message: string, assertive = false): void {
  const region = assertive ? assertiveRegion : politeRegion;
  if (!region) return;
  region.textContent = '';
  window.setTimeout(() => { region.textContent = message; }, 60);
}

export function watchStatusRegions(root: ParentNode = document): void {
  politeRegion = makeRegion('a11y-live-polite', 'status');
  assertiveRegion = makeRegion('a11y-live-assertive', 'alert');
  if (typeof MutationObserver !== 'function') return;
  const timers = new Map<Element, number>();
  const lastDeb = new WeakMap<Element, string>();

  const flush = (host: HTMLElement) => {
    timers.delete(host);
    const msg = (host.textContent ?? '').replace(/\s+/g, ' ').trim();
    if (!msg) { lastDeb.delete(host); return; }
    const deb = host.dataset.status === 'debounce';
    if (deb) {
      if (lastDeb.get(host) === msg) return;
      lastDeb.set(host, msg);
    } else {
      for (const [el, timer] of timers) {
        if ((el as HTMLElement).dataset.status === 'debounce') { window.clearTimeout(timer); timers.delete(el); }
      }
    }
    announce(msg, !deb && host.classList.contains('banner-err'));
  };

  const obs = new MutationObserver((records) => {
    const hosts = new Set<HTMLElement>();
    for (const r of records) {
      const host = (r.target instanceof HTMLElement ? r.target : r.target.parentElement)?.closest<HTMLElement>('[data-status]');
      if (host) hosts.add(host);
    }
    for (const host of hosts) {
      const prev = timers.get(host);
      if (prev !== undefined) window.clearTimeout(prev);
      timers.set(host, window.setTimeout(() => flush(host), host.dataset.status === 'debounce' ? 700 : 0));
    }
  });
  for (const el of Array.from(root.querySelectorAll<HTMLElement>('[data-status]'))) {
    obs.observe(el, { childList: true, characterData: true, subtree: true });
  }
}

const NOTHING_SENT = ' Nothing was sent.';
const CHECK_TWICE = ' Check your wallet before trying again so you do not pay twice.';

export function explainWalletError(err: unknown, networkName: string, fallback: string): string {
  const e = err as { code?: number | string; message?: string } | null;
  const msg = e && typeof e.message === 'string' ? e.message : '';
  if (/unsupported (solana|tron|evm) wallet provider/i.test(msg)) return msg;
  const c = classifyEip1193Error(err);
  if (c.category === 'USER_REJECTED' || e?.code === 'ACTION_REJECTED' || /user (rejected|denied|cancel)|rejected the request|cancell?ed/i.test(msg)) {
    return 'You cancelled the request in your wallet.' + NOTHING_SENT + ' Press the button again when you are ready.';
  }
  if (c.category === 'REQUEST_PENDING') {
    return 'A wallet request is already pending (-32002). Open your wallet extension popup to approve or reject it first.' + NOTHING_SENT;
  }
  if (c.category === 'CHAIN_NOT_ADDED') {
    return `Your wallet does not have ${networkName} added (4902). Add ${networkName} manually with your own trusted node, then retry.` + NOTHING_SENT;
  }
  if (c.category === 'UNAUTHORIZED') {
    return 'Account or method not authorized in your wallet (4100). Reconnect your wallet and try again.' + NOTHING_SENT;
  }
  if (c.category === 'UNSUPPORTED_METHOD') {
    return 'Your wallet does not support this method (4200). Use the payment URI/QR or Copy-and-Verify instead.' + NOTHING_SENT;
  }
  if (c.category === 'DISCONNECTED') return c.message + CHECK_TWICE;
  if (/unrecognized chain|chain mismatch|wrong network|not on the (right|correct) network|wallet_switchEthereumChain/i.test(msg)) {
    return `Your wallet is not on ${networkName}. Switch to ${networkName} in your wallet, then press the button again.${NOTHING_SENT} Original message: ${msg || 'chain mismatch'}`;
  }
  if (/no (eip-1193|solana|tronlink)?.*(wallet|provider)/i.test(msg)) {
    return 'No wallet was found in this browser. Use "Open in wallet" or copy the address into your wallet yourself.' + NOTHING_SENT;
  }
  return msg ? msg + CHECK_TWICE : fallback;
}

export interface NetworkBadge {
  text: string;
  testnet: boolean;
}

export const networkBadge = (testnet: boolean): NetworkBadge =>
  testnet ? { text: 'Testnet: play money, no real value', testnet: true } : { text: 'Mainnet: real money', testnet: false };

export const keyFingerprint = (keyHex: string): string => {
  const k = keyHex.toLowerCase();
  return k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k;
};

export const signatureAdvice = (fp: string): string =>
  `Signature valid for key ${fp}. This only proves the profile was signed by that key, not who owns it. Verify this key with the creator through a channel you trust (a call, or their own website) before you send money.`;

export function applyNetworkBadge(el: HTMLElement, badge: NetworkBadge): void {
  el.className = badge.testnet ? 'net-badge is-test' : 'net-badge';
  el.textContent = badge.text;
}

export interface ReviewRow {
  label: string;
  value: string;
  code?: boolean;
  badge?: NetworkBadge;
}

export function renderReviewList(dl: HTMLElement, rows: ReviewRow[], fine?: string): void {
  dl.replaceChildren();
  for (const row of rows) {
    const dd = mkEl('dd');
    dd.appendChild(row.code ? mkEl('code', '', row.value) : document.createTextNode(row.value));
    if (row.badge) {
      const b = mkEl('span');
      applyNetworkBadge(b, row.badge);
      dd.appendChild(document.createTextNode(' '));
      dd.appendChild(b);
    }
    dl.appendChild(mkEl('dt', '', row.label));
    dl.appendChild(dd);
  }
  if (fine) dl.appendChild(mkEl('dd', 'fine', fine));
}

export { NO_URI_NOTE, planQr, type QrPlan } from '../../packages/embed/index.ts';

export function showNoQr(box: HTMLElement, caption: HTMLElement, reason: string): void {
  box.replaceChildren(mkEl('span', STATUS_CLASS.muted, reason));
  caption.replaceChildren();
}

export function setQrCaption(caption: HTMLElement, payload: string, opts: { addressOnly: boolean; destinationTag?: string | number }): void {
  caption.replaceChildren(
    mkEl(
      'span',
      '',
      opts.addressOnly
        ? `${QR_ADDRESS_ONLY_CAPTION}${opts.destinationTag !== undefined ? ` The destination tag ${opts.destinationTag} is NOT inside it; enter it yourself.` : ''} Text version: `
        : 'Text version of this QR code (the payment link your wallet will read): '
    ),
    mkEl('code', '', payload)
  );
}

export function mountQr(box: HTMLElement, caption: HTMLElement, plan: QrPlan, svg: () => string, payload: string, destinationTag?: string | number): void {
  if (plan.kind === 'none') { showNoQr(box, caption, plan.reason); return; }
  mountSafeSvg(box, svg());
  const el = box.querySelector('svg');
  if (el) setAttr(el, 'aria-describedby', caption.id);
  setQrCaption(caption, payload, { addressOnly: plan.kind === 'address-only', destinationTag });
}
