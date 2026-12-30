/**
 * Shared, dependency-free UI helpers for the studio/checkout app and embeddable widget.
 * Zero network calls, zero innerHTML.
 */
import { QR_ADDRESS_ONLY_CAPTION, type QrPlan } from '../../packages/embed/index.ts';
import { classifyEip1193Error } from '../../packages/adapters/index.ts';
import { assertSafeSvgMarkup } from './guards.ts';

export type StatusKind = 'ok' | 'err' | 'info' | 'muted';

const statusCls = (k: StatusKind): string => ({ ok: 'banner-ok', err: 'banner-err', info: 'notice', muted: 'muted' }[k]) + ' small-text';

const doc = (): Document => document;
const win = (): Window => window;
const lc = (s: string): string => s.toLowerCase();
const isFn = (v: unknown): boolean => typeof v === 'function';
const isField = (e: unknown): e is HTMLInputElement | HTMLTextAreaElement =>
  e instanceof HTMLInputElement || e instanceof HTMLTextAreaElement;
const setAttr = (e: Element, k: string, v: string): void => e.setAttribute(k, v);
const rmAttr = (e: Element, k: string): void => e.removeAttribute(k);
const ap = (p: Node, ...ns: Node[]): void => { for (const n of ns) p.appendChild(n); };
const clr = (el: Element, ...ns: Node[]): void => el.replaceChildren(...ns);
const mkEl = <K extends keyof HTMLElementTagNameMap>(
  tag: K,
  cls?: string,
  text?: string,
  attrs?: ReadonlyArray<readonly [string, string]>
): HTMLElementTagNameMap[K] => {
  const e = doc().createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  if (attrs) for (const [k, v] of attrs) setAttr(e, k, v);
  return e;
};
const writeStatus = (el: HTMLElement, kind: StatusKind, text: string): void => {
  el.className = statusCls(kind);
  el.textContent = text;
};
const probe = <T>(read: () => T, fallback: T = false as T): T => {
  try { return read(); } catch { return fallback; }
};
const isSecure = (): boolean => probe(() => win().isSecureContext === true);

const manualBoxes = new WeakMap<HTMLElement, HTMLElement>();

export const clearManualCopy = (statusEl: HTMLElement): void => {
  manualBoxes.get(statusEl)?.remove();
  manualBoxes.delete(statusEl);
};

export const setInvalid = (el: Element, invalid = true): void =>
  invalid ? setAttr(el, 'aria-invalid', 'true') : rmAttr(el, 'aria-invalid');

export const setStatus = (el: HTMLElement, kind: StatusKind, text: string): void => {
  clearManualCopy(el);
  writeStatus(el, kind, text);
};

interface TrustedTypesLike {
  createPolicy(name: string, rules: { createHTML: (input: string) => string }): { createHTML(input: string): unknown };
}
let svgPolicy: { createHTML(input: string): unknown } | null | undefined;

const toParserInput = (markup: string): string => {
  if (svgPolicy === undefined) {
    svgPolicy = probe(
      () => (globalThis as { trustedTypes?: TrustedTypesLike }).trustedTypes?.createPolicy?.('ghostip-svg', {
        createHTML: (s) => (assertSafeSvgMarkup(s), s),
      }) ?? null,
      null
    );
  }
  return svgPolicy ? (svgPolicy.createHTML(markup) as string) : markup;
};

export function mountSafeSvg(container: HTMLElement, svgMarkup: string): void {
  clr(container);
  const clean = svgMarkup.replace(/\sstyle="[^"]*"/gi, '');
  const root = probe(() => {
    assertSafeSvgMarkup(clean);
    return new DOMParser().parseFromString(toParserInput(clean), 'image/svg+xml').documentElement;
  }, null);
  if (!root || lc(root.nodeName) !== 'svg') return;
  rmAttr(root, 'style');
  for (const el of [...root.querySelectorAll('*')]) {
    if (lc(el.tagName) === 'script') { el.remove(); continue; }
    rmAttr(el, 'style');
    for (const a of [...el.attributes]) if (lc(a.name).startsWith('on')) rmAttr(el, a.name);
  }
  ap(container, doc().importNode(root, true));
}

export interface Capabilities {
  secureContext: boolean;
  clipboardApi: boolean;
  subtleCrypto: boolean;
  randomValues: boolean;
  indexedDb: boolean;
}

interface ClipboardAdapter {
  available(): boolean;
  write(text: string): Promise<void>;
}
let clipboardAdapter: ClipboardAdapter | undefined;

export const registerClipboard = (adapter: ClipboardAdapter): void => { clipboardAdapter = adapter; };
const canClipboard = (): boolean => isSecure() && probe(() => clipboardAdapter?.available() === true);

export function detectCapabilities(): Capabilities {
  const cr = () => globalThis.crypto;
  return {
    secureContext: isSecure(),
    clipboardApi: canClipboard(),
    subtleCrypto: probe(() => isFn(cr()?.subtle?.importKey)),
    randomValues: probe(() => isFn(cr()?.getRandomValues)),
    indexedDb: probe(() => Reflect.get(globalThis, 'indexedDB') != null),
  };
}

export const copyShortcutHint = (): string =>
  'press Ctrl+C (Cmd+C on Mac) to copy; on phone, long-press and tap Copy';

export function selectElementText(el: HTMLElement): void {
  probe(() => {
    if (isField(el)) {
      el.focus({ preventScroll: false });
      el.select();
      el.setSelectionRange?.(0, el.value.length);
      return;
    }
    const r = doc().createRange();
    r.selectNodeContents(el);
    const s = win().getSelection();
    s?.removeAllRanges();
    s?.addRange(r);
  });
}

const legacyExecCopy = (): boolean => probe(() => isFn(doc().execCommand) && doc().execCommand('copy'));
const noWs = (s: string): string => s.replace(/\s+/g, '');

export type CopyResult = 'copied' | 'fallback' | 'selected';

function showManualCopy(after: HTMLElement, text: string, subject: string): void {
  clearManualCopy(after);
  const multi = /[\r\n]/.test(text);
  const box = mkEl(multi ? 'textarea' : 'input', 'mono-input', undefined, [
    ['data-copy-manual', ''], ['aria-label', `${subject} to copy`], ['spellcheck', 'false'], ['autocomplete', 'off'],
  ]);
  if (!multi) (box as HTMLInputElement).type = 'text';
  box.readOnly = true;
  box.value = text;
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
  if (canClipboard()) {
    try { await clipboardAdapter?.write(text); return 'copied'; } catch { /* fall through */ }
  }
  selectElementText(selectTarget);
  const match = isField(selectTarget)
    ? selectTarget.value === text
    : noWs(win().getSelection?.()?.toString() ?? '') === noWs(text);
  if (match) return legacyExecCopy() ? 'fallback' : 'selected';
  const d = doc();
  const before = d.activeElement;
  const scratch = mkEl('textarea', 'sr-only', undefined, [['readonly', ''], ['aria-hidden', 'true']]);
  scratch.value = text;
  scratch.tabIndex = -1;
  ap(d.body, scratch);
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
  const why = isSecure()
    ? 'Browser blocked automatic copy.'
    : 'Page is not in a secure context (https); Copy is blocked (normal on I2P).';
  writeStatus(
    statusEl,
    'info',
    `Clipboard blocked; ${subject} selected${manualBoxes.has(statusEl) ? ' in the box below' : ''}. ${why}${result === 'fallback' ? ' A fallback copy was also sent.' : ''} If pasting fails: ${copyShortcutHint()}.${tail}`
  );
  return result;
}

let politeRegion: HTMLElement | null = null;
let assertiveRegion: HTMLElement | null = null;
const isDeb = (el: HTMLElement): boolean => el.dataset.status === 'debounce';

function makeRegion(suffix: string, role: 'status' | 'alert'): HTMLElement {
  const id = 'a11y-live-' + suffix;
  const d = doc();
  const existing = d.getElementById(id);
  if (existing) return existing;
  const el = mkEl('div', 'sr-only', undefined, [['role', role], ['aria-atomic', 'true']]);
  el.id = id;
  ap(d.body, el);
  return el;
}

export function announce(message: string, assertive = false): void {
  const r = assertive ? assertiveRegion : politeRegion;
  if (!r) return;
  r.textContent = '';
  win().setTimeout(() => { r.textContent = message; }, 60);
}

export function watchStatusRegions(root: ParentNode = doc()): void {
  politeRegion = makeRegion('polite', 'status');
  assertiveRegion = makeRegion('assertive', 'alert');
  if (!isFn(globalThis.MutationObserver)) return;
  const DS = '[data-status]';
  const timers = new Map<HTMLElement, number>();
  const lastDeb = new WeakMap<Element, string>();
  const w = win();

  const flush = (host: HTMLElement) => {
    timers.delete(host);
    const msg = (host.textContent ?? '').replace(/\s+/g, ' ').trim();
    if (!msg) { lastDeb.delete(host); return; }
    const deb = isDeb(host);
    if (deb) {
      if (lastDeb.get(host) === msg) return;
      lastDeb.set(host, msg);
    } else {
      for (const [el, timer] of timers) if (isDeb(el)) { w.clearTimeout(timer); timers.delete(el); }
    }
    announce(msg, !deb && host.classList.contains('banner-err'));
  };

  const obs = new MutationObserver((records) => {
    const hosts = new Set<HTMLElement>();
    for (const { target: t } of records) {
      const h = (t instanceof HTMLElement ? t : t.parentElement)?.closest<HTMLElement>(DS);
      if (h) hosts.add(h);
    }
    for (const h of hosts) {
      w.clearTimeout(timers.get(h));
      timers.set(h, w.setTimeout(() => flush(h), isDeb(h) ? 700 : 0));
    }
  });
  for (const el of root.querySelectorAll<HTMLElement>(DS)) {
    obs.observe(el, { childList: true, characterData: true, subtree: true });
  }
}

const NOTHING_SENT = ' Nothing was sent.';
const CHECK_TWICE = ' Check your wallet before retrying so you do not pay twice.';

export function explainWalletError(err: unknown, networkName: string, fallback: string): string {
  const e = err as { code?: number | string; message?: string } | null;
  const msg = typeof e?.message === 'string' ? e.message : '';
  if (/unsupported (solana|tron|evm) wallet provider/i.test(msg)) return msg;
  const { code, message: cm } = classifyEip1193Error(err);
  if (code === 4001 || e?.code === 'ACTION_REJECTED' || /user (rejected|denied|cancel)|rejected the request|cancell?ed/i.test(msg)) {
    return 'You cancelled the wallet request.' + NOTHING_SENT;
  }
  if (code === -32002 || code === 4200) return cm + NOTHING_SENT;
  if (code === 4902) return `Wallet not on ${networkName}: ${cm}${NOTHING_SENT}`;
  if (code === 4100) return 'Account/method not authorized (4100). Reconnect and retry.' + NOTHING_SENT;
  if (code === 4900 || code === 4901) return cm + CHECK_TWICE;
  if (/unrecognized chain|chain mismatch|wrong network|not on the (right|correct) network|wallet_switchEthereumChain/i.test(msg)) {
    return `Wallet not on ${networkName}. Switch in your wallet and retry.${NOTHING_SENT} (${msg || 'chain mismatch'})`;
  }
  if (/no (eip-1193|solana|tronlink)?.*(wallet|provider)/i.test(msg)) {
    return 'No browser wallet found. Use "Open in wallet" or copy the address.' + NOTHING_SENT;
  }
  return msg ? msg + CHECK_TWICE : fallback;
}

export interface NetworkBadge {
  text: string;
  testnet: boolean;
}

export const networkBadge = (testnet: boolean): NetworkBadge => ({
  text: testnet ? 'Testnet: play money, no real value' : 'Mainnet: real money',
  testnet,
});

export const keyFingerprint = (keyHex: string): string => {
  const k = lc(keyHex);
  return k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k;
};

export const signatureAdvice = (fp: string): string =>
  `Signature valid for key ${fp}. Proves the profile was signed by that key, not who owns it. Verify this key with the creator independently before sending.`;

export const applyNetworkBadge = (el: HTMLElement, badge: NetworkBadge): void => {
  el.className = badge.testnet ? 'net-badge is-test' : 'net-badge';
  el.textContent = badge.text;
};

export interface ReviewRow {
  label: string;
  value: string;
  code?: boolean;
  badge?: NetworkBadge;
}

export function renderReviewList(dl: HTMLElement, rows: ReviewRow[], fine?: string): void {
  clr(dl);
  const tn = (s: string) => doc().createTextNode(s);
  for (const { label, value, code, badge } of rows) {
    const dd = mkEl('dd');
    ap(dd, code ? mkEl('code', '', value) : tn(value));
    if (badge) {
      const b = mkEl('span');
      applyNetworkBadge(b, badge);
      ap(dd, tn(' '), b);
    }
    ap(dl, mkEl('dt', '', label), dd);
  }
  if (fine) ap(dl, mkEl('dd', 'fine', fine));
}

export { NO_URI_NOTE, planQr, type QrPlan } from '../../packages/embed/index.ts';

export const showNoQr = (box: HTMLElement, caption: HTMLElement, reason: string): void => {
  clr(box, mkEl('span', statusCls('muted'), reason));
  clr(caption);
};

export function setQrCaption(caption: HTMLElement, payload: string, opts: { addressOnly: boolean; destinationTag?: string | number }): void {
  clr(
    caption,
    mkEl(
      'span',
      '',
      opts.addressOnly
        ? `${QR_ADDRESS_ONLY_CAPTION}${opts.destinationTag !== undefined ? ` Tag ${opts.destinationTag} is NOT inside; enter it yourself.` : ''} Text: `
        : 'QR text (payment link your wallet reads): '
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
