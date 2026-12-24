/**
 * Shared, dependency-free UI helpers for the studio/checkout app and the embeddable widget.
 *
 * - copyText():   Clipboard API (secure contexts) -> execCommand('copy') (works on plain-http I2P eepsites) -> manual select.
 * - announce():   two persistent visually-hidden live regions (polite `status`, assertive `alert`).
 * - watchStatusRegions(): mirrors visible `[data-status]` messages into those regions so every outcome is
 *                 spoken exactly once, errors assertively, successes politely.
 * - detectCapabilities(): secure-context / WebCrypto / IndexedDB / Clipboard feature detection.
 * Nothing here touches the network and nothing uses innerHTML.
 */

import { QR_ADDRESS_ONLY_CAPTION, type QrPlan } from '../../packages/embed/index.ts';
import { assertSafeSvgMarkup } from './guards.ts';

export type StatusKind = 'ok' | 'err' | 'info' | 'muted';

const STATUS_CLASS: Readonly<Record<StatusKind, string>> = Object.freeze({
  ok: 'banner-ok small-text',
  err: 'banner-err small-text',
  info: 'notice small-text',
  muted: 'muted small-text',
});

function writeStatus(el: HTMLElement, kind: StatusKind, text: string): void {
  el.className = STATUS_CLASS[kind];
  el.textContent = text;
}

/** Marks the box a failed copy leaves right after its status line (see showManualCopy); the CSS hooks onto it. */
const MANUAL_COPY_ATTR = 'data-copy-manual';

/** The manual-copy box currently shown for each status line (at most one per line). */
const manualBoxes = new WeakMap<HTMLElement, HTMLElement>();

/** Removes the manual-copy box that a failed copy put after `statusEl`, if there is one. */
export function clearManualCopy(statusEl: HTMLElement): void {
  manualBoxes.get(statusEl)?.remove();
  manualBoxes.delete(statusEl);
}

/** Any new message replaces the old one, so a box that still holds the previous value must go with it. */
/** Marks a form control as holding a bad value (or clears the mark) for assistive technology. */
export function setInvalid(el: Element, invalid = true): void {
  if (invalid) el.setAttribute('aria-invalid', 'true');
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

/**
 * The single DOM-parser sink in the app. Under a CSP with `require-trusted-types-for 'script'` the browser
 * only accepts TrustedHTML here, so markup goes through one named policy (`ghostip-svg`, usable with
 * `trusted-types ghostip-svg`). Browsers without Trusted Types (Firefox < 148, Tor Browser ESR) skip it.
 * The policy refuses anything that is not a plain <svg> document built from allow-listed elements.
 */
function toParserInput(markup: string): string {
  if (svgPolicy === undefined) {
    svgPolicy = null;
    const tt = (globalThis as unknown as { trustedTypes?: TrustedTypesLike }).trustedTypes;
    if (tt && typeof tt.createPolicy === 'function') {
      try {
        svgPolicy = tt.createPolicy('ghostip-svg', {
          createHTML: (input: string) => {
            // Structure (elements and attribute names), never label text: see assertSafeSvgMarkup.
            assertSafeSvgMarkup(input);
            return input;
          },
        });
      } catch {
        svgPolicy = null; // policy name already taken or blocked by the CSP trusted-types list
      }
    }
  }
  return svgPolicy ? (svgPolicy.createHTML(markup) as unknown as string) : markup;
}

export function mountSafeSvg(container: HTMLElement, svgMarkup: string): void {
  container.replaceChildren();
  const cleanMarkup = svgMarkup.replace(/\sstyle="[^"]*"/gi, '');
  let doc: Document;
  try {
    assertSafeSvgMarkup(cleanMarkup);
    doc = new DOMParser().parseFromString(toParserInput(cleanMarkup), 'image/svg+xml');
  } catch {
    return;
  }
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

// ---------------------------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------------------------

export interface Capabilities {
  /** window.isSecureContext (false on plain http:// except localhost, e.g. I2P eepsites). */
  secureContext: boolean;
  /** Async Clipboard API usable (secure context only). */
  clipboardApi: boolean;
  /** crypto.subtle usable (secure context only) - required for the encrypted vault & X25519/AES-GCM delivery. */
  subtleCrypto: boolean;
  indexedDb: boolean;
}

/** Property reads that may throw (Tor Safest / blocked-storage browsers make some getters throw SecurityError). */
function probe<T>(read: () => T, fallback: T): T {
  try {
    return read();
  } catch {
    return fallback;
  }
}

/**
 * The Clipboard API is registered by the two entry points (main.ts, widget.ts) so that the documented list of files
 * that touch it stays exactly those two; this module only decides *when* to use it and what to do when it is missing.
 */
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
    // Read by key (not by identifier) so a SecurityError getter is contained and this file never touches IndexedDB itself.
    indexedDb: probe(() => Reflect.get(globalThis, 'indexedDB') != null, false),
  };
}

// ---------------------------------------------------------------------------------------------
// Copy with graceful fallback
// ---------------------------------------------------------------------------------------------

/** Fixed text: no browser/OS sniffing, which would only add to the fingerprinting surface for a hint. */
export function copyShortcutHint(): string {
  return 'press Ctrl+C (Cmd+C on a Mac) to copy; on a phone, long-press the selected text and tap Copy';
}

export function selectElementText(el: HTMLElement): void {
  try {
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      el.focus({ preventScroll: false });
      el.select();
      el.setSelectionRange?.(0, el.value.length); // iOS Safari ignores select() on its own
      return;
    }
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = window.getSelection();
    sel?.removeAllRanges();
    sel?.addRange(range);
  } catch {
    // Selection can be blocked in locked-down browsers; the caller still reports "select manually".
  }
}

function legacyExecCopy(): boolean {
  try {
    return typeof document.execCommand === 'function' && document.execCommand('copy');
  } catch {
    return false;
  }
}

export type CopyResult = 'copied' | 'fallback' | 'selected';

/**
 * Puts exactly `text` in a visible read-only box right after `after` and selects it. Used when the element the caller
 * pointed at holds more than the value (an amount inside a payment URI, a tag inside "Required Destination Tag: 12"):
 * selecting that element would make Ctrl+C copy the wrong thing while the message claims the value is selected.
 */
function showManualCopy(after: HTMLElement, text: string, subject: string): void {
  clearManualCopy(after);
  const box = document.createElement(/[\r\n]/.test(text) ? 'textarea' : 'input');
  if (box instanceof HTMLInputElement) box.type = 'text';
  box.readOnly = true;
  box.value = text;
  box.className = 'mono-input';
  box.setAttribute(MANUAL_COPY_ATTR, '');
  box.setAttribute('aria-label', `${subject} to copy`);
  box.setAttribute('spellcheck', 'false');
  box.setAttribute('autocomplete', 'off');
  after.after(box);
  manualBoxes.set(after, box);
  selectElementText(box);
}

/**
 * Copies `text`. 'copied' = the Clipboard API confirmed. 'fallback' = only the legacy execCommand path reported
 * success (its return value is unreliable on some browsers, so the text is left selected too). 'selected' = the text
 * is highlighted for the user to copy manually: in `selectTarget` when that element holds exactly `text`, otherwise in
 * a read-only box shown after `manualAfter` (default: `selectTarget`). Must be called from a user gesture handler.
 */
export async function copyText(
  text: string,
  selectTarget: HTMLElement,
  manualAfter: HTMLElement = selectTarget,
  subject = 'text'
): Promise<CopyResult> {
  const caps = detectCapabilities();
  if (caps.clipboardApi) {
    try {
      await clipboardAdapter?.write(text);
      return 'copied';
    } catch {
      // Permission denied, document not focused, or blocked by policy: fall through.
    }
  }
  selectElementText(selectTarget);
  const sel = window.getSelection?.()?.toString() ?? '';
  const selectionMatches =
    selectTarget instanceof HTMLInputElement || selectTarget instanceof HTMLTextAreaElement
      ? selectTarget.value === text
      : sel.replace(/\s+/g, '') === text.replace(/\s+/g, '');
  if (selectionMatches) return legacyExecCopy() ? 'fallback' : 'selected';
  // The visible element does not contain exactly `text`: copy from a hidden scratch field, then offer the exact text.
  const before = document.activeElement;
  const scratch = document.createElement('textarea');
  scratch.value = text;
  scratch.setAttribute('readonly', '');
  scratch.setAttribute('aria-hidden', 'true');
  scratch.tabIndex = -1;
  scratch.className = 'sr-only';
  document.body.appendChild(scratch);
  scratch.select();
  const ok = legacyExecCopy();
  scratch.remove();
  // Removing a focused scratch field drops focus to <body>; hand it back so keyboard and screen-reader users stay put.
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
  /** Appended to the message whichever way the copy went (for example "This link contains the address ..."). */
  extra = ''
): Promise<CopyResult> {
  clearManualCopy(statusEl);
  const result = await copyText(text, selectTarget, statusEl, subject);
  const tail = extra ? ` ${extra}` : '';
  if (result === 'copied') {
    writeStatus(statusEl, 'ok', `${okMsg}${tail}`);
    return result;
  }
  const why = detectCapabilities().secureContext
    ? 'Your browser blocked automatic copying.'
    : 'This page is not in a secure context (https), so the browser blocks the Copy button. That is normal on I2P.';
  const tried = result === 'fallback' ? ' A fallback copy was also sent, so it may already be on your clipboard.' : '';
  const where = manualBoxes.has(statusEl) ? ' in the box below' : '';
  writeStatus(
    statusEl,
    'info',
    `Clipboard blocked; ${subject} selected${where}. ${why}${tried} If pasting gives nothing: ${copyShortcutHint()}.${tail}`
  );
  return result;
}

// ---------------------------------------------------------------------------------------------
// Live-region announcer
// ---------------------------------------------------------------------------------------------

let politeRegion: HTMLElement | null = null;
let assertiveRegion: HTMLElement | null = null;

function makeRegion(id: string, role: 'status' | 'alert'): HTMLElement {
  const existing = document.getElementById(id);
  if (existing) return existing;
  const d = document.createElement('div');
  d.id = id;
  d.className = 'sr-only';
  d.setAttribute('role', role);
  d.setAttribute('aria-atomic', 'true');
  document.body.appendChild(d);
  return d;
}

export function announce(message: string, assertive = false): void {
  const region = assertive ? assertiveRegion : politeRegion;
  if (!region) return;
  // Clear first so repeating an identical message is announced again.
  region.textContent = '';
  window.setTimeout(() => {
    region.textContent = message;
  }, 60);
}

/**
 * Visible message slots are marked `data-status` (or `data-status="debounce"` for as-you-type validation).
 * Whenever their text changes, the message is spoken once: `.banner-err` assertively via role=alert,
 * everything else politely via role=status. Visible slots therefore carry no live-region semantics of their own
 * (which would double-announce), while remaining ordinary readable text for sighted and reading-mode users.
 */
export function watchStatusRegions(root: ParentNode = document): void {
  politeRegion = makeRegion('a11y-live-polite', 'status');
  assertiveRegion = makeRegion('a11y-live-assertive', 'alert');
  // Environments without MutationObserver (very old or scripted engines) keep the visible messages; only the mirroring is skipped.
  if (typeof MutationObserver !== 'function') return;
  const timers = new Map<Element, number>();
  const lastDebounced = new WeakMap<Element, string>();

  const flush = (host: HTMLElement) => {
    timers.delete(host);
    const msg = (host.textContent ?? '').replace(/\s+/g, ' ').trim();
    if (!msg) {
      lastDebounced.delete(host);
      return;
    }
    const debounced = host.dataset.status === 'debounce';
    if (debounced) {
      if (lastDebounced.get(host) === msg) return;
      lastDebounced.set(host, msg);
    } else {
      // An explicit action result outranks as-you-type validation that is still waiting to be spoken.
      for (const [el, timer] of timers) {
        if ((el as HTMLElement).dataset.status === 'debounce') {
          window.clearTimeout(timer);
          timers.delete(el);
        }
      }
    }
    announce(msg, !debounced && host.classList.contains('banner-err'));
  };

  const observer = new MutationObserver((records) => {
    const hosts = new Set<HTMLElement>();
    for (const r of records) {
      const node = r.target instanceof HTMLElement ? r.target : r.target.parentElement;
      const host = node?.closest<HTMLElement>('[data-status]');
      if (host) hosts.add(host);
    }
    for (const host of hosts) {
      const prev = timers.get(host);
      if (prev !== undefined) window.clearTimeout(prev);
      const delay = host.dataset.status === 'debounce' ? 700 : 0;
      timers.set(host, window.setTimeout(() => flush(host), delay));
    }
  });
  for (const el of Array.from(root.querySelectorAll<HTMLElement>('[data-status]'))) {
    observer.observe(el, { childList: true, characterData: true, subtree: true });
  }
}

// ---------------------------------------------------------------------------------------------
// Human wallet errors
// ---------------------------------------------------------------------------------------------

/** Turns wallet/provider errors into "what happened + what to do" text. */
export function explainWalletError(err: unknown, networkName: string, fallback: string): string {
  const e = err as { code?: number | string; message?: string } | null;
  const msg = e && typeof e.message === 'string' ? e.message : '';
  if (/unsupported (solana|tron|evm) wallet provider/i.test(msg)) {
    return msg;
  }
  const code = e?.code;
  if (code === 4001 || code === 'ACTION_REJECTED' || /user (rejected|denied|cancel)|rejected the request|cancell?ed/i.test(msg)) {
    return 'You cancelled the request in your wallet. Nothing was sent. Press the button again when you are ready.';
  }
  if (code === 4902 || /unrecognized chain|chain mismatch|wrong network|not on the (right|correct) network|wallet_switchEthereumChain/i.test(msg)) {
    return `Your wallet is not on ${networkName}. Open your wallet, switch to ${networkName} (add it if it is missing), then press the button again. Nothing was sent. Original message: ${msg || 'chain mismatch'}`;
  }
  if (/no (eip-1193|solana|tronlink)?.*(wallet|provider)/i.test(msg)) {
    return `No wallet was found in this browser. Use "Open in wallet" if you have a wallet app, or copy the address and paste it into your wallet yourself. Nothing was sent.`;
  }
  return msg ? `${msg} Check your wallet before trying again so you do not pay twice.` : fallback;
}

// ---------------------------------------------------------------------------------------------
// Review ("check before you send") + QR text alternative + network badge
// ---------------------------------------------------------------------------------------------

export interface NetworkBadge {
  text: string;
  testnet: boolean;
}

/** Text (never colour alone) that tells a person whether real money is at stake on a network. */
export function networkBadge(testnet: boolean): NetworkBadge {
  return testnet
    ? { text: 'Testnet: play money, no real value', testnet: true }
    : { text: 'Mainnet: real money', testnet: false };
}

/** Short, comparable form of a public key: first 8 and last 8 hex characters. */
export function keyFingerprint(keyHex: string): string {
  const k = keyHex.toLowerCase();
  return k.length > 20 ? `${k.slice(0, 8)}…${k.slice(-8)}` : k;
}

/**
 * Plain wording for a verified Ed25519 signature. A signature proves WHICH KEY signed, never WHO owns that key,
 * so the key is always shown and the donor is told to confirm it with the creator.
 */
export function signatureAdvice(fingerprint: string): string {
  return (
    `Signature valid for key ${fingerprint}. This only proves the profile was signed by that key, not who owns it. ` +
    'Verify this key with the creator through a channel you trust (a call, or their own website) before you send money.'
  );
}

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

/** Fills a <dl> with label/value rows (DOM text nodes only) plus an optional fine-print line. */
export function renderReviewList(dl: HTMLElement, rows: ReviewRow[], fine?: string): void {
  dl.replaceChildren();
  for (const row of rows) {
    const dt = document.createElement('dt');
    dt.textContent = row.label;
    const dd = document.createElement('dd');
    if (row.code) {
      const code = document.createElement('code');
      code.textContent = row.value;
      dd.appendChild(code);
    } else {
      dd.appendChild(document.createTextNode(row.value));
    }
    if (row.badge) {
      const badge = document.createElement('span');
      applyNetworkBadge(badge, row.badge);
      dd.appendChild(document.createTextNode(' '));
      dd.appendChild(badge);
    }
    dl.appendChild(dt);
    dl.appendChild(dd);
  }
  if (fine) {
    const p = document.createElement('dd');
    p.className = 'fine';
    p.textContent = fine;
    dl.appendChild(p);
  }
}

// One QR policy for the live UI and every generated embed: planQr/NO_URI_NOTE live in packages/embed so the two cannot diverge.
export { NO_URI_NOTE, planQr, type QrPlan } from '../../packages/embed/index.ts';

export function showNoQr(box: HTMLElement, caption: HTMLElement, reason: string): void {
  box.replaceChildren();
  const note = document.createElement('span');
  note.className = 'muted small-text';
  note.textContent = reason;
  box.appendChild(note);
  caption.replaceChildren();
}

/** Text alternative for a QR code: the exact payload, plus what the QR does NOT carry. */
export function setQrCaption(
  caption: HTMLElement,
  payload: string,
  opts: { addressOnly: boolean; destinationTag?: string | number }
): void {
  caption.replaceChildren();
  const intro = document.createElement('span');
  if (opts.addressOnly) {
    const hasTag = opts.destinationTag !== undefined;
    intro.textContent =
      `${QR_ADDRESS_ONLY_CAPTION}${hasTag ? ` The destination tag ${opts.destinationTag} is NOT inside it; enter it yourself.` : ''} Text version: `;
  } else {
    intro.textContent = 'Text version of this QR code (the payment link your wallet will read): ';
  }
  const code = document.createElement('code');
  code.textContent = payload;
  caption.appendChild(intro);
  caption.appendChild(code);
}

/**
 * Shows what a QR plan allows: the QR with its text caption (linked through aria-describedby), or the reason there is no
 * QR. `svg` is only built when a QR is shown. `payload` is the exact text the QR holds.
 */
export function mountQr(
  box: HTMLElement,
  caption: HTMLElement,
  plan: QrPlan,
  svg: () => string,
  payload: string,
  destinationTag?: string | number
): void {
  if (plan.kind === 'none') {
    showNoQr(box, caption, plan.reason);
    return;
  }
  mountSafeSvg(box, svg());
  box.querySelector('svg')?.setAttribute('aria-describedby', caption.id);
  setQrCaption(caption, payload, { addressOnly: plan.kind === 'address-only', destinationTag });
}
