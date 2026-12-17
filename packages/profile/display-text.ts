/**
 * ONE policy for creator-supplied display text (name, bio, notice, labels), shared by the signed profile, the embed
 * generator and (by import) the web app, so the card, the hosted/iframe profile and a signed profile can never show
 * different text for the same input.
 *
 * Built on the registry's forbidden-character rule (`URI_TEXT_FORBIDDEN`): C0/C1 controls, BiDi overrides/isolates,
 * zero-width space, word joiner, soft hyphen, invisible filler letters, tag characters and unpaired surrogates are
 * removed; ZWNJ (U+200C) and ZWJ (U+200D) are KEPT (Persian words, emoji families). Line-break style controls become one
 * space, runs of spaces collapse, and text is cut by CODE POINT (never inside a surrogate pair) and trimmed after the cut.
 *
 * Secret material (seed phrases, WIF/xprv/nsec/hex keys, XRPL seeds, keystores) is REFUSED, never stripped, and is
 * detected on the RAW value before any truncation: a 12-word phrase cut at 80 characters would still leak ten words.
 */
import { URI_TEXT_FORBIDDEN, detectSecretInput } from '../registry/index.ts';

const FORBIDDEN_GLOBAL = new RegExp(URI_TEXT_FORBIDDEN.source, 'g');
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
/** detectSecretInput inspects at most this many characters; the token scan uses the same bound. */
const SECRET_SCAN_CHARS = 4096;
/** The shortest single-token secret (an XRPL family seed) is 29 characters; shorter tokens are never scanned alone. */
const MIN_SECRET_TOKEN = 29;
const MAX_SECRET_TOKENS = 512;
const EDGE_PUNCTUATION = /^[\p{P}\p{S}]+|[\p{P}\p{S}]+$/gu;

/** Line-break style controls become one space; every other forbidden character is dropped; runs of spaces collapse. */
export function normalizeInlineText(raw: unknown): string {
  return String(raw ?? '')
    .replace(/[\t\n\v\f\r\u0085\u2028\u2029]+/g, ' ')
    .replace(FORBIDDEN_GLOBAL, '')
    .replace(/ {2,}/g, ' ')
    .trim();
}

function cutByCodePoint(text: string, maxCodePoints: number): string {
  return Array.from(text).slice(0, maxCodePoints).join('').trim();
}

/**
 * Lenient display cleaner (never throws): used for text that is only DISPLAYED (e.g. restoring a form field from a
 * profile, comparing a signed name with the form). Lone surrogates are dropped. Input is length-bounded before the
 * regex work so a hostile megabyte value costs O(max).
 */
export function cleanDisplayText(value: unknown, maxCodePoints: number): string {
  const raw = typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value);
  const bounded = raw.length > maxCodePoints * 8 + 64 ? raw.slice(0, maxCodePoints * 8 + 64) : raw;
  return cutByCodePoint(normalizeInlineText(bounded), maxCodePoints);
}

/**
 * Throws `Refused potential secret material in <field> (<kind>). ...` when `raw` (not a cleaned or truncated copy) is, or
 * contains as a whitespace-separated token, anything detectSecretInput recognises. Non-strings and blank text are ignored.
 */
export function refuseSecretText(raw: unknown, field: string): void {
  if (typeof raw !== 'string' || raw.trim() === '') return;
  const head = raw.length > SECRET_SCAN_CHARS ? raw.slice(0, SECRET_SCAN_CHARS) : raw;
  let hit = detectSecretInput(head);
  if (!hit.detected) {
    const tokens = head.split(/\s+/);
    if (tokens.length > 1 && tokens.length <= MAX_SECRET_TOKENS) {
      for (const token of tokens) {
        if (token.length < MIN_SECRET_TOKEN) continue;
        const bare = token.replace(EDGE_PUNCTUATION, '');
        hit = detectSecretInput(bare);
        if (hit.detected) break;
      }
    }
  }
  if (hit.detected) {
    throw new Error((hit.reason ?? 'Refused potential secret material.').replace(/^Refused potential secret material/, `Refused potential secret material in ${field}`));
  }
}

/**
 * Strict display cleaner for text that will be PUBLISHED (embeds, QR labels, profiles, share links): refuses secrets
 * first (on the raw value), rejects unpaired surrogates (they make encodeURIComponent throw and are never legitimate
 * text), then normalises and cuts like cleanDisplayText. Non-strings give ''.
 */
export function cleanDisplayTextStrict(raw: unknown, field: string, maxCodePoints: number): string {
  if (typeof raw !== 'string') return '';
  refuseSecretText(raw, field);
  if (LONE_SURROGATE.test(raw)) {
    throw new Error(`${field} contains an unpaired surrogate (malformed Unicode); remove or replace the broken character.`);
  }
  return cutByCodePoint(normalizeInlineText(raw), maxCodePoints);
}
