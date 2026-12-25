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
/** detectSecretInput inspects at most this many characters; overlapping windows cover longer inputs without skipping padding. */
const SECRET_SCAN_CHARS = 4096;
const SECRET_WINDOW_STEP = 2048;
/** Hard input cap for secret inspection: fail closed on megabyte-scale blobs rather than skipping inspection. */
const MAX_SECRET_SCAN_INPUT = 1_048_576;
/** The shortest single-token secret (an XRPL family seed) is 29 characters; shorter tokens are never scanned alone. */
const MIN_SECRET_TOKEN = 29;
const EDGE_PUNCTUATION = /^[\p{P}\p{S}]+|[\p{P}\p{S}]+$/gu;
const ZERO_WIDTH_JOINERS = /[\u200c\u200d]/g;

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

function throwIfSecretDetected(hit: { detected: boolean; reason?: string }, field: string): void {
  if (hit.detected) {
    throw new Error(
      (hit.reason ?? 'Refused potential secret material.').replace(
        /^Refused potential secret material/,
        `Refused potential secret material in ${field}`
      )
    );
  }
}

function scanCandidateText(text: string, field: string): void {
  if (!text) return;
  if (text.length <= SECRET_SCAN_CHARS) {
    throwIfSecretDetected(detectSecretInput(text), field);
  } else {
    for (let offset = 0; offset < text.length; offset += SECRET_WINDOW_STEP) {
      throwIfSecretDetected(detectSecretInput(text.slice(offset, offset + SECRET_SCAN_CHARS)), field);
      if (offset + SECRET_SCAN_CHARS >= text.length) break;
    }
    throwIfSecretDetected(detectSecretInput(text.slice(-SECRET_SCAN_CHARS)), field);
  }
  const tokens = text.split(/\s+/);
  if (tokens.length > 1) {
    for (const token of tokens) {
      if (token.length < MIN_SECRET_TOKEN) continue;
      const bare = token.replace(EDGE_PUNCTUATION, '');
      if (bare.length < MIN_SECRET_TOKEN) continue;
      throwIfSecretDetected(detectSecretInput(bare), field);
    }
  }
}

/**
 * Throws `Refused potential secret material in <field> (<kind>). ...` when `raw` (checked across both the raw input
 * and normalized/invisible-stripped forms so no whitespace, zero-width, or long-prefix padding can hide a key) is, or
 * contains as a whitespace-separated token, anything detectSecretInput recognises. Non-strings and blank text are ignored.
 */
export function refuseSecretText(raw: unknown, field: string): void {
  if (typeof raw !== 'string' || raw.length === 0) return;
  if (raw.length > MAX_SECRET_SCAN_INPUT) {
    throw new Error(`Refused potential secret material in ${field} (input exceeds maximum safe inspection length).`);
  }
  const trimmedRaw = raw.trim();
  if (trimmedRaw !== '') {
    scanCandidateText(trimmedRaw, field);
  }
  const normalized = normalizeInlineText(raw);
  if (normalized !== '' && normalized !== trimmedRaw) {
    scanCandidateText(normalized, field);
  }
  const joinerStripped = normalized.replace(ZERO_WIDTH_JOINERS, '').replace(/\s+/g, ' ').trim();
  if (joinerStripped !== '' && joinerStripped !== normalized && joinerStripped !== trimmedRaw) {
    scanCandidateText(joinerStripped, field);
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
