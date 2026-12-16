/**
 * Shared free-text safety rules for anything that ends up in a payment URI, QR code, signed profile or
 * embed (labels, messages, memos). They live in the registry (a leaf module) so core, adapters and profile
 * apply exactly the same rule and an intent can never be accepted by one layer and then rejected by another.
 */

/** Hard input caps applied BEFORE any pattern matching so hostile megabyte inputs cannot burn CPU. */
export const MAX_ADDRESS_INPUT_LENGTH = 512;
export const MAX_MEMO_INPUT_LENGTH = 1024;

/**
 * Characters that must never appear in payment URI text fields (label/message/memo) or decoded query data:
 * - C0/C1 controls, soft hyphen (U+00AD), Arabic letter mark (U+061C), Mongolian vowel separator (U+180E)
 * - zero-width space U+200B, LRM/RLM U+200E/F, line/paragraph separators and bidi embeddings/overrides U+2028-202E,
 *   word joiner and invisible operators U+2060-206F (incl. bidi isolates), BOM U+FEFF, interlinear annotation U+FFF9-FFFB
 * - invisible "blank" letters used for spoofing: combining grapheme joiner U+034F, Hangul fillers U+115F/U+1160/
 *   U+3164/U+FFA0, braille blank U+2800
 * - Unicode tag characters U+E0000-E007F (invisible ASCII smuggling) and musical symbol format controls U+1D173-1D17A
 * - unpaired UTF-16 surrogates (which also make encodeURIComponent throw)
 * U+200C (ZWNJ) and U+200D (ZWJ) are deliberately ALLOWED: Persian/Indic words and emoji ZWJ sequences need them.
 * U+FE0F (VS16) and emoji are allowed.
 */
export const URI_TEXT_FORBIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164\ufeff\ufff9-\ufffb\uffa0]|\udb40[\udc00-\udc7f]|\ud834[\udd73-\udd7a]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;

/**
 * Validates and bounds free-text URI fields. Rejects (never silently strips) spoofing/control characters and
 * truncates at a Unicode code point boundary so the result is always safely percent-encodable.
 */
export function cleanUriText(value: string | undefined, maxCodePoints: number, field: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string') {
    throw new Error(`Payment URI ${field} must be a string.`);
  }
  if (URI_TEXT_FORBIDDEN.test(value)) {
    throw new Error(`Payment URI ${field} contains disallowed control, BiDi, zero-width, or malformed Unicode characters.`);
  }
  const trimmed = value.trim();
  const points = Array.from(trimmed);
  return points.length > maxCodePoints ? points.slice(0, maxCodePoints).join('') : trimmed;
}
