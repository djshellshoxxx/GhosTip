/**
 * Small, DOM-free guards shared by the studio, checkout and widget. Kept in their own module so they can be
 * unit-tested in Node (tests/ui/round3-guards.test.mjs) and so the browser code has one place for each rule.
 */
import { URI_TEXT_FORBIDDEN } from '../../packages/registry/index.ts';

// ---------------------------------------------------------------------------------------------
// SVG gate (Trusted Types policy and mountSafeSvg)
// ---------------------------------------------------------------------------------------------

/** Elements a generated QR / badge may contain. Anything else (script, style, foreignObject, a, use, image, animate...) is refused. */
const SVG_ALLOWED_ELEMENTS = new Set(['svg', 'g', 'rect', 'path', 'circle', 'line', 'polygon', 'polyline', 'title', 'desc', 'text', 'tspan', 'defs']);
const SVG_TAG = /<(\/?)([A-Za-z][\w:.-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
const SVG_ATTRIBUTE = /([^\s=/"'<>]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>]+))?/g;

/**
 * Throws TypeError unless `markup` is a plain SVG document: it must start with <svg>, contain only allow-listed elements,
 * no event-handler or link attributes, and nothing that is not a well-formed tag (comments, CDATA, processing
 * instructions). The decision is made on elements and attribute NAMES. Attribute VALUES (such as the aria-label, which carries
 * a creator's name and is already escaped) are never pattern-matched, so a harmless name like "javascript: fans" cannot
 * blank the QR code.
 */
export function assertSafeSvgMarkup(markup: string): void {
  if (!/^\s*<svg[\s>/]/i.test(markup)) throw new TypeError('Refused to parse non-SVG markup.');
  let outside = '';
  let last = 0;
  SVG_TAG.lastIndex = 0;
  for (let m = SVG_TAG.exec(markup); m !== null; m = SVG_TAG.exec(markup)) {
    outside += markup.slice(last, m.index);
    last = m.index + m[0].length;
    const element = (m[2] ?? '').toLowerCase();
    if (!SVG_ALLOWED_ELEMENTS.has(element)) throw new TypeError(`Refused SVG element <${element}>.`);
    const attrs = (m[3] ?? '').replace(/\/\s*$/, '');
    if (m[1] === '/') {
      if (attrs.trim() !== '') throw new TypeError('Refused malformed closing tag.');
      continue;
    }
    const leftover = attrs.replace(SVG_ATTRIBUTE, (_all, name: string) => {
      const lower = name.toLowerCase();
      // on* handlers, href / xlink:href links and every src-like attribute (src, srcset ...): none belong in a QR drawing
      if (lower.startsWith('on') || lower === 'href' || lower.endsWith(':href') || lower.startsWith('src')) {
        throw new TypeError(`Refused SVG attribute "${lower}".`);
      }
      return ' ';
    });
    if (leftover.trim() !== '') throw new TypeError('Refused malformed SVG attributes.');
  }
  outside += markup.slice(last);
  if (outside.includes('<')) throw new TypeError('Refused SVG with comments, CDATA or malformed tags.');
}

// ---------------------------------------------------------------------------------------------
// Display text (names, bios) that arrives from links, imported files and profiles
// ---------------------------------------------------------------------------------------------

const FORBIDDEN_GLOBAL = new RegExp(URI_TEXT_FORBIDDEN.source, 'g');

/**
 * Text that came from outside (a link, an imported profile) and is about to be shown or placed in a form field. Line breaks
 * become spaces; BiDi overrides and isolates, zero-width and control characters are removed, so a name can never reorder the
 * text around it or fake a "TESTNET" label. Persian ZWNJ and emoji ZWJ sequences are kept. Cut on a code point boundary.
 */
export function cleanDisplayText(value: unknown, maxCodePoints: number): string {
  const raw = typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value);
  const bounded = raw.slice(0, maxCodePoints * 8 + 64);
  const spaced = bounded.replace(/[\t\n\r\u000b\u000c\u0085\u2028\u2029]+/g, ' ');
  const stripped = spaced.replace(FORBIDDEN_GLOBAL, '').replace(/ {2,}/g, ' ').trim();
  return Array.from(stripped).slice(0, maxCodePoints).join('').trim();
}

// ---------------------------------------------------------------------------------------------
// Suggested preset amounts
// ---------------------------------------------------------------------------------------------

export interface PresetParse {
  values: string[];
  error?: string;
  badToken?: string;
}

export const MAX_PRESETS = 6;
const PRESET_TOKEN = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;

/**
 * Suggested amounts are separated by spaces, semicolons or ", " (comma plus space). A comma squeezed between digits is
 * rejected, because "0,5" could be half a coin (French, German, Spanish) or the two amounts 0 and 5: guessing wrong would
 * silently change a suggested amount tenfold. Every other problem is also an error; nothing is dropped or cut silently.
 */
export function parsePresetList(raw: string): PresetParse {
  const text = String(raw ?? '').trim();
  if (text === '') return { values: [] };
  const squeezed = /\d+,\d+/.exec(text);
  if (squeezed) {
    return {
      values: [],
      badToken: squeezed[0],
      error:
        `"${squeezed[0]}" is ambiguous. Use a dot for decimals (for example 0.5) and put a space after each comma that separates amounts ` +
        `(for example "0.5, 1, 5"), or separate amounts with semicolons.`,
    };
  }
  const tokens = text.split(/\s*;\s*|\s*,\s+|\s*,\s*$|\s+/);
  if (tokens.length > 1 && tokens[tokens.length - 1] === '') tokens.pop();
  const values: string[] = [];
  for (const token of tokens) {
    if (token === '') {
      return { values: [], badToken: '', error: 'There is an empty entry between two separators. Write amounts like "0.5, 1, 5".' };
    }
    if (!PRESET_TOKEN.test(token) || !(Number(token) > 0)) {
      return {
        values: [],
        badToken: token,
        error: `"${token.slice(0, 24)}" is not a usable preset amount. Use plain numbers above zero with a dot for decimals, for example 0.5, 1, 5.`,
      };
    }
    values.push(token);
  }
  if (values.length > MAX_PRESETS) {
    return { values: [], error: `At most ${MAX_PRESETS} preset amounts fit on a widget; you entered ${values.length}. Remove some.` };
  }
  return { values };
}
