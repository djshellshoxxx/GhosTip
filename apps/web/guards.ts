/**
 * DOM-free guards shared by Studio, Checkout, and Widget.
 */
import { cleanDisplayText } from '../../packages/profile/index.ts';

export { cleanDisplayText };

const SVG_ALLOWED = new Set('svg g rect path circle line polygon polyline title desc text tspan defs'.split(' '));
const SVG_TAG = /<(\/?)([A-Za-z][\w:.-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
const SVG_ATTR = /([^\s=/"'<>]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>]+))?/g;
const failType = (m: string): never => { throw new TypeError(m); };

export function assertSafeSvgMarkup(markup: string): void {
  if (!/^\s*<svg[\s>/]/i.test(markup)) failType('Refused non-SVG markup.');
  let out = '';
  let last = 0;
  SVG_TAG.lastIndex = 0;
  for (let m = SVG_TAG.exec(markup); m; m = SVG_TAG.exec(markup)) {
    out += markup.slice(last, m.index);
    last = m.index + m[0].length;
    const el = (m[2] ?? '').toLowerCase();
    if (!SVG_ALLOWED.has(el)) failType(`Refused SVG <${el}>.`);
    const attrs = (m[3] ?? '').replace(/\/\s*$/, '');
    if (m[1] === '/') { if (attrs.trim()) failType('Malformed SVG closing tag.'); continue; }
    const left = attrs.replace(SVG_ATTR, (_, n: string) => {
      const l = n.toLowerCase();
      if (l.startsWith('on') || l === 'href' || l.endsWith(':href') || l.startsWith('src')) failType(`Refused SVG attr "${l}".`);
      return ' ';
    });
    if (left.trim()) failType('Malformed SVG attributes.');
  }
  if ((out + markup.slice(last)).includes('<')) failType('Refused SVG comments/CDATA/malformed tags.');
}

export interface PresetParse {
  values: string[];
  error?: string;
  badToken?: string;
}

export const MAX_PRESETS = 6;
const PRESET_TOK = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;

export function parsePresetList(raw: string): PresetParse {
  const text = String(raw ?? '').trim();
  if (!text) return { values: [] };
  const sq = /\d+,\d+/.exec(text);
  if (sq) return { values: [], badToken: sq[0], error: `"${sq[0]}" is ambiguous. Use a dot for decimals (e.g. 0.5) and space after commas (e.g. "0.5, 1, 5") or semicolons.` };
  const toks = text.split(/\s*;\s*|\s*,\s+|\s*,\s*$|\s+/);
  if (toks.length > 1 && toks[toks.length - 1] === '') toks.pop();
  const values: string[] = [];
  for (const tok of toks) {
    if (!tok) return { values: [], badToken: '', error: 'Empty entry between separators. Write amounts like "0.5, 1, 5".' };
    if (!PRESET_TOK.test(tok) || !/[1-9]/.test(tok)) {
      return { values: [], badToken: tok, error: `"${tok.slice(0, 24)}" is not a valid preset. Use positive numbers with a dot for decimals, e.g. 0.5, 1, 5.` };
    }
    values.push(tok);
  }
  return values.length > MAX_PRESETS
    ? { values: [], error: `At most ${MAX_PRESETS} presets allowed; entered ${values.length}.` }
    : { values };
}
