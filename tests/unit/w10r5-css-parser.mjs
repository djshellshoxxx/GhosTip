// A small CSS rule reader for the stylesheet regression tests (no dependency). It strips comments, then walks the text once with
// a brace counter that skips quoted strings and (...) groups, so the first rule inside an @media block keeps its own selector
// and body. The round-4 test split on '}' then '{', which glued "@media (...)" onto the first selector inside every block.
//
// Output: [{ selectors: string[], body: string, media: string[] }]. `media` lists the enclosing conditional group rules, outermost
// first ([] for a rule that always applies). Plain CSS only: style rules are not nested inside style rules.

const GROUPING_AT_RULE = /^@(?:media|supports|container|layer|document|scope)\b/i;

export function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

// Index just past the string or (...) group that starts at src[i].
function skipQuoted(src, i) {
  const quote = src[i];
  let j = i + 1;
  while (j < src.length && src[j] !== quote) j += src[j] === '\\' ? 2 : 1;
  return j + 1;
}

function skipParens(src, i) {
  let depth = 0;
  let j = i;
  while (j < src.length) {
    const c = src[j];
    if (c === '"' || c === "'") {
      j = skipQuoted(src, j);
      continue;
    }
    if (c === '(') depth += 1;
    else if (c === ')' && --depth === 0) return j + 1;
    j += 1;
  }
  return j;
}

// Index of the '}' that closes the '{' at src[open] (src.length when it never closes).
function matchingBrace(src, open) {
  let depth = 0;
  let j = open;
  while (j < src.length) {
    const c = src[j];
    if (c === '"' || c === "'") {
      j = skipQuoted(src, j);
      continue;
    }
    if (c === '(') {
      j = skipParens(src, j);
      continue;
    }
    if (c === '{') depth += 1;
    else if (c === '}' && --depth === 0) return j;
    j += 1;
  }
  return src.length;
}

// "a, b:not(.c, .d), [x='1,2']" -> ['a', 'b:not(.c, .d)', "[x='1,2']"]: split on commas outside (...), [...] and strings.
export function splitSelectors(list) {
  const out = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < list.length; i += 1) {
    const c = list[i];
    if (c === '"' || c === "'") {
      i = skipQuoted(list, i) - 1;
    } else if (c === '(' || c === '[') {
      depth += 1;
    } else if (c === ')' || c === ']') {
      depth -= 1;
    } else if (c === ',' && depth === 0) {
      out.push(list.slice(from, i));
      from = i + 1;
    }
  }
  out.push(list.slice(from));
  return out.map((s) => s.trim()).filter(Boolean);
}

function readRules(src, media, out) {
  let i = 0;
  let start = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '"' || c === "'") {
      i = skipQuoted(src, i);
    } else if (c === '(') {
      i = skipParens(src, i);
    } else if (c === ';') {
      // a statement at-rule (@import, @charset) has no block: drop it so it never becomes part of the next selector
      start = i + 1;
      i += 1;
    } else if (c === '{') {
      const end = matchingBrace(src, i);
      const prelude = src.slice(start, i).trim();
      const body = src.slice(i + 1, end);
      if (GROUPING_AT_RULE.test(prelude)) readRules(body, [...media, prelude.replace(/\s+/g, ' ')], out);
      else out.push({ selectors: prelude.startsWith('@') ? [prelude] : splitSelectors(prelude), body: body.trim(), media });
      i = end + 1;
      start = i;
    } else {
      i += 1;
    }
  }
}

export function parseCss(css) {
  const out = [];
  readRules(stripComments(css), [], out);
  return out;
}
