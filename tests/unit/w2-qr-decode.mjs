// Test-only QR decoder (error-free matrices only, ECC level M). It reads the module grid back out of the SVG that
// generateQrSvg() emits, so a passing round trip proves that the artefact users actually scan carries the payload we
// intended, with the quiet zone we claim. No dependencies, no network. Not a general-purpose decoder: it does not
// perform Reed-Solomon correction (the generated matrices are pristine) and supports numeric / alphanumeric / byte modes.

// ECC level M: [ecc codewords per block, [[blocks, data codewords per block], ...]] for versions 1..12.
const M_BLOCKS = {
  1: [10, [[1, 16]]],
  2: [16, [[1, 28]]],
  3: [26, [[1, 44]]],
  4: [18, [[2, 32]]],
  5: [24, [[2, 43]]],
  6: [16, [[4, 27]]],
  7: [18, [[4, 31]]],
  8: [22, [[2, 38], [2, 39]]],
  9: [22, [[3, 36], [2, 37]]],
  10: [26, [[4, 43], [1, 44]]],
  11: [30, [[1, 50], [4, 51]]],
  12: [22, [[6, 36], [2, 37]]],
};
// Total codewords per version (data + ecc), from ISO/IEC 18004 table 1; used as a cross-check of the table above.
const TOTAL_CODEWORDS = { 1: 26, 2: 44, 3: 70, 4: 100, 5: 134, 6: 172, 7: 196, 8: 242, 9: 292, 10: 346, 11: 404, 12: 466 };

const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

function bchFormat(data5) {
  let rem = data5;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data5 << 10) | rem) ^ 0x5412;
}

function alignmentPositions(version) {
  if (version === 1) return [];
  const size = version * 4 + 17;
  const n = Math.floor(version / 7) + 2;
  const step = version === 32 ? 26 : Math.ceil((size - 13) / (n * 2 - 2)) * 2;
  const out = [6];
  for (let pos = size - 7; out.length < n; pos -= step) out.splice(1, 0, pos);
  return out;
}

/** Parses the generateQrSvg() output into { size, border, dark: boolean[][], background, foreground, pixel }. */
export function parseQrSvg(svg) {
  const vb = svg.match(/viewBox="0 0 (\d+) (\d+)"/);
  if (!vb) throw new Error('no viewBox');
  const dim = Number(vb[1]);
  const cell = [...svg.matchAll(/M(\d+),(\d+)h(\d+)v(\d+)h-\3z/g)];
  if (cell.length === 0) throw new Error('no modules');
  const pixel = Number(cell[0][3]);
  const size = dim / pixel;
  if (!Number.isInteger(size)) throw new Error('non-integer module count');
  const dark = Array.from({ length: size }, () => Array(size).fill(false));
  for (const m of cell) dark[Number(m[2]) / pixel][Number(m[1]) / pixel] = true;
  const rect = svg.match(/<rect[^>]*fill="([^"]+)"/);
  const path = svg.match(/<path[^>]*fill="([^"]+)"/);
  let min = size;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (dark[r][c]) min = Math.min(min, r, c);
  let maxDark = 0;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (dark[r][c]) maxDark = Math.max(maxDark, r, c);
  return {
    size,
    pixel,
    border: min,
    borderFarSide: size - 1 - maxDark,
    dark,
    background: rect?.[1],
    foreground: path?.[1],
  };
}

export function decodeMatrix(darkWithBorder, border) {
  const n = darkWithBorder.length - 2 * border;
  const m = darkWithBorder.slice(border, border + n).map((row) => row.slice(border, border + n));
  const version = (n - 17) / 4;
  if (!Number.isInteger(version) || version < 1 || version > 12) throw new Error(`unsupported QR size ${n} (version ${version})`);

  // --- format information (copy 1) ---
  const bit = (x, y) => (m[y][x] ? 1 : 0);
  let fmt = 0;
  for (let i = 0; i <= 5; i++) fmt |= bit(8, i) << i;
  fmt |= bit(8, 7) << 6;
  fmt |= bit(8, 8) << 7;
  fmt |= bit(7, 8) << 8;
  for (let i = 9; i < 15; i++) fmt |= bit(14 - i, 8) << i;
  let found = -1;
  for (let d = 0; d < 32; d++) if (bchFormat(d) === fmt) found = d;
  if (found < 0) throw new Error('format information not recognised');
  const eccBits = found >> 3;
  const mask = found & 7;
  if (eccBits !== 0) throw new Error(`expected ECC level M, got format bits ${eccBits}`);

  // --- function-module map ---
  const fn = Array.from({ length: n }, () => Array(n).fill(false));
  const mark = (x0, y0, w, h) => {
    for (let y = y0; y < y0 + h; y++) for (let x = x0; x < x0 + w; x++) if (x >= 0 && y >= 0 && x < n && y < n) fn[y][x] = true;
  };
  mark(0, 0, 9, 9);
  mark(n - 8, 0, 8, 9);
  mark(0, n - 8, 9, 8);
  for (let i = 0; i < n; i++) {
    fn[6][i] = true;
    fn[i][6] = true;
  }
  const ap = alignmentPositions(version);
  for (let i = 0; i < ap.length; i++) {
    for (let j = 0; j < ap.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === ap.length - 1) || (i === ap.length - 1 && j === 0)) continue;
      mark(ap[i] - 2, ap[j] - 2, 5, 5);
    }
  }
  if (version >= 7) {
    mark(n - 11, 0, 3, 6);
    mark(0, n - 11, 6, 3);
  }
  fn[n - 8][8] = true;

  const masks = [
    (x, y) => (x + y) % 2 === 0,
    (x, y) => y % 2 === 0,
    (x, y) => x % 3 === 0,
    (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
    (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
    (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ];

  // --- read codewords ---
  const bits = [];
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < n; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? n - 1 - vert : vert;
        if (!fn[y][x]) bits.push((m[y][x] ? 1 : 0) ^ (masks[mask](x, y) ? 1 : 0));
      }
    }
  }
  const total = TOTAL_CODEWORDS[version];
  if (bits.length < total * 8) throw new Error('not enough data modules');
  const codewords = [];
  for (let i = 0; i < total; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    codewords.push(v);
  }

  // --- de-interleave data blocks ---
  const [eccPer, groups] = M_BLOCKS[version];
  const blockSizes = groups.flatMap(([count, data]) => Array(count).fill(data));
  if (blockSizes.reduce((a, b) => a + b, 0) + eccPer * blockSizes.length !== total) throw new Error('internal block table mismatch');
  const blocks = blockSizes.map(() => []);
  const maxData = Math.max(...blockSizes);
  let idx = 0;
  for (let i = 0; i < maxData; i++) {
    for (let b = 0; b < blocks.length; b++) if (i < blockSizes[b]) blocks[b].push(codewords[idx++]);
  }
  const data = blocks.flat();

  // --- parse segments ---
  const stream = [];
  for (const cw of data) for (let b = 7; b >= 0; b--) stream.push((cw >> b) & 1);
  let pos = 0;
  const take = (k) => {
    let v = 0;
    for (let i = 0; i < k; i++) v = (v << 1) | (stream[pos++] ?? 0);
    return v;
  };
  const out = [];
  while (pos + 4 <= stream.length) {
    const mode = take(4);
    if (mode === 0) break;
    if (mode === 4) {
      const count = take(version <= 9 ? 8 : 16);
      for (let i = 0; i < count; i++) out.push(take(8));
    } else if (mode === 2) {
      const count = take(version <= 9 ? 9 : 11);
      let s = '';
      for (let i = 0; i + 1 < count; i += 2) {
        const v = take(11);
        s += ALNUM[Math.floor(v / 45)] + ALNUM[v % 45];
      }
      if (count % 2) s += ALNUM[take(6)];
      out.push(...new TextEncoder().encode(s));
    } else if (mode === 1) {
      const count = take(version <= 9 ? 10 : 12);
      let s = '';
      let left = count;
      while (left >= 3) { s += String(take(10)).padStart(3, '0'); left -= 3; }
      if (left === 2) s += String(take(7)).padStart(2, '0');
      if (left === 1) s += String(take(4));
      out.push(...new TextEncoder().encode(s));
    } else {
      throw new Error(`unsupported QR mode ${mode}`);
    }
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(out));
}

/** Convenience: SVG string -> { text, quietZoneModules, ... }. */
export function decodeQrSvg(svg) {
  const g = parseQrSvg(svg);
  return { text: decodeMatrix(g.dark, g.border), ...g };
}

/** Pulls every inline <svg ...>...</svg> that looks like a QR (role=img + aria-label) out of an HTML string. */
export function extractQrSvgs(html) {
  return [...String(html).matchAll(/<svg\b[^>]*role="img"[^>]*>[\s\S]*?<\/svg>/g)].map((m) => m[0]);
}
