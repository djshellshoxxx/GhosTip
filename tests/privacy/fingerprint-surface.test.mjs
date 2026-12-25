// W2: fingerprinting-surface inventory. Every browser API that exposes device/user entropy is either
// absent from shipped code (0 occurrences) or listed here with a justification. A new occurrence fails
// the test and forces a documented review (docs/PRIVACY_CLAIMS.md section "Fingerprinting surface").
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, readText } from './_helpers.mjs';

function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (n.endsWith('.ts')) out.push(p);
  }
  return out;
}

function stripComments(txt) {
  return txt.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/[^\n]*/g, '$1');
}

const SOURCES = [...walk(join(ROOT, 'packages')), ...walk(join(ROOT, 'apps'))].map((f) => [f.slice(ROOT.length), stripComments(readFileSync(f, 'utf8'))]);
const BUNDLES = ['assets/ghostip-app.js', 'assets/ghostip-widget.js', 'assets/ghostip-workbench.js'].map((f) => [f, readText(f)]);

// Zero-tolerance: none of these may appear in shipped code or bundles.
const ZERO = {
  'screen / window geometry': /\bscreen\.(?:width|height|availWidth|availHeight|colorDepth|pixelDepth|orientation)|\bwindow\.screen\b|\bouterWidth\b|\bouterHeight\b|\bscreenX\b|\bscreenY\b|\bdevicePixelRatio\b|\bvisualViewport\b/,
  'media-query probing': /\bmatchMedia\s*\(/,
  'locale / timezone': /\bIntl\.\w+|\bresolvedOptions\s*\(|\.toLocale(?:String|DateString|TimeString|UpperCase|LowerCase)\s*\(|\bgetTimezoneOffset\b|\bnavigator\.languages?\b/,
  'canvas / webgl / audio': /\bgetContext\s*\(|\btoDataURL\s*\(|\bOffscreenCanvas\b|\bWebGL\w*|\bAudioContext\b|\bOfflineAudioContext\b|createElement\(\s*['"]canvas['"]\s*\)/,
  'high-resolution timers': /\bperformance\.(?:now|timeOrigin|getEntries\w*|timing|memory|mark|measure)|\bPerformanceObserver\b/,
  'navigator entropy': /\bnavigator\.(?:userAgent|userAgentData|platform|hardwareConcurrency|deviceMemory|plugins|mimeTypes|connection|getBattery|mediaDevices|maxTouchPoints|vendor|doNotTrack|cookieEnabled|webdriver|permissions|geolocation|bluetooth|usb|hid|serial|gpu|storage|wakeLock|credentials)\b/,
  'font enumeration / text metrics': /\bdocument\.fonts\b|\bFontFace\b|\bqueryLocalFonts\b|\bmeasureText\s*\(|\bgetClientRects\s*\(|\bgetBoundingClientRect\s*\(|\boffsetWidth\b|\boffsetHeight\b|\bclientWidth\b|\bclientHeight\b/,
  'network side channels': /\bRTCPeerConnection\b|\bwebkitRTCPeerConnection\b|\bEventSource\b|\bWebTransport\b|\bnavigator\.sendBeacon\b|\bRTCDataChannel\b/,
  'speech / notification / sensors': /\bspeechSynthesis\b|\bgetVoices\s*\(|\bNotification\b|\bDeviceMotionEvent\b|\bDeviceOrientationEvent\b|\bAmbientLightSensor\b|\bGamepad\b|\bnavigator\.getGamepads\b/,
  'referrer / window.name / history length': /\bdocument\.referrer\b|\bwindow\.name\b|\bhistory\.length\b|\bdocument\.lastModified\b/,
  'clipboard READ': /\bclipboard\.(?:read|readText)\s*\(/,
  'window.open (popup referrer/opener)': /\bwindow\.open\s*\(/,
};

test('fingerprint surface: detectors are not vacuous (each pattern fires on a known-bad sample)', () => {
  const samples = {
    'screen / window geometry': 'const w = screen.width + window.devicePixelRatio;',
    'media-query probing': 'matchMedia("(prefers-color-scheme: dark)")',
    'locale / timezone': 'Intl.DateTimeFormat().resolvedOptions().timeZone',
    'canvas / webgl / audio': 'c.getContext("2d"); c.toDataURL()',
    'high-resolution timers': 'performance.now()',
    'navigator entropy': 'navigator.hardwareConcurrency',
    'font enumeration / text metrics': 'el.getBoundingClientRect()',
    'network side channels': 'new RTCPeerConnection()',
    'speech / notification / sensors': 'speechSynthesis.getVoices()',
    'referrer / window.name / history length': 'document.referrer',
    'clipboard READ': 'navigator.clipboard.readText()',
    'window.open (popup referrer/opener)': 'window.open(u)',
  };
  assert.deepEqual(Object.keys(samples).sort(), Object.keys(ZERO).sort());
  for (const [k, sample] of Object.entries(samples)) assert.match(sample, ZERO[k], k);
  assert.ok(SOURCES.length >= 20, 'scanned the whole tree');
  assert.ok(BUNDLES.every(([, t]) => t.length > 50_000), 'bundles loaded');
});

for (const [label, re] of Object.entries(ZERO)) {
  test(`fingerprint surface: ${label} — 0 occurrences in packages/**, apps/web/** and shipped bundles`, () => {
    for (const [file, txt] of [...SOURCES, ...BUNDLES]) {
      const m = re.exec(txt);
      assert.equal(m, null, `${file}: "${m?.[0]}" (${label}) — add to docs/PRIVACY_CLAIMS.md allowlist with justification before shipping`);
    }
  });
}

test('fingerprint surface: allowlisted APIs appear only where documented', () => {
  const count = (re, files) => files.reduce((n, [, t]) => n + (t.match(re) ?? []).length, 0);
  const only = (re, allowedFiles) => {
    for (const [file, txt] of SOURCES) {
      if (re.test(txt)) assert.ok(allowedFiles.includes(file), `${file} uses ${re} but is not in the documented allowlist ${allowedFiles}`);
    }
  };
  // navigator.clipboard.writeText (write-only, user-gesture, local) — feature-detected / try-caught fallbacks
  only(/\bnavigator\.clipboard\b/, ['apps/web/main.ts', 'apps/web/widget.ts', 'packages/embed/index.ts']);
  // Injected-wallet presence (window.ethereum / solana / phantom / tronLink / tronWeb) is read by the adapters'
  // connectExternalWallet() and by the explicit Send handlers. Result only toggles direct-send buttons; it is
  // never serialised into a URL, request, profile or embed (zero-network is asserted separately).
  only(/\bwindow\b[^;\n]*\bethereum\b|\bg\??\.(?:ethereum|solana|phantom|tronLink|tronWeb)\b|\.ethereum\b/, [
    'apps/web/main.ts',
    'packages/adapters/evm/index.ts',
    'packages/adapters/solana/index.ts',
    'packages/adapters/tron/index.ts',
  ]);
  // Layout height hint posted to the embedding page; embedder already controls the frame size.
  only(/\bscrollHeight\b/, ['apps/web/widget.ts']);
  only(/\bpostMessage\s*\(/, ['apps/web/widget.ts']);
  // Wall-clock reads: local timestamps (intent expiry, receipts, profile updatedAtIso, vault revision time).
  assert.ok(count(/\bDate\.now\s*\(|new Date\s*\(/g, SOURCES) > 0);
  // No Date-derived locale formatting leaks (toLocale* is in ZERO). ISO-8601 UTC only:
  for (const [file, txt] of SOURCES) {
    assert.doesNotMatch(txt, /\.getHours\s*\(|\.getMinutes\s*\(|\.getTimezoneOffset\s*\(|\.getFullYear\s*\(|\.getDay\s*\(/, `${file}: local-time getters expose timezone`);
  }
});

test('fingerprint surface: UI language/theme are user-selected, never derived from navigator.language or prefers-* at runtime', () => {
  const main = SOURCES.find(([f]) => f === 'apps/web/main.ts')[1];
  assert.doesNotMatch(main, /navigator\.language/);
  assert.doesNotMatch(main, /prefers-(?:color-scheme|reduced-motion|contrast)/, 'JS must not read media features');
});

test('fingerprint surface: postMessage from widget is height-only, never carries address/amount/profile data', () => {
  const w = SOURCES.find(([f]) => f === 'apps/web/widget.ts')[1];
  const m = /postMessage\(\s*\{([^}]*)\}/.exec(w);
  assert.ok(m, 'postMessage payload literal found');
  assert.deepEqual(
    m[1].split(',').map((s) => s.split(':')[0].trim()).filter(Boolean).sort(),
    ['height', 'type']
  );
});
