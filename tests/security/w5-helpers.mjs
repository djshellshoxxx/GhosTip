// Wave 6 / Worker 5 shared helpers for independent security tests.
// Not a test file (no `.test.` in name) so `node --test tests/security/*.test.mjs` does not execute it.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));

export const BTC_NET = 'bip122:000000000019d6689c085ae165831e93';
export const BTC_ADDR = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
export const ETH_NET = 'eip155:1';
export const ETH_ADDR = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
export const SOL_NET = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
export const SOL_ADDR = 'vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36ZEGQp';
export const XRP_NET = 'xrpl:mainnet';
export const XRP_ADDR = 'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY';
export const TRX_NET = 'tron:0x2b6653dc';
export const TRX_ADDR = 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL';

export const BIP39_SEED =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

export function walk(dir, exts, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'dist' || entry.name === '.build') continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) walk(full, exts, out);
    else if (!exts || exts.some((e) => entry.name.endsWith(e))) out.push(full);
  }
  return out;
}

export function rel(p) {
  return relative(ROOT, p);
}

export function read(relPath) {
  return readFileSync(join(ROOT, relPath), 'utf8');
}

export function isFile(relPath) {
  try {
    return statSync(join(ROOT, relPath)).isFile();
  } catch {
    return false;
  }
}

/**
 * Minimal HTML tokenizer for GhosTip-generated, escape-normalised markup.
 * It is intentionally strict: any structure it cannot classify is returned as
 * `unparsed` so tests fail loudly instead of silently trusting malformed output.
 */
export function tokenizeHtml(html) {
  const tags = [];
  const comments = [];
  const scripts = [];
  const styles = [];
  let unparsed = 0;
  let i = 0;
  const n = html.length;
  while (i < n) {
    const lt = html.indexOf('<', i);
    if (lt === -1) break;
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      if (end === -1) {
        unparsed++;
        break;
      }
      comments.push(html.slice(lt + 4, end));
      i = end + 3;
      continue;
    }
    if (html.startsWith('<!', lt)) {
      const end = html.indexOf('>', lt);
      if (end === -1) {
        unparsed++;
        break;
      }
      tags.push({ name: html.slice(lt + 1, end).toLowerCase().split(/\s+/)[0], attrs: [], doctype: true });
      i = end + 1;
      continue;
    }
    const m = /^<(\/?)([a-zA-Z][a-zA-Z0-9-]*)/.exec(html.slice(lt, lt + 64));
    if (!m) {
      unparsed++;
      i = lt + 1;
      continue;
    }
    const closing = m[1] === '/';
    const name = m[2].toLowerCase();
    let j = lt + m[0].length;
    const attrs = [];
    let ended = false;
    while (j < n) {
      const rest = html.slice(j);
      const ws = /^\s+/.exec(rest);
      if (ws) {
        j += ws[0].length;
        continue;
      }
      if (rest.startsWith('/>')) {
        j += 2;
        ended = true;
        break;
      }
      if (rest.startsWith('>')) {
        j += 1;
        ended = true;
        break;
      }
      const am = /^([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/.exec(rest);
      if (!am) {
        unparsed++;
        j += 1;
        continue;
      }
      attrs.push({ name: am[1].toLowerCase(), value: am[2] ?? am[3] ?? am[4] ?? '' });
      j += am[0].length;
    }
    if (!ended) unparsed++;
    if (!closing) tags.push({ name, attrs });
    i = j;
    if (!closing && (name === 'script' || name === 'style')) {
      const endTag = html.toLowerCase().indexOf(`</${name}`, i);
      if (endTag === -1) {
        unparsed++;
        break;
      }
      (name === 'script' ? scripts : styles).push(html.slice(i, endTag));
      i = endTag;
    }
  }
  return { tags, comments, scripts, styles, unparsed };
}

export function structureSignature(html) {
  const t = tokenizeHtml(html);
  return {
    unparsed: t.unparsed,
    sig: t.tags.map((tag) => `${tag.name}[${tag.attrs.map((a) => a.name).join(',')}]`).join(' '),
    commentCount: t.comments.length,
    scriptCount: t.scripts.length,
    tokens: t,
  };
}

/** Extract Markdown inline-link targets `[text](target)` honouring backslash escapes. */
export function markdownLinkTargets(md) {
  const targets = [];
  let i = 0;
  while (i < md.length) {
    const ch = md[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === '`') {
      const end = md.indexOf('`', i + 1);
      i = end === -1 ? md.length : end + 1;
      continue;
    }
    if (ch === '[') {
      let depth = 1;
      let j = i + 1;
      while (j < md.length && depth > 0) {
        if (md[j] === '\\') j += 2;
        else {
          if (md[j] === '[') depth++;
          else if (md[j] === ']') depth--;
          j++;
        }
      }
      if (depth === 0 && md[j] === '(') {
        let k = j + 1;
        let pd = 1;
        let tgt = '';
        while (k < md.length && pd > 0) {
          if (md[k] === '\\') {
            tgt += md[k] + (md[k + 1] ?? '');
            k += 2;
            continue;
          }
          if (md[k] === '(') pd++;
          else if (md[k] === ')') {
            pd--;
            if (pd === 0) break;
          }
          tgt += md[k];
          k++;
        }
        targets.push(tgt);
        i = k + 1;
        continue;
      }
    }
    i++;
  }
  return targets;
}

/** Snapshot of Object.prototype for pollution detection. */
export function prototypeSnapshot() {
  return {
    ownNames: Object.getOwnPropertyNames(Object.prototype).sort().join(','),
    arrayProtoNames: Object.getOwnPropertyNames(Array.prototype).sort().join(','),
    polluted: ({}).polluted,
    isAdmin: ({}).isAdmin,
  };
}

export function assertNoPrototypePollution(assert, before) {
  const after = prototypeSnapshot();
  assert.deepEqual(after, before, 'Object.prototype/Array.prototype must be unchanged');
  assert.equal(Object.getPrototypeOf({}), Object.prototype);
}

/**
 * Registry of the W5 defects that are still open (one entry per `expectOpenDefect` call site and per row marked
 * "open" in docs/SECURITY_AUDIT_REPORT.md, "Wave 6 independent review"; `w5-open-defects.test.mjs` keeps the three
 * identical). When a defect is fixed: turn its expectOpenDefect() into an ordinary test(), delete the entry here and
 * mark the report row "**fixed**".
 */
export const OPEN_DEFECTS = Object.freeze({
  'W5-01': { owner: 'W2', severity: 'Low', where: 'packages/embed sanitizeHostedOrigin / hostedCheckoutUrl' },
  'W5-02': { owner: 'W2', severity: 'Low', where: 'packages/embed generateAllEmbeds, escapeHtml' },
  'W5-03': { owner: 'W2', severity: 'Low', where: 'packages/embed hugoJekyllSnippet / wordpressBlock (SSTI / shortcode injection on the creator site)' },
  'W5-04': { owner: 'W1', severity: 'Low', where: 'packages/registry validateAddressForPair memo handling, packages/profile sanitizePublicProfile (createDonationIntent scans memos but profile/embed paths do not)' },
  'W5-04b': { owner: 'W1', severity: 'Low', where: 'packages/registry validateMaintainerConfig / core createDonationIntent clonedMaintainerRecipient' },
  'W5-05': { owner: 'W1', severity: 'Low', where: 'packages/registry address-check validateAddressForPair (griefing / creator typo)' },
  'W5-06': { owner: 'W1', severity: 'Low', where: 'packages/profile verifySignedProfile + rotation certs (use zip215:false or explicit small-order rejection)' },
  'W5-06b': { owner: 'W1', severity: 'Low', where: 'packages/memberships verifySupporterCredential (verifier must already trust the weak key)' },
  'W5-06c': { owner: 'W1', severity: 'Low', where: 'packages/campaigns tallySignedVotes (the weak key must already be on the eligibility list)' },
  'W5-08': { owner: 'W1/W3', severity: 'Low', where: 'packages/ui/vault.ts DASHBOARD_KDF_ITERATIONS = 310_000, packages/receipts KDF_ITERATIONS (keep decrypt bounds [100k, 2M] for backward compatibility)' },
  'W5-10': { owner: 'W2', severity: 'Low', where: 'packages/privacy evaluatePrivacyProfile derives qualification from caller input instead of createFheCapabilityGate().qualified' },
});

/**
 * Builds the expected-failure wrapper for open defects. node:test's `todo` option reports a FIXED defect as
 * "ok ... # TODO" and nobody notices; this wrapper makes the suite fail instead:
 *   - body fails an assertion  -> the defect is still present: the test passes and prints "OPEN DEFECT <id> ...";
 *   - body passes              -> fails with "remove todo marker from <id>";
 *   - body dies another way    -> fails (a broken test or a changed API is not evidence that the defect is open).
 * `registry` and `testFn` are parameters only so that w5-open-defects.test.mjs can exercise the wrapper on fixtures.
 */
export function makeExpectOpenDefect(registry, testFn = test) {
  return function expectOpenDefect(id, title, body) {
    if (!Object.hasOwn(registry, id)) {
      throw new Error(`expectOpenDefect: ${id} is not in OPEN_DEFECTS (tests/security/w5-helpers.mjs); register it there and in docs/SECURITY_AUDIT_REPORT.md`);
    }
    const meta = registry[id];
    testFn(`${id} ${title} [open defect, owner ${meta.owner}: passes while the defect exists, fails once it is fixed]`, async (t) => {
      let threw = false;
      let failure;
      try {
        await body(t);
      } catch (err) {
        threw = true;
        failure = err;
      }
      if (!threw) {
        assert.fail(
          `remove todo marker from ${id}: the body now passes, so the defect is fixed. Turn this into an ordinary test(), delete ${id} from OPEN_DEFECTS (tests/security/w5-helpers.mjs) and mark the row "**fixed**" in docs/SECURITY_AUDIT_REPORT.md (Wave 6 independent review).`,
        );
      }
      if (!(failure instanceof assert.AssertionError)) {
        const what = failure instanceof Error ? `${failure.name}: ${failure.message}` : `a non-Error value (${String(failure)})`;
        throw new assert.AssertionError({
          message: `${id}: the body threw ${what} instead of failing an assertion. A real open defect shows up as a failed assertion; this is a broken test or a changed API (or a fix with a different failure mode). Update the test.`,
        });
      }
      t.diagnostic(`OPEN DEFECT ${id} (${meta.owner}, ${meta.severity}): ${String(failure.message).split('\n')[0].slice(0, 200)}`);
    });
  };
}

export const expectOpenDefect = makeExpectOpenDefect(OPEN_DEFECTS);
