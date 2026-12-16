// Single registry of vectors that fail against current code (not a test file).
//
// Rules, enforced by tests/contract/known-failures.test.mjs:
//   * Every entry names one exact vector (and, for address vectors, one exact asset@network pair).
//     There are no predicates: a vector is todo-marked only if it is listed here.
//   * The listed check must still FAIL. When the code is fixed the guard test fails with
//     "remove <KCF> from known-failures.mjs and docs/MODULES.md section 8".
//   * The set of entries must equal the "Failing vectors" listed under each KCF heading in
//     docs/MODULES.md section 8, and every KCF heading must have at least one entry.
// Currently empty: KCF-1, KCF-2 and KCF-3 were fixed (docs/MODULES.md section 8). Entry shape:
//   { kcf: 'KCF-4', check: 'address', id: 'addr.foo.001', pair: 'BTC@bip122:...', todo: 'KCF-4: what fails' }
export const KNOWN_FAILURES = Object.freeze([]);

/** @returns {{todo: string} | {}} node:test options for a vector (todo only when the exact vector is registered). */
export function todoOptions(check, id, pair, registry = KNOWN_FAILURES) {
  const hit = registry.find((k) => k.check === check && k.id === id && (k.pair ?? '') === (pair ?? ''));
  return hit ? { todo: hit.todo } : {};
}
