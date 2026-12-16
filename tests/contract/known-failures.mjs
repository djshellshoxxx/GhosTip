// Single registry of vectors that fail against current code (not a test file).
//
// Rules, enforced by tests/contract/known-failures.test.mjs:
//   * Every entry names one exact vector (and, for address vectors, one exact asset@network pair).
//     There are no predicates: a vector is todo-marked only if it is listed here.
//   * The listed check must still FAIL. When the code is fixed the guard test fails with
//     "remove <KCF> from known-failures.mjs and docs/MODULES.md section 8".
//   * The set of entries must equal the "Failing vectors" listed under each KCF heading in
//     docs/MODULES.md section 8, and every KCF heading must have at least one entry.
export const KNOWN_FAILURES = Object.freeze([
  Object.freeze({
    kcf: 'KCF-3',
    check: 'address',
    id: 'addr.type-confusion.001',
    pair: 'XRP@xrpl:mainnet',
    todo: 'KCF-3: validateXrpAddress throws TypeError (target.address.trim) for a non-string address instead of returning { valid: false }',
  }),
]);

/** @returns {{todo: string} | {}} node:test options for a vector. */
export function todoOptions(check, id, pair) {
  const hit = KNOWN_FAILURES.find((k) => k.check === check && k.id === id && (k.pair ?? '') === (pair ?? ''));
  return hit ? { todo: hit.todo } : {};
}
