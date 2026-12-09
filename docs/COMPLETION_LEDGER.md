# GhosTip Completion & Qualification Ledger

- **Repository:** https://github.com/djshellshoxxx/GhosTip
- **GitHub Pages Target:** https://djshellshoxxx.github.io/GhosTip/
- **Authoritative Spec:** `docs/ANTIGRAVITY_EXECUTION_PROMPT.md`, `docs/ARCHITECTURE.md`, `docs/EMBEDDING.md`, `docs/FEATURE_ROADMAP.md`, `docs/UPSTREAM_REUSE.md`
- **Status Vocabulary:** `proposed` -> `implemented` -> `tested` -> `verified` | `blocked`

## Environment & Tooling Inventory (2026-12-09)

| Capability | Status | Evidence / Notes |
|---|---|---|
| Node.js / npm / pnpm | Available | Node v22.23.5, npm 12.2.2, pnpm 12.21.0 |
| Browser Engines | Available | Chromium 1255, Firefox 1572, WebKit 2388 (Playwright), Google Chrome 158 |
| Tor / I2P Local Daemons | Unavailable | `tor` and `i2pd` binaries not installed in VM; tested via CSP zero-leak network tracing, strict proxy/endpoint policy enforcement, relative-path `.onion`/`.i2p` portability & Firefox privacy profile tests; live Tor Browser / I2P eepsite router run remains an external QA item |
| Context7 Skill/MCP | Unavailable | Not installed in environment; documented per operating rule #1 |
| Active Engineering Skills | Active | `caveman`, `test-driven-development`, `verification-before-completion`, `property-based-testing`, `constant-time-analysis`, `spec-to-code-compliance` |

## Spec Reconciliation & Baseline Defects Identified (Commit `b836eae`)

1. **Decimal precision defect in scaffold (`assets/demo.js`):** Hardcoded 8 decimal places (`100000000n`) for all 11 assets, breaking ETH/BNB/DAI (18 decimals), XMR (12 decimals), SOL (9 decimals), and XRP/TRX/USDC/USDT (6 decimals).
2. **Missing address validation:** Scaffold accepted any non-whitespace string up to 160 chars without chain checksum, prefix, network separation, or contract allowlist checks.
3. **Missing embed modes:** Scaffold only emitted one plain `<aside>` copy snippet; missing validated wallet deep-link button, hosted `widget.html` iframe with origin/sandbox isolation, downloadable offline standalone HTML bundle, WordPress/Hugo/Jekyll/Markdown/README generators, and offline SVG QR codes.
4. **Missing cryptographic features:** No Ed25519 profile signing/verification, no X25519/AES-GCM local encryption, no chain evidence verification, no memberships/campaigns/privacy/ZK modules.
5. **GitHub Actions Pages queue:** 6 baseline pushes queued under `concurrency: group: pages, cancel-in-progress: false`.

## Workstream Completion Matrix

| ID | Workstream | Status | Commits | Evidence | Remaining Blockers |
|---|---|---|---|---|---|
| WS0 | Repository, TypeScript strict build, CI/Pages, SBOM, SECURITY/CONTRIBUTING | `in_progress` | `b836eae` (baseline) | Baseline 8/8 smoke tests pass | Owner LICENSE approval check; CI Pages deployment confirmation |
| WS1 | Payment core, exact atomic units, 8 native + 3 allowlisted stablecoin adapters, wallet requests, receipts | `proposed` | — | — | Owner maintainer receiving addresses (keeps maintainer payment disabled) |
| WS1a | One-address validated copy-paste widget (HTML, card, button, iframe, standalone, WP/Hugo/Jekyll/MD, QR) | `proposed` | — | — | None |
| WS2 | Creator Studio, signed portable profiles, key rotation, local encrypted dashboard, accounting/CSV/JSON, themes, i18n, a11y | `proposed` | — | — | None |
| WS3 | Memberships, tiers, prepay/reminders, gift/lifetime passes, signed credentials, encrypted newsletters/downloads/messages, OBS alerts | `proposed` | — | — | Static-only mode cannot push unattended recurring payments; documented opt-in relay interface |
| WS4 | Crowdfunding, goals, milestones, splits, matching, bounties, QF anti-Sybil, governance voting, escrow policy contracts | `proposed` | — | — | On-chain escrow contract deployment requires owner approval + external audit |
| WS5 | Privacy profiles, Tor/I2P zero-leak policy, XMR subaddress & stealth adapter, GhostPay versioned adapter, Schnorr/Pedersen ZK receipt/tier/vote proofs, FHE capability interface, PIR/Nostr/IPFS export | `proposed` | — | — | Full FHE confidential amounts require external audited FHE runtime; independent cryptographer audit required before production privacy claims |
| WS6 | Upstream reuse assessment, dependency/license audit, SBOM, reproducible build | `proposed` | — | — | None |
| WS7 | Unit, integration, PBT/fast-check fuzzing, stress/concurrency, financial invariants, Playwright E2E (Chromium/Firefox/WebKit desktop+mobile), Tor/I2P leak tracing, constant-time analysis | `proposed` | — | — | External independent security audit + owner mainnet release sign-off |

## Owner-Only Blockers (Isolated)

1. **Maintainer Public Receiving Addresses:** Owner has not supplied verified per-network public receiving addresses for the optional `0.0055`-unit maintainer contribution. Maintainer transfers remain cryptographically/config-disabled until supplied via the owner config interface and verified.
2. **Production Mainnet & Smart Contract Authorization:** No smart contracts deployed; no real funds handled. Production mainnet launch and any escrow smart contracts require independent security review and explicit owner sign-off.
3. **License Selection Confirmation:** Repository currently has no `LICENSE` file; `docs/ANTIGRAVITY_EXECUTION_PROMPT.md` requires owner approval before committing final license choice (draft recommendation prepared without forcing unapproved legal terms).
