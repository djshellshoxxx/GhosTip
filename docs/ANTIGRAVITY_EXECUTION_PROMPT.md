# GHOSTIP MASTER EXECUTION MISSION — BUILD, COMPLETE, QUALIFY AND RELEASE

> **Historical snapshot (not current).** This is the original owner mission prompt dated 2026-12-09, kept because other documents cite it for the original licence and scope decisions. It is not a description of the current product. Current state and evidence: [`RELEASE_READINESS.md`](./RELEASE_READINESS.md) and the ADRs in `docs/adr/`.

Repository: https://github.com/djshellshoxxx/GhosTip
Public preview target: https://djshellshoxxx.github.io/GhosTip/
Owner: Circuit Drift Labs
Date: 2026-12-09

## Mission
Take GhosTip from its current initial static proof-of-concept to a fully implemented, independently validated, production-ready **crypto-only**, **non-custodial**, **portable**, **Tor/I2P-compatible** creator funding ecosystem. Continue through actual implementation and qualification rather than returning only architecture suggestions. This mission is an executable backlog, not authorization to bypass owner approval for irreversible mainnet deployments, smart contracts or externally hosted infrastructure.

## Read first and reconcile
Read README.md, docs/ARCHITECTURE.md, docs/EMBEDDING.md, docs/UPSTREAM_REUSE.md, docs/FEATURE_ROADMAP.md, current main commit, GitHub Actions and any AGENTS.md, prior plans, branch/PR ownership and active worker handoffs. Confirm site status. Correct false existing completion claims. Preserve the GitHub Pages demo. Never inadvertently activate unrelated GhostPay beta features or modify other repos. Maintain a canonical completion ledger with source commits, test commands, browser artifacts, risk severity and remaining blockers.

## Operating mode
1. Activate Caveman, Context7 and applicable Trail of Bits / OWASP / secure cryptography skills if installed. If unavailable, state that fact and continue with documented alternatives; don't fabricate skill activation.
2. Prefer 2–4 economical parallel workers with nonoverlapping ownership, reserving advanced reasoning for financial invariants, cryptography, anonymity boundaries and security verification. Split work into payments/core, UX/embeds, privacy/network, tests/docs; coordinate shared files and integrations.
3. Use strict test-driven development: failing behavior test -> minimal implementation -> refactor -> qualification -> review -> commit. Reuse trustworthy existing code and avoid custom cryptographic primitives.
4. Commit and push every meaningful completed milestone after CI/local tests; open targeted PRs where branch protection/coordination needs them; no parallel work on shared files without a lease. Use short handoffs and checked acceptance criteria. Never claim pass if not observed.
5. Conserve credits by using repository inventory/search and deterministic scripted checks for repetitive tasks; avoid rescanning unchanged files. Use intelligent incremental tests, then comprehensive qualification at stage gates. Persist useful evidence and stop/resume positions.
6. Do not ask for unnecessary choices; take sane secure defaults and document them. Escalate to owner only for wallet addresses, production mainnet authorization, smart-contract creation/deployment, provider-specific paid services, licensing conflicts, or fundamental architecture/security tradeoffs.
7. Never handle real user funds, seed phrases or production credentials in tests; use deterministic fixtures, disposable wallets, synthetic identities and authorized testnets/regtest only.

## Nonnegotiable product rules
- No fiat payment methods, card processors, bank transfer flows, Stripe/PayPal integrations, crypto-to-fiat purchasing or mandatory KYC.
- No custodial keys, balances or relayer-controlled funds. No required centralized GhosTip backend. Optional notification, RPC, indexing, content delivery and membership services must be independently replaceable or self-hosted.
- Support BTC, ETH, XMR, BNB, SOL, XRP, TRX and DOGE as native coins; support USDC, USDT, DAI on individually authenticated allowlisted networks/contracts. No fake "support" via UI dropdowns. Each asset needs real wallet action, correct address validation, transaction verification strategy and tests, or explicit disabled/unsupported state.
- Signer stays in donor-controlled wallet; GhosTip never requests an imported private key/seed to complete ordinary donations.
- Tor and I2P hosting and operation are mandatory qualification targets; no external fonts, analytics, trackers or mandatory clearnet resources. Distinguish website network anonymity from on-chain privacy and external wallet networking.
- Preserve ability to export a single self-contained HTML bundle and plain HTML link with no JavaScript on the embedding host. Must work on GitHub Pages under /GhosTip/, local web serving, custom domains, onion services and I2P sites.
- If privacy, donation verification, cross-network payment, proof generation or conditional escrow cannot be safely completed with client-side-only primitives, provide explicit opt-in independent infrastructure/protocol contracts rather than claim it works without a server.

## HIGH PRIORITY: one-minute copy-paste website onboarding
This is one of the highest priority features, not a future enhancement.
User opens Creator Studio -> chooses exact crypto and network -> pastes their PUBLIC receiving address -> sees immediate per-network validation -> chooses button, minimal snippet, styled card, iframe or standalone widget -> clicks Copy -> pastes into WordPress Custom HTML, raw HTML, Hugo, Jekyll, GitHub README, GitHub Pages or other static site. No cloning, Git, CLI, build step, account, API token, or background server is necessary for the simplest supported workflow.

Implement:
- Reliable chain-specific address/memo/destination tag handling; reject wrong chain, checksum failure, malformed contract identifiers, unsafe HTML and ambiguous network. Stablecoins MUST include known correct contract/mint/decimal identity.
- Static payment button using interoperable wallet-standard deep links when safely supported; fallback to explicit address-and-amount copy with warning, not a made-up transfer URI.
- Crypto amount presets, optional custom donation, branded templates, colors, creator identity and privacy notices.
- Portable, versioned profile export/import; optional signed identity verified by widget; fail safely on profile tampering and compromised rotation.
- Inline code snippet generator with escaping, copy fallback, HTML export and offline preview.
- Hosted iframe only when embedding is purposely allowed by correct response headers/policies; audit sandbox, postMessage origin checks and external wallet handoff. Make plain link and self-contained widget independent of iframe support.
- Versioned standalone widget with locally bundled scripts and styles; no remote CDN/third-party runtime; local static hosting; small bundle and high accessibility.
- Generate copy/paste snippets for supported site builders; verify in real target environments and 320px mobile.
- Clearly disclose when embedded widgets are remotely loaded from GhosTip Pages rather than fully self-hosted.
- Actual donation transaction flow must always show the immutable recipient+network+asset+amount and require donor wallet confirmation.

## Maintainer support requirement
Owner requested a contribution of exactly **0.0055 units of whichever supported cryptocurrency is being donated** (not 0.55%, not 0.0055% and not fiat). This is ADDITIONAL to creator donation; creator's amount must never be skimmed. Display this default *suggestion* prominently and accurately in the quote, optionally showing its real approximate value if price data is explicitly requested. Do not falsely describe 0.0055 BTC as tiny. No hidden output, unannounced fee, auto-charge or silent contract approval. Donor must explicitly authorize any transfer to the maintainer; support must be separately declined/approved without blocking ordinary creator donations in the initial business model. If owner later requests a mandatory clearly disclosed usage fee, treat that as a separate product/legal/UX decision requiring owner approval and new regression tests.

**Blocker**: Owner's public receiving addresses per coin/network have NOT been supplied. Never invent, infer, or substitute them. Until verified, keep maintainer payment unavailable. Create a versioned configuration and validation interface so the owner can later supply addresses safely; provide network-specific tests, explicit recipient display and no leaked private keys. Handle single UTXO multi-output transfers versus separate EVM and other chain operations correctly; no false atomicity guarantees.

## Workstreams / implementation contract

### WS0: Repository and deployment
- Audit current main and all CI jobs. Fix deployment, GitHub Pages branch/source, status reporting, localhost test setup, no-Jekyll behavior, CSP and path handling.
- Publish a working attractive responsive demo. Distinguish live verified functionality from nontransactional previews. Keep README accurate and add CONTRIBUTING, SECURITY, threat model, support policy, LICENSE after owner approval.
- Add TypeScript strict where appropriate, static build, deterministic lockfile, supply-chain checks, SBOM, build provenance, versioning and reproducible release artifacts.

### WS1: Payment core and independent chain adapters
- Canonical domain model: CreatorProfile, ReceivingTarget, AssetRef, MonetaryAmount in atomic units, DonationIntent, WalletAuthorization, ChainEvidence, Receipt, DonationLifecycle, SupportContribution.
- Exact chain IDs/genesis; stablecoin allowlists pinned to official source evidence. Avoid floating-point money, decimal truncation and network ambiguity.
- Correct payment URI/wallet workflows, wallet reject/cancel/timeout and device handoff.
- BTC and DOGE: UTXO-specific network addresses, BIP21/compatible URI, dust, RBF/CPFP, confirmations and optional watch-only handling.
- ETH and BNB: EVM wallet chain switch, EIP-681 where compatible, ERC20 transfer, approval-free direct sending, allowance risks, exact chain and token contract.
- XMR: tested address/subaddress and payment URI, integrated qualified Monero wallet APIs or external-wallet handoff, never claim sender anonymity beyond Monero's actual guarantees.
- SOL: wallet adapters, transaction instruction verification, allowlisted SPL transfer, rent/ATA handling.
- XRP: ledger network, destination tag and reserve/fee issues.
- TRX: mainnet/testnet, TRC20 identity, bandwidth/energy and wallet support.
- Stablecoins: USDC, USDT and DAI only on explicitly approved contract/network combinations with verified decimals, blacklist/freeze risk disclosure.
- Read-only verification strategies per chain, real finality criteria, reorg/duplicate/double-spend/partial-payment handling; never treat unvalidated TX hash as proof of donation.
- Independent crypto receipt schema and local encrypted receipt storage.

### WS2: Creator studio and storefront
- Identity creation and rotation, signed and unsigned profile distinction, profile import/export, multiple currencies, preferred assets, one-time donations, custom amounts, templates, logos, banners, custom domains, multi-campaigns, printed QR/posters and signed badge assets.
- Local encrypted dashboard, confirmed/pending/reorg state, campaign goals, coin-level accounting, FX display strictly informational, CSV/JSON import/export, optional tax-record reports.
- Truly offline browser profile builder and static HTML export; useful without GhosTip-operated services.
- WCAG 2.2 AA goal, keyboard use, screen readers, reduced motion, high contrast and localization.

### WS3: Memberships, recurring support and digital content
- Tiered memberships, manual recurring reminders, prepaid subscriptions, gift/lifetime passes, supporter badges, selective public recognition, locked content, downloadable products, early access and private newsletters.
- Independent credential verification and revocation/expiry; clear offline limitations. No fake unattended recurring transfers from a noncustodial wallet.
- Local encrypted messages, optional relay-based delivery, optional private creator community and OBS streaming alerts.
- No secret decryption key in public GitHub Pages artifacts. Content encryption and member key distribution use vetted primitives.

### WS4: Campaigns and decentralized crowdfunding
- Funding goals, milestones, fundraising deadlines, direct donations, collective campaigns, multiple creators, splits, donation matching, bounties, per-task funding, optional payment streams and campaign transparency.
- Conditional refunds and escrow require individually audited chain-specific contracts/protocols or transparently manual noncustodial multisig flows. No unapproved contracts deployed.
- Supporter voting, matching fraud resistance, anti-Sybil rules for quadratic funding and replay-resistant evidence.
- Keep fixed-amount donation, escrow and subscription product semantics distinct.

### WS5: Advanced privacy, Tor/I2P and research functionality
- Default no trackers, data leaks, analytics or remote assets. Signed portable identity, privacy profile warnings, strict endpoint origin policies and user-chosen proxies.
- Tor Browser and I2P eepsite deployment and functional tests with network traces; no DNS leak through client requests; warn about external wallets outside proxy.
- Qualify XMR subaddresses and compatible stealth protocols. Optional integration with GhostPay via versioned adapter only; NEVER modify GhostPay beta scope or merge GhostPay code without distinct qualification.
- Optional ZK receipts, anonymous membership, tier threshold proofs, unique membership voting, anonymous reputation, private campaign accounting, matching eligibility and funding proof.
- Optional FHE confidential amounts, ZK settlement and combined FHE/ZK only where actually available and formally qualified; no unsupported end-to-end privacy claim.
- Optional private discovery (PIR/oblivious scanning), Nostr profiles, signed decentralized announcements, IPFS assets, onion/I2P mirrors.
- All ZK/FHE components need independently verified soundness/completeness, conservation and replay invariants, canonical proof validation, fuzzing and specialist review.

### WS6: Open source reuse and licensing
Check docs/UPSTREAM_REUSE.md and assess:
  btcpayserver/btcpayserver (flows/reference), wevm/viem, bitcoinjs/bitcoinjs-lib, paulmillr/scure-btc-signer, monero-ecosystem/monero-ts, mymonero/mymonero-core-js, anza-xyz/solana-web3.js, XRPLF/xrpl.js, tronprotocol/tronweb, dogecoinfoundation/libdogecoin, iden3/circomlibjs, privacy-scaling-explorations/maci, nostr-protocol/nips, i2p/i2p.i2p.
Check real current licenses and security/maintenance, including transitive licenses, browser bundle size and Tor/I2P compatibility. Reuse vetted libraries without copying incompatible license code. Explain every material dependency choice with evidence and rejected alternatives.

### WS7: Complete test, security and QA qualification
- Unit and integration tests covering all domain invariants, chain validation, tokens, arithmetic and developer support; CI mandatory.
- Property-based/fuzz adversarial input tests; parser fuzz, HTML/QR, network/amount/contract mismatches, signature/key-rotation, malicious RPC, malformed profiles and proof payloads.
- Stress concurrent donations, duplicate events, user rejection, offline retries, expired requests, reorgs, partial network failures, browser sleep/wake, multi-tab IndexedDB, backup corruption and long sessions.
- Chrome, Chromium, Firefox, WebKit/Safari (if environment available), Tor Browser, I2P-enabled browser, desktop and mobile. Verify copied embeds actually work in WordPress, Hugo/Jekyll, plain HTML and GitHub Pages.
- Threat-model-driven static analysis, SCA, provenance validation, secret scanners, smart-contract auditors if contracts added, browser resource-leak tests, signed artifacts, independent audit-ready reports.
- Browser E2E must confirm real user-visible behavior; ban tests that pass without assertions or replace critical wallet/financial behavior with mocks. Maintain correct failures as blockers, not skipped tests.
- Production release requires independent security review and owner authorization for real mainnet transactions.

## Acceptance definition
A feature is not complete until it has spec, real implementation, direct behavior tests, negative/security cases, browser verification where applicable, verified CI and linked evidence. Record tested asset/network combinations and unsupported cases. Provide precise per-feature readiness (proposed/implemented/verified/blocked). End with fully deployed public static demo, reproducible release bundle, docs, examples, owner handoff and prioritized unresolved blockers, never ungrounded completion percentages. No claim of full production security or wallet support based only on rendering a selector.

## Execution order
1. Refresh main and Pages status; inspect spec contradictions; create authoritative feature/test ledger.
2. Implement real **one-address -> validated copy/paste widget** and its E2E tests first.
3. Establish strict asset/chain/domain model, then BTC/ETH/XMR actual supported workflows, then the remaining five and stablecoins; tests after each.
4. Finish creator UX and profile portability; then memberships, campaigns, privacy/cryptography.
5. Run cumulative fuzz/stress/QA/security and independent review preparation. Repair confirmed defects until gates pass.
6. Commit, push, ensure Pages deployment actually succeeds, and deliver evidence-linked final report.
7. If owner-only blockers prevent full completion, finish every independently executable task and present explicit unblocked next steps (never invent maintainer addresses or use live funds).

Reporting per milestone: files/commits/PRs, tests run and observed results, screenshots/browser outputs, discovered bugs/fixes, next task, blocker and cost-efficient worker handoff. **Continue actual development; do not stop at planning, design, or an unverified demo.**
