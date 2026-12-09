# GitHub library reuse candidates (repository existence confirmed 2026-12-09)

| Repo | Candidate use | Assessment |
|---|---|---|
| https://github.com/btcpayserver/btcpayserver | checkout, crowdfunding, donation flows | MIT checked; architecture inspiration, do not transplant server code wholesale |
| https://github.com/wevm/viem | EVM read/write and transaction encoders | MIT checked; preferred typed EVM baseline |
| https://github.com/bitcoinjs/bitcoinjs-lib | BTC UTXO address and request helpers | MIT checked; compare to scure |
| https://github.com/paulmillr/scure-btc-signer | minimal Bitcoin transaction primitives | MIT checked |
| https://github.com/monero-ecosystem/monero-ts | Monero wallet and RPC adapters | repo exists; verify licensing/version/browser feasibility |
| https://github.com/mymonero/mymonero-core-js | Monero cryptography reference | repo exists; verify licensing and maintenance |
| https://github.com/anza-xyz/solana-web3.js | SOL/SPL network and wallets | repo exists; verify current recommended API and version |
| https://github.com/XRPLF/xrpl.js | XRP Ledger wallet/transaction features | ISC checked |
| https://github.com/tronprotocol/tronweb | TRX/TRC20 wallet and RPC features | MIT checked |
| https://github.com/dogecoinfoundation/libdogecoin | Dogecoin reference primitives | MIT checked; browser packaging audit |
| https://github.com/iden3/circomlibjs | ZK primitives | repo exists; license and security review pending |
| https://github.com/privacy-scaling-explorations/maci | anonymous voting architecture ideas | repo exists; not plug-and-play |
| https://github.com/nostr-protocol/nips | decentralized announcements and profiles | specification research |
| https://github.com/i2p/i2p.i2p | I2P transport reference | network reference, not browser dependency |

**Reuse policy**: lock dependencies, audit maintainers, licenses and transitive dependencies, generate SBOM, verify reproducible builds and license attribution, and obtain review before copying GPL/AGPL code. Reuse code only from vetted parts; cryptographic tests and browser compatibility are mandatory. No source copied from these repositories yet.
