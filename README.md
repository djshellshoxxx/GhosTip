# GhosTip

**Support creators. Not gatekeepers.** A crypto-only, client-side-first, non-custodial creator funding, donation, membership, crowdfunding and privacy platform built to be portable across static hosting, Tor and I2P.

**State: early demonstration / architectural specification. No real cryptocurrency payments currently enabled.** The GitHub Pages preview is not a production wallet. Never submit seed phrases, private keys or real funds to unfinished code.

## Live demo
- Preview (if Pages workflow deployment succeeds): https://djshellshoxxx.github.io/GhosTip/
- GitHub Actions deployment / tests: https://github.com/djshellshoxxx/GhosTip/actions

## Your website in minutes — planned one-address embed
Open the Creator Studio, select a crypto asset and **its exact network**, enter a **public receiving address**, and copy an HTML button, iframe or independently hostable widget. Basic use requires **no cloning, CLI, account, server or third-party processor**. The current UI has a local creator profile editor and profile export; real address validation, snippet generation and payment handling are **not yet implemented**. See [Embedding specification](docs/EMBEDDING.md).

## Crypto-only assets
Native: BTC, ETH, XMR, BNB, SOL, XRP, TRX, DOGE.
Stablecoins: USDC, USDT, DAI on explicit verified network+contract allowlists only.

## Maintainer support
A suggested contribution of **0.0055 units of the selected cryptocurrency** can be offered as an **optional, separate and transparently disclosed** payment. No contribution is ever automatically deducted or sent, and the creator receives the donation amount unchanged. The donor must explicitly authorize the contribution. The maintainer's network-specific public receiving addresses have not yet been supplied, so maintainer payment is disabled in the current demo. Note: 0.0055 BTC can be a significant payment; it is not a percentage or nominal fee.

## Developer specifications
- [Full architecture, security boundaries, payment adapters, Tor/I2P and phased features](docs/ARCHITECTURE.md)
- [Novice-friendly website embedding and portable widgets](docs/EMBEDDING.md)
- [GitHub libraries and licensing review shortlist](docs/UPSTREAM_REUSE.md)
- [Complete staged feature roadmap](docs/FEATURE_ROADMAP.md)

## Local static preview
Open `index.html` in a browser. This proof-of-concept currently uses no production cryptographic signing libraries. For static smoke tests, run `node --check assets/demo.js` and `node --test tests/*.test.mjs` with Node.js 22+.

## Security and privacy promise
Tor/I2P publishing does not anonymize an inherently public blockchain, and a user-controlled external wallet may not use the same privacy proxy as the page. Every chain adapter and privacy mode must be independently qualified. All assets, network addresses and transfer details must be confirmed in the donor's external wallet.

A Circuit Drift Labs project.
