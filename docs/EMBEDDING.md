# GhosTip — One-address website embed experience

Product requirement: **Paste your public receiving address. Copy code. Paste it into your website.** No repository clone, server, account, signup or CLI necessary. More complex features remain progressive enhancements.

```mermaid
flowchart LR
 A[Open public Studio] --> B[Select asset and exact network]
 B --> C[Paste public receiving address]
 C --> D[Validate format and network]
 D --> E[Select button / iframe / standalone export]
 E --> F[Copy code snippet]
 F --> G[Paste in WordPress, Hugo, Jekyll, HTML, GitHub Pages, etc.]
```

Mode 1 — universally compatible plain HTML button. Example is *illustrative*, **not operational** until payment deep-link handling and network address validation are implemented:
```html
<a href="https://djshellshoxxx.github.io/GhosTip/?asset=BTC&amp;network=bitcoin&amp;to=REPLACE_WITH_VALID_PUBLIC_BTC_ADDRESS"
 rel="noopener noreferrer">Support with Bitcoin</a>
```
No JavaScript needed on host page. For maximum portability generate a verified wallet-standard payment URI when compatible.

Mode 2 — hosted iframe widget. **Conceptual interface; not implemented yet**:
```html
<iframe title="Support this creator with crypto"
 src="https://djshellshoxxx.github.io/GhosTip/widget.html#profile=SIGNED_PUBLIC_PROFILE_ID"
 referrerpolicy="no-referrer" loading="lazy"
 sandbox="allow-scripts allow-popups" style="border:0;width:100%;max-width:440px;height:550px"></iframe>
```
Audit wallet popup functionality and origin/CSP/frame restrictions. The iframe must never read the host site's secrets. No secret data in fragment or logs.

Mode 3 — standalone downloadable HTML widget or bundled web component with all assets and signed configuration; works on user's own domain, onion, I2P or offline preview. No mandatory remote GhosTip hosted service.

Studio requires:
- asset/network picker with exact address validation including Monero subaddress, XRP destination tag, stablecoin contract/chain correctness, BTC main/test separation and TRON formats.
- optional creator name, logo, description, preset donations, brand colors, currency display, logo-free minimal button, and responsive preview.
- one-click copy for plain HTML, WordPress Custom HTML, Markdown, GitHub README, Hugo/Jekyll, iframe and download for standalone widget.
- copy-once snippet, preview on narrow mobile, clear edit/update instructions, ability to import old profile and regenerate embeds.
- no default platform fee hijack; maintainer support must be disclosed and separately approved.
- no JS and content-security-restricted fallback to a plain static link; usable with Tor and I2P locally hosted versions.
- no remote fonts/analytics, local assets only, no cryptographic keys required to create an unsigned basic link.

Pass criteria: novice integrates within minutes using only address and Copy button; tested on plain HTML, WordPress, Jekyll, Hugo and GitHub Pages; controls usable on mobile and keyboard; address errors rejected; malicious parameters safely escaped; payment authorization independently checked in wallet; portable signed profile exports validated end-to-end.
