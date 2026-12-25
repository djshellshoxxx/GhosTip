# UX and accessibility notes

Decisions behind `apps/web/**`, `assets/site.css` and the two page bodies, plus how each one is checked. Written so the next
person can change a rule without breaking a promise the interface makes to a donor or a creator.

## Default view and progressive disclosure

The first screen is the two things most people come for: the creator studio (pick coin and network, paste a PUBLIC address,
copy a snippet) and the donor checkout (review, lock, open wallet). Everything else sits in collapsed `<details>`:
signing and key tools, the vault, URI inspector, campaigns, memberships, the privacy and zero-knowledge lab, owner
configuration. Collapsed means "not in the first screenful", never "removed": a link or an error that needs a hidden panel
opens it (`openAncestorDetails`).

Consequence for tests: a browser test that drives a control inside a collapsed panel must open the panels first. The
in-repo scripts do (`expand_all_disclosures` in `run_playwright.py`, `fill_studio` in `run_ui_flows.py`). One line does it
for any other harness:

    document.addEventListener('DOMContentLoaded', () => document.querySelectorAll('details').forEach((d) => { d.open = true; }));

## Money screens: what must always be visible

- Network name and a MAINNET or TESTNET badge. The badge is text ("Testnet, no real value"), never colour alone.
- A review list (recipient, coin, network, amount, tag when relevant) before anything is handed to a wallet. Editing the
  amount or recipient clears the prepared request and says so ("cleared"): a stale request is never left on screen.
- Fee disclosure. The maintainer contribution is optional, UNCHECKED and disabled by default; no maintainer address is
  invented or defaulted by the UI.
- A destination tag only for the XRP Ledger. Typing a tag, then switching to another coin, clears the tag and the
  "tag is required" box (R1). A link carrying `tag=` for a non-XRP coin still loads, and says the tag was ignored (R3).
  When checked, `requireDestinationTag` is persisted directly on `CreatorTarget` across signed profiles, extra targets,
  exported JSON, hosted links (`requireTag=1`), checkout and the embeddable widget (legacy vaults carrying the older
  `requireTagKeys` array are migrated on restore).
- Token contract/mint notices in both checkout and widget state `Checked against built-in registry (not issuer-verified)`
  rather than "Verified" (W2-25), matching `packages/embed`.
- Wrong-network and wallet failures are explained in words ("Your wallet is on a different network", "You cancelled the
  request in your wallet; nothing was sent"), never a raw provider code (`explainWalletError`).

## No wallet URI: when a QR may be shown

A QR must never silently drop something the sender needs. One rule (`planQr` in `ui-helpers.ts`, used by the studio preview,
the checkout and the widget):

| Situation | QR area |
| --- | --- |
| Wallet URI available | QR of the URI (address, amount, tag inside) |
| No URI, test network (XRP, TRX, Solana devnet) | No QR. A bare address would be read as a MAINNET payee. Text explains; Copy buttons remain. |
| No URI, destination tag set (XRP) | No QR. An address-only QR would lose the tag, and an exchange deposit without its tag can be lost. Text explains; "Copy Verified Public Address" and "Copy Destination Tag" remain. |
| No URI, no tag, mainnet | Address-only QR with the shared caption (`QR_ADDRESS_ONLY_CAPTION`, "Address only: ..."), and the text beside it says the QR holds only the address, not "nothing to scan". |

The standalone and card snippets produced by `packages/embed` still carry their own QR; that package decides what they hold.

## Copy-and-Verify UX and mock/custom wallet bridge disclosure

Standard browser extensions for Solana (e.g., Phantom, Solflare) and TRON (e.g., TronLink / `tronWeb`) do **not** implement GhosTip's custom offline `signAndSendTransfer()` / `sendTransfer()` bridge methods. To avoid implying a broken or silent direct-send button:

- `detectWalletCapabilities(assetId, networkId)` forwards `networkId` so Solana Devnet reports `supportsUriDeepLink: false` and `handoffMode: 'copy-verify'` (Solana Pay URIs have no cluster parameter and would pay on mainnet).
- `describeCopyAndVerify(req, caps)` produces a lossless Copy-and-Verify summary line (`Network`, `Recipient`, optional `Contract/Mint`, optional `Destination Tag`, optional `Memo`, `Amount` + atomic units) and a `handoffNotice` rendered in `#checkout-handoff-note`.
- Whenever `handoff.mode !== 'eip1193'` (Copy-and-Verify or URI/QR fallback), `#checkout-handoff-note` explicitly states `"Nothing has been sent"` and discloses that Solana/TRON direct browser send bridges are mock/custom-bridge-only.
- Injected standard extensions never show `#solana-send-btn` or `#tronlink-send-btn`, and `executeSolanaWalletPayment` / `executeTronLinkPayment` / `executeWalletAction` fail closed *before* calling `connect()` or `request()`. When a custom/mock test bridge *is* injected, the button is labelled `Custom/Mock ... Bridge (Test Bridge Only)` and its return status explicitly states `unconfirmed bridge return — NOT confirmed on-chain; verify independent chain evidence before treating as completed`.
- Dedicated one-click copy buttons (`#copy-checkout-addr-btn`, `#copy-checkout-tag-btn`, `#copy-checkout-amount-btn`, `#copy-checkout-contract-btn`, `#copy-checkout-memo-btn`) let donors copy each required field independently, and generated embeds render `Memo` and `Suggested Amount` when `copyFallbackRequired` is `true`.

## QR codes

- Always dark modules on a white frame, in all four themes (an inverted QR fails on many scanners).
- Quiet zone of at least 4 modules. The generator now draws its own 4-module white border (`QR_QUIET_ZONE_MODULES`); the CSS frame
  (`.qr-wrap svg { padding: 18px }`) adds more on top. `run_ui_flows.py` reads the built-in border from the drawing and adds
  the frame padding, per theme and width.
- `forced-color-adjust: none` keeps the white frame under Windows high-contrast mode.
- `role="img"`, an accessible name, and `aria-describedby` pointing at a visible caption that carries the full address (the
  text alternative for people who cannot scan). Verified by decoding screenshots with OpenCV outside the repo (not a
  dependency): 72 of 72 studio and checkout QR codes decode across three engines, four themes and 320, 390 and 1280 px
  (screenshots are padded with white first: OpenCV's detector misreads the dark rounded corners of an element screenshot).

## Copy, the clipboard and non-secure pages

`navigator.clipboard` exists only on secure contexts; an I2P eepsite served over plain `http://` is not one. Chain:

1. Clipboard API (secure context + permission) -> "copied".
2. Select the text and run `document.execCommand('copy')` -> "copied".
3. Select the text and tell the person how to copy by hand: "Clipboard blocked; address selected. Press Ctrl+C (Cmd+C on a
   Mac) to copy; on a phone, long-press the selected text and tap Copy."

Every outcome is written to a visible status element and mirrored to a live region. The wording starts with
`Clipboard blocked; <subject> selected` on purpose: `tests/privacy/browser.test.mjs` matches it. Only `main.ts` and
`widget.ts` may touch `navigator.clipboard`; `ui-helpers.ts` receives it through `registerClipboard(...)` (the fingerprint
test allowlists those two files).

The signed share link is always displayed in a read-only field as well, so it can be copied by hand.

## Insecure context and failed storage

On a page without WebCrypto (`crypto.subtle`) the vault buttons stay clickable and say, calmly, that this needs a secure
context (https or localhost, or Tor Browser on an .onion), that "Nothing was saved", and that the core flow (validate
address, generate snippet, copy) still works. Buttons are not `aria-disabled`: that would stop the explanation from being
reachable. The explanation is linked with `aria-describedby`. Nothing is ever persisted unencrypted. Storage that throws
(`SecurityError`) gets the same treatment ("blocked storage").

## The generated code follows the form

The code, QR, summary and downloads describe the form AS IT WAS when "Generate Widget" was pressed. Any change to a field that
feeds them (coin, network, address, tag, name, description, amount, accent, presets, hosting address, theme) or to the
multi-coin list withdraws them and says so ("You changed the form, so the code ... were cleared"). A failed Generate also
clears the QR preview, not just the code box. Signing a profile does not withdraw them (the unsigned code is still correct).

## Text that arrives from outside and secret refusal

- Names and descriptions from payment links (`?name=` and `#name=`), `#profile=` fragments and imported files pass through
  the single unified `cleanDisplayText` from `packages/profile` (re-exported by `apps/web/guards.ts`, C27) once, at the
  choke points (`hydrateFromUrl`, `loadCheckoutTarget`, `applyImportedProfile`, `showLinkLoaded`, the widget): line breaks
  become spaces; BiDi overrides and isolates, zero-width and control characters are removed, so a name cannot reorder the
  banner or fake "TESTNET". Persian ZWNJ and emoji ZWJ sequences are kept.
- Public Studio text fields (`#studio-name`, `#studio-bio`) run through `refuseSecretText` live and on every export, badge,
  signing, share-link and checkout action (C26 / W2-21). If secret material (seed phrase, WIF, xprv, nsec, hex key, XRPL
  seed, keystore, PEM) is detected, the field gets `aria-invalid="true"`, focus moves to it, stale generated outputs are
  cleared, and the error is announced assertively via `#studio-name-feedback` / `#studio-bio-feedback` and the action status
  slot without ever echoing the secret.

## Links

- Tampered, damaged or incomplete links are reported in the banner above the checkout (role=alert), not only in a panel
  below the fold, and no address is shown for payment.
- When the address bar changes while the page is open (`hashchange`), the banner begins "Payment link changed" and names the new
  payee, and a failed new link says the checkout still shows the previous recipient.
- A bad destination tag is reported as a tag problem, not as a bad address.
- Hosted links produced by the generator use the `#asset=...` fragment form (never sent to the server); the app also reads
  `?asset=...` and the hash form.

### A link never edits the creator's own list

A payment link or profile link opened in a tab only changes what the donor checkout shows. It does not change the creator's
address list, signed profile, saved vault, share link, request link or generated embed code.

- A plain `#asset=` or `?asset=` link leaves the list alone. The coin menu then offers only that link's payee until the creator
  loads, signs, imports or restores their own list. From then on the menu offers only the creator's own listed addresses; the
  link's payees never come back through it. An address added while a link is open appears in the menu after Load, Sign or
  Prepare from the form.
- A `#profile=` link (signed or not) does the same when the tab already holds a non-empty list or a signed profile; the banner
  and the profile status say so. In an empty tab it fills the list, as before. A file import still replaces both.
- When the creator's list holds the same payee (same coin, network, address and tag), the creator's memo is the one that
  counts, even if it is empty. A different memo carried by a link is ignored and the status says which memo was used. A memo
  from a link is used on an explicit Add only for a payee that is not in the list yet, and the status names it.
- Restoring a vault brings back the working list that was saved, including addresses and memos added after signing. If it
  differs from the signed copy the status says so and Share refuses until the profile is signed again. A list the creator
  emptied after signing stays empty on restore (the status says the signed profile still lists N addresses). The signed
  suggested amount and presets are kept only when the first working address is still the first signed one; otherwise the
  status names what was left out. A vault from before the working list was saved still restores the signed addresses.
- An XRP X-address and its classic address with the same tag count as one payee for the memo, Add, Share, Generate, Sign and
  Remove rules above. The checkout can therefore show "verified" for an X-address when the signed profile holds the classic
  spelling of the same account and tag.
- The Sign status gives the name and suggested amount being signed (with the previous values when they differ), and the
  addresses with their tags. When the list, a memo or "require tag" differs from the signed copy, Share makes no link and
  asks for a new signature, and Generate produces an "Unsigned Preview".

## Share link

"Copy Share Link" never hands out a signed profile that no longer matches the form. If the address, tag, name or
description changed since signing, it refuses and asks for "Sign & Download Profile JSON" again. Success text lists the addresses
inside the link, even when the clipboard is blocked.

The link starts with the Hosted Origin field, never with the address of the page the Studio runs on (a `file://` path or a LAN
host would leak and could not work for donors). When that field is `.` (the page is not on https, `.onion` or `.i2p`), the
link is only the `#...` part and the status says so.

"Copy Payment Request Link" (Step 1, next to "Generate Widget") makes a plain, unsigned `#asset=...&network=...&to=...&amount=...`
link. The donor's page shows who, which coin, which network and how much in "Review before you send", and the usual wallet
link and copy buttons follow. The "payment link opened" banner says "NOT signed" for unsigned links and names the key for
signed profile links. A link with an invalid amount or memo is refused, never half-loaded. When the form shows a payee that came
from an imported profile with a memo, the link carries that memo where the network can (Solana, XRPL, TRON); on any other network
the status says the memo was left out. Opening or importing a different payee withdraws a link that is still on screen.

## Vault and storage errors

- `#vault-passphrase` sets `autocomplete="off"` (W2-7) so browser password managers are not invited to copy the local vault
  passphrase outside the app.
- `restoreVaultPayload` validates decrypted snapshots via `validateVaultPayload` (`packages/ui`, SECURITY_AUDIT_REPORT §6.3):
  non-object roots, unsupported schemas and prototype-pollution keys fail closed; `receipts`, `replayClaims` and
  `profileTargets` are schema- and address-checked (migrating legacy `requireTagKeys` onto `CreatorTarget.requireDestinationTag`)
  and any skipped corrupt entries surface a non-fatal notice while loading valid entries cleanly.
- `explainStorageError` maps browser storage failures (SecurityError, InvalidStateError, QuotaExceededError ... as thrown by
  Firefox private windows and Tor Browser Safest) to the plain sentences in `explainVaultError`. Unlock says "Your vault was not
  read or changed", never "wrong passphrase", when storage is the problem. File-based encrypted backup import/export only
  requires WebCrypto, so unavailable IndexedDB never masks decryption or validation errors.

## Optional fields and demo tools

- Suggested amount, destination tag, presets, creator name and bio each have their own message slot (`aria-describedby`)
  and `aria-invalid`.
- Presets are separated by ", " (comma and space), semicolons or spaces. A comma squeezed between digits ("0,5", "1,5") is an
  error, because guessing a decimal comma could change an amount tenfold; invalid tokens and more than six entries are errors
  too. Generation is refused until fixed.
- The URI Inspector (`#uri-verify-btn`) reports Solana Pay `references[]` count and keys alongside `networkAssumed` and
  parser warnings.
- The Receipt Verifier (`#verify-evidence-btn`) accepts direct `ChainEvidence` plus raw EVM receipt+tx, UTXO explorer and
  XRPL transaction JSON, surfacing any `unverifiableReason` (UTXO float precision, unbound EVM tx/receipt hashes, XRPL
  partial payment with unavailable `delivered_amount`, etc.) in both `#evidence-status` and `#evidence-output`.
- Each advanced tool writes a short summary into a `data-status` slot (`...-output-result`) in addition to the long result in
  the focusable box, so a screen reader hears "Membership tool finished. verified: yes" without focus moving. Result boxes
  are `role="group"` with a label; the receipts table wrapper is a focusable, named region.

## Trusted Types and the SVG gate

QR markup is checked by structure (`assertSafeSvgMarkup`): only allow-listed elements, no event-handler, href or src-like
attribute names, no comments or CDATA. Attribute values (the aria-label that carries a creator's name) are never pattern
matched, so a name such as "javascript: fans" cannot blank the QR. The same gate runs in every browser and inside the
`ghostip-svg` Trusted Types policy.

## Live regions and errors

Two off-screen regions: `#a11y-live-polite` (role=status) and `#a11y-live-assertive` (role=alert). Status elements carry
`data-status` and no role of their own; a MutationObserver mirrors them. Errors go assertive; as-you-type validation
(`data-status="debounce"`, 700 ms) goes polite only; an explicit action message cancels a pending debounced one so a stale
"invalid" never overwrites it. Fields with problems get `aria-invalid="true"`, `aria-describedby` on the message, and
focus moves to the first bad field on submit.

## Signed profiles: say WHICH key

"Signature valid" proves a profile was signed by some key, not that the key belongs to the creator. The pill therefore reads
`ED25519 VERIFIED . KEY 1a654284...40a8eaf6` (first and last 8 hex), the note reads "Signature valid for key <fp>. ... Verify this
key with the creator through a channel you trust", and the full key is in a read-only field with a copy button. Same in the
widget. A tampered or invalid profile shows no payable address and never contains the word VERIFIED.

## Tor and I2P status

The Privacy Lab decides "hosted on Tor or I2P" from `location.hostname` (a valid v3 `.onion` or `.i2p` name). The Transport
Policy menu only says which RPC endpoints the lab would accept; it cannot make a clearnet page anonymous. The lab output
includes `pageHost` so this is visible.

## Hosted address

The studio's "hosting address" defaults to the page's own folder (not a hard-coded github.io). Pointing at a different host
shows a note naming that host and what it learns (a visitor's IP address).

## Automated checks (no new dependencies)

| Command | What it proves |
| --- | --- |
| `node --test tests/ui/*.test.mjs` | Theme contrast (text 4.5:1, controls 3:1, placeholders) per theme, static HTML rules (unique ids, labels, headings, no inline style or handlers, every `$('id')` exists, maintainer unchecked). Part of `npm run verify`. |
| `node --test tests/unit/w7-web-wiring.test.mjs` | Unified `cleanDisplayText`, `CreatorTarget.requireDestinationTag` persistence & widget checks, Studio secret refusal UX, honest contract/mint copy, URI Inspector `references[]` & Receipt Verifier `unverifiableReason`, `validateVaultPayload` & UI restore notices, `#vault-passphrase` `autocomplete="off"`, 5-locale i18n wiring. Part of `npm run verify`. |
| `python3 tests/e2e/run_a11y_audit.py` | Computed-style audit in a real browser: 4 themes x 320/768/1280 x default, expanded + error, widget. Contrast, target size 24 px, focus visibility, accessible names, reflow. `GHOSTIP_AUDIT_BROWSERS`, `GHOSTIP_AUDIT_JSON`. |
| `python3 tests/e2e/run_ui_flows.py` | Creator and donor journeys, errors, copy fallbacks, REAL non-secure origin (`http://<non-loopback-ip>`), QR geometry, Trusted Types, forced colours, reduced motion, R1 to R6, W5-11, W5-12. `GHOSTIP_FLOW_BROWSERS`, `GHOSTIP_DIST`, `GHOSTIP_EXPECT_W1=0` to skip the package assertions. |
| `python3 tests/e2e/run_ui_regressions.py` | One labelled group per review finding (PF-1 to PF-9, F2 to F6, SEC-2, SEC-3, SEC-5), written to fail before its fix. |
| `node --test tests/ui/round3-guards.test.mjs` | The pure helpers (SVG gate, display-text cleaning, preset parsing), bundled with the repo's own esbuild. Part of `npm run verify`. |
| `python3 tests/e2e/run_playwright.py` | Broad regression across viewports, themes and locales. |

The Python scripts need Playwright for Python and `npm run build` first. They skip a browser that is not installed and say so.

## Known gaps

- No real screen reader (NVDA, JAWS, VoiceOver, TalkBack) was run; live-region behaviour is checked by DOM content only.
- Windows forced colours is checked by emulation (Chromium, Firefox). WebKit has no forced-colors mode.
- Wallets are mocked (EIP-1193). No real wallet, Tor Browser or I2P router was used.
- `packages/ui` translates the main headings plus primary Studio and Checkout step headings and action buttons across `en`,
  `es`, `fr`, `de` and `ja`; detailed validation errors and help prose remain English.
- The standalone page, card and poster snippets from `packages/embed` carry their own QR: for XRP with a destination tag it is an
  address-only QR (captioned, but the tag is not inside it). The no-QR-with-tag rule is enforced in the live UI only.
