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
- Wrong-network and wallet failures are explained in words ("Your wallet is on a different network", "You cancelled the
  request in your wallet; nothing was sent"), never a raw provider code (`explainWalletError`).

## No wallet URI: no QR

Some networks have no standard payment URI (XRP, TRX and Solana test networks). A QR holding only a bare address would be
read by many wallets as a MAINNET payee, which is the wrong money on the wrong chain. So on those networks the page shows
the address as text with "this network has no wallet link; copy the address and check it in your wallet". Mainnet coins with
no URI keep an address-only QR with a caption saying the amount and tag are not inside it.

## QR codes

- Always dark modules on a white frame, in all four themes (an inverted QR fails on many scanners).
- Quiet zone of at least 4 modules: the generator's 2 built-in modules plus the CSS frame padding
  (`.qr-wrap svg { padding: 18px }`). `run_ui_flows.py` measures it from the rendered geometry per theme and width.
- `forced-color-adjust: none` keeps the white frame under Windows high-contrast mode.
- `role="img"`, an accessible name, and `aria-describedby` pointing at a visible caption that carries the full address (the
  text alternative for people who cannot scan). Verified by decoding screenshots with OpenCV outside the repo (not a
  dependency): 720 of 720 decodes across three engines, four themes and the tested viewports.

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
| `python3 tests/e2e/run_a11y_audit.py` | Computed-style audit in a real browser: 4 themes x 320/768/1280 x default, expanded + error, widget. Contrast, target size 24 px, focus visibility, accessible names, reflow. `GHOSTIP_AUDIT_BROWSERS`, `GHOSTIP_AUDIT_JSON`. |
| `python3 tests/e2e/run_ui_flows.py` | Creator and donor journeys, errors, copy fallbacks, REAL non-secure origin (`http://<non-loopback-ip>`), QR geometry, Trusted Types, forced colours, reduced motion, R1 to R6, W5-11, W5-12. `GHOSTIP_FLOW_BROWSERS`, `GHOSTIP_DIST`, `GHOSTIP_EXPECT_W1=0` to skip the package assertions. |
| `python3 tests/e2e/run_playwright.py` | Broad regression across viewports, themes and locales. |

The Python scripts need Playwright for Python and `npm run build` first. They skip a browser that is not installed and say so.

## Known gaps

- No real screen reader (NVDA, JAWS, VoiceOver, TalkBack) was run; live-region behaviour is checked by DOM content only.
- Windows forced colours is checked by emulation (Chromium, Firefox). WebKit has no forced-colors mode.
- Wallets are mocked (EIP-1193). No real wallet, Tor Browser or I2P router was used.
- `packages/ui` translates only a handful of strings; most new copy is English only.
- The "require destination tag" flag is kept beside the profile (and in the vault), not inside the signed profile, until
  `CreatorTarget` carries `requireDestinationTag`.
- Standalone embed pages from `packages/embed` render their own QR with a 2-module quiet zone.
