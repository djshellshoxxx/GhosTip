# ADR-0004: Ed25519 Canonical Profile Verification and Zero-JS Embeds

- **Status:** Accepted (2026-12-10)
- **Deciders:** Circuit Drift Labs / GhosTip Maintainers
- **Related:** `packages/profile/index.ts`, `packages/embed/index.ts`, `packages/adapters/shared.ts`, `apps/web/widget.ts`, `docs/EMBEDDING.md`

## Context

GhosTip embeds and `#profile=` URL fragments travel across untrusted third-party websites, Markdown READMEs, and cross-origin iframes. Without strict canonicalization and escaping, attackers could inject unauthenticated properties into signed profile JSON, insert Unicode BiDi/zero-width spoofing characters, forge cyclic or backdated key-rotation chains, break Markdown `[label](url)` links via unencoded parentheses `)`, render unreadable low-contrast custom accent buttons, or require JavaScript on zero-JS/Tor-Safest sites.

## Decision

1. **Ed25519 Canonical Profile Signing & Monotonic Acyclic Rotation (`packages/profile/index.ts`):**
   - `computeProfileDigest()` serializes sanitized `CreatorProfile` objects with `canonicalJson()` (sorted keys, `undefined` omitted, prototype-key rejection) prefixed by `GhosTip-Profile-v1:` and hashed via SHA-256 before signing with Ed25519 (`ghostip.signed-profile.v1`).
   - Key rotation certificates (`ghostip.key-rotation.v1`) sign `GhosTip-KeyRotation-v1:` + `canonicalJson(unsignedCert)` with the outgoing key. Verification enforces lowercase hex (`^[0-9a-f]{64}$` / `^[0-9a-f]{128}$`), chain continuity (`cert.oldPublicKeyHex === expectedPub`), cycle prevention (`seenKeys`), monotonic timestamps (`currTime >= prevTime`), clean `reason` strings, and a hard cap of **`<= 32` rotation certificates**.
2. **Strict `canonicalJson` Equality Check (`verifySignedProfile`):**
   - Reject any envelope containing unauthenticated outer keys (`ALLOWED_SIGNED_KEYS`, `ALLOWED_ROTATION_KEYS`), prototype keys (`__proto__`, `constructor`, `prototype`), or unnormalized/BiDi inner fields by requiring `canonicalJson(signed.profile) === canonicalJson(sanitizePublicProfile(signed.profile))` prior to digest/signature verification.
   - `decodeProfileFromHash()` enforces a `4,096`-char fragment cap, prototype-key reviver in `JSON.parse`, and full `verifySignedProfile()` validation before returning signed state.
3. **7-Mode Copy-Paste Embeds with RFC 3986 Escaping & WCAG Contrast (`packages/embed/index.ts`):**
   - `generateAllEmbeds()` produces 7 validated embed formats (Plain HTML Button, Styled HTML Card + offline `uqr` SVG QR, WordPress block, Markdown/README snippet, Hugo/Jekyll partial, sandboxed Iframe `sandbox="allow-scripts allow-popups"` `referrerpolicy="no-referrer"`, and Standalone HTML) plus Printable QR Poster and `generateSignedBadgeSvg()`.
   - URL query construction uses `encodeRfc3986()` (`packages/adapters/shared.ts`), explicitly percent-encoding `[!'()*]` alongside `encodeURIComponent()` so creator names containing `)` or `(` cannot break out of Markdown `[label](url)` syntax, paired with `escapeMarkdown()` and `escapeHtml()`.
   - Custom accent buttons compute WCAG relative luminance via `pickContrastInk()` (`#071b16` vs `#ffffff`), and light-theme XRP destination tags use `#7c5200` for accessible contrast.
4. **SHA-256 Hash-Pinned Zero-Remote Standalone HTML:**
   - Standalone downloads embed `uqr` inline SVG QR, `<link rel="icon" href="data:,">`, `default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; script-src 'sha256-...'` covering only a minimal clipboard-copy-with-selection-fallback script, a `<noscript>` fallback notice, the verified Ed25519 key fingerprint when signed, and zero-JS `<details>` sections for extra multi-asset targets.

## Consequences

- **Positive:** Tampering, BiDi spoofing, unauthenticated field injection, cyclic rotations, and Markdown link breakout all fail closed; standalone exports work offline and cleanly degrade when JS is disabled.
- **Trade-offs / Limits:** Shareable `#profile=` URL fragments are bounded to `4,096` characters; large multi-target rotated profiles use JSON export/import or standalone HTML downloads.
