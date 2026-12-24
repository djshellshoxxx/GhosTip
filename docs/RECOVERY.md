# Key Separation, Encrypted Backup & Recovery Procedures

GhosTip separates cryptographic roles so compromising one credential does not compromise your receiving funds.

## 1. Key Separation Architecture

| Key / Secret | Primitive | Purpose | Where Stored |
|---|---|---|---|
| Blockchain Spending Keys / Seeds | External wallet (hardware/desktop/mobile) | Spending received crypto funds | **NEVER entered into GhosTip** (enforced by anti-secret input guard) |
| Creator Identity Keypair | Ed25519 (`packages/profile`) | Signs public `ghostip.signed-profile.v1` JSON & membership credentials | This browser tab's memory only. It is never saved, exported or backed up, and it is lost when the tab is reloaded or closed |
| Private Messaging Keypair | X25519 (`packages/memberships`) | ECDH key agreement for encrypted supporter newsletters/downloads | Creator/supporter local private storage only; never in public Pages artifacts |
| Local Vault Passphrase | PBKDF2-SHA256 (600,000 iters for new backups; 310,000-iteration backups still open) + AES-256-GCM | Encrypts local dashboard/receipt JSON backups | Memorized / offline password manager |

## 2. Backing Up Your Local Dashboard & Receipts

1. Open **Local Dashboard -> AES-256-GCM Encrypted Local Backup**.
2. Enter a high-entropy passphrase (minimum 8 characters; recommend >= 20 random characters or 5+ diceware words).
3. Click **Download Encrypted Backup** (`ghostip-encrypted-vault.v1.json`).
4. Verify the backup immediately by importing it on a separate offline browser session or private window.
5. Store at least two copies on separate encrypted offline media.

## 3. Restoring From Backup

1. Open GhosTip (GitHub Pages, local `dist/index.html`, or `.onion`/`.i2p` mirror).
2. Enter your vault passphrase in **Vault Passphrase**.
3. Select your `ghostip-encrypted-vault.v1.json` file under **Import encrypted backup**.
4. GhosTip verifies AES-256-GCM authentication tag and KDF iteration floor (`>= 100,000`) before restoring receipts. Tampered or truncated files fail closed.

## 4. Rotating a Creator Ed25519 Signing Key

- **Routine rotation (old key intact):** Use `rotateCreatorKey` (or **Rotate Identity Key** in Creator Studio) to sign a `ghostip.key-rotation.v1` certificate with the old private key pointing to the new public key, then re-publish your signed profile JSON and regenerate embeds. Pressing Sign again with the same key keeps the whole rotation chain in the new file, so supporters who trust your first fingerprint can still verify it. The chain kept is the one this tab made: certificates are signed by the old key alone and are not covered by the profile signature, so a chain found in an imported or linked copy of your profile is never carried into a new signature (the Studio says when such a copy differs). The Studio can only rotate a key that was generated in the same tab session: the private key is never written anywhere, so after a reload (or after importing a signed profile) the button reports that the signing key is not loaded.
- **Key not loaded (reload, or a profile you imported):** GhosTip cannot recover it. Signing again creates a brand-new identity key with a different fingerprint that does not chain to the old one; the Studio tells you this and asks you to press Sign a second time. Publish the new fingerprint on a channel your supporters already trust, and replace the old profile in your embeds. There is no encrypted identity-key backup in this version: if you need to rotate later, keep the tab open or use a signer outside the browser (`rotateCreatorKey` in `packages/profile`).
- **Compromised signing key:** Immediately stop using the compromised key, generate a fresh genesis Ed25519 keypair, publish an out-of-band notice on your website/Nostr/GitHub signing the new public key fingerprint, and replace hosted `#profile=` iframe fragments and downloaded profiles. Note: compromising a profile signing key cannot spend funds in your external cryptocurrency wallets, but an attacker holding the old signing key could sign a spoofed profile until you replace published embeds.
