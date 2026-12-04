# Changelog

## Unreleased

- Link the private vulnerability reporting form from the security policy.

- Initial Android scaffold (`org.kysecurity.notes`) with `play` (Krotri Notes / Heather), `github`, and `fdroid` (KyNotes / Busnes) channel flavors.
- Hosted (OIDC browser + QR pairing) and self-hosted (email-first PBKDF2 password-derived login) sign-in flows with Keystore-sealed session storage and TLS certificate floor enforcement.
- Foldable-ready Material 3 + Jetpack Compose shell with Settings (Account, Phones & apps, Appearance, About).
- Post-quantum end-to-end crypto core (`PqCrypto`, `IdentityCrypto`, `EnvelopeCrypto`, `LinkCrypto`, `NoteCrypto`) verified against all `KyNotes-server` protocol test vectors, plus `IdentityVault` Keystore sealing and password identity unlock/creation.
