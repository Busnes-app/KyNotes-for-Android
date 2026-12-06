# Privacy and security

See the repository's [SECURITY.md](https://github.com/Busnes-app/KyNotes-for-Android/blob/main/SECURITY.md) for private vulnerability reporting and response timelines.

## End-to-end encryption

- **Post-quantum envelopes and identities:** `X-Wing` KEM (`0x647A`, ML-KEM-768 FIPS 203 + X25519 RFC 7748) and `HybridSig` (`ML-DSA-65` FIPS 204 + `Ed25519` RFC 8032 over `SHA-256(label || 0x00 || message)` matching `ky-primitives/hybridsig`) via BouncyCastle, verified against `KyNotes-server`'s frozen protocol vectors under `app/src/test/resources/protocol/` (including RFC 9180 A.2.3 vectors).
- **Content and attachments:** AES-256-GCM content v2 with bound AAD (`NoteCrypto`), chunked encrypted attachments (`SharingAndAttachments`), and sealed share links carrying the decryption key strictly in the URL `#fragment`.
- **Password derivation:** Self-hosted password sign-in derives `authSecret` on the device using PBKDF2-HMAC-SHA256 (`>= 600,000` iterations) + HKDF-SHA256 (`kynotes/auth/v1`); raw passwords never leave the device.
- **Randomness:** Keys, nonces, IDs, and recovery codes (128-bit Crockford) come exclusively from `java.security.SecureRandom` or Android Keystore.

## Device and transport protections

- **Local storage:** `SessionStore`, `IdentityVault`, `EncryptedNoteCache`, and `TrustStore` seal data on disk via Android Keystore `AES/GCM/NoPadding` (StrongBox when available, TEE otherwise).
- **Transport:** All production HTTP calls pass through `DeviceTls.authApi()` (`OkHttpClient` with `CertFloor`: RSA >= 2048, EC >= 256, SHA-2+ signatures including RSASSA-PSS checks; optional leaf SHA-256 pin; redirects disabled; system CAs only).
- **Privacy hardening:** `allowBackup="false"`, `fullBackupContent="false"`, `data_extraction_rules.xml` excludes cloud backup and device transfer, `FLAG_SECURE` and `setHideOverlayWindows(true)` block screenshots and overlay attacks in production, and zero Google Play Services, Firebase, ads, or analytics SDKs are bundled.
- **Minimal exported surface:** CI gates exported components (`checkExportedComponents<Variant>`) to `MainActivity` (launcher) and AndroidX `ProfileInstallReceiver` (platform `DUMP` permission).

## Trust boundaries and limits

The server observes container/object metadata (timestamps, ciphertext sizes, membership) and can attempt rollback or steward-substitution attacks (mitigated by Keystore-sealed trust floors, steward allowlists, and safety-number verification). Rooted-device malware and compromised OS/Keystore environments are outside the app's protection. No independent external cryptographic audit is claimed.
