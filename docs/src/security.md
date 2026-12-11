# Privacy and security

See the repository's [SECURITY.md](https://github.com/Busnes-app/KyNotes-for-Android/blob/main/SECURITY.md) for private vulnerability reporting and response timelines.

## End-to-end encryption

- **Post-quantum envelopes and identities:** `X-Wing` KEM (`0x647A`, ML-KEM-768 FIPS 203 + X25519 RFC 7748) and `HybridSig` (`ML-DSA-65` FIPS 204 + `Ed25519` RFC 8032 over `SHA-256(label || 0x00 || message)` matching `ky-primitives/hybridsig`) via BouncyCastle, verified against `KyNotes-server`'s frozen protocol vectors under `app/src/test/resources/protocol/` (including RFC 9180 A.2.3 vectors).
- **Content and attachments:** AES-256-GCM content v2 with bound AAD (`NoteCrypto`), chunked encrypted attachments (`SharingAndAttachments`), and sealed share links carrying the decryption key strictly in the URL `#fragment`.
- **Password derivation:** Self-hosted password sign-in derives `authSecret` on the device using PBKDF2-HMAC-SHA256 (`>= 600,000` iterations) + HKDF-SHA256 (`kynotes/auth/v1`); raw passwords never leave the device.
- **Randomness:** Keys, nonces, IDs, and recovery codes (128-bit Crockford) come exclusively from `java.security.SecureRandom` or Android Keystore.

## Device and transport protections

- **Hosted suite keyring:** Hosted Krotri accounts (`https://notes.krotri.app` / `https://id.krotri.app`; staging builds target `notes.staging.krotri.app` / `id.staging.krotri.app` and refuse production origins) use native PKCE S256 + X-Wing (`xwing:1`) keyring handoff over verified HTTPS Android App Links (`https://${keyringCallbackHost}/auth/android/callback`, `DOMAIN_STATE_VERIFIED` + `isLinkHandlingAllowed()`) via a certificate-pinned Custom Tabs browser (Chrome, Firefox, Firefox Beta/Nightly, or Vanadium — never an `ACTION_VIEW` fallback and never a custom URL scheme). Unverified builds fail closed without running automatic key unlock.
- **Keyring envelope and subkey storage:** The 32-byte `keyring/1` subkey is sealed in `noBackupFilesDir` under a dedicated Android Keystore key (`org.kysecurity.notes.keyring_subkey.v1.<ownerId>`, `setUnlockedDeviceRequired(true)`, optional **Require device lock for encryption key** biometric/device-credential opt-in) with canonical JSON AAD bound to `(issuer, org_id, sub, client_id, keyring_version, key_version)`. Hosted accounts wrap their PQ identity private key in a 3,411-byte `keyring/1` envelope (`app="kynotes"`, `purpose="identity"`) stored on the server and cached only as ciphertext in `KeyringIdentityCache` (`noBackupFilesDir`); the unwrapped PQ private key stays in memory only while the fail-closed lock gate (`HostedKeyringAccessGate`) is `Ready`, and is zeroed immediately on lock, expiry, revocation, or sign-out.
- **Local storage:** `SessionStore`, `IdentityVault` (self-hosted accounts), `EncryptedNoteCache`, and `TrustStore` seal data on disk via Android Keystore `AES/GCM/NoPadding` (StrongBox when available, TEE otherwise).
- **Transport:** All production HTTP calls pass through `DeviceTls.authApi()` (`OkHttpClient` with `CertFloor`: RSA >= 2048, EC >= 256, SHA-2+ signatures including RSASSA-PSS checks; optional leaf SHA-256 pin; redirects disabled; system CAs only).
- **Privacy hardening:** `allowBackup="false"`, `fullBackupContent="false"`, `data_extraction_rules.xml` excludes cloud backup and device transfer, `FLAG_SECURE` and `setHideOverlayWindows(true)` block screenshots and overlay attacks in production, and zero Google Play Services, Firebase, ads, or analytics SDKs are bundled.
- **Minimal exported surface:** CI gates exported components (`checkExportedComponents<Variant>`) across debug, release, and staging builds to `MainActivity` (launcher), `KeyringCallbackActivity` (HTTPS App Link `/auth/android/callback` bound to the variant's exact `keyringCallbackHost`, `singleTask`, `excludeFromRecents`, `noHistory`), and AndroidX `ProfileInstallReceiver` (platform `DUMP` permission).

## Trust boundaries and limits

The server observes container/object metadata (timestamps, ciphertext sizes, membership) and can attempt rollback or steward-substitution attacks (mitigated by Keystore-sealed trust floors, steward allowlists, and safety-number verification). Rooted-device malware and compromised OS/Keystore environments are outside the app's protection. No independent external cryptographic audit is claimed.
