# Security Policy

## Reporting a Vulnerability

Please report security issues privately through [GitHub’s private vulnerability reporting form](https://github.com/Busnes-app/KyNotes-for-Android/security/advisories/new) rather than opening a public issue. Include reproduction steps, affected build flavor (`play`, `github`, or `fdroid`), and Android version.

## Security Model & Trust Boundary

KyNotes for Android is an end-to-end encrypted client for `KyNotes-server`.

### What the server cannot see
- **Passwords:** Password sign-in derives `authSecret` on the device using PBKDF2-HMAC-SHA256 (minimum 600,000 iterations) and HKDF-SHA256 (`kynotes/auth/v1`). The raw password and derived `userKEK` never leave the device.
- **Note plaintext and keys:** Notebook names, sections, pages, titles, and encryption keys are sealed on the device under post-quantum hybrid cryptography (`X-Wing` KEM 0x647A + `ML-DSA-65 + Ed25519` sender proofs) and AES-256-GCM before upload.
- **Search queries:** Full-text search runs exclusively on-device over decrypted cached notebooks (`LocalSearch`); queries are never sent to the server.

### What the server can still do
- **Availability and metadata:** The server sees account identifiers, request timing, ciphertext sizes, container IDs, and device registrations. It can refuse requests, withhold updates, or serve stale state (mitigated by client-side generation floor pinning, steward identity pinning, and HTTP 409 conflict-copy detection).
- **SSO / OIDC login initiation:** Browser-based OIDC sign-in runs in the system browser against the server's configured KyIdentity issuer; the app never handles SSO credentials in an embedded WebView.

### Device-side protections
- **Android Keystore:** Stored session tokens, device identity keys, per-`(origin, userId)` disposable offline note caches and pending edits (`EncryptedNoteCache`, fenced against in-flight saves on sign-out by `WorkspaceCoordinator`), and durable per-`(origin, userId)` trust floors and steward approvals (`TrustStore`, preserved across ordinary sign-out so rollback and steward pins cannot be reset by re-signing in) are sealed with AES-256-GCM in the Android Keystore (StrongBox when available, TEE otherwise).
- **No backups or screenshots:** `allowBackup="false"`, `fullBackupContent="false"`, `data_extraction_rules.xml` excludes every cloud-backup and device-transfer domain, and activities set `FLAG_SECURE` and `setHideOverlayWindows(true)`.
- **Transport security:** HTTPS only with `usesCleartextTraffic="false"`, system CAs only (`network_security_config.xml`), certificate strength floor (`RSA >= 2048`, `EC >= 256`, `SHA-2+` signatures), optional leaf-certificate SHA-256 pinning on pairing links, and HTTP redirects disabled.
- **Minimal attack surface:** Exported Android components are gated in CI by `checkExportedComponents<Variant>` to `MainActivity` (launcher) only.
- **Supply chain:** Gradle dependency verification (`gradle/verification-metadata.xml`), pinned GitHub Actions SHAs, CodeQL, Dependency Review, and OpenSSF Scorecard.
