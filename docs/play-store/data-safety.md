# Krotri Notes — Google Play Data Safety Declaration

- **Does your app collect or share any required user data types?** Yes (Account info and encrypted user content strictly required for app functionality; zero sharing with third parties).
- **Is all user data collected by your app encrypted in transit?** Yes (TLS with CertFloor + optional leaf certificate pinning).
- **Do you provide a way for users to request that their data is deleted?** Yes (account and organization erasure via Krotri Account / `https://krotri.com/privacy.html`).
- **Data types:**
  - **Account info (user ID, username):** App functionality & account management. Not shared.
  - **User content (notes, notebooks, attachments):** End-to-end encrypted on device before upload; server stores ciphertext only. App functionality only. Not shared.
- **Third-party SDKs / analytics / advertising:** None. Zero Google Play Services, Firebase, crash reporting, or ad SDKs.
- **Backup & screenshots:** `allowBackup="false"`, `fullBackupContent="false"`, `FLAG_SECURE` enabled in production.
