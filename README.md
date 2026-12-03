# KyNotes for Android

Native Android client (`org.kysecurity.notes`) for end-to-end encrypted `KyNotes-server` notebooks, built with Material 3 and Jetpack Compose.

## Build Flavors

Branding is fixed at build time from `ky-ui`'s brand profiles (`app/brand-build.json` and `app/brand-build-krotri.json`):

| Flavor | Brand | Launcher Label | Default Theme | Operator Line |
| --- | --- | --- | --- | --- |
| `play` | Krotri Notes | Notes | Heather (Light / Dark) | Krotri is operated by busnes.app LLC. Built on Ky Technologies. |
| `github` | KyNotes | KyNotes | Busnes (Light / Dark) | Built on Ky Technologies. |
| `fdroid` | KyNotes | KyNotes | Busnes (Light / Dark) | Built on Ky Technologies. |

None of the flavors ship Google Play Services, Firebase, ads, or analytics.

## Features (Scaffold)

- **Sign-in & pairing:**
  - Hosted (`Krotri Account` / `KyIdentity`) OIDC sign-in via the system browser and QR device pairing (`kynotes://pair?...`).
  - Self-hosted email-first route detection (`POST /api/v1/auth/sign-in-route`) with PBKDF2-SHA256 password-derived sign-in (`POST /api/v1/auth/login-params`, `POST /api/v1/auth/login`) so raw passwords never leave the device.
- **Encrypted local storage:** Session credentials and device keys are sealed with AES-256-GCM in the Android Keystore (StrongBox when available).
- **Foldable & theme support:** Six `ky-ui` color pairs in light/dark/system mode; wide foldables (`>= 600dp`) place the navigation rail on the right by default (switchable in Settings → Appearance).

## Building & Testing

Requires JDK 25 and Android SDK API 36 (`compileSdk = 36.1`, `minSdk = 31`, `targetSdk = 36`).

```bash
./gradlew testPlayDebugUnitTest testGithubDebugUnitTest testFdroidDebugUnitTest
./gradlew lintPlayDebug lintGithubDebug lintFdroidDebug
./gradlew checkExportedComponentsPlayDebug checkExportedComponentsGithubDebug checkExportedComponentsFdroidDebug
./gradlew :app:assembleRelease
```

## Security

See [SECURITY.md](SECURITY.md) for the security policy, threat model, and vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE).
