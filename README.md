# KyNotes for Android

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17535/badge)](https://www.bestpractices.dev/projects/17535)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Busnes-app/KyNotes-for-Android/badge)](https://scorecard.dev/viewer/?uri=github.com/Busnes-app/KyNotes-for-Android)

Native Android client (`org.kysecurity.notes`) for end-to-end encrypted `KyNotes-server` notebooks, built with Material 3 and Jetpack Compose.

This is pre-release software. Read the [documentation manual](docs/src/introduction.md) for setup, pairing, encrypted notebooks, colleague key verification, troubleshooting, and API reference. Report bugs or request features in [Issues](https://github.com/Busnes-app/KyNotes-for-Android/issues).

## Build Flavors

Branding (`brand`: `krotri` / `ky`) is separated from distribution channel (`channel`: `play` / `github` / `fdroid`), fixed at build time from `ky-ui`'s brand profiles (`app/brand-build.json` and `app/brand-build-krotri.json`):

| Variant | Brand | Channel | Launcher Label | Default Theme | Operator Line |
| --- | --- | --- | --- | --- | --- |
| `krotriPlay` | Krotri Notes | Google Play | Notes | Heather (Light / Dark) | Krotri, built on Ky Technologies. |
| `krotriGithub` | Krotri Notes | GitHub Releases | Notes | Heather (Light / Dark) | Krotri, built on Ky Technologies. |
| `krotriFdroid` | Krotri Notes | Krotri F-Droid repo | Notes | Heather (Light / Dark) | Krotri, built on Ky Technologies. |
| `kyFdroid` | KyNotes | Main F-Droid repo | KyNotes | Busnes (Light / Dark) | Built on Ky Technologies. |

All four variants share the application ID `org.kysecurity.notes`. None of the variants ship Google Play Services, Firebase, ads, or analytics.

## Features

- **Sign-in & pairing:**
  - Hosted (`Krotri Account` / `KyIdentity`) OIDC sign-in via the system browser and QR device pairing (`kynotes://pair?...`).
  - Self-hosted email-first route detection (`POST /api/v1/auth/sign-in-route`) with PBKDF2-SHA256 password-derived sign-in (`POST /api/v1/auth/login-params`, `POST /api/v1/auth/login`) so raw passwords never leave the device.
- **End-to-end encrypted notebooks & rich-text editing:**
  - OneNote-style notebooks, section groups, sections, and pages sealed with `X-Wing` (ML-KEM-768 + X25519) + `ML-DSA-65 + Ed25519` envelopes and AES-256-GCM content v2.
  - Native BlockNote (`kynotes.blocknote.v1`) rich-text editor compatible with the `KyNotes-server` web client, with HTTP 409 conflict-copy preservation and offline pending-edit queuing.
- **Encrypted local storage & on-device search:**
  - Session credentials, identity keys, offline note snapshots, trust floors, and pending edits are sealed with AES-256-GCM in the Android Keystore (StrongBox when available).
  - Full-text search runs locally over decrypted notebooks without sending queries to the server.
- **Foldable & theme support:** Six `ky-ui` color pairs in light/dark/system mode; wide foldables (`>= 600dp`) place the navigation rail on the right by default (switchable in Settings → Appearance).

## Building & Testing

Requires JDK 25 and Android SDK API 36 (`compileSdk = 36.1`, `minSdk = 31`, `targetSdk = 36`).

```bash
./gradlew testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest
./gradlew lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug
./gradlew checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug
./gradlew :app:assembleRelease
```

## Versions and Release Notes

Current development version: `0.1.0` (`versionCode = 1`, pre-release). See [CHANGELOG.md](CHANGELOG.md) and [docs/src/releases.md](docs/src/releases.md) for current changes and release requirements.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for issue reporting, pull-request requirements, automated test expectations, and warning policy.

## Security

See [SECURITY.md](SECURITY.md) for the security policy, threat model, and private vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE).
