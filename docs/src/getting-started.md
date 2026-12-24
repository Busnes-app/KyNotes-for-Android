# Getting started

## Requirements

- Android 12 (API 31) or later.
- Either a hosted Krotri account (`krotriPlay`, `krotriGithub`, or `krotriFdroid` variants) or an account on a `KyNotes-server` instance reachable over HTTPS (`kyFdroid` variant).

## Sign in on the `krotri` brand (`Krotri Notes`) variants

The `krotriPlay`, `krotriGithub`, and `krotriFdroid` variants target `https://notes.krotri.app` automatically and hide server address entry.

1. **Sign in with Krotri Account:** opens a verified Custom Tabs browser against `https://id.krotri.app` for native OIDC PKCE + X-Wing keyring handoff over verified HTTPS Android App Links (`https://notes.krotri.app/auth/android/callback`), unlocking your encrypted notebooks automatically without a separate password prompt. Never uses an embedded WebView.
2. **Try demo:** opens an offline, in-memory sample workspace (`DemoNotes`) with sample notebooks and sample colleagues (including Colleague keys and key-change flows). Demo mode writes nothing to network, disk, or Android Keystore. Exit it from **Settings → Account → Exit demo**.

## Sign in on the `kyFdroid` (`KyNotes`) variant

1. Enter your self-hosted server's HTTPS origin (for example `https://notes.example.com`).
2. The app queries `POST /api/v1/auth/sign-in-route` with your email to determine how the account signs in. If the server answers with single sign-on (SSO), the app says that it can't sign in to that server yet; use the server's web page until it can. [Pairing by QR code](pairing.md) is not offered yet either.
3. For password sign-in, the app fetches salt and iteration parameters from `POST /api/v1/auth/login-params` and derives `authSecret` on the device using PBKDF2-HMAC-SHA256 (`>= 600,000` iterations) + HKDF-SHA256 (`kynotes/auth/v1`) before calling `POST /api/v1/auth/login` — your raw password never leaves the device.
4. Production builds refuse plaintext `http://` origins, embedded credentials, paths/queries/fragments on origins, and HTTP redirects.
