# Architecture and API reference

## Package layout

- `app/src/main/java/org/kysecurity/notes/core/` — pure Kotlin/Java protocol, TLS (`Tls.kt`, `TlsPin.kt`), pairing (`PairUri.kt`, `ReviewPairing.kt`), auth (`AuthApi.kt`, `LoginDerivation.kt`), PQ and note cryptography (`PqCrypto.kt`, `IdentityCrypto.kt`, `EnvelopeCrypto.kt`, `LinkCrypto.kt`, `NoteCrypto.kt`, `SafetyNumber.kt`), sync and search (`NotesClient.kt`, `NotesSyncEngine.kt`, `SharingAndAttachments.kt`, `NoteDocument.kt`, `NoteModel.kt`, `LocalSearch.kt`, `WorkspaceCoordinator.kt`). Zero Android imports (`SourceRulesTest`).
- `app/src/main/java/org/kysecurity/notes/storage/` — Android Keystore AES-256-GCM stores (`KeystoreCipher`, `SessionStore`, `IdentityVault`, `EncryptedNoteCache`, `TrustStore`) and `DocumentUriGuard`.
- `app/src/main/java/org/kysecurity/notes/ui/` — Material 3 Jetpack Compose screens (`SignInScreen`, `AppShell`, `NotesWorkspace`, `BlockEditor`, `SearchScreen`, `SettingsScreen`, `ColleagueKeys`, `LegalFooter`) and `ky-ui` theme pairs.

## External inputs and URI formats

- **Device pairing (`PairUri.parse`, switched off by `PAIRING_OFFERED`):** `kynotes://pair?host=https://...&token=<payload>.<hmac>[&pin=sha256/<b64>]` (max 2,048 chars).
- **Review pairing (`krotri` brand only, switched off with it):** `KR-` 100+-bit Crockford codes sent exclusively to `https://id.demo.krotri.app/review/pair`, requiring returned origin `https://notes.demo.krotri.app`.

## Server HTTP API surface

All production requests pass through `DeviceTls.authApi()` over HTTPS with redirects disabled.

| Area | Endpoints |
| --- | --- |
| Discovery & auth | `GET /api/v1/auth/sso-config`, `POST /api/v1/auth/sign-in-route`, `POST /api/v1/auth/login-params`, `POST /api/v1/auth/login`, `GET /api/v1/auth/session`, `POST /api/v1/auth/step-up`, `POST /api/v1/auth/logout`, `POST /api/v1/devices/register` |
| Identity & keys | `GET`/`PUT /api/v1/me/identity`, `GET /api/v1/users/{id}/identity` |
| Notebooks & envelopes | `GET`/`POST /api/v1/containers`, `GET`/`PATCH`/`DELETE /api/v1/containers/{id}`, `GET /api/v1/containers/{id}/members`, `GET`/`POST /api/v1/containers/{id}/envelopes`, `POST /api/v1/containers/{id}/key-rotations`, `GET /api/v1/containers/{id}/changes` |
| Pages & conflicts | `POST /api/v1/containers/{id}/objects`, `GET`/`PUT`/`DELETE /api/v1/objects/{id}`, `GET /api/v1/objects/{id}/conflicts`, `GET /api/v1/conflicts/{id}`, `POST /api/v1/conflicts/{id}/resolve` |
| Attachments & share links | `POST /api/v1/containers/{id}/uploads`, `PUT /api/v1/uploads/{id}`, `POST /api/v1/uploads/{id}/finalize`, `GET`/`POST /api/v1/objects/{id}/attachments`, `GET /api/v1/attachments/{id}`, `DELETE /api/v1/objects/{id}/attachments/{attId}`, `GET`/`POST /api/v1/share-links`, `DELETE /api/v1/share-links/{linkId}`, `GET /api/v1/share-links/{token}` |

## Error handling

- Network, TLS, and HTTP errors return structured failures without weakening TLS checks or silently trusting unverified stewards.
- HTTP `409` save conflicts preserve conflict copies automatically; malformed pairing URIs and untrusted stewards fail closed.
