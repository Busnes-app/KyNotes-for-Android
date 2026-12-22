# Engineering principles

- Require automated tests for major new functionality. Address compiler and linter warnings by fixing valid warnings or documenting false positives in the source or `app/lint.xml`; never silently ignore them.

**Boundary discipline.** Validate, narrow types, and handle errors at system boundaries — URIs, server responses, persisted blobs, and external intents. Inside the boundary, trust the types. Business logic and wire/crypto primitives live in pure Kotlin under `app/src/main/java/org/kysecurity/notes/core/` with zero Android imports (`SourceRulesTest`).

**Separate before serializing shared state.** Give independent state its own owned file or key rather than sharing mutable state across actors.

# DOX framework

- AGENTS.md files are binding work contracts for their subtrees.
- Read root `AGENTS.md` and every child `AGENTS.md` on the route to files you edit before making changes.
- Update the nearest owning `AGENTS.md` whenever scope, contracts, workflows, or verification checks change.

## Purpose

`Busnes-app/KyNotes-for-Android` is the native Android client (`org.kysecurity.notes`, Material 3 + Jetpack Compose) for end-to-end encrypted `KyNotes-server` notebooks.

## Ownership

Root owns the Gradle build, brand × channel flavors, security policy, CI workflows, and fastlane metadata. Wire formats and crypto specifications belong to `Busnes-app/KyNotes-server`; this repository implements the Android client and verifies against the server's protocol vectors and real server binary.

## Local Contracts

- **Package ID:** `org.kysecurity.notes` (never change; shared by all four variants).
- **Flavor dimensions (`brand` × `channel`):**
  - `brand`: `krotri` (default; from `app/brand-build-krotri.json`: `Krotri Notes`, launcher label `Notes`, `Krotri Account`, Heather Light/Dark and Krotri adaptive/monochrome/mipmap launcher icons in `app/src/krotri/res/`, round icon override in `app/src/krotri/AndroidManifest.xml`, Play Store 512×512 icon and 1024×500 feature graphic in `store/play/en-US/images/`, operator line `"Krotri, built on Ky Technologies."`) and `ky` (from `app/brand-build.json`: `KyNotes`, launcher label `KyNotes`, `KyIdentity`, Busnes Light/Dark and Ky launcher icons in `app/src/main/res/`, operator line `"Built on Ky Technologies."`).
  - `channel`: `play` (default), `github`, `fdroid`.
  - Valid variants (`androidComponents.beforeVariants` filters out `kyPlay` and `kyGithub`):
    - `krotriPlay` (Google Play, signed by us)
    - `krotriGithub` (GitHub releases, signed by us, Google-free)
    - `krotriFdroid` (our own F-Droid repo, signed by us, Google-free)
    - `kyFdroid` (main F-Droid repo, built and signed by F-Droid, Google-free)
  - `fastlane/metadata/android/en-US/` uses Ky branding (`kyFdroid`).
  - Refresh brand JSONs from `ky-ui`: `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand.json > app/brand-build.json` and `node <ky-ui>/scripts/brand.mjs <ky-ui>/src/brand-krotri.json > app/brand-build-krotri.json`.
- **UI contracts:**
  - Account footer shows username and role on the left, Settings and Sign out as icon buttons on the right (never the visible text `"Sign out"`).
  - Account, Phones & apps, and Appearance live inside Settings, never as top-level navigation items.
  - Wide foldables (`>= 600.dp`) place the `NavigationRail` on the right by default, with a Left/Right switch in Settings → Appearance.
- **Security contracts:**
  - Private vulnerability reporting stays enabled in GitHub; `SECURITY.md` owns the linked reporting form.
  - `allowBackup="false"`, `fullBackupContent="false"`, `dataExtractionRules` excluding all cloud-backup and device-transfer domains, `usesCleartextTraffic="false"`, system CAs only (`network_security_config.xml`).
  - `FLAG_SECURE` and `setHideOverlayWindows(true)` on every activity (screenshots permitted only in debug builds compiled with `-PallowScreenshots=true`).
  - All production HTTP traffic passes through `DeviceTls.authApi()` (`OkHttpClient` inside `core/AuthApi.kt` with `CertFloor`: RSA >= 2048, EC >= 256, SHA-2+ signatures; optional leaf-cert SHA-256 pin; redirects disabled).
  - Passwords never leave the device: self-hosted password sign-in derives `authSecret` via PBKDF2-HMAC-SHA256 (`>= 600_000` iterations) + HKDF-SHA256 (`kynotes/auth/v1`), matching `kynotes-server`.
  - `krotri` brand builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`) have `https://notes.krotri.app` built in and never show server address entry or decorative mode pills: Krotri Account in the browser (`https://id.krotri.app`), **Enter pairing code** (`core/ReviewPairing.kt` + `AuthApi.exchangeReviewCode`, routing `KR-` 100+-bit Crockford review codes exclusively to compiled-in `https://id.demo.krotri.app/review/pair`, requiring returned `origin` and `kynotes://pair` payload to match `https://notes.demo.krotri.app`, failing closed on malformed `KR-` codes, refusing normal links for the demo origin), QR scan, and offline in-memory **Try demo** (`core/DemoNotes.kt`, `AuthMode.DEMO`, zero network/disk/Keystore writes, **Exit demo** in Settings). `kyFdroid` keeps self-hosted server address entry with `REVIEW_PAIR_URL` / `REVIEW_APP_ORIGIN` empty. The signed-out screen ends with the footer every Ky app shares (`ui/LegalFooter.kt`): EULA (`krotri` builds only) and Privacy Policy (krotri.com on `krotri`, busnes.app on Ky), then the operator line on one line (`12sp` auto-sizing down to `8sp`) pinned above the navigation bar. `SignInBrandConfigTest` (JVM) and `SignInFooterTest` (device; CI compiles it) cover both. `.github/workflows/screenshots.yml` (`scripts/capture-screenshots.sh`) captures both `KrotriPlay` (Krotri) and `KyFdroid` (Ky) 4-profile screen galleries (including Colleague keys, the key-change prompt and Mark as verified, from Try demo's sample colleagues) (`phone-light`, `phone-dark`, `tablet-light`, `tablet-dark`) with offline `index.html`.
  - End-to-end cryptography (`core/PqCrypto.kt`, `core/IdentityCrypto.kt`, `core/EnvelopeCrypto.kt`, `core/LinkCrypto.kt`, `core/NoteCrypto.kt`) implements `KyNotes-server`'s exact wire formats (X-Wing KEM 0x647A + HybridSig ML-DSA-65/Ed25519, AES-256-GCM content v2 with bound AAD, Crockford 128-bit recovery codes, v3 PQ device linking, read-only v2/v3 envelope and v1 content support) and is verified against the server's frozen protocol test vectors in `app/src/test/resources/protocol/`.
  - Note sync (`core/NotesClient.kt`, `core/NotesSyncEngine.kt`, `core/SharingAndAttachments.kt`, `core/NoteDocument.kt`, `core/NoteModel.kt`, `core/LocalSearch.kt`) uses OneNote-style notebooks, section groups, sections, `kynotes.blocknote.v1` rich-text pages (with legacy TipTap v1 read support, read-only canvas preservation, verbatim unsupported-block preservation, and span-preserving plain-text edits), container-scoped steward authorization (rejecting unapproved server-introduced stewards and local device-ID collisions), HTTP 409 conflict-copy recovery, chunked encrypted attachments (`ContentKind.ATTACHMENT` / `ATTACHMENT_META`), sealed share links (`${origin}/share/${token}#${key}`), offline pending-edit queuing, and on-device search.
  - Session credentials, unwrapped identity keys, and per-`(origin, userId)` disposable offline note snapshots/pending edits are sealed on disk via Android Keystore `AES/GCM/NoPadding` (`storage/SessionStore.kt`, `storage/IdentityVault.kt`, `storage/EncryptedNoteCache.kt`, StrongBox when available) and cleared on sign-out under `core/WorkspaceCoordinator.kt` so in-flight saves cannot restore the cache. Durable per-`(origin, userId)` container trust floors, steward identity pins, and authorized steward sets live in a separate Keystore-sealed `storage/TrustStore.kt` and are preserved across ordinary sign-out.
  - Colleague key verification (`core/SafetyNumber.kt`, `core/ColleagueKey.kt`, `ui/ColleagueKeys.kt`): the v1 safety number is ky-primitives `kt.SafetyNumber` with the `kynotes` label over SHA-256 of both raw identity public keys (the same number as Notes web), passing every vector in `app/src/test/resources/kt/safety-number.json`, a verbatim copy of ky-primitives `kt/testdata/safety-number.json` (CI job `safety-vectors` fails on drift). `TrustState.verifiedStewards` holds the exact pinned key the user marked verified; `TrustState.keyChanges` holds a server-shown key that differs from the pin. A changed key is never trusted as an envelope sender (so no page is sealed under a notebook key it delivered) until `NotesSyncEngine.trustNewKey` pins it after the user's confirmation and a fresh identity read; the change clears the verified mark and the new pin starts unverified. Envelopes are sealed only to this device's own identity (`SourceRulesTest`). `KeyChangeTest` covers the guard and the mark.
  - Exported components are strictly gated by `checkExportedComponents<Variant>` across debug, release, and staging builds: `MainActivity`, `KeyringCallbackActivity` (HTTPS App Link `/auth/android/callback` with exact per-variant `keyringCallbackHost`: `notes.krotri.app` on debug/release, `notes.staging.krotri.app` on `staging`, `singleTask`, `excludeFromRecents`, `noHistory`, never a custom scheme), and AndroidX `ProfileInstallReceiver`.
  - **Hosted suite keyring (Wave 3):**
    - `staging` buildType sets `IS_STAGING=true`, `HOSTED_ORIGIN="https://notes.staging.krotri.app"`, `HOSTED_ISSUER="https://id.staging.krotri.app"`, and `keyringCallbackHost="notes.staging.krotri.app"`. Staging builds refuse production Krotri origins and issuers across `AuthApi`, `KeyringClassifier`, `KeyringLifecycle`, `SignInController`, session restore, and external browser launches.
    - Pure-Kotlin keyring core (`core/keyring/` and app-neutral `core/keyring/lifecycle/`) handles PKCE S256 + X-Wing (`xwing:1`) handoff, canonical transcripts, `keyring/1` 3,411-byte PQ identity wrap/unwrap (`app="kynotes"`, `purpose="identity"`), cert-pinned browser selection (`BrowserAllowList`: Chrome, Firefox, Firefox Beta/Nightly, Vanadium; zero `ACTION_VIEW` fallback), App Link pre-flight (`DOMAIN_STATE_VERIFIED` + `isLinkHandlingAllowed()`), compiled-in origin pin, monotonic keyring memory, fail-closed `HostedKeyringAccessGate`, and serialized `KeyringLifecycle` actor + `PublishedEngine` + `WriteFence`.
    - `storage/KeyringSubkeyStore.kt` stores the sealed 32-byte subkey in `noBackupFilesDir` under dedicated `org.kysecurity.notes.keyring_subkey.v1.<ownerId>` with `setUnlockedDeviceRequired(true)`, optional D1 `BiometricPrompt.CryptoObject` opt-in, canonical JSON AAD, and atomic `SubkeyFileLayout`; pending native flows use per-flow Keystore keys and durable tombstones.
    - Hosted accounts never write unwrapped PQ private keys to `IdentityVault` on disk: `storage/KeyringIdentityCache.kt` caches only the `keyring/1` ciphertext envelope in `noBackupFilesDir` for offline cold-start unlock, and `PublishedEngine<HostedIdentity>` exposes the unwrapped key in memory strictly while `KeyringUiState.Ready` and zeroes it immediately on `unpublish()`.
    - Tiered revocation/expiry on native device credentials (`X-Kynotes-Device-Id` / `X-Kynotes-Device-Secret`, diagnostic `GET /api/v1/sync/pending`): Tier 1 (`device_revoked` / sign-out / account switch) wipes subkey + Keystore alias + session + `IdentityVault` + `KeyringIdentityCache` + drafts + `EncryptedNoteCache` (preserving `TrustStore`); Tier 2 (unknown origin `401` / session-route `403`, excluding `401 step_up_required` and `403 legacy_key`) wipes subkey + session and unpublishes identity while preserving `EncryptedNoteCache`; Tier 3 (`session_expired` / `device_expired`) clears session and unpublishes identity while keeping cached subkey and `EncryptedNoteCache`.
    - Frozen upstream vectors in `app/src/test/resources/keyring/` (`keyringhandoff-vectors.json`, `xwing-vectors.json`, `keyring_xwing.json`) are validated in `KeyringVectorsTest` and byte-checked against `ky-primitives` in CI.
  - No Google Play Services, Firebase, analytics, or telemetry in F-Droid/GitHub/Play builds without explicit coordinator/owner approval.
- **Dependency verification:** Any dependency change must regenerate `gradle/verification-metadata.xml` locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit. Never regenerate in CI. `settings.gradle.kts` reads Maven Central through Google's mirror (`MavenCentralMirror`) first with `mavenCentral()` as fallback, and filters `gradlePluginPortal()` via `content { excludeGroupByRegex("org\\.jetbrains\\.kotlin.*") }` so CI routes non-Kotlin plugin transitives through the mirror (avoiding Central HTTP 429) while preventing Gradle Plugin Portal marker drift (#17).
- **Release signing & Play Store metadata:** `app/build.gradle.kts` reads `KY_RELEASE_STORE_FILE`, `KY_RELEASE_STORE_PASSWORD`, `KY_RELEASE_KEY_ALIAS`, and `KY_RELEASE_KEY_PASSWORD` from the environment for `.github/workflows/release.yml` (tag-triggered signed Krotri Play AAB + Krotri GitHub/F-Droid APKs with fixture scans and build-provenance attestations; `kyFdroid` is built and signed by the main F-Droid repo and is not published by this workflow). Store listing, Data Safety, and release qualification records live in `docs/play-store/`.

## Verification

- Unit tests, lint, and exported-component gate across all four valid variants:
  ```bash
  ./gradlew \
    testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
    lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
    checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
    checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug \
    checkExportedComponentsKrotriPlayRelease checkExportedComponentsKrotriGithubRelease \
    checkExportedComponentsKrotriFdroidRelease checkExportedComponentsKyFdroidRelease \
    checkExportedComponentsKrotriPlayStaging checkExportedComponentsKrotriGithubStaging \
    checkExportedComponentsKrotriFdroidStaging checkExportedComponentsKyFdroidStaging
  ```
- Keyring instrumented device tests (Keystore, D1 `CryptoObject`, lock gate, `KeyringCallbackActivity`): `./scripts/run-keyring-device-tests.sh`
- End-to-end client test against a real `kynotes-server` binary (with production push relays disabled):
  ```bash
  KYNOTES_SERVER_BIN=/path/to/kynotes-server PUSH_RELAY_URL= APNS_RELAY_URL= \
    ./gradlew testKrotriPlayDebugUnitTest --tests '*RealServerTest'
  ```
- Jazzer fuzz test: `JAZZER_FUZZ=1 ./gradlew testKrotriPlayDebugUnitTest --tests 'org.kysecurity.notes.core.PairUriFuzzTest'`
- Unsigned release assembly & Play-Services / cert-fixture checks: `./gradlew :app:assembleRelease`
- Documentation manual build and local link/fragment check: `mdbook build docs && python3 scripts/check-docs.py`

## Child DOX Index

None yet.
