# Krotri Notes — Release Qualification Checklist

## Automated Gates (CI)
- Unit tests, lint, and `checkExportedComponents` across `krotriPlay`, `krotriGithub`, `krotriFdroid`, `kyFdroid` (`.github/workflows/ci.yml`).
- Frozen protocol vectors and `ky-primitives` `kt/testdata/safety-number.json` drift check.
- Jazzer fuzzing on `PairUri.parse`.
- Zero Google Play Services / Firebase code verified in release ProGuard mapping across all 4 variants.
- Dual-brand 4-profile screenshot gallery (`KrotriPlay` + `KyFdroid`, `.github/workflows/screenshots.yml`).

## Play Console & Owner Release Steps
1. Verify `busnes.app llc` Play Console profile for `Krotri Notes` (`org.kysecurity.notes`) has listing, Data Safety, content rating, and graphics uploaded.
2. Configure `KY_RELEASE_KEYSTORE_BASE64`, `KY_RELEASE_STORE_PASSWORD`, `KY_RELEASE_KEY_ALIAS`, and `KY_RELEASE_KEY_PASSWORD` in the GitHub `release` environment.
3. Add Play App Signing SHA-256 and GitHub/F-Droid release certificate SHA-256 to `ky-kubernetes/cell/apps/android-signers.json` for `kynotes` once hosted keyring PR lands.
4. Run staging UAT (hosted keyring sign-in + offline drafts + `KR-` review pairing + `Try demo`), then tag `vX.Y.Z` to trigger `.github/workflows/release.yml`.
