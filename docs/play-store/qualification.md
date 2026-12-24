# Krotri Notes — Release Qualification Checklist

## Automated Gates (CI)
- Unit tests, lint, `scripts/test_release_verify.py` (shared `scripts/release_verify.py` SHA-256 guard, `release.yml` parity, and hostile ZIP/staging/post-sign fixtures), and `checkExportedComponents` across `krotriPlay`, `krotriGithub`, `krotriFdroid`, `kyFdroid` (`.github/workflows/ci.yml`).
- Frozen protocol vectors and `ky-primitives` `kt/testdata/safety-number.json` drift check.
- Jazzer fuzzing on `PairUri.parse`.
- Zero Google Play Services / Firebase code verified in release ProGuard mapping across all 4 variants, plus canonical ZIP and fixture checks on all 4 release APKs.
- Dual-brand 4-profile screenshot gallery (`KrotriPlay` + `KyFdroid`, `.github/workflows/screenshots.yml`).

## Release Workflow (`.github/workflows/release.yml`)
- Does not re-run unit tests or lint (those run in `ci.yml`). Runs only via `workflow_dispatch` on `main` with `version` input (`validate-and-build` -> read-only `inspect-unsigned` -> isolated `sign-and-publish` in `environment: release`).
- Builds unsigned `krotriPlay` `.aab` and `krotriGithub`/`krotriFdroid` APKs with `checkExportedComponents*Release`, monotonic `versionCode`/non-decreasing `versionName` checks, and zero-Google mapping checks; `kyFdroid` is built and signed by the main F-Droid repo and is not published by this workflow.
- `inspect-unsigned` (`permissions: { contents: read }`, no `id-token`, no signing environment, no repo checkout) runs canonical ZIP validation and inspects unsigned artifacts with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool` (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exact expected universal native libs, no fixtures, and manifest `org.kysecurity.release.brand`/`channel` consistency — which catches mislabelled/swapped files, while protection against compromised build dependencies comes from `gradle/verification-metadata.xml`, commit-pinned Actions, and review) before emitting verified SHA-256 digests.
- `sign-and-publish` (`environment: release`, no repo checkout, no `bundletool`/`aapt2`) re-checks `main` ancestry, reads `gradle/release-signing-cert-sha256.txt` (failing closed when unset), verifies inspected digests, signs AAB (`jarsigner -sigfile RELEASE`) and APKs (v2/v3 only, verified at `--min-sdk-version 31`), checks certificate SHA-256 before and after signing, verifies decompressed-entry equivalence, attests provenance, creates the tag via Git Refs API, verifies uploaded draft assets by release ID, and publishes.

## Play Console & Owner Release Steps
1. Verify `busnes.app llc` Play Console profile for `Krotri Notes` (`org.kysecurity.notes`) has listing, Data Safety, content rating, and graphics uploaded.
2. Configure `KY_RELEASE_KEYSTORE_BASE64`, `KY_RELEASE_STORE_PASSWORD`, `KY_RELEASE_KEY_ALIAS`, and `KY_RELEASE_KEY_PASSWORD` in the GitHub `release` environment and pin the certificate SHA-256 in `gradle/release-signing-cert-sha256.txt` via a reviewed PR.
3. Add Play App Signing SHA-256 and GitHub/F-Droid release certificate SHA-256 to `ky-kubernetes/cell/apps/android-signers.json` for `kynotes` once hosted keyring PR lands.
4. Run staging UAT (hosted keyring sign-in + offline drafts + `Try demo`), then dispatch `.github/workflows/release.yml` on `main` with the `version` input (never push release tags by hand).

## Release conditions
- **Ky brand (`kyFdroid`):** no release until single sign-on at a self-hosted server works without pairing, unless the owner decides otherwise. Until then nobody whose server uses single sign-on can sign in to that app. The Krotri brand is not affected.

