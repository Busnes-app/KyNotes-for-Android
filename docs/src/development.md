# Development and testing

## Prerequisites

- JDK 25 (Temurin OpenJDK)
- Android SDK 36.1 (`compileSdk = 36.1`, `minSdk = 31`, `targetSdk = 36`)
- `mdbook` `0.5.4` and Python 3 for documentation builds and link checks

## Build and verification commands

1. **Unit tests, Android lint, and exported-component gate (all 4 valid variants):**
   ```bash
   ./gradlew \
     testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
     lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
     compileKrotriPlayDebugAndroidTestKotlin compileKyFdroidDebugAndroidTestKotlin \
     checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
     checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug \
     checkExportedComponentsKrotriPlayRelease checkExportedComponentsKrotriGithubRelease \
     checkExportedComponentsKrotriFdroidRelease checkExportedComponentsKyFdroidRelease
   ```
2. **Real `kynotes-server` integration tests (with production push relays disabled):**
   ```bash
   KYNOTES_SERVER_BIN=/path/to/kynotes-server PUSH_RELAY_URL= APNS_RELAY_URL= \
     ./gradlew testKrotriPlayDebugUnitTest --tests '*RealServerTest'
   ```
3. **Jazzer fuzz test (`PairUri.parse`):**
   ```bash
   JAZZER_FUZZ=1 ./gradlew testKrotriPlayDebugUnitTest --tests 'org.kysecurity.notes.core.PairUriFuzzTest'
   ```
4. **Unsigned release assembly (includes Play Services / Firebase / cert-fixture checks in CI):**
   ```bash
   ./gradlew :app:assembleRelease
   ```
5. **Documentation manual build and link/fragment check:**
   ```bash
   mdbook build docs && python3 scripts/check-docs.py
   ```

## Dependency verification

Gradle verifies every dependency against `gradle/verification-metadata.xml` (SHA-256) and `gradle-wrapper.properties` pins `distributionSha256Sum`. Update `gradle/verification-metadata.xml` locally in its own commit (`./gradlew --write-verification-metadata sha256 help`) whenever adding or updating dependencies; CI fails if the file drifts.
