# Contributing

Contributions, bug reports, and feature requests are welcome through GitHub.

## Reporting Bugs and Requesting Features

- File bugs and enhancement requests in [GitHub Issues](https://github.com/Busnes-app/KyNotes-for-Android/issues). Include the commit or build flavor (`play`, `github`, or `fdroid`), Android version, reproduction steps, and observed vs. expected behavior.
- Report security vulnerabilities privately following [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Pull Requests

1. Read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) before making changes.
2. **Automated tests are required for major new functionality** and bug fixes. Keep protocol, TLS, cryptographic, sync, and search logic in `app/src/main/java/org/kysecurity/notes/core/` with zero Android framework imports (`SourceRulesTest`) so it remains covered by fast JVM unit tests and fuzzers.
3. **Address compiler and linter warnings:** fix valid warnings rather than suppressing them. If a warning is a genuine false positive, document the reason directly in source or `app/lint.xml`.
4. Run all flavor unit tests, lint checks, exported-component gates, and documentation checks before opening a PR:
   ```bash
   ./gradlew \
     testPlayDebugUnitTest testGithubDebugUnitTest testFdroidDebugUnitTest \
     lintPlayDebug lintGithubDebug lintFdroidDebug \
     checkExportedComponentsPlayDebug checkExportedComponentsGithubDebug checkExportedComponentsFdroidDebug \
     checkExportedComponentsPlayRelease checkExportedComponentsGithubRelease checkExportedComponentsFdroidRelease
   mdbook build docs && python3 scripts/check-docs.py
   ```
5. Never modify `gradle/verification-metadata.xml` from CI; update it locally (`./gradlew --write-verification-metadata sha256 help`) in its own commit when adding or upgrading dependencies.
6. Update documentation (`docs/` and `CHANGELOG.md`) when behavior or user-facing workflows change.
