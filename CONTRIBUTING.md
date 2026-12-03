# Contributing

See [AGENTS.md](AGENTS.md) for repository contracts, brand flavor rules, security boundaries, and verification commands.

## Pull Requests

- Keep changes small and focused, with automated tests for new behavior.
- Never modify `gradle/verification-metadata.xml` from CI; update it locally in its own commit when adding or upgrading dependencies.
- Run all flavor unit tests, lint checks, and exported-component gates before opening a PR.
