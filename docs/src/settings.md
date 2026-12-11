# Settings and sign-out

Access **Settings** from the account footer icon button. Account, Phones & apps, Colleague keys, and Appearance live inside Settings rather than as top-level navigation items.

## Settings sections

- **Account:** displays your signed-in username, role, and server origin (or **Exit demo** when in offline demo mode).
- **Phones & apps:** manage linked devices and pairing flows.
- **Encryption (hosted accounts):** view suite keyring status, unlock a locked keyring, or opt into **Require device lock for encryption key** to prompt for screen lock or biometrics when unlocking cached encryption keys.
- **Colleague keys:** view safety numbers, fingerprints, verified marks, and pending key-change prompts.
- **Appearance:** select from six `ky-ui` color pairs in light, dark, or system mode. On wide foldables (`>= 600dp`), the navigation rail defaults to the right side and can be switched between Left and Right here.
- **About:** displays the app brand, build flavor, and display version (`0.1.0`).

## Sign-out and local state

Tap the sign-out icon button in the account footer to sign out (`POST /api/v1/auth/logout`). `WorkspaceCoordinator` clears session credentials (`SessionStore`), unwrapped identity keys (`IdentityVault`), and disposable offline note snapshots and pending edits (`EncryptedNoteCache`) while cancelling in-flight saves so they cannot repopulate the cache. Durable per-`(origin, userId)` container trust floors and colleague key pins in `TrustStore` remain preserved across ordinary sign-out.
