# Notebooks, pages and offline sync

## Notebooks, sections and rich-text editing

- Organize content in OneNote-style notebooks, section groups, sections, and pages (`NoteModel`, `OrderKey`).
- Pages use the `kynotes.blocknote.v1` rich-text format compatible with `KyNotes-server`'s web client (`BlockEditor`), with read support for legacy TipTap v1 pages, read-only canvas preservation, verbatim preservation of unsupported block types, and span-preserving plain-text edits.
- All notebook contents are encrypted client-side with AES-256-GCM content v2 and bound AAD before upload (`NoteCrypto`).

## Offline cache, pending edits and conflicts

- Decrypted notebook snapshots and queued offline edits are stored per `(origin, userId)` in `EncryptedNoteCache`, sealed with Android Keystore AES-256-GCM.
- When you edit offline, edits queue locally and synchronize automatically once connectivity returns.
- If a page changed on another device before your save uploads (HTTP `409`), `NotesSyncEngine` preserves a conflict copy rather than overwriting either version. You can inspect and resolve conflicts through the conflict API.

## On-device search

- Open **Search** to run full-text search across decrypted local notebooks (`LocalSearch`). Search queries never leave the device.
