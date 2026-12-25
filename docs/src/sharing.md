# Attachments, sharing and colleague keys

## Encrypted attachments

- Page attachments are encrypted on the device (`SharingAndAttachments.kt`, `ContentKind.ATTACHMENT` / `ATTACHMENT_META`) and uploaded in chunks through `/api/v1/containers/{id}/uploads` and `/api/v1/objects/{id}/attachments`.
- Before it removes an attachment, the app reads the page again (`NotesSyncEngine.deleteAttachment`). If the page or an edit waiting on the phone still shows the file, nothing is removed. Otherwise `DELETE …/attachments/{id}?objectVersion=N` names the version it checked. The server frees the file, or answers `409 version_conflict` if the page changed meanwhile, and the file stays.
- Attachment document URIs are validated through `DocumentUriGuard` before reading local files.

## Sealed share links

- Create end-to-end encrypted share links (`${origin}/share/${token}#${key}`) where the decryption key stays strictly in the URL `#fragment` and is never sent to the server.
- List, open, or revoke active share links through `/api/v1/share-links`.

## Colleague key verification and trust floors

- Open **Settings → Colleague keys** (`ColleagueKeys.kt`) to inspect each colleague's identity fingerprint, the suite's shared v1 safety number (`ky-kt/safety-number/v1`, label `kynotes` over SHA-256 of both raw identity public keys — matching Notes web), and verified mark.
- Toggle **Mark as verified** after comparing safety numbers out of band.
- Durable per-`(origin, userId)` container trust floors, steward identity pins, and authorized steward sets live in Keystore-sealed `TrustStore` and persist across ordinary sign-out so re-signing in cannot silently reset rollback or steward pins.
- **Key-change protection:** if the server presents a different identity key for a pinned colleague, `NotesSyncEngine` flags the change and refuses to trust envelopes from that key or seal pages under a notebook key it delivered until you explicitly confirm and trust the new key (`NotesSyncEngine.trustNewKey`). Accepting a changed key clears the verified mark so the new pin starts unverified.
- Envelopes are sealed only to this device's own identity (`SourceRulesTest`), and unapproved server-introduced stewards are rejected.
