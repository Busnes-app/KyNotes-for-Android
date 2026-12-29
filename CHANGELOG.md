# Changelog

## Unreleased

- Pairing by QR code, pairing link or review code is not offered yet and will come later. The app no longer asks for the camera. Phones paired already keep working. If a self-hosted server uses single sign-on, the app now says that it can't sign in there yet.
- An unexpected server answer or an outage no longer deletes notes, drafts, keys or the sign-in on this phone. Access pauses instead, after a refusal, or when the server hasn't confirmed this phone since its last restart or for 24 hours; the phone's date and time settings play no part. It opens again as soon as the server answers. Only signing out, or a revocation of this phone that two server answers confirm, deletes one account's data. A deletion that can't finish is finished later, and the app says so.
- A phone paired by QR code deletes its copy once the server confirms twice that the account no longer exists or was disabled. Until now it kept the copy. The app asks at every start and when you come back to it.
- The app now asks about once an hour whether this phone still has access, also while it is closed. When you come back after more than 15 minutes, the notes stay covered until the server has answered, for 3 seconds at most. If the phone was removed, the sign-in screen says why the notes are gone.
- Only the account on this phone can sign in again while its session is paused. Anybody else has to wait until it signed out. Signing out now asks first and says that notes not sent yet are lost.
- If the saved account can't be opened, the sign-in screen says so and offers to try again or, after a warning, to remove the old data from this phone. The app removes nothing by itself.
- A sync that is under way sends nothing more once you sign out or the phone is removed.
- If a sign-in fails after the server has already accepted it, the app ends that access again. For a paired phone or a hosted account it keeps trying until the server confirms.
- Signing out also ends this phone's own access on the server. The copy on this phone is deleted whatever the server answers, also offline. If the phone's storage is too full to note the sign-out, nothing is deleted, you stay signed in and the app says so. If the server can't be reached, the app keeps asking for up to 90 days and says so on the sign-in screen.
- When a slow connection makes the server give up waiting for an edit, the edit stays queued and is sent again.
- An edit the server can't take now, because it is too large, storage is full or the organization is paused, stays queued with the reason shown. It no longer holds up the other edits and the sync.
- When a notebook's key changes and the new key isn't on this phone yet, the app says so. You can still read the notebook, and edits wait on the phone until the key arrives. The other notebooks keep syncing. The notebook's name also opens while it is still under the previous key.
- Hosted accounts show no share button: the server makes share links only in the browser. Self-hosted servers and the demo keep it.
- Settings links accounts on the hosted server to the account page in the browser, where you can delete your Krotri account and everything in all Krotri apps.
- Attachments added in the web app open on the phone, also those without a checksum in their description and those added before the present format.
- Notebooks shared by a colleague open on hosted accounts, also where the server doesn't name the organization. If a colleague's key can't be found at first, the next sync looks for it again.
- If another owner or administrator shares a newer notebook key later, the app shows their fingerprint and asks before it trusts them. Settings → Colleague keys lists them too.
- A sync loads only the notes that changed since the last one. Opening Settings no longer closes the open note or starts a new sync.
- Notes from before an owner or administrator left a shared notebook stay readable.
- If a note you edited was deleted elsewhere and its copy can't be saved now, the copy waits and the other notes keep syncing.
- Typing is saved to the phone in short steps instead of at every letter, and at once when you leave the app. If a write fails, the next letter or leaving the app tries again. Lists with long notes scroll more smoothly.
- The app shows your account name if the server sends it at sign-in.
- Leaving a note again while its first save is still on the way no longer makes a copy of your own edit.
- If the list of attachments can't be loaded, the app shows the error instead of an empty list.
- Pages from the web app can be edited. Text boxes keep their place and size, and drawings stay as they are. A page this app can't keep whole stays read-only and says so.
- The phone's own Back in an open note saves it and returns to the list instead of closing the app.
- Removing an attachment that is already gone on the server counts as done instead of showing an error.
- Removing an attachment frees its storage on servers that support it. A file the page still shows isn't removed: take it out of the page first. If the page changed on another device meanwhile, the file stays and the app says so.
- Unsent drafts are kept per account, so the last edit before a pause or an account switch is saved.
- Krotri (`play`) operator line now reads "Krotri, built on Ky Technologies." (Krotri is a registered d/b/a; legal pages still name busnes.app LLC).
- Settings → Colleague keys shows each colleague's fingerprint, the suite's shared v1 safety number (ky-primitives `kt.SafetyNumber`, `kynotes`) and a verified mark, with Mark as verified. A changed colleague key is now shown in a prompt instead of being ignored silently: nothing is opened from it or saved under a notebook key it sealed until you trust it, and the change clears the verified mark.

- Link the private vulnerability reporting form from the security policy.

- Initial Android scaffold (`org.kysecurity.notes`) with `play` (Krotri Notes / Heather), `github`, and `fdroid` (KyNotes / Busnes) channel flavors.
- Hosted (OIDC browser) and self-hosted (email-first PBKDF2 password-derived login) sign-in flows with Keystore-sealed session storage and TLS certificate floor enforcement.
- Foldable-ready Material 3 + Jetpack Compose shell with Settings (Account, Phones & apps, Appearance, About).
- Post-quantum end-to-end crypto core (`PqCrypto`, `IdentityCrypto`, `EnvelopeCrypto`, `LinkCrypto`, `NoteCrypto`) verified against all `KyNotes-server` protocol test vectors, plus `IdentityVault` Keystore sealing and password identity unlock/creation.
- Encrypted notebooks, section groups, sections, and rich-text `kynotes.blocknote.v1` page editor with sync, HTTP 409 conflict-copy recovery, Keystore-sealed offline cache (`EncryptedNoteCache`), on-device search (`LocalSearch`), and real `KyNotes-server` integration tests in CI.
- Krotri Notes adaptive/monochrome/mipmap launcher icons in the `play` flavor and Play Store icon/feature graphic under `store/play/en-US/images/` (Ky flavors keep the Ky launcher icon).
- Encrypted page attachments (chunked upload, decrypt, list, delete) and sealed end-to-end encrypted share links (`#fragment` key, create/open/list/revoke) verified against a real `KyNotes-server` binary.
