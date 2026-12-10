# Introduction

KyNotes for Android (`org.kysecurity.notes`) is the native Android client for [KyNotes-server](https://github.com/Busnes-app/KyNotes-server), built with Material 3 and Jetpack Compose.

It provides end-to-end encrypted OneNote-style notebooks, section groups, sections, and rich-text BlockNote pages, encrypted attachments, sealed share links, colleague key verification, offline editing with conflict preservation, and on-device search — with zero Google Play Services, Firebase, ads, or analytics.

## Build flavors

| Variant | Brand | Channel | Launcher label | Default theme | Server target |
| --- | --- | --- | --- | --- | --- |
| `krotriPlay` | Krotri Notes | Google Play | `Notes` | Heather (Light / Dark) | Built-in `https://notes.krotri.app` |
| `krotriGithub` | Krotri Notes | GitHub Releases | `Notes` | Heather (Light / Dark) | Built-in `https://notes.krotri.app` |
| `krotriFdroid` | Krotri Notes | Krotri F-Droid repo | `Notes` | Heather (Light / Dark) | Built-in `https://notes.krotri.app` |
| `kyFdroid` | KyNotes | Main F-Droid repo | `KyNotes` | Busnes (Light / Dark) | Self-hosted or hosted origin |

All four variants share the application ID `org.kysecurity.notes` and target Android 16 (API 36, `minSdk = 31`).

## Pre-release status

KyNotes for Android is pre-release software (`0.1.0`, `versionCode = 1`). See [Versions and releases](releases.md) for development snapshot identification and release requirements.

## Where to go next

- [Getting started](getting-started.md) — sign in with Krotri Account, connect to a self-hosted server, or try offline demo mode.
- [Device pairing](pairing.md) — pair a phone via `kynotes://pair` QR code or Krotri store-review code.
- [Notebooks, pages and offline sync](notebooks.md) — create and edit encrypted notebooks, search locally, and resolve conflicts.
- [Attachments, sharing and colleague keys](sharing.md) — manage encrypted attachments, share links, and colleague safety numbers.
