# Device pairing

Pairing by QR code, link or `KR-` review code is **not offered yet**: no screen leads to it, the app asks for no camera permission, and `SignInController` refuses a code. Its code is still in the app, behind the one switch `PAIRING_OFFERED` in `app/build.gradle.kts`. A phone paired with an earlier build keeps working and keeps its own rules for a removed device.

The rest of this page describes the format for developers. Pairing links a phone to a signed-in `KyNotes-server` account via `POST /api/v1/devices/register`.

## Pairing URI format

`PairUri.parse` accepts strictly formatted `kynotes://pair` URIs (maximum 2,048 characters):

```text
kynotes://pair?host=https://notes.example.com&token=<payload>.<hmac>[&pin=sha256/<base64>]
```

- `host`: bare `https://` origin with no userinfo, path, query, or fragment.
- `token`: `base64url(payload).base64url(hmac-sha256)` matching `^[A-Za-z0-9_-]{16,512}\.[A-Za-z0-9_-]{43}$`.
- `pin` (optional): leaf certificate SHA-256 pin (`sha256/<base64>`).
- Unknown query parameters, malformed tokens, or non-HTTPS origins fail closed.

## Optional TLS leaf pinning

When a pairing URI includes a valid `pin`, `FloorTrustManager` validates the server certificate chain against Android's system trust store plus `CertFloor`, then checks the leaf certificate SHA-256 digest before sending request bytes. Distinct pins use separate `SSLContext` instances so resumed TLS sessions cannot cross pins.

## Krotri review codes (`krotri` brand only)

In the `krotri` brand variants (`krotriPlay`, `krotriGithub`, `krotriFdroid`), `KR-` Crockford review codes (`>= 100` bits) would be exchanged exclusively against the compiled-in `https://id.demo.krotri.app/review/pair` endpoint (`ReviewPairing.kt`). Both the returned `origin` and `kynotes://pair` payload must match `https://notes.demo.krotri.app`; malformed `KR-` codes fail closed and normal pairing links for the demo origin are refused. The `kyFdroid` variant leaves review endpoints empty and refuses `KR-` codes.
