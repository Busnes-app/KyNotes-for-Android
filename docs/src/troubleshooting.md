# Troubleshooting

## Cannot connect to a self-hosted server

- **Cleartext or redirect refused:** KyNotes requires HTTPS (`usesCleartextTraffic="false"`), disables HTTP redirects, and trusts Android system CAs only. Confirm the server origin uses `https://` with no path, query, fragment, or userinfo.
- **Certificate floor failure (`CertificateException`):** Every certificate in the server's validated chain must use RSA >= 2048 bits or EC >= 256 bits, and every verified non-anchor certificate must use a SHA-2 or stronger signature (including RSASSA-PSS digest and MGF1 parameters). Replace weak certificates on the server or proxy.
- **Pinned leaf mismatch:** A phone paired earlier with a `pin=sha256/...` value refuses the server once its leaf certificate was replaced. Sign out and sign in again with your password; notes not sent yet are lost with it, so copy them out first.

## "This server signs you in through single sign-on"

- The app can't finish a single sign-on (SSO) at a self-hosted server yet. Use the server's web page until it can. Accounts with a password sign in as usual.

## Colleague key-change prompt

- If the app warns that a colleague's identity key changed, verify their new safety number out of band in **Settings → Colleague keys** before trusting the new key. Until confirmed, envelopes signed by the changed key are not trusted and pages are not sealed under keys it delivered.

## Sync conflicts (HTTP 409)

- When the same page is edited on two devices concurrently, KyNotes saves a conflict copy rather than discarding either edit. Open the conflict copy to reconcile changes and resolve the conflict.

## Filing a bug report

Open an issue in [GitHub Issues](https://github.com/Busnes-app/KyNotes-for-Android/issues) with your build flavor, Android version, commit/version, and steps to reproduce. Never attach account tokens, recovery codes, or private notebook contents.
