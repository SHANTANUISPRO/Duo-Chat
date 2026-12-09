# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.
Use GitHub's private reporting: **Security → "Report a vulnerability"** on this repository
(maintainers: enable it under *Settings → Code security → Private vulnerability reporting*).
Include what you found, how to reproduce it, and the version/commit. You'll get a reply as soon as the maintainer can.

## What the app does to protect you

| Area | Measure |
|---|---|
| Passwords | Required at startup (no defaults). Stored in `.env` as **scrypt hashes** (`npm run hash-password`); plain passwords need 8+ characters, can't be placeholders, and the two users must differ. Compared in constant time. |
| Brute force | Per-IP and global limits on failed logins (`LOGIN_MAX_FAILS` / `LOGIN_WINDOW_MIN`), `429 + Retry-After`, plus a small delay on every failure. |
| Sessions | 256-bit random secret in an `HttpOnly`, `SameSite=Lax` cookie (`Secure` over HTTPS). Only a **SHA-256 hash** of it is stored, so a leaked database can't be used to hijack a session. New session on every login; server-side revocation on logout; expiry (`SESSION_DAYS`). |
| CSRF | Origin check on every POST **and** a per-session CSRF token required on all state-changing requests. WebSockets check `Origin` too. |
| XSS | Messages, names and notes are rendered as text (never as HTML); config values are HTML-escaped; a Content-Security-Policy is sent (`ENABLE_CSP`). |
| Headers | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS over HTTPS, `no-store` on pages. |
| Uploads | Auth required; size limits; the **content is sniffed** (magic bytes) - extension and client-supplied type are ignored; random file names; served with `nosniff` and a sandboxing CSP; SVG/HTML are never accepted. |
| Files | Static files are served only to logged-in users, never from dot-files, with path-traversal protection. `.env`, the database and the source are not reachable. |
| Abuse limits | Request body limits, WebSocket message size and rate limits, max 10 sockets per user, validated drawing/emoji payloads. |
| Secrets | `.gitignore` keeps `.env`, databases, uploads and your personal event page out of git. Alerts never contain passwords or message text. |
| Supply chain | **Zero npm dependencies.** |

## Your checklist as the operator

- [ ] Serve it over **HTTPS** (Caddy / nginx + Let's Encrypt).
- [ ] Use long passphrases or hashes; never reuse a password from elsewhere.
- [ ] `TRUST_PROXY=true` **only** behind your own proxy; leave it `false` otherwise.
- [ ] `chmod 600 .env`; keep the server's OS and Node.js updated.
- [ ] Run as a normal user (not root); firewall everything except 80/443.
- [ ] Back up `chat.db`, `static/uploads/` and `.env` somewhere private.
- [ ] Only put event pages you wrote (or trust) in `events/` - they run on the same site.
- [ ] **If you ever commit `.env` by accident: change every password and token immediately** (deleting the file in a later commit does not remove it from history).

## Known limitations

* Not end-to-end encrypted; the server operator can read messages. Data at rest is not encrypted.
* The UI loads Tailwind/Font Awesome/Cropper/Google Fonts from CDNs without Subresource Integrity, and the CSP therefore allows those hosts plus `'unsafe-inline'`/`'unsafe-eval'`. Self-hosting these assets and tightening the CSP is the recommended hardening step.
* Rate-limit state is in memory (resets on restart; per-process).
* The special-event page is served without the app's CSP by design.
