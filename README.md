# Duo Chat

A private, realtime chat **for two people** that you host yourself.
No accounts to sign up for, no third-party servers, **zero npm dependencies**.

> Replace this paragraph with a sentence about *your* project, and add a screenshot or two
> (`docs/screenshot.png`) - repos with pictures get far more attention.

## Features

* ⚡ **Realtime over WebSocket** - messages, typing indicator, read receipts, presence and "last seen", all instant
* ❤️ **Reactions** (tap, long-press, or double-tap for a quick one), replies, swipe-to-reply, delete
* 🎙️ **Voice notes** with a live waveform, 📷 photos, 🎬 videos
* 🎨 **Shared drawing board** - draw together live, send the result to the chat or save it to the gallery
* ✏️ **Doodle over the chat** - scribble on top of the conversation; the other person sees it live and it fades away
* 📝 **Notes** you can reply to straight from the chat, 🖼️ shared gallery, 🕒 optional "time together" counter
* 🎁 **Special event tab** - point it at your own HTML page (anniversary, surprise, ...). See [`events/README.md`](events/README.md)
* 🕶️ Optional **cover-page login** (looks like a notes site; the real login hides behind a tiny link)
* 📱💻 Responsive: phones, tablets, desktops
* 🔒 Security-minded defaults - see [SECURITY.md](SECURITY.md)

## Quick start

You need **Node.js 22.13 or newer** (it uses the built-in `node:sqlite`; Node prints an "experimental" notice - that's normal).

```bash
git clone https://github.com/<you>/duo-chat.git
cd duo-chat
cp .env.example .env          # then edit .env (see below)
npm run hash-password         # type a password, paste the printed line into .env  (do it for both people)
npm start
```

Open <http://localhost:3000>, sign in with one person's password, and open a second browser (or a private window)
with the other password to see it work.

The two things you **must** set in `.env`: a password (or hash) for `USER1` and for `USER2`. The server refuses to start otherwise.
Everything else has a sensible default - every option is documented in [`.env.example`](.env.example).

### Customising

| What | Setting(s) |
|---|---|
| App name, input placeholder, default bio, timezone | `APP_NAME`, `MESSAGE_PLACEHOLDER`, `DEFAULT_BIO`, `TIMEZONE` |
| The two people | `USER1_ID` / `USER1_NAME` / `USER2_ID` / `USER2_NAME` |
| Passwords | `USER*_PASSWORD_HASH` (recommended) or `USER*_PASSWORD` |
| "Time together" counter | `COUNTDOWN_ENABLED`, `COUNTDOWN_LABEL`, `COUNTDOWN_SINCE` |
| Special event tab | `EVENT_ENABLED`, `EVENT_FILE`, `EVENT_ICON`, `EVENT_COLOR`, `EVENT_TITLE`, `EVENT_MESSAGE`, `EVENT_DATE` ... |
| Login look | `LOGIN_MODE=standard` or `decoy` (+ `DECOY_*` texts) |
| Limits | `MAX_UPLOAD_MB`, `MAX_VIDEO_MB`, `SESSION_DAYS`, `LOGIN_MAX_FAILS` |
| Alerts (Telegram / Discord) | `TELEGRAM_*`, `DISCORD_WEBHOOK_URL`, `NOTIFY_EVENTS` |

Passwords can be changed any time by editing `.env` and restarting. Each person changes their display name, bio and photo in the **Settings** tab.

## Deploying

The app is a single Node process listening on `PORT` (default 3000). **Put it behind HTTPS** - passwords and messages travel over the connection.

<details><summary><b>Caddy</b> (easiest: automatic HTTPS, WebSockets just work)</summary>

```
chat.example.com {
    reverse_proxy 127.0.0.1:3000
}
```
Then in `.env`: `TRUST_PROXY=true` and `PUBLIC_URL=https://chat.example.com`.
</details>

<details><summary><b>nginx</b></summary>

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;       # required for WebSockets
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    client_max_body_size 160m;                     # >= MAX_VIDEO_MB
    proxy_read_timeout 300s;
}
```
Then in `.env`: `TRUST_PROXY=true` and `PUBLIC_URL=https://chat.example.com`.
</details>

<details><summary><b>Game/app panels (Pterodactyl and similar)</b></summary>

Upload the files, set the startup command to `node server.js`, use a Node 22+ image, and put your settings in `.env`
(the panel's `SERVER_PORT` is picked up automatically). Point your domain/proxy at the allocated port.
</details>

<details><summary><b>systemd</b></summary>

```ini
[Unit]
Description=Duo Chat
After=network.target

[Service]
WorkingDirectory=/opt/duo-chat
ExecStart=/usr/bin/node server.js
Restart=on-failure
User=duochat
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/opt/duo-chat

[Install]
WantedBy=multi-user.target
```
</details>

<details><summary><b>Docker</b> (provided, not heavily tested)</summary>

```bash
cp .env.example .env     # edit it first
docker compose up -d --build
```
Data lives in `./data` (database) and `./uploads` (media) on the host.
</details>

### `TRUST_PROXY` - why it matters

Leave it `false` when users reach the app directly. Set it to `true` **only** behind a reverse proxy you control.
It makes the app believe `X-Forwarded-For` / `X-Forwarded-Proto`; if the app is exposed directly *and* this is on,
anyone could fake their IP and dodge the login rate-limit.

## Backups

Stop the app (or copy while idle) and save: `chat.db` (+ `chat.db-wal` / `-shm` if present), `presence.json`, `static/uploads/`, `.env`.
Keep backups somewhere private - they contain your conversations.

## Good to know (honest limitations)

* Messages are **not end-to-end encrypted**: whoever runs the server (and can read its disk) can read them. Self-hosting means *you* are that person.
* It is built for **exactly two users**. Group chat is out of scope.
* The page loads Tailwind, Font Awesome, Cropper.js and a Google font from public CDNs. For maximum privacy, self-host those files (and adjust the CSP in `server.js`).
* There is no "forgot password" screen - edit `.env`.
* Rate-limits and CSRF tokens live in one process; if you ever run several copies behind a load balancer, you'd need shared state.

## Development

```bash
npm test      # boots the server on random ports and checks login, CSRF, uploads, WebSockets, rate limits ...
```

The code is two files you can read in an afternoon: `server.js` (HTTP + WebSocket + SQLite) and `views/dashboard.html` (the whole UI).
Issues and pull requests are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
