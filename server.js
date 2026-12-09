'use strict';
/* ==========================================================================
   DUO CHAT  -  a private, realtime chat for two people
   Zero npm dependencies: http + built-in WebSocket (RFC 6455) + node:sqlite
   Requires Node.js >= 22.13        License: MIT        See README.md
   ========================================================================== */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { DatabaseSync } = require('node:sqlite');

const BASE = __dirname;

/* ------------------------------ .env loader ------------------------------ */
(function loadEnv() {
  if (process.env.DUOCHAT_SKIP_DOTENV) return;          // used by the test-suite
  const file = path.join(BASE, '.env');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let v = m[2];
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (!(m[1] in process.env)) process.env[m[1]] = v;
  }
})();

const env = (k, d = '') => (process.env[k] !== undefined && process.env[k] !== '' ? process.env[k] : d);
const bool = (k, d) => /^(1|true|yes|on)$/i.test(env(k, d ? 'true' : 'false'));

function fatal(msg) { console.error('\n[duo-chat] CONFIG ERROR: ' + msg + '\n'); process.exit(1); }
const warn = (msg) => console.warn('[duo-chat] warning: ' + msg);
const intEnv = (k, d, min, max) => { const n = parseInt(env(k, String(d)), 10); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : d; };

const APP_NAME = env('APP_NAME', 'Duo Chat').slice(0, 60);
const PORT = parseInt(env('PORT') || env('SERVER_PORT') || '3000', 10);
const HOST = env('HOST', '0.0.0.0');
const TRUST_PROXY = bool('TRUST_PROXY', false);              // only enable behind a reverse proxy YOU control
const PUBLIC_URL = env('PUBLIC_URL');                        // e.g. https://chat.example.com (optional)
const SITE_DISABLED = bool('SITE_DISABLED', false);
const KILL_ON_CLOSE = bool('KILL_SESSION_ON_CLOSE', false);
const COOKIE_SECURE = env('COOKIE_SECURE', 'auto').toLowerCase();
const ENABLE_CSP = bool('ENABLE_CSP', true);
const DB_PATH = path.resolve(BASE, env('DB_PATH', 'chat.db'));
const UPLOAD_DIR = path.resolve(BASE, env('UPLOAD_DIR', 'static/uploads'));
const PRESENCE_FILE = path.resolve(BASE, env('PRESENCE_FILE', 'presence.json'));
const STATIC_DIR = path.resolve(BASE, 'static');
const VIEWS_DIR = path.join(BASE, 'views');
const MAX_UPLOAD = intEnv('MAX_UPLOAD_MB', 32, 1, 500) * 1024 * 1024;
const MAX_VIDEO = intEnv('MAX_VIDEO_MB', 150, 1, 2000) * 1024 * 1024;
const MAX_WS_PAYLOAD = 256 * 1024;
const MAX_SOCKETS_PER_USER = 10;
const SESSION_DAYS = intEnv('SESSION_DAYS', 30, 1, 365);
const SESSION_COOKIE = 'duochat_sid';
const CLOSE_GRACE_MS = 10000;
const LOGIN_MAX_FAILS = intEnv('LOGIN_MAX_FAILS', 8, 3, 100);
const LOGIN_WINDOW_MIN = intEnv('LOGIN_WINDOW_MIN', 10, 1, 1440);
const DEFAULT_BIO = env('DEFAULT_BIO', 'Hey there!').slice(0, 100);
const PLACEHOLDER = env('MESSAGE_PLACEHOLDER', 'Type a message…').slice(0, 60);

/* ---- the two people ---- */
const ID_RE = /^[A-Za-z0-9_-]{2,24}$/;
const USER1 = env('USER1_ID', 'user1'), USER2 = env('USER2_ID', 'user2');
if (!ID_RE.test(USER1) || !ID_RE.test(USER2)) fatal('USER1_ID / USER2_ID may only contain letters, numbers, "_" and "-" (2-24 characters).');
if (USER1.toLowerCase() === USER2.toLowerCase()) fatal('USER1_ID and USER2_ID must be different.');
const USERS = [USER1, USER2];
const otherOf = (u) => (u === USER1 ? USER2 : USER1);
const DISPLAY = { [USER1]: env('USER1_NAME', 'Partner 1').slice(0, 50), [USER2]: env('USER2_NAME', 'Partner 2').slice(0, 50) };

/* ---- credentials: a scrypt hash (recommended) or a plain password of 8+ characters ---- */
function loadCred(prefix) {
  const hash = env(prefix + '_PASSWORD_HASH'), plain = env(prefix + '_PASSWORD');
  if (hash) {
    if (!/^scrypt\$\d+\$\d+\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$/.test(hash)) fatal(prefix + '_PASSWORD_HASH is not valid. Create one with:  npm run hash-password');
    return { hash };
  }
  if (plain) {
    if (plain.length < 8) fatal(prefix + '_PASSWORD must be at least 8 characters (longer is better).');
    if (/change.?me|password|12345678|example/i.test(plain)) fatal(prefix + '_PASSWORD looks like a placeholder or a very weak password - choose a real one.');
    return { plain };
  }
  return fatal('Set ' + prefix + '_PASSWORD_HASH (recommended) or ' + prefix + '_PASSWORD in your .env file. See .env.example.');
}
const CRED = { [USER1]: loadCred('USER1'), [USER2]: loadCred('USER2') };
if (CRED[USER1].plain && CRED[USER1].plain === CRED[USER2].plain) fatal('The two users must have different passwords.');
if (CRED[USER1].hash && CRED[USER1].hash === CRED[USER2].hash) fatal('The two users must have different passwords.');
if (CRED[USER1].plain || CRED[USER2].plain) warn('plain-text passwords are in use. Prefer *_PASSWORD_HASH (run: npm run hash-password).');

async function checkCred(input, cred) {
  if (cred.hash) {
    const [, N, r, p, salt, hash] = cred.hash.split('$');
    const expected = Buffer.from(hash, 'base64');
    const key = await new Promise((resolve, reject) =>
      crypto.scrypt(input, Buffer.from(salt, 'base64'), expected.length, { N: +N, r: +r, p: +p, maxmem: 256 * 1024 * 1024 }, (e, k) => (e ? reject(e) : resolve(k))));
    return crypto.timingSafeEqual(key, expected);
  }
  return safeEqual(input, cred.plain);
}
async function authenticate(password) {
  let found = null;
  for (const u of USERS) { try { if (await checkCred(password, CRED[u]) && !found) found = u; } catch { /* treat as mismatch */ } }
  return found;
}

/* ---- optional "time together" counter on the Dashboard ---- */
const COUNTDOWN = (() => {
  if (!bool('COUNTDOWN_ENABLED', false)) return null;
  const since = Date.parse(env('COUNTDOWN_SINCE'));
  if (Number.isNaN(since)) { warn('COUNTDOWN_ENABLED is true but COUNTDOWN_SINCE is not a valid date (use e.g. 2024-02-14T00:00:00+00:00). Counter disabled.'); return null; }
  return { since, label: env('COUNTDOWN_LABEL', 'Time together').slice(0, 40) };
})();

/* ---- optional special-event tab (your own HTML page, see events/README.md) ---- */
const EVENT = (() => {
  if (!bool('EVENT_ENABLED', false)) return null;
  const rel = env('EVENT_FILE');
  if (!rel) { warn('EVENT_ENABLED is true but EVENT_FILE is empty. Event tab disabled.'); return null; }
  const file = path.resolve(BASE, rel);
  const bad = !file.startsWith(BASE + path.sep) || !/\.html?$/i.test(file) || path.relative(BASE, file).split(path.sep).some((seg) => seg.startsWith('.') || seg === 'node_modules');
  if (bad) { warn('EVENT_FILE must be an .html file inside the project folder. Event tab disabled.'); return null; }
  if (!fs.existsSync(file)) { warn('EVENT_FILE "' + rel + '" does not exist. Event tab disabled.'); return null; }
  const date = env('EVENT_DATE') ? Date.parse(env('EVENT_DATE')) : NaN;
  const icon = /^fa-[a-z0-9-]{2,40}$/.test(env('EVENT_ICON')) ? env('EVENT_ICON') : 'fa-gift';
  const color = /^#[0-9a-fA-F]{6}$/.test(env('EVENT_COLOR')) ? env('EVENT_COLOR') : '#fbbf24';
  return {
    file, icon, color, date: Number.isNaN(date) ? null : date,
    label: env('EVENT_LABEL', 'Special event').slice(0, 40),
    title: env('EVENT_TITLE', 'Something special').slice(0, 80),
    message: env('EVENT_MESSAGE', 'A little surprise is waiting for you.').slice(0, 400),
    button: env('EVENT_BUTTON', 'Open').slice(0, 30)
  };
})();

/* ---- optional "cover page" login (looks like an ordinary notes page; the login box is a tiny link) ---- */
const LOGIN_MODE = env('LOGIN_MODE', 'standard').toLowerCase() === 'decoy' ? 'decoy' : 'standard';
const DECOY = {
  title: env('DECOY_TITLE', 'Study Notes'), heading: env('DECOY_HEADING', 'Notes Repository'),
  chapter: env('DECOY_CHAPTER', 'Chapter 1: Introduction'),
  p1: env('DECOY_PARAGRAPH_1', 'This repository stores summaries, formulas and worked examples for ongoing coursework.'),
  p2: env('DECOY_PARAGRAPH_2', 'New material is added after each lecture. Check back regularly for updates.'),
  footer: env('DECOY_FOOTER', 'Access restricted to authorised students only.'),
  link: env('DECOY_LOGIN_LABEL', 'Student Portal Login'), placeholder: env('DECOY_KEY_PLACEHOLDER', 'Enter Access Key')
};

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* ------------------------------ Time helpers ------------------------------ */
/* Everything is stored as UTC and shown in TIMEZONE (an IANA name such as Europe/Berlin). */
const TZ = (() => {
  const z = env('TIMEZONE', 'UTC');
  try { new Intl.DateTimeFormat('en', { timeZone: z }); return z; } catch { warn('TIMEZONE "' + z + '" is not valid, using UTC.'); return 'UTC'; }
})();
const clockFmt = new Intl.DateTimeFormat('en-US', { timeZone: TZ, hour: '2-digit', minute: '2-digit', hour12: true });
const dayMonFmt = new Intl.DateTimeFormat('en-GB', { timeZone: TZ, day: '2-digit', month: 'short' });
const dayKeyFmt = new Intl.DateTimeFormat('en-CA', { timeZone: TZ });

function dbNow(d = new Date()) { return d.toISOString().replace('T', ' ').replace('Z', '000'); }
function parseDb(s) {
  if (!s) return 0;
  const t = Date.parse(String(s).replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1') + 'Z');
  return Number.isNaN(t) ? 0 : t;
}
const clock12 = (ms) => clockFmt.format(ms).replace(/[\u202f\u00a0]/g, ' ');
const dayMon = (ms) => dayMonFmt.format(ms);
const dayKey = (ms) => dayKeyFmt.format(ms);

/* -------------------------------- Database -------------------------------- */
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;');
db.exec(`
CREATE TABLE IF NOT EXISTS user_status (
  username VARCHAR(50) NOT NULL PRIMARY KEY, display_name VARCHAR(50), bio VARCHAR(100),
  last_seen DATETIME, is_typing BOOLEAN
);
CREATE TABLE IF NOT EXISTS message (
  id INTEGER NOT NULL PRIMARY KEY, sender VARCHAR(50), content VARCHAR(500), type VARCHAR(20),
  timestamp DATETIME, reply_to_id INTEGER, is_read BOOLEAN
);
CREATE TABLE IF NOT EXISTS announcement (
  id INTEGER NOT NULL PRIMARY KEY, sender VARCHAR(50), content VARCHAR(500), timestamp DATETIME
);
CREATE TABLE IF NOT EXISTS gallery (
  id INTEGER NOT NULL PRIMARY KEY, filename VARCHAR(100), uploader VARCHAR(50), timestamp DATETIME
);
CREATE TABLE IF NOT EXISTS reaction (
  message_id INTEGER NOT NULL, username VARCHAR(50) NOT NULL, emoji VARCHAR(32) NOT NULL, ts DATETIME,
  PRIMARY KEY (message_id, username)
);
CREATE TABLE IF NOT EXISTS web_session (
  sid TEXT NOT NULL PRIMARY KEY, username TEXT NOT NULL, created INTEGER NOT NULL, ua TEXT
);
CREATE TABLE IF NOT EXISTS board_stroke (
  id INTEGER NOT NULL PRIMARY KEY, username TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_message_sender_read ON message (sender, is_read);
CREATE INDEX IF NOT EXISTS idx_reaction_msg ON reaction (message_id);
`);

// migration: replies to notes (old Flask databases do not have this column)
if (!db.prepare('PRAGMA table_info(message)').all().some((c) => c.name === 'note_id')) {
  db.exec('ALTER TABLE message ADD COLUMN note_id INTEGER');
}
db.exec('CREATE INDEX IF NOT EXISTS idx_message_note ON message (note_id)');

const q = {
  msgById: db.prepare('SELECT * FROM message WHERE id = ?'),
  msgLast: db.prepare('SELECT * FROM message ORDER BY id DESC LIMIT ?'),
  msgBefore: db.prepare('SELECT * FROM message WHERE id < ? ORDER BY id DESC LIMIT ?'),
  msgInsert: db.prepare('INSERT INTO message (sender, content, type, timestamp, reply_to_id, note_id, is_read) VALUES (?, ?, ?, ?, ?, ?, 0)'),
  noteGet: db.prepare('SELECT id, sender, content FROM announcement WHERE id = ?'),
  msgDelete: db.prepare('DELETE FROM message WHERE id = ?'),
  msgUnread: db.prepare('SELECT id FROM message WHERE sender = ? AND is_read = 0 ORDER BY id'),
  msgMarkRead: db.prepare('UPDATE message SET is_read = 1 WHERE sender = ? AND is_read = 0'),
  msgFileRefs: db.prepare('SELECT COUNT(*) AS n FROM message WHERE content = ? AND type IN (\'image\',\'audio\',\'video\',\'file\')'),
  galFileRefs: db.prepare('SELECT COUNT(*) AS n FROM gallery WHERE filename = ?'),
  reactGet: db.prepare('SELECT emoji FROM reaction WHERE message_id = ? AND username = ?'),
  reactSet: db.prepare('INSERT INTO reaction (message_id, username, emoji, ts) VALUES (?, ?, ?, ?) ON CONFLICT(message_id, username) DO UPDATE SET emoji = excluded.emoji, ts = excluded.ts'),
  reactDel: db.prepare('DELETE FROM reaction WHERE message_id = ? AND username = ?'),
  reactDelAll: db.prepare('DELETE FROM reaction WHERE message_id = ?'),
  reactOf: db.prepare('SELECT username AS u, emoji AS e FROM reaction WHERE message_id = ? ORDER BY ts'),
  userGet: db.prepare('SELECT * FROM user_status WHERE username = ?'),
  userInsert: db.prepare('INSERT INTO user_status (username, display_name, bio, last_seen, is_typing) VALUES (?, ?, ?, NULL, 0)'),
  userProfile: db.prepare('UPDATE user_status SET display_name = ?, bio = ? WHERE username = ?'),
  annList: db.prepare('SELECT id, sender, content, timestamp FROM announcement ORDER BY timestamp DESC, id DESC LIMIT 20'),
  annInsert: db.prepare('INSERT INTO announcement (sender, content, timestamp) VALUES (?, ?, ?)'),
  galList: db.prepare('SELECT id, filename, uploader FROM gallery ORDER BY timestamp DESC, id DESC LIMIT 60'),
  galGet: db.prepare('SELECT * FROM gallery WHERE id = ?'),
  galInsert: db.prepare('INSERT INTO gallery (filename, uploader, timestamp) VALUES (?, ?, ?)'),
  galDelete: db.prepare('DELETE FROM gallery WHERE id = ?'),
  sessAll: db.prepare('SELECT * FROM web_session'),
  sessInsert: db.prepare('INSERT INTO web_session (sid, username, created, ua) VALUES (?, ?, ?, ?)'),
  sessDelete: db.prepare('DELETE FROM web_session WHERE sid = ?'),
  sessPrune: db.prepare('DELETE FROM web_session WHERE created < ?')
};

/* ---- profiles (cached, kept in sync with user_status) ---- */
const profiles = {};
for (const u of USERS) {
  let row = q.userGet.get(u);
  if (!row) { q.userInsert.run(u, DISPLAY[u], DEFAULT_BIO); row = q.userGet.get(u); }
  profiles[u] = { name: row.display_name || DISPLAY[u], bio: row.bio || '' };
}
function pfpVersion(u) {
  try { return Math.floor(fs.statSync(path.join(UPLOAD_DIR, `pfp_${u}.jpg`)).mtimeMs / 1000); } catch { return 0; }
}
const profilePayload = (u) => ({ user: u, name: profiles[u].name, bio: profiles[u].bio, pfp_ver: pfpVersion(u) });

/* -------------------------- Optional notifications (Telegram / Discord) --------------------------
   Off unless you configure a channel in .env. Alerts never contain passwords or message content. */
const TELEGRAM_BOT_TOKEN = env('TELEGRAM_BOT_TOKEN');
const TELEGRAM_CHAT_ID = env('TELEGRAM_CHAT_ID');
let DISCORD_WEBHOOK_URL = env('DISCORD_WEBHOOK_URL');
if (DISCORD_WEBHOOK_URL) {
  let okUrl = false;
  try { const u = new URL(DISCORD_WEBHOOK_URL); okUrl = u.protocol === 'https:' && /(^|\.)(discord|discordapp)\.com$/.test(u.hostname) && u.pathname.startsWith('/api/webhooks/'); } catch { /* invalid */ }
  if (!okUrl) { warn('DISCORD_WEBHOOK_URL is not a valid https Discord webhook URL - ignoring it.'); DISCORD_WEBHOOK_URL = ''; }
}
const NOTIFY_EVENTS = new Set(env('NOTIFY_EVENTS', 'login,failed_login').split(',').map((x) => x.trim()).filter(Boolean));   // login, failed_login, logout, visit

async function notify(event, text) {
  if (!NOTIFY_EVENTS.has(event)) return;
  const when = `${clock12(Date.now())} (${TZ})`;
  const jobs = [];
  if (TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_ID) {
    jobs.push(fetch(`https://api.telegram.org/bot${encodeURIComponent(TELEGRAM_BOT_TOKEN)}/sendMessage`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: TELEGRAM_CHAT_ID, text: `${APP_NAME}: ${text}\n${when}` }),
      signal: AbortSignal.timeout(5000)
    }));
  }
  if (DISCORD_WEBHOOK_URL) {
    jobs.push(fetch(DISCORD_WEBHOOK_URL, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ embeds: [{ title: APP_NAME, description: text.slice(0, 1800), color: 3447003, footer: { text: when } }] }),
      signal: AbortSignal.timeout(5000)
    }));
  }
  await Promise.allSettled(jobs);        // a notification problem must never affect the app
}

function deviceInfo(ua = '') {
  let os = 'Other';
  if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'Mac OS X';
  else if (/CrOS/i.test(ua)) os = 'Chrome OS';
  else if (/Linux/i.test(ua)) os = 'Linux';
  let browser = 'Other';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\/|Opera/i.test(ua)) browser = 'Opera';
  else if (/SamsungBrowser/i.test(ua)) browser = 'Samsung Internet';
  else if (/Firefox\/|FxiOS/i.test(ua)) browser = 'Firefox';
  else if (/Chrome\/|CriOS/i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua)) browser = 'Safari';
  let device = 'Other';
  if (/iPhone/i.test(ua)) device = 'iPhone';
  else if (/iPad/i.test(ua)) device = 'iPad';
  else if (/Android/i.test(ua)) { const m = ua.match(/Android [\d.]+; ([^;)]+)/); device = m ? m[1].trim() : 'Android Device'; }
  else if (/Macintosh/i.test(ua)) device = 'Mac';
  else if (/Windows/i.test(ua)) device = 'PC';
  return `${os} | ${browser} | ${device}`;
}

/* ------------------------------ Request helpers ------------------------------ */
const clientIp = (req) => {
  let ip = req.socket.remoteAddress || 'unknown';
  if (TRUST_PROXY) ip = (req.headers['cf-connecting-ip'] || (req.headers['x-forwarded-for'] || '').split(',')[0] || ip).toString().trim();
  return ip.slice(0, 64);
};
const isHttps = (req) => !!req.socket.encrypted || (TRUST_PROXY && (req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https');
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hashSid = (sid) => crypto.createHash('sha256').update(sid).digest('hex');

function parseCookies(h = '') {
  const out = {};
  for (const part of h.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch { /* ignore malformed cookie */ }
  }
  return out;
}
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

/* ---- security headers ---- */
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com",
  "font-src 'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "connect-src 'self' ws: wss:",
  "object-src 'none'", "base-uri 'self'", "form-action 'self'", "frame-ancestors 'none'"
].join('; ');

function secHeaders(res) {
  const h = {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), geolocation=(), payment=(), usb=(), microphone=(self)',
    'Cache-Control': 'no-store'
  };
  if (res.req && isHttps(res.req)) h['Strict-Transport-Security'] = 'max-age=15552000';
  return h;
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { ...secHeaders(res), ...headers });
  res.end(body);
}
const json = (res, status, obj, headers = {}) =>
  send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
const redirect = (res, to, headers = {}) => send(res, 302, '', { Location: to, ...headers });
const notFound = (res) => send(res, 404, 'Not found', { 'Content-Type': 'text/plain; charset=utf-8' });

/* ------------------------------ Templates ------------------------------
   {{ name }}        HTML-escaped value
   {{ name|json }}   a value that is already safe JSON (used for the config object)
   {% if name %}...{% endif %}   shown when the value is truthy (no nesting)                     */
const tplCache = new Map();
function template(name) {
  if (!tplCache.has(name)) tplCache.set(name, fs.readFileSync(path.join(VIEWS_DIR, name), 'utf8'));
  return tplCache.get(name);
}
function render(name, ctx = {}) {
  let s = template(name);
  s = s.replace(/\{%\s*if\s+(\w+)\s*%\}([\s\S]*?)\{%\s*endif\s*%\}/g, (_, k, inner) => (ctx[k] ? inner : ''));
  s = s.replace(/\{\{\s*(\w+)(?:\s*\|\s*(json))?\s*\}\}/g, (_, k, f) => (f === 'json' ? String(ctx[k] ?? 'null') : escapeHtml(ctx[k] ?? '')));
  return s;
}
const jsonForScript = (obj) => JSON.stringify(obj).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

function sendHtml(req, res, name, ctx = {}, status = 200, extra = {}) {
  const raw = Buffer.from(render(name, ctx), 'utf8');
  const wantsGzip = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
  const headers = { 'Content-Type': 'text/html; charset=utf-8', Vary: 'Accept-Encoding', ...extra };
  if (ENABLE_CSP && !headers['Content-Security-Policy']) headers['Content-Security-Policy'] = CSP;
  if (wantsGzip) { headers['Content-Encoding'] = 'gzip'; return send(res, status, zlib.gzipSync(raw, { level: 4 }), headers); }
  return send(res, status, raw, headers);
}
const loginPage = () => (LOGIN_MODE === 'decoy' ? 'login-decoy.html' : 'login-standard.html');
const loginCtx = (extra = {}) => ({ app_name: APP_NAME, ...Object.fromEntries(Object.entries(DECOY).map(([k, v]) => ['decoy_' + k, v])), ...extra });

function dashboardCtx(sess) {
  const user = sess.user, other = otherOf(user);
  const cfg = {
    appName: APP_NAME, user, other, otherName: profiles[other].name, tz: TZ, csrf: csrfFor(sess),
    countdown: COUNTDOWN ? { since: COUNTDOWN.since } : null,
    event: EVENT ? { date: EVENT.date, title: EVENT.title, icon: EVENT.icon } : null
  };
  return {
    user, app_name: APP_NAME, placeholder: PLACEHOLDER, config: jsonForScript(cfg),
    countdown_hidden: COUNTDOWN ? '' : '1', countdown_label: COUNTDOWN ? COUNTDOWN.label : '',
    countdown_since_text: COUNTDOWN ? 'Since ' + new Intl.DateTimeFormat('en-US', { timeZone: TZ, month: 'short', day: 'numeric', year: 'numeric' }).format(COUNTDOWN.since) : '',
    event_enabled: EVENT ? '1' : '', event_icon: EVENT ? EVENT.icon : 'fa-gift', event_label: EVENT ? EVENT.label : '',
    event_color: EVENT ? EVENT.color : '#fbbf24', event_title: EVENT ? EVENT.title : '', event_message: EVENT ? EVENT.message : '',
    event_button: EVENT ? EVENT.button : ''
  };
}

/* ------------------------------ Sessions ------------------------------
   The browser holds a random 256-bit secret in an HttpOnly cookie. Only its SHA-256 hash is stored
   (in memory and in the database), so a leaked database cannot be used to hijack a session.      */
const sessions = new Map(); // id (hash of cookie secret) -> { id, user, created, closeTimer }
q.sessPrune.run(Date.now() - SESSION_DAYS * 86400000);
for (const r of q.sessAll.all()) sessions.set(r.sid, { id: r.sid, user: r.username, created: r.created, closeTimer: null });

function createSession(user, ua) {
  const secret = crypto.randomBytes(32).toString('hex');
  const id = hashSid(secret);
  const s = { id, user, created: Date.now(), closeTimer: null };
  sessions.set(id, s);
  q.sessInsert.run(id, user, s.created, String(ua || '').slice(0, 300));
  return { secret, session: s };
}
function getSession(req) {
  const sid = parseCookies(req.headers.cookie || '')[SESSION_COOKIE];
  if (!sid || !/^[a-f0-9]{64}$/.test(sid)) return null;
  const s = sessions.get(hashSid(sid));
  if (!s || !USERS.includes(s.user)) return null;
  if (Date.now() - s.created > SESSION_DAYS * 86400000) { destroySession(s.id); return null; }
  cancelClose(s);
  return s;
}
function cancelClose(s) { if (s && s.closeTimer) { clearTimeout(s.closeTimer); s.closeTimer = null; } }
function destroySession(id) {
  const s = sessions.get(id);
  if (s) cancelClose(s);
  sessions.delete(id);
  try { q.sessDelete.run(id); } catch { /* ignore */ }
  for (const c of [...clients]) if (c.sid === id) c.ws.close(4401);
}
function cookieHeader(req, value, maxAge) {
  const secure = COOKIE_SECURE === 'true' || (COOKIE_SECURE === 'auto' && isHttps(req));
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}
/* CSRF token: derived from the (secret) session id, sent by the page in an X-CSRF-Token header */
const csrfFor = (sess) => crypto.createHash('sha256').update('csrf|' + sess.id).digest('hex');

/* ------------------------------ Body readers ------------------------------ */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const tooBig = () => Object.assign(new Error('Payload too large'), { status: 413 });
    const cl = parseInt(req.headers['content-length'] || '0', 10);
    if (cl > limit) { req.resume(); return reject(tooBig()); }
    const chunks = [];
    let n = 0, failed = false;
    req.on('data', (c) => {
      if (failed) return;
      n += c.length;
      if (n > limit) { failed = true; chunks.length = 0; return reject(tooBig()); }
      chunks.push(c);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks)); });
    req.on('error', reject);
  });
}
async function readJson(req, limit = 64 * 1024) {
  const b = await readBody(req, limit);
  if (!b.length) return {};
  try { return JSON.parse(b.toString('utf8')); } catch { return {}; }
}

/* ------------------------------ Files ------------------------------ */
const MIME = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif',
  mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', webm: 'audio/webm', m4a: 'audio/mp4', mp4: 'video/mp4', mov: 'video/quicktime', aac: 'audio/aac',
  css: 'text/css', js: 'text/javascript', json: 'application/json', svg: 'image/svg+xml', ico: 'image/x-icon', txt: 'text/plain',
  woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf', otf: 'font/otf', html: 'text/plain'
};

function sniffImage(b) {
  if (b.length < 12) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'jpg';
  if (b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (b.subarray(0, 4).toString('latin1') === 'GIF8') return 'gif';
  if (b.subarray(0, 4).toString('latin1') === 'RIFF' && b.subarray(8, 12).toString('latin1') === 'WEBP') return 'webp';
  if (b.subarray(4, 8).toString('latin1') === 'ftyp' && b.subarray(8, 12).toString('latin1') === 'avif') return 'avif';
  return null;
}
function sniffVideo(b) {
  if (b.length < 12) return null;
  if (b.subarray(4, 8).toString('latin1') === 'ftyp') {
    const brand = b.subarray(8, 12).toString('latin1');
    if (/^(avif|heic|heix|mif1|msf1)/.test(brand)) return null;
    return brand === 'qt  ' ? 'mov' : 'mp4';
  }
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'webm';
  return null;
}
function sniffAudio(b) {
  if (b.length < 12) return null;
  const s4 = b.subarray(0, 4).toString('latin1');
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'webm';
  if (s4 === 'OggS') return 'ogg';
  if (s4 === 'RIFF' && b.subarray(8, 12).toString('latin1') === 'WAVE') return 'wav';
  if (b.subarray(4, 8).toString('latin1') === 'ftyp') return 'm4a';
  if (s4.startsWith('ID3')) return 'mp3';
  if (b[0] === 0xff && (b[1] & 0xe0) === 0xe0) return (b[1] & 0xf6) === 0xf0 ? 'aac' : 'mp3';
  return null;
}
const uniqueName = (prefix, ext) => `${prefix}${Math.floor(Date.now() / 1000)}_${crypto.randomBytes(5).toString('hex')}.${ext}`;

function safeUploadPath(name) {
  const base = path.basename(String(name || ''));
  if (!base || base.startsWith('.')) return null;
  const full = path.join(UPLOAD_DIR, base);
  return full.startsWith(UPLOAD_DIR + path.sep) ? full : null;
}
function removeFileIfUnused(name) {
  if (!name || /^pfp_/.test(name)) return;
  try {
    if (q.msgFileRefs.get(name).n > 0 || q.galFileRefs.get(name).n > 0) return;
    const f = safeUploadPath(name);
    if (f && fs.existsSync(f)) fs.unlinkSync(f);
  } catch { /* ignore */ }
}

function serveFile(req, res, file) {
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) return notFound(res);
    const ext = path.extname(file).slice(1).toLowerCase();
    let type = MIME[ext] || 'application/octet-stream';
    if (/^vid_/.test(path.basename(file))) type = ext === 'webm' ? 'video/webm' : ext === 'mov' ? 'video/quicktime' : 'video/mp4';
    const etag = `W/"${st.size.toString(16)}-${Math.floor(st.mtimeMs).toString(16)}"`;
    const isPfp = /^pfp_/.test(path.basename(file));
    const headers = {
      'Content-Type': type, 'Accept-Ranges': 'bytes', ETag: etag, 'Last-Modified': st.mtime.toUTCString(),
      'Cache-Control': isPfp ? 'private, no-cache' : 'private, max-age=2592000, immutable',
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'same-origin', Vary: 'Cookie', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cross-Origin-Resource-Policy': 'same-origin'
    };
    if (req.headers['if-none-match'] === etag) { res.writeHead(304, headers); return res.end(); }
    let start = 0, end = st.size - 1, status = 200;
    const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
    if (range && st.size > 0) {
      if (range[1] === '' && range[2] !== '') { start = Math.max(0, st.size - parseInt(range[2], 10)); }
      else { start = parseInt(range[1] || '0', 10); if (range[2] !== '') end = Math.min(end, parseInt(range[2], 10)); }
      if (start > end || start >= st.size) { res.writeHead(416, { 'Content-Range': `bytes */${st.size}` }); return res.end(); }
      status = 206;
      headers['Content-Range'] = `bytes ${start}-${end}/${st.size}`;
    }
    headers['Content-Length'] = end - start + 1;
    res.writeHead(status, headers);
    if (req.method === 'HEAD') return res.end();
    const stream = fs.createReadStream(file, { start, end });
    stream.on('error', () => res.destroy());
    res.on('close', () => stream.destroy());
    stream.pipe(res);
  });
}

/* ------------------------------ Messages ------------------------------ */
function hydrate(rows) {
  if (!rows.length) return [];
  const ids = rows.map((r) => r.id);
  const reactions = new Map();
  for (let i = 0; i < ids.length; i += 500) {
    const part = ids.slice(i, i + 500);
    const rr = db.prepare(`SELECT message_id AS id, username AS u, emoji AS e FROM reaction WHERE message_id IN (${part.map(() => '?').join(',')}) ORDER BY ts`).all(...part);
    for (const r of rr) { if (!reactions.has(r.id)) reactions.set(r.id, []); reactions.get(r.id).push({ u: r.u, e: r.e }); }
  }
  const parentIds = [...new Set(rows.map((r) => r.reply_to_id).filter(Boolean))];
  const parents = new Map();
  for (let i = 0; i < parentIds.length; i += 500) {
    const part = parentIds.slice(i, i + 500);
    for (const p of db.prepare(`SELECT id, sender, content, type FROM message WHERE id IN (${part.map(() => '?').join(',')})`).all(...part)) parents.set(p.id, p);
  }
  const noteIds = [...new Set(rows.map((r) => r.note_id).filter(Boolean))];
  const notes = new Map();
  for (let i = 0; i < noteIds.length; i += 500) {
    const part = noteIds.slice(i, i + 500);
    for (const n of db.prepare(`SELECT id, sender, content FROM announcement WHERE id IN (${part.map(() => '?').join(',')})`).all(...part)) notes.set(n.id, n);
  }
  return rows.map((r) => { try {
    const ts = parseDb(r.timestamp);
    let reply = null;
    const p = r.reply_to_id ? parents.get(r.reply_to_id) : null;
    if (r.note_id) {
      const n = notes.get(r.note_id);
      reply = {
        id: r.note_id, note: true,
        sender: n ? ((profiles[n.sender] && profiles[n.sender].name) || n.sender) : 'Note',
        content: n ? n.content : 'Deleted note'
      };
    } else if (p) {
      reply = {
        id: p.id,
        sender: (profiles[p.sender] && profiles[p.sender].name) || p.sender,
        content: p.type === 'text' ? p.content : p.type === 'image' ? '📷 Photo' : p.type === 'audio' ? '🎤 Voice Note' : p.type === 'video' ? '🎬 Video' : p.content
      };
    }
    return {
      id: r.id, sender: r.sender, content: r.content, type: r.type || 'text',
      time: clock12(ts), ts, reply, is_read: !!r.is_read, reactions: reactions.get(r.id) || []
    };
  } catch (e) {
    console.error('[hydrate] bad row', r && r.id, e && e.message);
    return { id: r.id, sender: r.sender || '', content: String(r.content == null ? '' : r.content), type: 'text', time: '', ts: 0, reply: null, is_read: true, reactions: [] };
  } });
}
const hydrateOne = (id) => { const r = q.msgById.get(id); return r ? hydrate([r])[0] : null; };

function recentMessages(limit = 300) {
  const rows = q.msgLast.all(limit + 1);
  const more = rows.length > limit;
  if (more) rows.pop();
  rows.reverse();
  return { messages: hydrate(rows), more };
}

const recentCids = new Map(); // "user:cid" -> message id (dedupe re-sent messages after reconnect)
function rememberCid(user, cid, id) {
  recentCids.set(`${user}:${cid}`, id);
  if (recentCids.size > 600) recentCids.delete(recentCids.keys().next().value);
}

function createMessage(sender, type, content, replyTo, noteId) {
  let reply = Number(replyTo) || null;
  if (reply && !q.msgById.get(reply)) reply = null;
  let note = Number(noteId) || null;
  if (note && !q.noteGet.get(note)) note = null;
  if (note) reply = null;
  const r = q.msgInsert.run(sender, content, type, dbNow(), reply, note);
  const msg = hydrateOne(Number(r.lastInsertRowid));
  if (note) setImmediate(() => broadcast({ t: 'dash', why: 'reply' }));
  return msg;
}

function markRead(user) {
  const sender = otherOf(user);
  const rows = q.msgUnread.all(sender);
  if (!rows.length) return;
  q.msgMarkRead.run(sender);
  sendTo(sender, { t: 'read', upTo: rows[rows.length - 1].id, count: rows.length });
}

function deleteMessage(user, id) {
  const m = q.msgById.get(id);
  if (!m || m.sender !== user) return false;
  q.reactDelAll.run(id);
  q.msgDelete.run(id);
  broadcast({ t: 'del', id });
  if (m.type === 'image' || m.type === 'audio' || m.type === 'video') removeFileIfUnused(m.content);
  return true;
}

function reactToMessage(user, id, emoji) {
  if (!q.msgById.get(id)) return;
  const existing = q.reactGet.get(id, user);
  let applied = null;
  if (!emoji || (existing && existing.emoji === emoji)) q.reactDel.run(id, user);
  else { q.reactSet.run(id, user, emoji, dbNow()); applied = emoji; }
  broadcast({ t: 'react', id, reactions: q.reactOf.all(id), by: user, emoji: applied });
}

/* ------------------------------ Presence ------------------------------ */
const clients = new Set(); // { ws, user, sid, visible, hello, rate, rateAt }
const presence = Object.fromEntries(USERS.map((u) => [u, false]));
const typing = Object.fromEntries(USERS.map((u) => [u, { on: false, timer: null }]));

const isOnline = (u) => { for (const c of clients) if (c.user === u && c.visible) return true; return false; };

/* "Last seen" lives in its own tiny JSON file (presence.json), completely separate from chat.db,
   so stale values from the old Flask database can never leak into it. */
const lastSeen = Object.fromEntries(USERS.map((u) => [u, 0]));
try {
  const j = JSON.parse(fs.readFileSync(PRESENCE_FILE, 'utf8'));
  for (const u of USERS) lastSeen[u] = Math.min(Number(j[u]) || 0, Date.now());
} catch { /* first run: nobody has been seen yet */ }
let presenceTimer = null;
function savePresence(sync) {
  clearTimeout(presenceTimer); presenceTimer = null;
  const write = () => {
    try {
      const tmp = PRESENCE_FILE + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(lastSeen));
      fs.renameSync(tmp, PRESENCE_FILE);
    } catch (e) { console.error('[presence] could not save:', e.message); }
  };
  if (sync) write(); else presenceTimer = setTimeout(() => { presenceTimer = null; write(); }, 1500);
}
function markSeen(u, ms = Date.now()) {
  const t = Math.min(ms, Date.now());
  if (t > lastSeen[u]) { lastSeen[u] = t; if (!presenceTimer) savePresence(false); }
}
function activeAt(u) { let t = 0; for (const c of clients) if (c.user === u && c.ws.lastRx > t) t = c.ws.lastRx; return t || Date.now(); }

function lastSeenText(u) {
  if (isOnline(u)) return 'Online';
  const ms = lastSeen[u];
  if (!ms) return 'Never';
  const now = Date.now();
  if (ms > now) return clock12(now);                       // never show a time in the future
  if (dayKey(ms) === dayKey(now)) return clock12(ms);
  const yearOf = (t) => dayKey(t).slice(0, 4);
  const when = yearOf(ms) === yearOf(now) ? dayMon(ms) : `${dayMon(ms)} ${yearOf(ms)}`;
  return `${when}, ${clock12(ms)}`;
}
function lastSeenTs(u) {
  return isOnline(u) ? Date.now() : (lastSeen[u] || 0);
}
function refreshPresence(u, whenMs) {
  const on = isOnline(u);
  if (on === presence[u]) return;
  presence[u] = on;
  markSeen(u, on ? Date.now() : (whenMs || Date.now()));
  sendTo(otherOf(u), { t: 'presence', user: u, online: on, last_seen: lastSeenText(u), last_seen_ts: lastSeenTs(u) });
  if (!on) setTyping(u, false);
}
function setTyping(u, on) {
  const t = typing[u];
  clearTimeout(t.timer);
  t.timer = on ? setTimeout(() => setTyping(u, false), 6000) : null;
  if (t.on === on) return;
  t.on = on;
  sendTo(otherOf(u), { t: 'typing', user: u, on });
}

function sendTo(user, obj) {
  const data = JSON.stringify(obj);
  for (const c of clients) if (c.user === user) c.ws.send(data);
}
function broadcast(obj) {
  const data = JSON.stringify(obj);
  for (const c of clients) c.ws.send(data);
}

/* ------------------------------ WebSocket (RFC 6455) ------------------------------ */
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

class WSConn {
  constructor(socket, head) {
    this.s = socket; this.buf = null; this.open = true; this.fragOp = 0; this.frags = []; this.fragLen = 0;
    this.onmessage = null; this.onclose = null; this.lastRx = Date.now(); this.closeSent = false;
    socket.setNoDelay(true);
    socket.setTimeout(0);
    socket.on('data', (d) => this._data(d));
    socket.on('close', () => this._closed());
    socket.on('error', () => { /* handled by close */ });
    socket.on('end', () => socket.end());
    if (head && head.length) this._data(head);
  }
  _data(d) {
    this.lastRx = Date.now();
    this.buf = this.buf ? Buffer.concat([this.buf, d]) : d;
    this._parse();
  }
  _parse() {
    for (;;) {
      const b = this.buf;
      if (!this.open || !b || b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0, op = b[0] & 0x0f, masked = (b[1] & 0x80) !== 0;
      let len = b[1] & 0x7f, off = 2;
      if ((b[0] & 0x70) !== 0 || !masked) return this.close(1002);
      if (len === 126) { if (b.length < 4) return; len = b.readUInt16BE(2); off = 4; }
      else if (len === 127) {
        if (b.length < 10) return;
        if (b.readUInt32BE(2) !== 0) return this.close(1009);
        len = b.readUInt32BE(6); off = 10;
      }
      if (len > MAX_WS_PAYLOAD) return this.close(1009);
      if (b.length < off + 4 + len) return;
      const mask = b.subarray(off, off + 4);
      const payload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) payload[i] = b[off + 4 + i] ^ mask[i & 3];
      this.buf = b.length === off + 4 + len ? null : b.subarray(off + 4 + len);
      this._frame(fin, op, payload);
    }
  }
  _frame(fin, op, payload) {
    if (op >= 0x8) {
      if (!fin || payload.length > 125) return this.close(1002);
      if (op === 0x8) return this.close(payload.length >= 2 ? payload.readUInt16BE(0) : 1000);
      if (op === 0x9) this._write(0xa, payload);
      return;
    }
    if (op === 0x1 || op === 0x2) {
      if (this.fragOp) return this.close(1002);
      if (fin) { if (op === 0x1 && this.onmessage) this.onmessage(payload.toString('utf8')); }
      else { this.fragOp = op; this.frags = [payload]; this.fragLen = payload.length; }
    } else if (op === 0x0) {
      if (!this.fragOp) return this.close(1002);
      this.frags.push(payload); this.fragLen += payload.length;
      if (this.fragLen > MAX_WS_PAYLOAD) return this.close(1009);
      if (fin) {
        const full = Buffer.concat(this.frags), o = this.fragOp;
        this.fragOp = 0; this.frags = []; this.fragLen = 0;
        if (o === 0x1 && this.onmessage) this.onmessage(full.toString('utf8'));
      }
    } else this.close(1002);
  }
  _write(op, payload) {
    if (!this.open && op !== 0x8) return;
    const len = payload.length;
    let hdr;
    if (len < 126) hdr = Buffer.from([0x80 | op, len]);
    else if (len < 65536) { hdr = Buffer.alloc(4); hdr[0] = 0x80 | op; hdr[1] = 126; hdr.writeUInt16BE(len, 2); }
    else { hdr = Buffer.alloc(10); hdr[0] = 0x80 | op; hdr[1] = 127; hdr.writeUInt32BE(0, 2); hdr.writeUInt32BE(len, 6); }
    if (this.s.destroyed || !this.s.writable) return;
    this.s.write(len ? Buffer.concat([hdr, payload]) : hdr);
  }
  send(str) {
    if (!this.open) return;
    if (this.s.writableLength > 4 * 1024 * 1024) return this.terminate();
    this._write(0x1, Buffer.from(str, 'utf8'));
  }
  ping() { this._write(0x9, Buffer.alloc(0)); }
  close(code = 1000) {
    if (!this.open) return;
    if (!this.closeSent) {
      this.closeSent = true;
      const p = Buffer.alloc(2); p.writeUInt16BE(code, 0);
      this._write(0x8, p);
    }
    this.open = false;
    this.s.end();
    setTimeout(() => this.s.destroy(), 1500).unref();
    this._closed();
  }
  terminate() { this.open = false; this.s.destroy(); this._closed(); }
  _closed() {
    this.open = false;
    if (this.onclose) { const f = this.onclose; this.onclose = null; f(); }
  }
}

function acceptWebSocket(req, socket, head) {
  const key = req.headers['sec-websocket-key'];
  if (!key || (req.headers.upgrade || '').toLowerCase() !== 'websocket' || req.headers['sec-websocket-version'] !== '13') {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    return null;
  }
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
  return new WSConn(socket, head);
}

const ALLOWED_HOSTS = new Set();
if (PUBLIC_URL) { try { ALLOWED_HOSTS.add(new URL(PUBLIC_URL).host.toLowerCase()); } catch { warn('PUBLIC_URL is not a valid URL.'); } }
for (const x of env('ALLOWED_ORIGINS').split(',').map((v) => v.trim()).filter(Boolean)) { try { ALLOWED_HOSTS.add(new URL(x).host.toLowerCase()); } catch { ALLOWED_HOSTS.add(x.toLowerCase()); } }

function originAllowed(req, allowNull = false) {
  const origin = req.headers.origin;
  if (!origin) return true;                        // non-browser client: it has no cookies to abuse
  if (origin === 'null') return allowNull;         // some browsers send this on same-site form posts
  try {
    const host = new URL(origin).host.toLowerCase();
    return host === String(req.headers.host || '').toLowerCase() || ALLOWED_HOSTS.has(host);
  } catch { return false; }
}

const boardQ = {
  all: db.prepare('SELECT id, username, data FROM board_stroke ORDER BY id'),
  ins: db.prepare('INSERT INTO board_stroke (username, data) VALUES (?, ?)'),
  lastOf: db.prepare('SELECT id FROM board_stroke WHERE username = ? ORDER BY id DESC LIMIT 1'),
  del: db.prepare('DELETE FROM board_stroke WHERE id = ?'),
  clear: db.prepare('DELETE FROM board_stroke'),
  count: db.prepare('SELECT COUNT(*) AS n FROM board_stroke'),
  oldest: db.prepare('SELECT id FROM board_stroke ORDER BY id LIMIT ?')
};
function cleanStroke(s) {
  if (!s || typeof s !== 'object') return null;
  if (!['pen', 'marker', 'eraser'].includes(s.tool)) return null;
  const color = typeof s.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(s.color) ? s.color.toLowerCase() : '#ffffff';
  const size = Math.min(80, Math.max(1, Number(s.size) || 6));
  if (!Array.isArray(s.pts) || s.pts.length < 3 || s.pts.length > 9000 || s.pts.length % 3) return null;
  const pts = new Array(s.pts.length);
  for (let i = 0; i < pts.length; i++) {
    const v = Number(s.pts[i]);
    if (!Number.isFinite(v)) return null;
    pts[i] = Math.round(v * 10) / 10;
  }
  return { tool: s.tool, color, size, pts };
}

function sendInit(c) {
  const me = c.user, other = otherOf(me);
  let messages = [], more = false;
  try { ({ messages, more } = recentMessages(300)); } catch (e) { console.error('[init] could not load messages:', e); }
  c.ws.send(JSON.stringify({
    t: 'init',
    me: profilePayload(me),
    other: { ...profilePayload(other), online: isOnline(other), last_seen: lastSeenText(other), last_seen_ts: lastSeenTs(other), typing: typing[other].on },
    messages, more, serverTime: Date.now()
  }));
}

function onWsMessage(c, text) {
  const now = Date.now();
  if (now - c.rateAt > 10000) { c.rateAt = now; c.rate = 0; }
  if (++c.rate > 1500) return c.ws.close(1008);
  let m;
  try { m = JSON.parse(text); } catch { return; }
  if (!m || typeof m.t !== 'string') return;
  const user = c.user;

  switch (m.t) {
    case 'hello': {
      c.visible = m.visible !== false;
      c.hello = true;
      sendInit(c);
      refreshPresence(user);
      break;
    }
    case 'ping': c.ws.send('{"t":"pong"}'); break;
    case 'vis': c.visible = !!m.visible; refreshPresence(user); break;
    case 'typing': setTyping(user, !!m.on); break;
    case 'read': markRead(user); break;
    case 'send': {
      const content = String(m.content == null ? '' : m.content).trim().slice(0, 4000);
      if (!content) return;
      const cid = typeof m.cid === 'string' && /^[\w-]{1,40}$/.test(m.cid) ? m.cid : null;
      if (cid && recentCids.has(`${user}:${cid}`)) {
        const dup = hydrateOne(recentCids.get(`${user}:${cid}`));
        if (dup) c.ws.send(JSON.stringify({ t: 'msg', m: dup, cid }));
        return;
      }
      const msg = createMessage(user, 'text', content, m.reply_to, m.reply_note);
      if (cid) rememberCid(user, cid, msg.id);
      setTyping(user, false);
      broadcast({ t: 'msg', m: msg, cid });
      break;
    }
    case 'delete': {
      const id = Number(m.id);
      if (id) deleteMessage(user, id);
      break;
    }
    case 'react': {
      const id = Number(m.id);
      const e = typeof m.emoji === 'string' ? m.emoji.trim() : '';
      if (!id) return;
      if (e && (e.length > 32 || !/\p{Extended_Pictographic}/u.test(e))) return;
      reactToMessage(user, id, e);
      break;
    }
    /* ---- live doodle over the chat (ephemeral: relayed, never stored) ---- */
    case 'doodle': {
      const other = otherOf(user);
      if (m.clear) { sendTo(other, { t: 'doodle', u: user, clear: true }); break; }
      const raw = Array.isArray(m.pts) ? m.pts.slice(0, 240) : [];
      const pts = [];
      for (let i = 0; i + 1 < raw.length; i += 2) {
        const x = Number(raw[i]), y = Number(raw[i + 1]);
        if (Number.isFinite(x) && Number.isFinite(y)) pts.push(Math.round(x * 10) / 10, Math.round(y * 10) / 10);
      }
      const color = typeof m.color === 'string' && /^#[0-9a-fA-F]{6}$/.test(m.color) ? m.color.toLowerCase() : '#ffffff';
      const size = Math.min(30, Math.max(1, Number(m.size) || 6));
      sendTo(other, { t: 'doodle', u: user, sid: String(m.sid || '').slice(0, 24), color, size, pts, end: !!m.end });
      break;
    }
    /* ---- shared drawing board ---- */
    case 'board_get': {
      const strokes = [];
      for (const r of boardQ.all.all()) { try { strokes.push({ id: r.id, u: r.username, ...JSON.parse(r.data) }); } catch { /* skip */ } }
      c.ws.send(JSON.stringify({ t: 'board', strokes }));
      break;
    }
    case 'draw_live': {
      const st = cleanStroke({ ...m, pts: Array.isArray(m.pts) ? m.pts.slice(0, 900) : [] });
      if (!st) return;
      sendTo(otherOf(user), { t: 'draw_live', u: user, sid: String(m.sid || '').slice(0, 24), tool: st.tool, color: st.color, size: st.size, pts: st.pts });
      break;
    }
    case 'draw_end': {
      const st = cleanStroke(m.stroke);
      if (!st) return;
      const r = boardQ.ins.run(user, JSON.stringify(st));
      const id = Number(r.lastInsertRowid);
      const over = boardQ.count.get().n - 2500;
      if (over > 0) for (const o of boardQ.oldest.all(over)) boardQ.del.run(o.id);
      broadcast({ t: 'draw_end', id, u: user, sid: String(m.sid || '').slice(0, 24), stroke: st });
      break;
    }
    case 'draw_undo': {
      const row = boardQ.lastOf.get(user);
      if (row) { boardQ.del.run(row.id); broadcast({ t: 'draw_undo', id: row.id, u: user }); }
      break;
    }
    case 'draw_clear': {
      boardQ.clear.run();
      broadcast({ t: 'draw_clear', u: user });
      break;
    }
    default: break;
  }
}

function handleUpgrade(req, socket, head) {
  const url = new URL(req.url, 'http://x');
  if (url.pathname !== '/ws' || !originAllowed(req)) { socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'); return; }
  const ws = acceptWebSocket(req, socket, head);
  if (!ws) return;
  const sess = SITE_DISABLED ? null : getSession(req);
  if (!sess) { ws.close(4401); return; }
  let open = 0; for (const x of clients) if (x.user === sess.user) open++;
  if (open >= MAX_SOCKETS_PER_USER) { ws.close(1013); return; }
  const c = { ws, user: sess.user, sid: sess.id, visible: true, hello: false, rate: 0, rateAt: Date.now() };
  clients.add(c);
  ws.onmessage = (text) => { try { onWsMessage(c, text); } catch (e) { console.error('[ws] handler error:', e); } };
  ws.onclose = () => { clients.delete(c); refreshPresence(c.user, ws.deadAt); };
  // If the client never says hello, drop it.
  setTimeout(() => { if (!c.hello && clients.has(c)) ws.close(1008); }, 8000).unref();
}

// keep "last seen" accurate even if the server is killed while someone is online
setInterval(() => { for (const u of USERS) if (presence[u]) markSeen(u, activeAt(u)); }, 30000).unref();

setInterval(() => {
  const now = Date.now();
  for (const c of clients) {
    if (now - c.ws.lastRx > 75000) { c.ws.deadAt = c.ws.lastRx; c.ws.terminate(); }
    else c.ws.ping();
  }
}, 25000).unref();

/* ------------------------------ HTTP routes ------------------------------ */
/* ---- brute-force protection: failed logins are counted per IP and (more loosely) across everyone ---- */
const failBuckets = new Map(); // key -> { n, first }
const WINDOW_MS = LOGIN_WINDOW_MIN * 60000;
function bucketWait(key, max) {                    // seconds to wait, or 0
  const f = failBuckets.get(key);
  if (!f) return 0;
  if (Date.now() - f.first > WINDOW_MS) { failBuckets.delete(key); return 0; }
  return f.n >= max ? Math.ceil((f.first + WINDOW_MS - Date.now()) / 1000) : 0;
}
function bucketHit(key) {
  const f = failBuckets.get(key);
  if (!f || Date.now() - f.first > WINDOW_MS) failBuckets.set(key, { n: 1, first: Date.now() });
  else f.n++;
}
const loginWait = (ip) => Math.max(bucketWait('ip:' + ip, LOGIN_MAX_FAILS), bucketWait('all', LOGIN_MAX_FAILS * 6));
setInterval(() => { const now = Date.now(); for (const [k, f] of failBuckets) if (now - f.first > WINDOW_MS) failBuckets.delete(k); }, 60000).unref();
const visitSeen = new Map();

function dashboardData(user) {
  const anns = q.annList.all();
  const counts = new Map();
  if (anns.length) {
    const ids = anns.map((a) => a.id);
    for (const r of db.prepare(`SELECT note_id AS id, COUNT(*) AS n FROM message WHERE note_id IN (${ids.map(() => '?').join(',')}) GROUP BY note_id`).all(...ids)) counts.set(r.id, r.n);
  }
  return {
    announcements: anns.map((a) => ({ id: a.id, text: a.content, sender: a.sender, time: dayMon(parseDb(a.timestamp)), replies: counts.get(a.id) || 0 })),
    gallery: q.galList.all().map((g) => ({ id: g.id, src: g.filename, user: g.uploader })),
    profile: { name: profiles[user].name, bio: profiles[user].bio }
  };
}

/* stream an upload to a temp file (videos can be big), remembering the first bytes for sniffing */
function receiveToTemp(req, limit) {
  return new Promise((resolve, reject) => {
    const tooBig = () => Object.assign(new Error('Payload too large'), { status: 413 });
    const cl = parseInt(req.headers['content-length'] || '0', 10);
    if (cl > limit) { req.resume(); return reject(tooBig()); }
    const tmp = path.join(UPLOAD_DIR, '.tmp_' + crypto.randomBytes(8).toString('hex'));
    const out = fs.createWriteStream(tmp);
    const heads = [];
    let n = 0, headLen = 0, failed = false;
    const fail = (err) => { if (failed) return; failed = true; out.destroy(); fs.unlink(tmp, () => {}); reject(err); };
    req.on('data', (c) => {
      if (failed) return;
      n += c.length;
      if (n > limit) { req.pause(); return fail(tooBig()); }
      if (headLen < 32) { const part = c.subarray(0, 32 - headLen); heads.push(part); headLen += part.length; }
      if (!out.write(c)) { req.pause(); out.once('drain', () => req.resume()); }
    });
    req.on('end', () => { if (!failed) out.end(() => resolve({ tmp, size: n, head: Buffer.concat(heads) })); });
    req.on('error', fail);
    req.on('aborted', () => fail(new Error('aborted')));
    out.on('error', fail);
  });
}

async function handleUpload(req, res, sess, url) {
  const kind = url.searchParams.get('kind') || '';
  const up = await receiveToTemp(req, kind === 'video' ? MAX_VIDEO : MAX_UPLOAD);
  const user = sess.user;
  const reject = (status, error) => { fs.unlink(up.tmp, () => {}); return json(res, status, { ok: false, error }); };
  const keep = (name) => fs.renameSync(up.tmp, path.join(UPLOAD_DIR, name));
  if (!up.size) return reject(400, 'empty');

  if (kind === 'pfp') {
    if (!sniffImage(up.head)) return reject(415, 'bad image');
    keep(`pfp_${user}.jpg`);
    broadcast({ t: 'profile', ...profilePayload(user) });
    return json(res, 200, { ok: true });
  }
  if (kind === 'gallery') {
    const ext = sniffImage(up.head);
    if (!ext) return reject(415, 'bad image');
    const name = uniqueName('gal_', ext);
    keep(name);
    q.galInsert.run(name, user, dbNow());
    broadcast({ t: 'dash' });
    return json(res, 200, { ok: true });
  }
  if (kind === 'image' || kind === 'audio' || kind === 'video') {
    const ext = kind === 'image' ? sniffImage(up.head) : kind === 'video' ? sniffVideo(up.head) : sniffAudio(up.head);
    if (!ext) return reject(415, 'unsupported file');
    const name = uniqueName(kind === 'video' ? 'vid_' : '', ext);
    keep(name);
    const cid = /^[\w-]{1,40}$/.test(url.searchParams.get('cid') || '') ? url.searchParams.get('cid') : null;
    const msg = createMessage(user, kind, name, url.searchParams.get('reply'), url.searchParams.get('note'));
    if (cid) rememberCid(user, cid, msg.id);
    setTyping(user, false);
    broadcast({ t: 'msg', m: msg, cid });
    return json(res, 200, { ok: true, m: msg, cid });
  }
  return reject(400, 'bad kind');
}

async function route(req, res) {
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  const method = req.method;

  // Cross-site request guard for anything that changes state
  if (method === 'POST' && !originAllowed(req, true)) return json(res, 403, { error: 'forbidden' });

  // Global lock switch
  if (SITE_DISABLED) {
    if (p === '/disabled') return sendHtml(req, res, 'disabled.html', { app_name: APP_NAME });
    if (p === '/healthz') return json(res, 200, { ok: true });
    return redirect(res, '/disabled');
  }
  if (p === '/disabled') return redirect(res, '/');

  if (p === '/healthz') return json(res, 200, { ok: true });
  if (p === '/favicon.ico') return send(res, 204, '');
  if (p === '/robots.txt') return send(res, 200, 'User-agent: *\nDisallow: /\n', { 'Content-Type': 'text/plain' });

  const sess = getSession(req);

  /* ---- static files (private, login required) ---- */
  if (p.startsWith('/static/')) {
    if (!sess) return notFound(res);
    if (method !== 'GET' && method !== 'HEAD') return notFound(res);
    let rel;
    try { rel = decodeURIComponent(p.slice('/static/'.length)); } catch { return notFound(res); }
    if (rel.includes('\0')) return notFound(res);
    // /static/uploads/* comes from UPLOAD_DIR (which you may move elsewhere); everything else from ./static
    let root = STATIC_DIR, sub = rel;
    if (rel.startsWith('uploads/')) { root = UPLOAD_DIR; sub = rel.slice('uploads/'.length); }
    const full = path.resolve(root, sub);
    if (!full.startsWith(root + path.sep) || path.relative(root, full).split(path.sep).some((seg) => seg.startsWith('.'))) return notFound(res);
    return serveFile(req, res, full);
  }

  /* ---- pages ---- */
  if (p === '/' && method === 'GET') {
    if (sess) return redirect(res, '/dashboard');
    return sendHtml(req, res, loginPage(), loginCtx());
  }
  if (p === '/dashboard' && method === 'GET') {
    if (!sess) return redirect(res, '/');
    return sendHtml(req, res, 'dashboard.html', dashboardCtx(sess));
  }
  if (p === '/event' && method === 'GET') {
    if (!sess) return redirect(res, '/');
    if (!EVENT) return notFound(res);
    let html;
    try { html = fs.readFileSync(EVENT.file); } catch { return notFound(res); }
    // Your own page: no CSP (so your scripts/CDNs work), but it can never be framed and is never cached.
    return send(res, 200, html, { 'Content-Type': 'text/html; charset=utf-8' });
  }

  /* ---- auth ---- */
  if (p === '/log_visit' && method === 'POST') {
    if (!sess && NOTIFY_EVENTS.has('visit')) {
      const ip = clientIp(req);
      const last = visitSeen.get(ip) || 0;
      if (Date.now() - last > 60000) {
        visitSeen.set(ip, Date.now());
        if (visitSeen.size > 2000) visitSeen.clear();
        notify('visit', `Visitor on the login page\nIP: ${ip}\nDevice: ${deviceInfo(req.headers['user-agent'])}`);
      }
    }
    return json(res, 200, { status: 'ok' });
  }

  if (p === '/login' && method === 'POST') {
    const ip = clientIp(req);
    const ua = req.headers['user-agent'] || 'Unknown';
    const wait = loginWait(ip);
    if (wait) return sendHtml(req, res, loginPage(), loginCtx({ error: 'Too many attempts. Please wait a few minutes.' }), 429, { 'Retry-After': String(wait) });
    const form = new URLSearchParams((await readBody(req, 16 * 1024)).toString('utf8'));
    const password = (form.get('password') || '').slice(0, 256);
    const user = await authenticate(password);
    if (!user) {
      bucketHit('ip:' + ip); bucketHit('all');
      notify('failed_login', `Failed login attempt\nIP: ${ip}\nDevice: ${deviceInfo(ua)}`);
      await sleep(350 + Math.floor(Math.random() * 250));          // slow down guessing
      return sendHtml(req, res, loginPage(), loginCtx({ error: 'Wrong password' }), 401);
    }
    failBuckets.delete('ip:' + ip);
    if (sess) destroySession(sess.id);                              // new login = new session (prevents fixation)
    const { secret } = createSession(user, ua);
    notify('login', `${profiles[user].name} logged in\nDevice: ${deviceInfo(ua)}`);
    return redirect(res, '/dashboard', { 'Set-Cookie': cookieHeader(req, secret, SESSION_DAYS * 86400) });
  }

  if (p === '/logout') {
    if ((req.headers['sec-fetch-site'] || '') === 'cross-site') return redirect(res, '/');     // ignore logout-by-link from other sites
    if (sess) {
      notify('logout', `${profiles[sess.user].name} logged out`);
      destroySession(sess.id);
    }
    return redirect(res, '/', { 'Set-Cookie': cookieHeader(req, '', 0) });
  }

  /* ---- everything below needs a session ---- */
  if (!sess) {
    if (method === 'GET' && (p === '/get_dashboard_data' || p === '/api/history')) return json(res, 403, { error: 'auth' });
    if (p === '/close_tab') return send(res, 204, '');
    return method === 'GET' ? redirect(res, '/') : json(res, 403, { error: 'auth' });
  }
  const user = sess.user;

  // Every other state-changing request must carry the CSRF token the page was rendered with.
  if (method === 'POST' && p !== '/close_tab') {
    if (!safeEqual(req.headers['x-csrf-token'] || '', csrfFor(sess))) return json(res, 403, { error: 'csrf' });
  }

  if (p === '/close_tab' && method === 'POST') {
    if (KILL_ON_CLOSE) {
      cancelClose(sess);
      sess.closeTimer = setTimeout(() => {
        // a reload / bfcache restore cancels this timer (any request or WebSocket connect with this session)
        if (!sessions.has(sess.id)) return;
        notify('logout', `${profiles[sess.user].name} closed the tab (session ended)`);
        destroySession(sess.id);
      }, CLOSE_GRACE_MS);
    }
    return send(res, 204, '');
  }
  if (p === '/api/resume' && method === 'POST') return json(res, 200, { ok: true });
  if (p === '/api/presence' && method === 'GET') {
    const other = otherOf(user);
    return json(res, 200, { online: isOnline(other), last_seen: lastSeenText(other), last_seen_ts: lastSeenTs(other) });
  }
  if (p === '/mark_read' && method === 'POST') { markRead(user); return json(res, 200, { status: 'ok' }); }

  if (p === '/get_dashboard_data' && method === 'GET') return json(res, 200, dashboardData(user));

  if (p === '/api/history' && method === 'GET') {
    const before = parseInt(url.searchParams.get('before') || '0', 10);
    const limit = Math.min(100, Math.max(1, parseInt(url.searchParams.get('limit') || '60', 10)));
    if (!before) return json(res, 400, { error: 'before required' });
    const rows = q.msgBefore.all(before, limit + 1);
    const more = rows.length > limit;
    if (more) rows.pop();
    rows.reverse();
    return json(res, 200, { messages: hydrate(rows), more });
  }

  if (p === '/api/upload' && method === 'POST') return handleUpload(req, res, sess, url);
  if (p === '/upload_gallery' && method === 'POST') { url.searchParams.set('kind', 'gallery'); return handleUpload(req, res, sess, url); }
  if (p === '/upload_pfp' && method === 'POST') { url.searchParams.set('kind', 'pfp'); return handleUpload(req, res, sess, url); }

  if (p === '/update_profile' && method === 'POST') {
    const body = await readJson(req);
    const name = String(body.name == null ? profiles[user].name : body.name).trim().slice(0, 50) || user;
    const bio = String(body.bio == null ? profiles[user].bio : body.bio).trim().slice(0, 100);
    q.userProfile.run(name, bio, user);
    profiles[user] = { name, bio };
    broadcast({ t: 'profile', ...profilePayload(user) });
    return json(res, 200, { status: 'ok' });
  }

  if (p === '/post_announcement' && method === 'POST') {
    const body = await readJson(req);
    const text = String(body.text || '').trim().slice(0, 500);
    if (text) { q.annInsert.run(user, text, dbNow()); broadcast({ t: 'dash', why: 'note', by: user }); }
    return json(res, 200, { status: 'ok' });
  }

  const del = /^\/delete_gallery\/(\d+)$/.exec(p);
  if (del && method === 'POST') {
    const g = q.galGet.get(Number(del[1]));
    if (g && g.uploader === user) {
      q.galDelete.run(g.id);
      removeFileIfUnused(g.filename);
      broadcast({ t: 'dash' });
    }
    return json(res, 200, { status: 'deleted' });
  }
  const dm = /^\/delete_message\/(\d+)$/.exec(p);
  if (dm && method === 'POST') { deleteMessage(user, Number(dm[1])); return json(res, 200, { status: 'deleted' }); }

  return notFound(res);
}

const server = http.createServer((req, res) => {
  route(req, res).catch((err) => {
    if (res.headersSent) return res.destroy();
    const status = err && err.status ? err.status : 500;
    if (status === 500) console.error('[http] error:', err);
    json(res, status, { error: status === 413 ? 'Payload too large' : 'Server error' }, status === 413 ? { Connection: 'close' } : {});
  });
});
server.on('upgrade', handleUpgrade);
server.keepAliveTimeout = 65000;
server.headersTimeout = 30000;
server.requestTimeout = 0; // large uploads on slow mobile links

server.listen(PORT, HOST, () => {
  console.log(`[duo-chat] "${APP_NAME}" is up on http://${HOST}:${PORT}  (login: ${LOGIN_MODE}, timezone: ${TZ}, event tab: ${EVENT ? 'on' : 'off'})`);
  if (!TRUST_PROXY) console.log('[duo-chat] TRUST_PROXY is off. If you run behind nginx/Caddy/Cloudflare, set TRUST_PROXY=true so IPs and HTTPS are detected correctly.');
});

/* ------------------------------ Lifecycle ------------------------------ */
function shutdown() {
  console.log('[duo-chat] shutting down...');
  for (const u of USERS) if (presence[u]) markSeen(u, activeAt(u));
  savePresence(true);
  for (const c of clients) { try { c.ws.close(1001); } catch { /* ignore */ } }
  server.close();
  try { db.close(); } catch { /* ignore */ }
  setTimeout(() => process.exit(0), 300).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
process.on('uncaughtException', (e) => console.error('[uncaught]', e));
process.on('unhandledRejection', (e) => console.error('[unhandled]', e));
