'use strict';
/* Smoke + security tests. Zero dependencies: run with  npm test  (Node >= 22.13). */
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { hashPassword } = require('../tools/hash-password.js');

const ROOT = path.join(__dirname, '..');
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let nextPort = 21000 + Math.floor(Math.random() * 20000);

function baseEnv(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'duochat-'));
  return {
    PATH: process.env.PATH, DUOCHAT_SKIP_DOTENV: '1', HOST: '127.0.0.1', PORT: String(nextPort++),
    DB_PATH: path.join(dir, 'chat.db'), UPLOAD_DIR: path.join(dir, 'uploads'), PRESENCE_FILE: path.join(dir, 'presence.json'),
    USER1_ID: 'alex', USER1_NAME: 'Alex', USER2_ID: 'sam', USER2_NAME: 'Sam',
    USER1_PASSWORD: 'correct-horse-1', USER2_PASSWORD: 'battery-staple-2', ...extra
  };
}

async function start(extra = {}) {
  const env = baseEnv(extra);
  const proc = spawn(process.execPath, ['--no-warnings', 'server.js'], { cwd: ROOT, env });
  let out = '';
  proc.stdout.on('data', (d) => (out += d)); proc.stderr.on('data', (d) => (out += d));
  const base = `http://127.0.0.1:${env.PORT}`;
  for (let i = 0; i < 80; i++) {
    try { if ((await fetch(base + '/healthz')).ok) break; } catch { /* not yet */ }
    if (proc.exitCode !== null) throw new Error('server exited early:\n' + out);
    await sleep(100);
  }
  return { base, env, out: () => out, stop: () => { proc.kill('SIGTERM'); return new Promise((r) => proc.once('exit', r)); } };
}

async function exitsWith(extra) {
  const env = baseEnv(extra);
  const proc = spawn(process.execPath, ['--no-warnings', 'server.js'], { cwd: ROOT, env });
  let out = '';
  proc.stdout.on('data', (d) => (out += d)); proc.stderr.on('data', (d) => (out += d));
  const code = await new Promise((r) => proc.once('exit', r));
  return { code, out };
}

const form = (o) => new URLSearchParams(o).toString();
async function login(srv, password) {
  const r = await fetch(srv.base + '/login', { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: srv.base }, body: form({ password }) });
  const cookie = (r.headers.get('set-cookie') || '').split(';')[0];
  return { r, cookie };
}
async function dashboard(srv, cookie) {
  const html = await (await fetch(srv.base + '/dashboard', { headers: { Cookie: cookie } })).text();
  return { html, csrf: (html.match(/"csrf":"([a-f0-9]{64})"/) || [])[1] };
}

test('refuses to start without passwords', async () => {
  const { code, out } = await exitsWith({ USER1_PASSWORD: '', USER2_PASSWORD: '' });
  assert.equal(code, 1); assert.match(out, /USER1_PASSWORD/);
});
test('refuses weak, placeholder and identical passwords', async () => {
  assert.equal((await exitsWith({ USER1_PASSWORD: 'short' })).code, 1);
  assert.equal((await exitsWith({ USER1_PASSWORD: 'change-me-please' })).code, 1);
  assert.equal((await exitsWith({ USER1_PASSWORD: 'same-password-1', USER2_PASSWORD: 'same-password-1' })).code, 1);
  assert.equal((await exitsWith({ USER2_ID: 'ALEX' })).code, 1);
  assert.equal((await exitsWith({ USER1_ID: '../etc' })).code, 1);
});

test('login, sessions, security headers, CSRF, static files, uploads', async () => {
  const srv = await start();
  try {
    const page = await fetch(srv.base + '/');
    const html = await page.text();
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
    assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(page.headers.get('cache-control'), /no-store/);
    assert.match(html, /Duo Chat/, 'login page uses the default app name');

    assert.equal((await fetch(srv.base + '/dashboard', { redirect: 'manual' })).status, 302, 'dashboard needs a login');
    const bad = await login(srv, 'wrong-password');
    assert.equal(bad.r.status, 401);
    const { r, cookie } = await login(srv, 'correct-horse-1');
    assert.equal(r.status, 302);
    const setCookie = r.headers.get('set-cookie');
    assert.match(setCookie, /HttpOnly/); assert.match(setCookie, /SameSite=Lax/);
    assert.match(cookie, /^duochat_sid=[a-f0-9]{64}$/);

    const { html: dash, csrf } = await dashboard(srv, cookie);
    assert.ok(csrf, 'page carries a CSRF token');
    assert.ok(!/birthday|\{\{|\{%/i.test(dash), 'no leftover template tags or event-specific text');
    assert.match(dash, /"user":"alex"/); assert.match(dash, /"otherName":"Sam"/);

    // CSRF: a POST with the cookie but no token must fail
    const hdr = { Cookie: cookie, Origin: srv.base, 'Content-Type': 'application/json' };
    assert.equal((await fetch(srv.base + '/post_announcement', { method: 'POST', headers: hdr, body: '{"text":"hi"}' })).status, 403);
    assert.equal((await fetch(srv.base + '/post_announcement', { method: 'POST', headers: { ...hdr, 'X-CSRF-Token': csrf }, body: '{"text":"hi"}' })).status, 200);
    assert.equal((await fetch(srv.base + '/post_announcement', { method: 'POST', headers: { ...hdr, 'X-CSRF-Token': csrf, Origin: 'http://evil.example' }, body: '{"text":"x"}' })).status, 403, 'foreign Origin is refused');
    const notes = await (await fetch(srv.base + '/get_dashboard_data', { headers: { Cookie: cookie } })).json();
    assert.equal(notes.announcements[0].text, 'hi');

    // uploads: content is sniffed, not trusted
    const up = (body, type = 'image') => fetch(`${srv.base}/api/upload?kind=${type}`, { method: 'POST', headers: { Cookie: cookie, Origin: srv.base, 'X-CSRF-Token': csrf }, body });
    assert.equal((await up(Buffer.from('<script>alert(1)</script>'))).status, 415);
    assert.equal((await up(Buffer.from('<html>pretend audio</html> padding'), 'audio')).status, 415);
    const ok = await up(PNG); assert.equal(ok.status, 200);
    const file = (await ok.json()).m.content;
    const served = await fetch(`${srv.base}/static/uploads/${file}`, { headers: { Cookie: cookie } });
    assert.equal(served.status, 200); assert.equal(served.headers.get('content-type'), 'image/png');
    assert.match(served.headers.get('content-security-policy'), /sandbox/);
    assert.equal((await fetch(`${srv.base}/static/uploads/${file}`)).status, 404, 'uploads are private');
    assert.equal((await fetch(`${srv.base}/static/..%2fserver.js`, { headers: { Cookie: cookie } })).status, 404, 'no path traversal');
    assert.equal((await fetch(`${srv.base}/static/uploads/%2e%2e/%2e%2e/.env`, { headers: { Cookie: cookie } })).status, 404);
    assert.equal((await fetch(srv.base + '/.env', { redirect: 'manual' })).status, 302);
    assert.equal((await fetch(srv.base + '/server.js', { headers: { Cookie: cookie }, redirect: 'manual' })).status, 404, 'source files are never served');
    assert.equal((await fetch(srv.base + '/event', { headers: { Cookie: cookie } })).status, 404, 'event tab is off by default');

    // logout kills the session
    await fetch(srv.base + '/logout', { headers: { Cookie: cookie }, redirect: 'manual' });
    assert.equal((await fetch(srv.base + '/dashboard', { headers: { Cookie: cookie }, redirect: 'manual' })).status, 302);
  } finally { await srv.stop(); }
});

test('websocket: auth required, messages flow in realtime, origin is checked', async () => {
  const srv = await start();
  try {
    const wsUrl = srv.base.replace('http', 'ws') + '/ws';
    const open = (cookie, origin = srv.base) => new Promise((resolve) => {
      const ws = new WebSocket(wsUrl, { headers: { ...(cookie ? { Cookie: cookie } : {}), Origin: origin } });
      const c = { ws, ev: [] };
      ws.onmessage = (e) => c.ev.push(JSON.parse(e.data));
      ws.onopen = () => resolve(c); ws.onerror = () => resolve(c);
      c.closed = new Promise((r) => (ws.onclose = (e) => r(e.code)));
      c.wait = async (t) => { for (let i = 0; i < 100; i++) { const k = c.ev.findIndex((m) => m.t === t); if (k >= 0) return c.ev.splice(k, 1)[0]; await sleep(20); } throw new Error('timeout ' + t); };
    });
    assert.equal(await (await open(null)).closed, 4401, 'no cookie -> closed');
    const a = (await login(srv, 'correct-horse-1')).cookie, s = (await login(srv, 'battery-staple-2')).cookie;
    const evil = await open(a, 'http://evil.example');
    assert.notEqual(evil.ws.readyState, 1, 'cross-origin websocket refused');
    const A = await open(a), S = await open(s);
    A.ws.send(JSON.stringify({ t: 'hello', visible: true })); S.ws.send(JSON.stringify({ t: 'hello', visible: true }));
    const init = await A.wait('init'); assert.equal(init.me.user, 'alex'); assert.equal(init.other.name, 'Sam');
    await S.wait('init');
    A.ws.send(JSON.stringify({ t: 'send', cid: 'c1', content: 'hello <b>there</b>' }));
    const m = await S.wait('msg'); assert.equal(m.m.content, 'hello <b>there</b>'); assert.equal(m.m.sender, 'alex');
    S.ws.send(JSON.stringify({ t: 'react', id: m.m.id, emoji: '❤️' }));
    assert.equal((await A.wait('react')).reactions[0].e, '❤️');
    A.ws.close(); S.ws.close();
  } finally { await srv.stop(); }
});

test('brute-force protection locks an IP out', async () => {
  const srv = await start({ LOGIN_MAX_FAILS: '3' });
  try {
    for (let i = 0; i < 3; i++) assert.equal((await login(srv, 'nope-nope-' + i)).r.status, 401);
    const locked = await login(srv, 'correct-horse-1');
    assert.equal(locked.r.status, 429, 'even the right password is refused while locked');
    assert.ok(locked.r.headers.get('retry-after'));
  } finally { await srv.stop(); }
});

test('password hashes work (scrypt)', async () => {
  const srv = await start({ USER1_PASSWORD: '', USER2_PASSWORD: '', USER1_PASSWORD_HASH: hashPassword('a-long-passphrase-1'), USER2_PASSWORD_HASH: hashPassword('another-passphrase-2') });
  try {
    assert.equal((await login(srv, 'a-long-passphrase-1')).r.status, 302);
    assert.equal((await login(srv, 'a-long-passphrase-x')).r.status, 401);
    const { cookie } = await login(srv, 'another-passphrase-2');
    assert.match((await dashboard(srv, cookie)).html, /"user":"sam"/);
  } finally { await srv.stop(); }
});

test('special event tab is configurable and safe', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'duochat-ev-'));
  const inside = path.join(ROOT, 'events', '__test-event.html');
  fs.writeFileSync(inside, '<h1>my page</h1>');
  const srv = await start({ EVENT_ENABLED: 'true', EVENT_FILE: 'events/__test-event.html', EVENT_ICON: 'fa-cake-candles', EVENT_TITLE: 'Hello <i>there</i>', EVENT_COLOR: '#ff00aa' });
  try {
    const { cookie } = await login(srv, 'correct-horse-1');
    const { html } = await dashboard(srv, cookie);
    assert.match(html, /id="nav-event"/); assert.match(html, /fa-cake-candles/); assert.match(html, /--event: #ff00aa/);
    assert.ok(!html.includes('Hello <i>there</i>'), 'event text is escaped');
    assert.equal((await fetch(srv.base + '/event', { redirect: 'manual' })).status, 302, 'login required');
    const ev = await fetch(srv.base + '/event', { headers: { Cookie: cookie } });
    assert.equal(ev.status, 200); assert.match(await ev.text(), /my page/);
  } finally { await srv.stop(); fs.rmSync(inside, { force: true }); fs.rmSync(dir, { recursive: true, force: true }); }
  // a file outside the project (or a non-html file) must not be served
  const bad = await start({ EVENT_ENABLED: 'true', EVENT_FILE: '.env.example' });
  try {
    assert.match(bad.out(), /EVENT_FILE must be/);
    const { cookie } = await login(bad, 'correct-horse-1');
    assert.equal((await fetch(bad.base + '/event', { headers: { Cookie: cookie } })).status, 404);
  } finally { await bad.stop(); }
});

test('cover-page login mode escapes configured text', async () => {
  const srv = await start({ LOGIN_MODE: 'decoy', DECOY_HEADING: '<script>alert(1)</script>', DECOY_TITLE: 'Lecture Notes' });
  try {
    const html = await (await fetch(srv.base + '/')).text();
    assert.match(html, /Lecture Notes/); assert.ok(!html.includes('<script>alert(1)</script>')); assert.match(html, /&lt;script&gt;/);
  } finally { await srv.stop(); }
});
