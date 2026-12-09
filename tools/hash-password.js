#!/usr/bin/env node
'use strict';
/* Creates a scrypt password hash for your .env file.
 *   npm run hash-password            (asks for the password; typing is hidden)
 * Then paste the printed line into .env, e.g.  USER1_PASSWORD_HASH='scrypt$...'              */
const crypto = require('node:crypto');

function hashPassword(password) {
  const N = 16384, r = 8, p = 1;
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(password, salt, 32, { N, r, p });
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64')}$${key.toString('base64')}`;
}
module.exports = { hashPassword };

if (require.main === module) {
  const done = (pw) => {
    if (pw.length < 8) { console.error('\nPlease use at least 8 characters (a long passphrase is best).'); process.exit(1); }
    console.log('\nPut this line in your .env (keep the single quotes):\n');
    console.log(`USER1_PASSWORD_HASH='${hashPassword(pw)}'\n`);
    console.log('(use USER2_PASSWORD_HASH for the second person, and remove the plain *_PASSWORD lines)');
  };
  if (!process.stdin.isTTY) {
    let data = '';
    process.stdin.on('data', (c) => (data += c)).on('end', () => done(data.replace(/\r?\n$/, '')));
  } else {
    process.stdout.write('Password (hidden): ');
    let pw = '';
    process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.setEncoding('utf8');
    process.stdin.on('data', function onData(ch) {
      for (const c of ch) {
        if (c === '\u0003') process.exit(130);
        if (c === '\r' || c === '\n') { process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.removeListener('data', onData); return done(pw); }
        if (c === '\u007f' || c === '\b') pw = pw.slice(0, -1); else pw += c;
      }
    });
  }
}
