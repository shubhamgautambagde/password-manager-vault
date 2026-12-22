// Node tests for public/assets/vault-core.js — run directly or via tests/run.php.
'use strict';
const V = require('../public/assets/vault-core.js');
let pass = 0, fail = 0;
function ok(cond, label) {
  if (cond) { pass++; console.log('ok - ' + label); }
  else { fail++; console.log('FAIL - ' + label); }
}
async function throws(fn, label) {
  try { await fn(); ok(false, label); } catch (e) { ok(true, label); }
}
(async function () {
  // TOTP RFC 4226/6238 known vector: secret ASCII "12345678901234567890", T=59s
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  ok(await V.totp(secret, 59000, 8) === '94287082', 'TOTP RFC6238 vector (8 digits)');
  ok(await V.totp(secret, 59000, 6) === '287082', 'TOTP RFC6238 vector (6 digits)');
  ok(await V.totp(secret.toLowerCase(), 59000, 6) === '287082', 'TOTP secret case-insensitive');
  await throws(() => V.totp('not!base32', 59000), 'invalid TOTP secret rejected');

  // setup / unlock round-trip
  const setup = await V.setupVault('Master-Pass-123!');
  ok(setup.record.iterations >= 310000, 'PBKDF2 iterations >= 310000');
  ok(V._b64decode(setup.record.salt).length === 16, 'salt is 16 random bytes');
  ok(V._b64decode(setup.record.wrappedKey).length === 48, 'wrapped key is 48 bytes (32 + GCM tag)');
  ok(!JSON.stringify(setup.record).includes('Master-Pass'), 'record contains no master password');
  const key = await V.unlock('Master-Pass-123!', setup.record);
  ok(!!key, 'unlock with correct master password');
  await throws(() => V.unlock('Wrong-Pass-999!', setup.record), 'wrong master password fails GCM unwrap');
  await throws(() => V.setupVault('x'.repeat(12), 1000), 'setup below iteration minimum refused');

  // item encrypt/decrypt + tamper detection + fresh IVs
  const item = { title: 'Example Bank', username: 'demo', password: 'PLAINTEXT-MARKER', url: 'https://example.com', folder: 'Banking', favorite: true, totp: secret, notes: 'n' };
  const enc1 = await V.encryptItem(key, item);
  const enc2 = await V.encryptItem(key, item);
  ok(enc1.iv !== enc2.iv && enc1.ciphertext !== enc2.ciphertext, 'fresh IV per item encryption');
  ok(!enc1.ciphertext.includes('PLAINTEXT') && !Buffer.from(enc1.ciphertext, 'base64').includes('PLAINTEXT-MARKER'), 'ciphertext contains no plaintext marker');
  const dec = await V.decryptItem(key, enc1);
  ok(JSON.stringify(dec) === JSON.stringify(item), 'item encrypt/decrypt round-trip');
  const tampered = { iv: enc1.iv, ciphertext: Buffer.from((() => { const b = Buffer.from(enc1.ciphertext, 'base64'); b[0] ^= 1; return b; })()).toString('base64') };
  await throws(() => V.decryptItem(key, tampered), 'tampered ciphertext fails GCM authentication');
  const other = await V.setupVault('Other-Master-123!');
  await throws(() => V.decryptItem(other.vaultKey, enc1), 'different vault key cannot decrypt item');

  // recovery key
  const rk = await V.unlockWithRecovery(setup.recoveryKey, setup.record);
  ok((await V.decryptItem(rk, enc1)).password === 'PLAINTEXT-MARKER', 'recovery key unlocks vault');
  ok((await V.unlockWithRecovery(setup.recoveryKey.toLowerCase(), setup.record)) !== null, 'recovery key case-insensitive');
  await throws(() => V.unlockWithRecovery(other.recoveryKey, setup.record), 'wrong recovery key rejected');

  // change master password (rewrap): old fails, new works, items untouched
  const rw = await V.rewrap(key, 'New-Master-456!');
  const rec2 = Object.assign({}, setup.record, rw);
  const key2 = await V.unlock('New-Master-456!', rec2);
  ok((await V.decryptItem(key2, enc1)).title === 'Example Bank', 'items decrypt after master change');
  await throws(() => V.unlock('Master-Pass-123!', rec2), 'old master password rejected after rewrap');
  ok(rec2.recoveryWrapped === setup.record.recoveryWrapped, 'recovery wrap untouched by rewrap');

  // generator
  const g = V.generatePassword({ length: 20, symbols: true });
  ok(g.password.length === 20, 'generator honours length');
  ok(/[a-z]/.test(g.password) && /[A-Z]/.test(g.password) && /[0-9]/.test(g.password) && /[^A-Za-z0-9]/.test(g.password), 'generator includes selected classes');
  ok(g.entropyBits >= 100, 'generator entropy estimate for 20-char full set (' + g.entropyBits + ' bits)');
  const gp = V.generatePassword({ length: 14, pronounceable: true });
  ok(gp.password.length === 14 && /^[A-Z][a-z]+[0-9]{2}$/.test(gp.password), 'pronounceable generator shape: ' + gp.password);
  ok(V.generatePassword({ length: 12, upper: false, digits: false }).password.match(/^[a-z]+$/) !== null, 'generator respects disabled classes');
  const seen = new Set(); for (let i = 0; i < 50; i++) seen.add(V.generatePassword({ length: 16 }).password);
  ok(seen.size === 50, 'generator outputs are unique (CSPRNG)');

  // strength + local report
  ok(V.strength('password').score === 0, 'common password scored very weak');
  ok(V.strength('Xk9!mQ2#vL8&pR4w').score === 4, 'long random password scored excellent');
  ok(V.strength('aaaaaaaaaaaa').entropyBits < V.strength('aB3$xY9!qW7z').entropyBits, 'repeats penalised in strength');
  const rep = V.analyzePasswords([
    { id: 1, title: 'A', password: 'weak' },
    { id: 2, title: 'B', password: 'Shared-Pass-123!' },
    { id: 3, title: 'C', password: 'Shared-Pass-123!' },
    { id: 4, title: 'D', password: 'Un1que!Str0ng#Pass' }
  ]);
  ok(rep.weak.length === 1 && rep.weak[0].title === 'A', 'weak report flags weak item only');
  ok(rep.reused.length === 1 && rep.reused[0].length === 2, 'reused report groups shared password');

  console.log('\nNODE: ' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail > 0 ? 1 : 0);
})().catch(function (e) { console.error(e); process.exit(1); });
