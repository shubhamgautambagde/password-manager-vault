/*
 * vault-core.js — zero-knowledge vault cryptography (browser + Node, UMD).
 * Uses only WebCrypto (globalThis.crypto.subtle). No third-party code.
 *
 * Design:
 *  - Random 256-bit vault key encrypts every item (AES-GCM, fresh 12-byte IV).
 *  - Master password -> PBKDF2-HMAC-SHA256 (>=310k iterations, random salt)
 *    -> KEK that wraps the vault key (AES-GCM wrapKey). Master password and
 *    raw vault key NEVER leave the client; server stores salt, iterations,
 *    wrapped key, an encrypted verifier, and item ciphertext only.
 *  - Optional recovery key (random 256-bit, shown once) wraps the vault key
 *    a second time. Forgotten master password + lost recovery key = vault
 *    unrecoverable. There is no backdoor.
 */
(function (root, factory) {
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.VaultCore = api;
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  var subtle = globalThis.crypto.subtle;
  var VERIFIER = 'vaultkeep-verifier-v1';
  var DEFAULT_ITERATIONS = 310000;

  function rand(n) { var b = new Uint8Array(n); globalThis.crypto.getRandomValues(b); return b; }
  function b64encode(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i += 0x8000)
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function b64decode(s) {
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function utf8(s) { return new TextEncoder().encode(s); }
  function fromUtf8(b) { return new TextDecoder().decode(b); }

  async function deriveKEK(masterPassword, saltBytes, iterations) {
    var base = await subtle.importKey('raw', utf8(masterPassword), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
      { name: 'PBKDF2', salt: saltBytes, iterations: iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  }
  async function importVaultKey(raw) {
    return subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function wrapWith(vaultKey, wrappingKey) {
    var iv = rand(12);
    var wrapped = await subtle.wrapKey('raw', vaultKey, wrappingKey, { name: 'AES-GCM', iv: iv });
    return { wrapped: b64encode(new Uint8Array(wrapped)), iv: b64encode(iv) };
  }
  async function unwrapWith(record, wrappingKey) {
    return subtle.unwrapKey('raw', b64decode(record.wrapped), wrappingKey,
      { name: 'AES-GCM', iv: b64decode(record.iv) },
      { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  }
  async function makeVerifier(vaultKey) {
    var iv = rand(12);
    var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, vaultKey, utf8(VERIFIER));
    return { verifierCt: b64encode(new Uint8Array(ct)), verifierIv: b64encode(iv) };
  }
  async function checkVerifier(vaultKey, record) {
    var pt = await subtle.decrypt({ name: 'AES-GCM', iv: b64decode(record.verifierIv) }, vaultKey, b64decode(record.verifierCt));
    if (fromUtf8(new Uint8Array(pt)) !== VERIFIER) throw new Error('Vault verifier mismatch.');
  }
  function base32Encode(bytes) {
    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', bits = 0, value = 0, out = '';
    for (var i = 0; i < bytes.length; i++) {
      value = (value << 8) | bytes[i]; bits += 8;
      while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
    return out;
  }
  function encodeRecoveryKey(raw) {
    return base32Encode(raw).replace(/(.{4})/g, '$1-').replace(/-$/, '');
  }
  function decodeRecoveryKey(str) {
    var raw = base32Decode(str);
    if (raw.length !== 32) throw new Error('Recovery key must decode to 32 bytes.');
    return raw;
  }
  async function makeRecoveryWrap(vaultKey) {
    var raw = rand(32);
    var rk = await subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
    var w = await wrapWith(vaultKey, rk);
    return { recoveryKey: encodeRecoveryKey(raw), recoveryWrapped: w.wrapped, recoveryIv: w.iv };
  }

  async function setupVault(masterPassword, iterations) {
    iterations = iterations || DEFAULT_ITERATIONS;
    if (iterations < DEFAULT_ITERATIONS) throw new Error('Iterations below minimum ' + DEFAULT_ITERATIONS);
    var vaultKey = await importVaultKey(rand(32));
    var salt = rand(16);
    var kek = await deriveKEK(masterPassword, salt, iterations);
    var w = await wrapWith(vaultKey, kek);
    var v = await makeVerifier(vaultKey);
    var rec = await makeRecoveryWrap(vaultKey);
    return {
      vaultKey: vaultKey,
      recoveryKey: rec.recoveryKey,
      record: {
        salt: b64encode(salt), iterations: iterations,
        wrappedKey: w.wrapped, wrappedIv: w.iv,
        verifierCt: v.verifierCt, verifierIv: v.verifierIv,
        recoveryWrapped: rec.recoveryWrapped, recoveryIv: rec.recoveryIv
      }
    };
  }
  async function unlock(masterPassword, record) {
    var kek = await deriveKEK(masterPassword, b64decode(record.salt), record.iterations);
    var vaultKey;
    try {
      vaultKey = await unwrapWith({ wrapped: record.wrappedKey, iv: record.wrappedIv }, kek);
      await checkVerifier(vaultKey, record);
    } catch (e) {
      throw new Error('Wrong master password (or corrupted vault record). The server cannot reset it for you.');
    }
    return vaultKey;
  }
  async function unlockWithRecovery(recoveryKeyStr, record) {
    if (!record.recoveryWrapped) throw new Error('No recovery key is set up for this vault.');
    var rk = await subtle.importKey('raw', decodeRecoveryKey(recoveryKeyStr), { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
    var vaultKey;
    try {
      vaultKey = await unwrapWith({ wrapped: record.recoveryWrapped, iv: record.recoveryIv }, rk);
      await checkVerifier(vaultKey, record);
    } catch (e) {
      throw new Error('Recovery key did not unlock this vault.');
    }
    return vaultKey;
  }
  async function rewrap(vaultKey, newMasterPassword, iterations) {
    iterations = iterations || DEFAULT_ITERATIONS;
    if (iterations < DEFAULT_ITERATIONS) throw new Error('Iterations below minimum ' + DEFAULT_ITERATIONS);
    var salt = rand(16);
    var kek = await deriveKEK(newMasterPassword, salt, iterations);
    var w = await wrapWith(vaultKey, kek);
    return { salt: b64encode(salt), iterations: iterations, wrappedKey: w.wrapped, wrappedIv: w.iv };
  }
  async function encryptItem(vaultKey, obj) {
    var iv = rand(12);
    var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, vaultKey, utf8(JSON.stringify(obj)));
    return { ciphertext: b64encode(new Uint8Array(ct)), iv: b64encode(iv) };
  }
  async function decryptItem(vaultKey, item) {
    var pt = await subtle.decrypt({ name: 'AES-GCM', iv: b64decode(item.iv) }, vaultKey, b64decode(item.ciphertext));
    return JSON.parse(fromUtf8(new Uint8Array(pt)));
  }

  /* ---- password generator + strength ---- */
  var SETS = {
    lower: 'abcdefghjkmnpqrstuvwxyz', upper: 'ABCDEFGHJKMNPQRSTUVWXYZ',
    digits: '23456789', symbols: '!@#$%^&*()-_=+[]{}<>?'
  };
  function randInt(max) { // unbiased via rejection sampling
    var limit = Math.floor(256 / max) * max, b = new Uint8Array(1);
    do { globalThis.crypto.getRandomValues(b); } while (b[0] >= limit);
    return b[0] % max;
  }
  function pick(str) { return str[randInt(str.length)]; }
  function generatePassword(opts) {
    opts = opts || {};
    var length = Math.max(4, Math.min(128, opts.length || 16));
    if (opts.pronounceable) {
      var cons = 'bcdfghjklmnpqrstvwxz', vows = 'aeiou', out = '';
      while (out.length < length) out += pick(cons) + pick(vows);
      out = out.slice(0, length);
      if (opts.upper !== false) out = out[0].toUpperCase() + out.slice(1);
      if (opts.digits !== false && length >= 6) out = out.slice(0, length - 2) + pick(SETS.digits) + pick(SETS.digits);
      if (opts.symbols) out = out.slice(0, length - 1) + pick(SETS.symbols);
      // ~log2(21*5)=6.7 bits per syllable + extras; documented estimate
      var entropy = Math.floor(length / 2) * Math.log2(21 * 5) + (opts.digits !== false ? 6 : 0) + (opts.symbols ? 4.5 : 0);
      return { password: out, entropyBits: Math.round(entropy) };
    }
    var classes = [];
    if (opts.lower !== false) classes.push(SETS.lower);
    if (opts.upper !== false) classes.push(SETS.upper);
    if (opts.digits !== false) classes.push(SETS.digits);
    if (opts.symbols) classes.push(SETS.symbols);
    if (!classes.length) classes.push(SETS.lower);
    var pool = classes.join(''), chars = classes.map(pick);
    while (chars.length < length) chars.push(pick(pool));
    for (var i = chars.length - 1; i > 0; i--) { var j = randInt(i + 1), t = chars[i]; chars[i] = chars[j]; chars[j] = t; }
    return { password: chars.join('').slice(0, length), entropyBits: Math.round(length * Math.log2(pool.length)) };
  }
  var COMMON = ['password','123456','qwerty','letmein','admin','welcome','monkey','dragon','football','iloveyou','sunshine','princess','abc123','password1','12345678','123456789'];
  function strength(pw) {
    pw = String(pw || '');
    var pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    var entropy = pool ? pw.length * Math.log2(pool) : 0;
    if (/(.)\1{2,}/.test(pw)) entropy *= 0.7;                       // repeats
    if (/(?:abc|bcd|cde|def|123|234|345|456|567|678|789|qwe|wer|asd)/i.test(pw)) entropy *= 0.75; // sequences
    if (COMMON.indexOf(pw.toLowerCase()) !== -1) entropy = Math.min(entropy, 8);
    entropy = Math.round(entropy);
    var score = entropy < 28 ? 0 : entropy < 40 ? 1 : entropy < 60 ? 2 : entropy < 80 ? 3 : 4;
    return { entropyBits: entropy, score: score, label: ['Very weak','Weak','Fair','Strong','Excellent'][score] };
  }
  function analyzePasswords(items) {
    // items: decrypted [{id,title,password}] — computed locally after unlock only.
    var weak = [], byPw = {};
    items.forEach(function (it) {
      if (it.password && (strength(it.password).score <= 1 || it.password.length < 10))
        weak.push({ id: it.id, title: it.title });
      if (it.password) (byPw[it.password] = byPw[it.password] || []).push({ id: it.id, title: it.title });
    });
    var reused = Object.keys(byPw).filter(function (k) { return byPw[k].length > 1; })
      .map(function (k) { return byPw[k]; });
    return { weak: weak, reused: reused };
  }

  /* ---- TOTP (RFC 4226/6238, HMAC-SHA1) ---- */
  function base32Decode(s) {
    var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    s = String(s).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
    var bits = 0, value = 0, out = [];
    for (var i = 0; i < s.length; i++) {
      var idx = alphabet.indexOf(s[i]);
      if (idx === -1) throw new Error('Invalid base32 TOTP secret.');
      value = (value << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return new Uint8Array(out);
  }
  async function totp(secretBase32, timeMs, digits, period) {
    digits = digits || 6; period = period || 30;
    var counter = Math.floor((timeMs == null ? Date.now() : timeMs) / 1000 / period);
    var msg = new Uint8Array(8);
    var c = counter;
    for (var i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
    var key = await subtle.importKey('raw', base32Decode(secretBase32), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    var sig = new Uint8Array(await subtle.sign('HMAC', key, msg));
    var offset = sig[sig.length - 1] & 0x0f;
    var code = ((sig[offset] & 0x7f) << 24) | (sig[offset + 1] << 16) | (sig[offset + 2] << 8) | sig[offset + 3];
    var mod = Math.pow(10, digits);
    return String(code % mod).padStart(digits, '0');
  }

  return {
    DEFAULT_ITERATIONS: DEFAULT_ITERATIONS,
    setupVault: setupVault, unlock: unlock, unlockWithRecovery: unlockWithRecovery,
    rewrap: rewrap, makeRecoveryWrap: makeRecoveryWrap,
    encryptItem: encryptItem, decryptItem: decryptItem,
    generatePassword: generatePassword, strength: strength, analyzePasswords: analyzePasswords,
    totp: totp, base32Decode: base32Decode,
    _b64encode: b64encode, _b64decode: b64decode
  };
});
