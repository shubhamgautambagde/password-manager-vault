// Vault UI. All decryption/encryption happens here via VaultCore (WebCrypto).
// The server only ever receives ciphertext. Plaintext is rendered with
// textContent (never innerHTML) to avoid stored-XSS through item fields.
(function () {
  'use strict';
  document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (ev) {
      if (!window.confirm(form.getAttribute('data-confirm'))) ev.preventDefault();
    });
  });
  var root = document.getElementById('vault-app');
  if (!root || typeof VaultCore === 'undefined') return;
  var csrf = root.getAttribute('data-csrf');
  var record = null, rawItems = [], items = [], vaultKey = null, editingId = null;
  var lockTimer = null, totpTimer = null, clipboardTimer = null;

  function $(id) { return document.getElementById(id); }
  function status(msg, isErr) {
    var s = $('vault-status');
    s.textContent = msg;
    s.className = 'alert' + (isErr ? ' err' : '');
  }
  function show(id) {
    ['panel-setup', 'panel-recovery-key', 'panel-unlock', 'panel-main'].forEach(function (p) {
      $(p).hidden = p !== id;
    });
  }
  async function api(route, body) {
    var res = await fetch('?r=' + route, {
      method: body ? 'POST' : 'GET',
      headers: { 'Content-Type': 'application/json', 'X-CSRF': csrf },
      body: body ? JSON.stringify(body) : undefined
    });
    var data = await res.json().catch(function () { return { error: 'Bad server response.' }; });
    if (!res.ok) throw new Error(data.error || ('Request failed (' + res.status + ')'));
    return data;
  }
  function h(tag, text, cls) {
    var el = document.createElement(tag);
    if (text != null) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  }
  function btn(label, cls, fn) {
    var b = h('button', label, 'btn small ' + (cls || 'ghost'));
    b.type = 'button'; b.addEventListener('click', fn); return b;
  }
  async function copySecret(text, what) {
    try {
      await navigator.clipboard.writeText(text);
      status(what + ' copied. Clipboard auto-clear attempted in 30s (browsers may block clearing when the tab is not focused).');
      clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(function () {
        if (navigator.clipboard && navigator.clipboard.writeText)
          navigator.clipboard.writeText('').catch(function () { /* browser denied */ });
      }, 30000);
    } catch (e) { status('Clipboard unavailable in this browser/context.', true); }
  }
  function meter(input, bar, label) {
    var s = VaultCore.strength(input.value);
    bar.style.width = (s.score * 25) + '%';
    bar.style.background = ['#dc2626', '#ea580c', '#ca8a04', '#16a34a', '#15803d'][s.score];
    label.textContent = input.value ? s.label + ' · ~' + s.entropyBits + ' bits entropy (estimate)' : '';
  }

  /* ---------- lock / auto-lock ---------- */
  function lock(msg) {
    vaultKey = null; items = []; editingId = null;
    clearTimeout(lockTimer); clearInterval(totpTimer);
    $('item-list').textContent = ''; $('report').textContent = '';
    ['unlock-pass', 'unlock-recovery', 'f-password', 'cm-pass', 'cm-pass2', 'search'].forEach(function (id) { $(id).value = ''; });
    show('panel-unlock');
    status(msg || 'Vault locked. Keys and plaintext dropped from memory (best effort; JS cannot guarantee memory wiping).');
  }
  function armAutoLock() {
    clearTimeout(lockTimer);
    var secs = parseInt($('autolock').value, 10);
    if (vaultKey && secs > 0) lockTimer = setTimeout(function () { lock('Auto-locked after inactivity.'); }, secs * 1000);
  }
  ['click', 'keydown', 'touchstart'].forEach(function (ev) {
    document.addEventListener(ev, function () { if (vaultKey) armAutoLock(); }, { passive: true });
  });
  var savedLock = localStorage.getItem('vk-autolock'); // preference only, never secrets
  if (savedLock !== null) $('autolock').value = savedLock;
  $('autolock').addEventListener('change', function () {
    localStorage.setItem('vk-autolock', $('autolock').value); armAutoLock();
  });
  $('lock-btn').addEventListener('click', function () { lock(); });

  /* ---------- load / setup / unlock ---------- */
  async function load() {
    try {
      var data = await api('api_vault');
      record = data.vault; rawItems = data.items;
      if (!record) { show('panel-setup'); status('No vault yet. Create one — encryption keys are generated in this browser.'); }
      else { show('panel-unlock'); status('Vault found (' + rawItems.length + ' encrypted items). Unlock locally to decrypt.'); }
    } catch (e) { status(e.message, true); }
  }
  $('setup-pass').addEventListener('input', function () { meter($('setup-pass'), $('setup-meter'), $('setup-meter-label')); });
  $('setup-btn').addEventListener('click', async function () {
    var p1 = $('setup-pass').value, p2 = $('setup-pass2').value;
    if (p1.length < 10) return status('Master password must be at least 10 characters.', true);
    if (p1 !== p2) return status('Master passwords do not match.', true);
    try {
      status('Deriving key (PBKDF2, ' + VaultCore.DEFAULT_ITERATIONS.toLocaleString() + ' iterations)…');
      var setup = await VaultCore.setupVault(p1);
      var res = await api('api_vault_setup', setup.record);
      record = res.vault; vaultKey = setup.vaultKey; items = []; rawItems = [];
      $('setup-pass').value = ''; $('setup-pass2').value = '';
      showRecoveryKey(setup.recoveryKey);
    } catch (e) { status(e.message, true); }
  });
  function showRecoveryKey(key) {
    $('recovery-key-text').textContent = key;
    $('recovery-saved').checked = false; $('recovery-continue').disabled = true;
    show('panel-recovery-key');
    status('Vault created. Save the recovery key now — it is shown once.');
    $('recovery-copy').onclick = function () { copySecret(key, 'Recovery key'); };
    $('recovery-download').onclick = function () {
      download('vault-recovery-key.txt', 'Recovery key (store offline):\n' + key + '\n', 'text/plain');
    };
  }
  $('recovery-saved').addEventListener('change', function () { $('recovery-continue').disabled = !$('recovery-saved').checked; });
  $('recovery-continue').addEventListener('click', function () {
    $('recovery-key-text').textContent = '';
    enterVault();
  });
  async function decryptAll() {
    items = [];
    for (var i = 0; i < rawItems.length; i++) {
      var data = await VaultCore.decryptItem(vaultKey, rawItems[i]);
      items.push({ id: rawItems[i].id, updatedAt: rawItems[i].updatedAt, data: data });
    }
  }
  function enterVault() {
    show('panel-main');
    renderFolders(); renderList(); renderReport(); armAutoLock();
    clearInterval(totpTimer);
    totpTimer = setInterval(updateTotps, 1000); updateTotps();
    status('Vault unlocked locally. ' + items.length + ' item(s) decrypted in this browser only.');
  }
  $('unlock-btn').addEventListener('click', async function () {
    try {
      status('Deriving key and unwrapping vault key locally…');
      vaultKey = await VaultCore.unlock($('unlock-pass').value, record);
      $('unlock-pass').value = '';
      await decryptAll(); enterVault();
    } catch (e) { vaultKey = null; status(e.message, true); }
  });
  $('unlock-recovery-btn').addEventListener('click', async function () {
    try {
      vaultKey = await VaultCore.unlockWithRecovery($('unlock-recovery').value, record);
      $('unlock-recovery').value = '';
      await decryptAll(); enterVault();
      status('Unlocked with recovery key. Set a new master password in Security below.');
    } catch (e) { vaultKey = null; status(e.message, true); }
  });
  $('unlock-pass').addEventListener('keydown', function (e) { if (e.key === 'Enter') $('unlock-btn').click(); });

  /* ---------- list rendering (client-side search/filter/sort) ---------- */
  function renderFolders() {
    var sel = $('folder-filter'), cur = sel.value, folders = {};
    items.forEach(function (it) { if (it.data.folder) folders[it.data.folder] = 1; });
    sel.textContent = '';
    var all = h('option', 'All folders'); all.value = ''; sel.appendChild(all);
    Object.keys(folders).sort().forEach(function (f) { var o = h('option', f); o.value = f; sel.appendChild(o); });
    sel.value = cur;
  }
  function visibleItems() {
    var q = $('search').value.toLowerCase(), folder = $('folder-filter').value, fav = $('fav-only').checked;
    var list = items.filter(function (it) {
      var d = it.data;
      if (folder && d.folder !== folder) return false;
      if (fav && !d.favorite) return false;
      if (!q) return true;
      return [d.title, d.username, d.url, d.folder, d.notes].join(' ').toLowerCase().indexOf(q) !== -1;
    });
    list.sort($('sort').value === 'updated'
      ? function (a, b) { return String(b.updatedAt).localeCompare(String(a.updatedAt)); }
      : function (a, b) { return String(a.data.title).localeCompare(String(b.data.title)); });
    return list;
  }
  function renderList() {
    var wrap = $('item-list'); wrap.textContent = '';
    var list = visibleItems();
    if (!list.length) { wrap.appendChild(h('p', items.length ? 'No items match.' : 'No items yet — add your first login.', 'muted')); return; }
    list.forEach(function (it) {
      var d = it.data, card = h('div', null, 'card row'), left = h('div'), actions = h('div', null, 'actions');
      left.appendChild(h('strong', (d.favorite ? '★ ' : '') + (d.title || '(untitled)')));
      if (d.folder) left.appendChild(h('span', ' ' + d.folder, 'badge'));
      left.appendChild(document.createElement('br'));
      left.appendChild(h('span', d.username || '', 'muted'));
      var pwSpan = h('span', '', 'muted'); pwSpan.hidden = true;
      left.appendChild(document.createElement('br')); left.appendChild(pwSpan);
      if (d.totp) {
        var t = h('span', 'TOTP: ……', 'badge'); t.setAttribute('data-totp-id', it.id);
        left.appendChild(document.createTextNode(' ')); left.appendChild(t);
      }
      if (d.notes) { left.appendChild(document.createElement('br')); left.appendChild(h('span', d.notes, 'muted')); }
      if (d.username) actions.appendChild(btn('Copy user', '', function () { copySecret(d.username, 'Username'); }));
      if (d.password) actions.appendChild(btn('Copy password', '', function () { copySecret(d.password, 'Password'); }));
      actions.appendChild(btn('Show', '', function () {
        pwSpan.hidden = !pwSpan.hidden;
        pwSpan.textContent = pwSpan.hidden ? '' : d.password;
      }));
      if (d.url && /^https?:\/\//i.test(d.url)) {
        var a = h('a', 'Open URL', 'btn small ghost'); a.href = d.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
        actions.appendChild(a);
      }
      actions.appendChild(btn('Edit', '', function () { openEditor(it); }));
      actions.appendChild(btn('Delete', 'danger', async function () {
        if (!window.confirm('Delete "' + d.title + '"?')) return;
        try {
          await api('api_item_delete', { id: it.id });
          items = items.filter(function (x) { return x.id !== it.id; });
          rawItems = rawItems.filter(function (x) { return x.id !== it.id; });
          renderFolders(); renderList(); renderReport(); status('Item deleted.');
        } catch (e) { status(e.message, true); }
      }));
      card.appendChild(left); card.appendChild(actions); wrap.appendChild(card);
    });
    updateTotps();
  }
  async function updateTotps() {
    if (!vaultKey) return;
    var els = document.querySelectorAll('[data-totp-id]');
    var remain = 30 - Math.floor(Date.now() / 1000) % 30;
    for (var i = 0; i < els.length; i++) {
      var it = items.find(function (x) { return String(x.id) === els[i].getAttribute('data-totp-id'); });
      if (!it || !it.data.totp) continue;
      try { els[i].textContent = 'TOTP: ' + await VaultCore.totp(it.data.totp) + ' (' + remain + 's)'; }
      catch (e) { els[i].textContent = 'TOTP: invalid secret'; }
    }
  }
  ['search', 'folder-filter', 'sort', 'fav-only'].forEach(function (id) {
    $(id).addEventListener('input', renderList); $(id).addEventListener('change', renderList);
  });

  /* ---------- editor ---------- */
  function openEditor(it) {
    editingId = it ? it.id : null;
    var d = it ? it.data : {};
    $('editor-title').textContent = it ? 'Edit item' : 'Add item';
    $('f-title').value = d.title || ''; $('f-username').value = d.username || '';
    $('f-password').value = d.password || ''; $('f-password').type = 'password';
    $('f-url').value = d.url || ''; $('f-folder').value = d.folder || '';
    $('f-totp').value = d.totp || ''; $('f-notes').value = d.notes || '';
    $('f-favorite').checked = !!d.favorite;
    meter($('f-password'), $('f-meter'), $('f-meter-label'));
    $('editor').hidden = false; $('f-title').focus();
  }
  $('add-item').addEventListener('click', function () { openEditor(null); });
  $('f-cancel').addEventListener('click', function () { $('editor').hidden = true; editingId = null; });
  $('f-show').addEventListener('click', function () {
    $('f-password').type = $('f-password').type === 'password' ? 'text' : 'password';
  });
  $('f-password').addEventListener('input', function () { meter($('f-password'), $('f-meter'), $('f-meter-label')); });
  $('f-generate').addEventListener('click', function () {
    var g = genFromControls();
    $('f-password').value = g.password; $('f-password').type = 'text';
    meter($('f-password'), $('f-meter'), $('f-meter-label'));
    status('Generated password (~' + g.entropyBits + ' bits entropy estimate).');
  });
  $('f-save').addEventListener('click', async function () {
    var data = {
      title: $('f-title').value.trim(), username: $('f-username').value.trim(),
      password: $('f-password').value, url: $('f-url').value.trim(),
      folder: $('f-folder').value.trim(), totp: $('f-totp').value.trim(),
      notes: $('f-notes').value, favorite: $('f-favorite').checked
    };
    if (!data.title) return status('Title is required.', true);
    try {
      var enc = await VaultCore.encryptItem(vaultKey, data); // fresh IV every save
      if (editingId) {
        await api('api_item_update', { id: editingId, ciphertext: enc.ciphertext, iv: enc.iv });
        var it = items.find(function (x) { return x.id === editingId; });
        it.data = data; it.updatedAt = new Date().toISOString();
      } else {
        var res = await api('api_item_create', enc);
        items.push({ id: res.item.id, updatedAt: new Date().toISOString(), data: data });
        rawItems.push(res.item);
      }
      $('editor').hidden = true; editingId = null;
      renderFolders(); renderList(); renderReport();
      status('Saved. Only ciphertext was sent to the server.');
    } catch (e) { status(e.message, true); }
  });

  /* ---------- generator + report ---------- */
  function genFromControls() {
    return VaultCore.generatePassword({
      length: parseInt($('g-length').value, 10) || 16,
      lower: $('g-lower').checked, upper: $('g-upper').checked,
      digits: $('g-digits').checked, symbols: $('g-symbols').checked,
      pronounceable: $('g-pronounceable').checked
    });
  }
  $('g-make').addEventListener('click', function () {
    var g = genFromControls();
    $('g-out').value = g.password;
    $('g-entropy').textContent = '~' + g.entropyBits + ' bits entropy (estimate)';
  });
  $('g-copy').addEventListener('click', function () { if ($('g-out').value) copySecret($('g-out').value, 'Generated password'); });
  function renderReport() {
    var wrap = $('report'); wrap.textContent = '';
    var rep = VaultCore.analyzePasswords(items.map(function (it) {
      return { id: it.id, title: it.data.title, password: it.data.password };
    }));
    wrap.appendChild(h('p', 'Weak passwords: ' + (rep.weak.length
      ? rep.weak.map(function (w) { return w.title; }).join(', ') : 'none')));
    wrap.appendChild(h('p', 'Reused passwords: ' + (rep.reused.length
      ? rep.reused.map(function (g) { return g.map(function (w) { return w.title; }).join(' = '); }).join('; ') : 'none')));
  }

  /* ---------- security: change master, recovery, backup ---------- */
  $('cm-btn').addEventListener('click', async function () {
    var p1 = $('cm-pass').value, p2 = $('cm-pass2').value;
    if (p1.length < 10) return status('New master password must be at least 10 characters.', true);
    if (p1 !== p2) return status('New master passwords do not match.', true);
    try {
      var rw = await VaultCore.rewrap(vaultKey, p1);
      var res = await api('api_vault_rewrap', rw);
      record = res.vault;
      $('cm-pass').value = ''; $('cm-pass2').value = '';
      status('Master password changed (vault key re-wrapped; items untouched).');
    } catch (e) { status(e.message, true); }
  });
  $('rec-rotate').addEventListener('click', async function () {
    if (!window.confirm('Generate a new recovery key? The old one stops working.')) return;
    try {
      var rec = await VaultCore.makeRecoveryWrap(vaultKey);
      await api('api_recovery_set', { recoveryWrapped: rec.recoveryWrapped, recoveryIv: rec.recoveryIv });
      record.recoveryWrapped = rec.recoveryWrapped; record.recoveryIv = rec.recoveryIv;
      showRecoveryKey(rec.recoveryKey);
    } catch (e) { status(e.message, true); }
  });
  function download(name, text, type) {
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'application/json' }));
    a.download = name; a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
  }
  $('backup-export').addEventListener('click', async function () {
    try {
      var backup = await api('api_backup_export');
      download('vault-backup.json', JSON.stringify(backup, null, 2));
      status('Encrypted backup downloaded. It is useless without the master password.');
    } catch (e) { status(e.message, true); }
  });
  $('backup-import').addEventListener('click', async function () {
    var file = $('backup-file').files[0];
    if (!file) return status('Choose a backup file first.', true);
    var mode = $('backup-mode').value;
    if (!window.confirm(mode === 'replace'
      ? 'Replace the current vault with this backup? Current items will be deleted. You will need the backup\'s master password to unlock.'
      : 'Merge backup items into the current vault? (Only works if the backup uses the same vault key.)')) return;
    try {
      var backup = JSON.parse(await file.text());
      var res = await api('api_backup_import', { mode: mode, confirm: true, backup: backup });
      status('Imported ' + res.imported + ' item(s) via ' + res.mode + '. Locking — unlock with the applicable master password.');
      var data = await api('api_vault'); record = data.vault; rawItems = data.items;
      lock('Backup imported. Unlock to continue.');
    } catch (e) { status(e.message, true); }
  });

  load();
})();
