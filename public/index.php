<?php
declare(strict_types=1);
require dirname(__DIR__) . '/app/bootstrap.php';
require APP_ROOT . '/app/lib.php';
$r = (string) ($_GET['r'] ?? 'home');
$pdo = db();
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

function marketing_page(string $r): void {
    if ($r === 'home') {
        page_head('Zero-knowledge password vault', ['desc' => $GLOBALS['DEF']['tagline']]);
        echo '<section class="hero"><h1>' . e($GLOBALS['DEF']['tagline']) . '</h1>'
            . '<p>Your items are encrypted <strong>in your browser</strong> with a random vault key (AES-GCM). '
            . 'The key is wrapped by a key derived from your master password (PBKDF2-HMAC-SHA256, 310,000+ iterations). '
            . 'The server stores ciphertext only — it cannot read your passwords, and neither can an admin.</p>'
            . '<p><a class="btn" href="' . url('register') . '">Create account + vault</a> <a class="btn ghost" href="' . url('features') . '">How it works</a></p></section>'
            . '<section class="grid3">'
            . '<div class="card"><h3>Two secrets, explained</h3><p><strong>Account password</strong> logs you in (hashed on the server). <strong>Vault master password</strong> never leaves your browser and unlocks the vault. They must be different.</p></div>'
            . '<div class="card"><h3>No backdoor</h3><p>Forgotten master password = unrecoverable vault, unless you kept the one-time recovery key shown at setup. Account reset cannot help — by design.</p></div>'
            . '<div class="card"><h3>Generator + TOTP</h3><p>Strong password generator with entropy estimate, strength meter, weak/reused report and client-side TOTP codes.</p></div></section>'
            . '<p class="muted">Breach checking (e.g. Have I Been Pwned) is <strong>not connected</strong> — the weak/reused report is computed locally in your browser after unlock.</p>';
    } elseif ($r === 'features') {
        page_head('Features');
        echo '<h1>Features &amp; design</h1><div class="grid3">'
            . '<div class="card"><h3>Client-side encryption</h3><p>Each item (title, username, password, URL, notes, folder, favorite, TOTP secret) is one AES-GCM-encrypted JSON blob with a fresh IV. Search/filter/sort happen locally after unlock.</p></div>'
            . '<div class="card"><h3>What the server sees</h3><p>Your email, salt, iteration count, wrapped key, and item ciphertext with timestamps/sizes. Never titles, usernames or passwords. The API actively rejects plaintext fields.</p></div>'
            . '<div class="card"><h3>Auto-lock</h3><p>Configurable inactivity auto-lock plus manual lock; locking drops keys and plaintext from memory (best effort — see README threat model).</p></div>'
            . '<div class="card"><h3>Encrypted backup</h3><p>Export/import a JSON backup of wrapped key + ciphertext. Useless without the master password. Replace or merge (merge only for the same vault key).</p></div>'
            . '<div class="card"><h3>Recovery key</h3><p>A random recovery key, shown once, wraps the vault key a second time. Store it offline.</p></div>'
            . '<div class="card"><h3>Change master password</h3><p>Re-wraps the same vault key under a new password; items are untouched.</p></div></div>'
            . '<p class="muted">Not connected: breach checking (HIBP), email delivery, payments, secure sharing. Production requires HTTPS — WebCrypto and this design assume a secure context.</p>';
    } elseif ($r === 'pricing') {
        page_head('Pricing');
        echo '<h1>Pricing <span class="badge">SAMPLE</span></h1><p class="muted">Sample pricing for layout only — no payment gateway is connected and nothing can be purchased.</p>'
            . '<div class="grid3">'
            . '<div class="card"><h3>Free</h3><p class="price">₹0</p><ul><li>Private vault</li><li>Generator + TOTP</li><li>Encrypted backup</li></ul></div>'
            . '<div class="card"><h3>Premium</h3><p class="price">₹149/mo*</p><ul><li>More storage/devices</li><li>Priority support</li></ul></div>'
            . '<div class="card"><h3>Team</h3><p class="price">₹499/user/mo*</p><ul><li>Team vaults (after security review)</li></ul></div></div>'
            . '<p class="muted">*Sample figures set by the owner before launch.</p>';
    } elseif ($r === 'faq') {
        page_head('FAQ');
        echo '<h1>FAQ</h1>'
            . '<div class="card"><h3>I forgot my master password. Can you reset it?</h3><p>No. It never reaches the server, so nobody can reset or recover it. If you kept the recovery key from setup, unlock with that and set a new master password. Otherwise the vault is unrecoverable — this is the zero-knowledge trade-off, stated plainly.</p></div>'
            . '<div class="card"><h3>What does resetting my account password do?</h3><p>It restores login only. Your vault still needs the master password.</p></div>'
            . '<div class="card"><h3>Can an admin read my vault?</h3><p>No. Admins see account metadata and item counts only — items are ciphertext even in the database.</p></div>'
            . '<div class="card"><h3>Is the demo safe for real passwords?</h3><p>No. Demo mode is local SQLite, often without HTTPS. Never store real passwords on a demo or non-HTTPS deployment.</p></div>';
    } elseif ($r === 'privacy' || $r === 'terms') {
        page_head(ucfirst($r));
        echo '<h1>' . ucfirst($r) . ' <span class="badge">PLACEHOLDER — owner review required</span></h1>'
            . '<div class="card"><p>This is placeholder text. The site owner must replace it with reviewed ' . $r . ' content before launch. '
            . 'Vault contents are encrypted client-side; the operator stores ciphertext, account email and audit events (never item contents).</p></div>';
    }
    page_foot();
}

function auth_routes(string $r, PDO $pdo, string $method): bool {
    if ($r === 'register') {
        if ($method === 'POST') {
            csrf_check();
            $name = trim((string) ($_POST['name'] ?? '')); $email = strtolower(trim((string) ($_POST['email'] ?? '')));
            $pass = (string) ($_POST['password'] ?? '');
            $err = null;
            if ($name === '' || mb_strlen($name) > 120) $err = 'Name is required.';
            elseif (!valid_email($email)) $err = 'Valid email required.';
            elseif (strlen($pass) < 8) $err = 'Password must be at least 8 characters.';
            elseif (q1($pdo, 'SELECT id FROM users WHERE email=?', [$email])) $err = 'That email is already registered.';
            if ($err) { flash($err, 'err'); redirect('register'); }
            $role = (int) qv($pdo, 'SELECT COUNT(*) FROM users') === 0 ? 'admin' : 'user';
            $pdo->prepare('INSERT INTO users(name,email,pass_hash,role,created_at) VALUES(?,?,?,?,?)')
                ->execute([$name, $email, password_hash($pass, PASSWORD_DEFAULT), $role, now()]);
            $uid = (int) $pdo->lastInsertId();
            audit($pdo, $uid, 'register', $role);
            session_regenerate_id(true); $_SESSION['uid'] = $uid; $_SESSION['csrf'] = bin2hex(random_bytes(32));
            flash($role === 'admin' ? 'Welcome — you are the first user, so you are the admin.' : 'Welcome!');
            redirect('dashboard');
        }
        page_head('Register', ['noindex' => true]);
        echo '<div class="card narrow"><h1>Create account</h1><form method="post">' . csrf_field()
            . '<label>Name<input name="name" required maxlength="120" autocomplete="name"></label>'
            . '<label>Email<input name="email" type="email" required autocomplete="email"></label>'
            . '<label>Account password (min 8 chars)<input name="password" type="password" required minlength="8" autocomplete="new-password"></label>'
            . '<p class="muted">This is secret #1 (login). After registering you will set a separate <strong>vault master password</strong> in your browser — that one never reaches the server. Use different passwords.</p>'
            . '<button class="btn" type="submit">Register</button></form></div>';
        page_foot(); return true;
    }
    if ($r === 'login') {
        if ($method === 'POST') {
            csrf_check();
            $email = strtolower(trim((string) ($_POST['email'] ?? ''))); $pass = (string) ($_POST['password'] ?? '');
            if (login_rate_limited($pdo, $email)) { flash('Too many failed attempts. Try again in 15 minutes.', 'err'); redirect('login'); }
            $u = q1($pdo, 'SELECT * FROM users WHERE email=?', [$email]);
            $ok = $u && $u['is_active'] && password_verify($pass, $u['pass_hash']);
            $pdo->prepare('INSERT INTO login_attempts(email,ip_hash,success,created_at) VALUES(?,?,?,?)')->execute([$email, ip_hash(), $ok ? 1 : 0, now()]);
            if (!$ok) { flash('Invalid email or password.', 'err'); redirect('login'); }
            session_regenerate_id(true); $_SESSION['uid'] = (int) $u['id']; $_SESSION['csrf'] = bin2hex(random_bytes(32));
            audit($pdo, (int) $u['id'], 'login');
            redirect('dashboard');
        }
        page_head('Login', ['noindex' => true]);
        echo '<div class="card narrow"><h1>Login</h1><form method="post">' . csrf_field()
            . '<label>Email<input name="email" type="email" required autocomplete="email"></label>'
            . '<label>Password<input name="password" type="password" required autocomplete="current-password"></label>'
            . '<button class="btn" type="submit">Login</button></form>'
            . '<p><a href="' . url('forgot') . '">Forgot password?</a></p></div>';
        page_foot(); return true;
    }
    if ($r === 'logout' && $method === 'POST') {
        csrf_check();
        if ($u = current_user()) audit($pdo, (int) $u['id'], 'logout');
        $_SESSION = []; session_destroy();
        header('Location: ' . url('home')); exit;
    }
    if ($r === 'forgot') {
        if ($method === 'POST') {
            csrf_check();
            $email = strtolower(trim((string) ($_POST['email'] ?? '')));
            $u = q1($pdo, 'SELECT * FROM users WHERE email=?', [$email]);
            $link = null;
            if ($u) {
                $token = bin2hex(random_bytes(32));
                $pdo->prepare('INSERT INTO password_resets(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)')
                    ->execute([(int) $u['id'], hash('sha256', $token), gmdate('Y-m-d H:i:s', time() + 3600), now()]);
                $link = abs_url('reset', ['token' => $token]);
                audit($pdo, (int) $u['id'], 'password_reset_requested');
            }
            page_head('Forgot password', ['noindex' => true]);
            echo '<div class="card narrow"><h1>Check your email</h1>';
            if (is_demo() && $link) echo '<div class="alert err">DEMO ONLY — email is NOT connected, so the reset link is shown here instead of emailed: <a href="' . e($link) . '">' . e($link) . '</a></div>';
            elseif (!is_demo()) echo '<p>If that email exists, a reset link would be emailed — but <strong>email delivery is not connected</strong> in this build, so no email was sent. The owner must connect SMTP (see README) or reset via the database.</p>';
            else echo '<p>If that email exists, a reset link was created.</p>';
            echo '</div>'; page_foot(); return true;
        }
        page_head('Forgot password', ['noindex' => true]);
        echo '<div class="card narrow"><h1>Forgot password</h1><form method="post">' . csrf_field()
            . '<label>Email<input name="email" type="email" required></label><button class="btn" type="submit">Send reset link</button></form>'
            . '<p class="muted">Email delivery is not connected in this build (demo shows the link on-screen, labeled).</p></div>';
        page_foot(); return true;
    }
    if ($r === 'reset') {
        $token = (string) ($_GET['token'] ?? $_POST['token'] ?? '');
        $row = $token !== '' ? q1($pdo, 'SELECT * FROM password_resets WHERE token_hash=? AND used_at IS NULL AND expires_at>?', [hash('sha256', $token), now()]) : null;
        if (!$row) err_page(400, 'Reset link is invalid or expired.');
        if ($method === 'POST') {
            csrf_check();
            $pass = (string) ($_POST['password'] ?? '');
            if (strlen($pass) < 8) { flash('Password must be at least 8 characters.', 'err'); redirect('reset', ['token' => $token]); }
            $pdo->prepare('UPDATE users SET pass_hash=? WHERE id=?')->execute([password_hash($pass, PASSWORD_DEFAULT), (int) $row['user_id']]);
            $pdo->prepare('UPDATE password_resets SET used_at=? WHERE id=?')->execute([now(), (int) $row['id']]);
            audit($pdo, (int) $row['user_id'], 'password_reset_done');
            flash('Password updated. Login with the new password.');
            redirect('login');
        }
        page_head('Reset password', ['noindex' => true]);
        echo '<div class="card narrow"><h1>Set new password</h1><form method="post">' . csrf_field()
            . '<input type="hidden" name="token" value="' . e($token) . '">'
            . '<label>New account password<input name="password" type="password" required minlength="8" autocomplete="new-password"></label>'
            . '<div class="alert err">This resets only your <strong>account login</strong>. It does NOT and cannot reset your vault master password — a forgotten master password means an unrecoverable vault (unless you kept the recovery key).</div>'
            . '<button class="btn" type="submit">Update password</button></form></div>';
        page_foot(); return true;
    }
    if ($r === 'profile') {
        $u = require_login();
        if ($method === 'POST') {
            csrf_check();
            $name = trim((string) ($_POST['name'] ?? ''));
            if ($name === '') { flash('Name required.', 'err'); redirect('profile'); }
            $pdo->prepare('UPDATE users SET name=? WHERE id=?')->execute([$name, (int) $u['id']]);
            flash('Profile saved.'); redirect('profile');
        }
        page_head('Profile', ['noindex' => true]);
        echo '<h1>Profile</h1><div class="card narrow"><form method="post">' . csrf_field()
            . '<label>Name<input name="name" value="' . e($u['name']) . '" required></label>'
            . '<label>Email<input value="' . e($u['email']) . '" disabled></label>'
            . '<p class="muted">Role: ' . e($u['role']) . ' · Member since ' . e(substr($u['created_at'], 0, 10)) . '</p>'
            . '<button class="btn" type="submit">Save</button></form></div>'
            . '<div class="card narrow"><h2>Change password</h2><form method="post" action="' . url('profile_password') . '">' . csrf_field()
            . '<label>Current password<input name="current" type="password" required></label>'
            . '<label>New password<input name="password" type="password" required minlength="8"></label>'
            . '<button class="btn" type="submit">Change password</button></form></div>'
            . '<div class="card narrow"><h2>Your data</h2><p><a class="btn ghost" href="' . url('export_data') . '">Export my data (JSON)</a></p>'
            . '<form method="post" action="' . url('delete_account') . '" data-confirm="Delete your account and all its data permanently?">' . csrf_field()
            . '<label>Password to confirm deletion<input name="password" type="password" required></label>'
            . '<button class="btn danger" type="submit">Delete account</button></form></div>';
        page_foot(); return true;
    }
    if ($r === 'profile_password' && $method === 'POST') {
        $u = require_login(); csrf_check();
        if (!password_verify((string) ($_POST['current'] ?? ''), $u['pass_hash'])) { flash('Current password is wrong.', 'err'); redirect('profile'); }
        $pass = (string) ($_POST['password'] ?? '');
        if (strlen($pass) < 8) { flash('New password must be at least 8 characters.', 'err'); redirect('profile'); }
        $pdo->prepare('UPDATE users SET pass_hash=? WHERE id=?')->execute([password_hash($pass, PASSWORD_DEFAULT), (int) $u['id']]);
        session_regenerate_id(true);
        audit($pdo, (int) $u['id'], 'password_changed');
        flash('Password changed.'); redirect('profile');
    }
    return false;
}


function app_routes(string $r, PDO $pdo, string $method): bool {
    if ($r === 'dashboard') {
        $u = require_login(); $uid = (int) $u['id'];
        $st = vault_stats($pdo, $uid);
        page_head('Dashboard', ['noindex' => true]);
        echo '<h1>Dashboard</h1><div class="grid4">'
            . '<div class="card stat"><strong>' . ($st['has_vault'] ? 'Set up' : 'Not set up') . '</strong><span>Vault status</span></div>'
            . '<div class="card stat"><strong>' . $st['items'] . '</strong><span>Encrypted items</span></div>'
            . '<div class="card stat"><strong>' . number_format($st['ciphertext_bytes']) . ' B</strong><span>Ciphertext stored (server sees only this)</span></div>'
            . '<div class="card stat"><strong>' . ($st['has_recovery'] ? 'Yes' : 'No') . '</strong><span>Recovery key wrap</span></div></div>';
        if (!$st['has_vault']) {
            echo '<div class="card"><h2>Set up your vault</h2><p>Your account exists. Now create the vault in your browser: '
                . 'you will choose a <strong>master password</strong> (different from your account password). It never leaves this device.</p>'
                . '<p><a class="btn" href="' . url('vault') . '">Set up vault</a></p></div>';
        } else {
            echo '<div class="card"><p>Vault last updated ' . e($st['updated_at']) . ' UTC · PBKDF2 iterations: ' . number_format((int) $st['iterations']) . '</p>'
                . '<p><a class="btn" href="' . url('vault') . '">Open vault</a></p>'
                . '<p class="muted">Forgotten master password = unrecoverable vault (recovery key aside). Breach checking (HIBP) is <strong>not connected</strong>; use the local weak/reused report after unlocking.</p></div>';
        }
        echo '<div class="card"><h2>Recent account events</h2><table><tr><th>When (UTC)</th><th>Event</th><th>Detail</th></tr>';
        foreach (q($pdo, 'SELECT * FROM audit_logs WHERE user_id=? ORDER BY id DESC LIMIT 15', [$uid]) as $row)
            echo '<tr><td>' . e($row['created_at']) . '</td><td>' . e($row['action']) . '</td><td>' . e($row['detail']) . '</td></tr>';
        echo '</table><p class="muted">Audit log records account events only — never item contents.</p></div>';
        page_foot(); return true;
    }
    if ($r === 'vault') {
        $u = require_login();
        header('Cache-Control: no-store');
        page_head('Vault', ['noindex' => true]);
        echo '<h1>Vault</h1><div id="vault-app" data-csrf="' . e(csrf_token()) . '">'
            . '<div id="vault-status" class="alert" role="status">Loading encrypted vault…</div>'
            // setup panel
            . '<section id="panel-setup" class="card narrow" hidden><h2>Create your vault</h2>'
            . '<p>Choose a <strong>vault master password</strong>. It is used only in this browser to wrap your vault key '
            . '(PBKDF2-HMAC-SHA256, ' . number_format(MIN_ITERATIONS) . ' iterations). <strong>It is never sent to the server</strong> '
            . 'and cannot be reset by anyone. Different from your account password.</p>'
            . '<label>Master password (min 10 chars)<input id="setup-pass" type="password" autocomplete="new-password"></label>'
            . '<div class="meter"><div id="setup-meter"></div></div><p id="setup-meter-label" class="muted"></p>'
            . '<label>Confirm master password<input id="setup-pass2" type="password" autocomplete="new-password"></label>'
            . '<button class="btn" id="setup-btn" type="button">Create vault</button></section>'
            // recovery key one-time display
            . '<section id="panel-recovery-key" class="card narrow" hidden><h2>Save your recovery key</h2>'
            . '<p>Shown <strong>once</strong>. It can unlock the vault if you forget the master password. Store it offline (paper/password manager). Anyone with it can unlock your vault.</p>'
            . '<p class="recovery-key" id="recovery-key-text"></p>'
            . '<p><button class="btn ghost" id="recovery-copy" type="button">Copy</button> '
            . '<button class="btn ghost" id="recovery-download" type="button">Download .txt</button></p>'
            . '<label class="check"><input type="checkbox" id="recovery-saved"> I saved the recovery key offline</label>'
            . '<p><button class="btn" id="recovery-continue" type="button" disabled>Continue to vault</button></p></section>'
            // unlock panel
            . '<section id="panel-unlock" class="card narrow" hidden><h2>Unlock vault</h2>'
            . '<p class="muted">Decryption happens locally. A wrong master password simply fails — the server cannot help.</p>'
            . '<label>Master password<input id="unlock-pass" type="password" autocomplete="current-password"></label>'
            . '<button class="btn" id="unlock-btn" type="button">Unlock</button>'
            . '<hr><label>…or recovery key<input id="unlock-recovery" type="text" autocomplete="off" placeholder="XXXX-XXXX-…"></label>'
            . '<button class="btn ghost" id="unlock-recovery-btn" type="button">Unlock with recovery key</button>'
            . '<p class="muted">After recovery-key unlock, set a new master password in Security below.</p></section>'
            // main panel
            . '<section id="panel-main" hidden>'
            . '<div class="card"><div class="toolbar">'
            . '<input id="search" type="search" placeholder="Search title, username, URL, folder…" aria-label="Search items">'
            . '<select id="folder-filter" aria-label="Folder filter"><option value="">All folders</option></select>'
            . '<select id="sort" aria-label="Sort"><option value="title">Sort: title</option><option value="updated">Sort: recently updated</option></select>'
            . '<label class="check"><input type="checkbox" id="fav-only"> Favorites</label>'
            . '<button class="btn" id="add-item" type="button">Add item</button>'
            . '<label>Auto-lock <select id="autolock"><option value="60">1 min</option><option value="300" selected>5 min</option><option value="900">15 min</option><option value="1800">30 min</option><option value="0">Never</option></select></label>'
            . '<button class="btn danger" id="lock-btn" type="button">Lock</button>'
            . '</div><div id="item-list"></div></div>'
            // editor
            . '<div class="card" id="editor" hidden><h2 id="editor-title">Add item</h2>'
            . '<div class="grid2"><div>'
            . '<label>Title *<input id="f-title"></label><label>Username<input id="f-username" autocomplete="off"></label>'
            . '<label>Password<input id="f-password" type="password" autocomplete="off"></label>'
            . '<div class="meter"><div id="f-meter"></div></div><p id="f-meter-label" class="muted"></p>'
            . '<p><button class="btn ghost small" id="f-show" type="button">Show/hide</button> '
            . '<button class="btn ghost small" id="f-generate" type="button">Generate</button></p>'
            . '</div><div>'
            . '<label>URL<input id="f-url" type="url" placeholder="https://…"></label>'
            . '<label>Folder<input id="f-folder" placeholder="e.g. Banking"></label>'
            . '<label>TOTP secret (base32, optional)<input id="f-totp" autocomplete="off"></label>'
            . '<label class="check"><input type="checkbox" id="f-favorite"> Favorite</label>'
            . '</div></div>'
            . '<label>Notes<textarea id="f-notes" rows="3"></textarea></label>'
            . '<p><button class="btn" id="f-save" type="button">Save (encrypts locally)</button> '
            . '<button class="btn ghost" id="f-cancel" type="button">Cancel</button></p></div>'
            // generator
            . '<div class="card"><h2>Password generator</h2><div class="toolbar">'
            . '<label>Length <input id="g-length" type="number" value="16" min="4" max="64"></label>'
            . '<label class="check"><input type="checkbox" id="g-lower" checked> a-z</label>'
            . '<label class="check"><input type="checkbox" id="g-upper" checked> A-Z</label>'
            . '<label class="check"><input type="checkbox" id="g-digits" checked> 0-9</label>'
            . '<label class="check"><input type="checkbox" id="g-symbols" checked> symbols</label>'
            . '<label class="check"><input type="checkbox" id="g-pronounceable"> pronounceable</label>'
            . '<button class="btn ghost" id="g-make" type="button">Generate</button></div>'
            . '<p><input id="g-out" readonly aria-label="Generated password"> <span id="g-entropy" class="muted"></span> '
            . '<button class="btn ghost small" id="g-copy" type="button">Copy</button></p></div>'
            // report
            . '<div class="card"><h2>Local security report</h2>'
            . '<p class="muted">Computed in this browser after unlock. Breach checking (HIBP) is <strong>not connected</strong> — nothing is sent anywhere.</p>'
            . '<div id="report"></div></div>'
            // security
            . '<div class="card"><h2>Security</h2>'
            . '<h3>Change master password</h3><p class="muted">Re-wraps the same vault key; items are untouched.</p>'
            . '<div class="grid2"><label>New master password<input id="cm-pass" type="password" autocomplete="new-password"></label>'
            . '<label>Confirm<input id="cm-pass2" type="password" autocomplete="new-password"></label></div>'
            . '<p><button class="btn ghost" id="cm-btn" type="button">Change master password</button></p>'
            . '<h3>Recovery key</h3><p><button class="btn ghost" id="rec-rotate" type="button">Generate new recovery key (invalidates old)</button></p>'
            . '<h3>Encrypted backup</h3>'
            . '<p><button class="btn ghost" id="backup-export" type="button">Download encrypted backup</button></p>'
            . '<label>Import backup file<input id="backup-file" type="file" accept="application/json"></label>'
            . '<label>Import mode<select id="backup-mode"><option value="replace">Replace current vault</option><option value="merge">Merge (same vault key only)</option></select></label>'
            . '<p><button class="btn ghost" id="backup-import" type="button">Import backup</button></p>'
            . '<h3>Danger zone</h3>'
            . '<form method="post" action="' . url('vault_delete') . '" data-confirm="Delete vault and ALL items permanently? This cannot be undone.">' . csrf_field()
            . '<label>Account password to confirm<input name="password" type="password" required></label>'
            . '<button class="btn danger" type="submit">Delete vault</button></form>'
            . '</div></section>'
            . '</div>';
        page_foot(['assets/vault-core.js', 'assets/app.js']);
        return true;
    }
    if ($r === 'vault_delete' && $method === 'POST') {
        $u = require_login(); csrf_check();
        if (!password_verify((string) ($_POST['password'] ?? ''), $u['pass_hash'])) { flash('Account password wrong — vault not deleted.', 'err'); redirect('vault'); }
        $pdo->prepare('DELETE FROM vault_items WHERE user_id=?')->execute([(int) $u['id']]);
        $pdo->prepare('DELETE FROM vaults WHERE user_id=?')->execute([(int) $u['id']]);
        audit($pdo, (int) $u['id'], 'vault_deleted');
        flash('Vault and all items deleted.');
        redirect('dashboard');
    }
    if ($r === 'export_data') {
        $u = require_login();
        [$status, $payload] = api_backup_export($pdo, (int) $u['id']);
        if ($status !== 200) { flash($payload['error'], 'err'); redirect('dashboard'); }
        header('Content-Type: application/json');
        header('Content-Disposition: attachment; filename="vault-backup.json"');
        echo json_encode($payload, JSON_PRETTY_PRINT); exit;
    }
    if ($r === 'delete_account' && $method === 'POST') {
        $u = require_login(); csrf_check();
        if (!password_verify((string) ($_POST['password'] ?? ''), $u['pass_hash'])) { flash('Password wrong — account not deleted.', 'err'); redirect('profile'); }
        $pdo->prepare('DELETE FROM vault_items WHERE user_id=?')->execute([(int) $u['id']]);
        $pdo->prepare('DELETE FROM vaults WHERE user_id=?')->execute([(int) $u['id']]);
        $pdo->prepare('DELETE FROM password_resets WHERE user_id=?')->execute([(int) $u['id']]);
        $pdo->prepare('DELETE FROM users WHERE id=?')->execute([(int) $u['id']]);
        $_SESSION = []; session_destroy();
        header('Location: ' . url('home')); exit;
    }
    return false;
}

function api_routes(string $r, PDO $pdo, string $method): bool {
    $routes = ['api_vault', 'api_vault_setup', 'api_item_create', 'api_item_update', 'api_item_delete',
               'api_vault_rewrap', 'api_recovery_set', 'api_backup_export', 'api_backup_import'];
    if (!in_array($r, $routes, true)) return false;
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    send_headers();
    $u = current_user();
    if (!$u) { http_response_code(401); echo json_encode(['error' => 'Login required.']); return true; }
    $uid = (int) $u['id'];
    if ($method === 'GET') {
        [$status, $payload] = $r === 'api_backup_export' ? api_backup_export($pdo, $uid) : api_vault_get($pdo, $uid);
        http_response_code($status); echo json_encode($payload); return true;
    }
    if (!csrf_ok($_SERVER['HTTP_X_CSRF'] ?? null)) { http_response_code(419); echo json_encode(['error' => 'CSRF token mismatch.']); return true; }
    $in = json_decode((string) file_get_contents('php://input'), true);
    if (!is_array($in)) { http_response_code(400); echo json_encode(['error' => 'JSON body required.']); return true; }
    [$status, $payload] = match ($r) {
        'api_vault_setup' => api_vault_setup($pdo, $uid, $in),
        'api_item_create' => api_item_create($pdo, $uid, $in),
        'api_item_update' => api_item_update($pdo, $uid, $in),
        'api_item_delete' => api_item_delete($pdo, $uid, $in),
        'api_vault_rewrap' => api_vault_rewrap($pdo, $uid, $in),
        'api_recovery_set' => api_recovery_set($pdo, $uid, $in),
        'api_backup_import' => api_backup_import($pdo, $uid, $in),
        default => [405, ['error' => 'Method not allowed.']],
    };
    http_response_code($status); echo json_encode($payload);
    return true;
}

function admin_routes(string $r, PDO $pdo, string $method): bool {
    if ($r === 'admin') {
        $u = require_admin();
        page_head('Admin', ['noindex' => true]);
        echo '<h1>Admin</h1><p class="muted">Admins see account metadata and counts only. Vault contents are ciphertext — there is no admin view of items, titles or passwords, by design.</p>'
            . '<div class="grid4">'
            . '<div class="card stat"><strong>' . (int) qv($pdo, 'SELECT COUNT(*) FROM users') . '</strong><span>Users</span></div>'
            . '<div class="card stat"><strong>' . (int) qv($pdo, 'SELECT COUNT(*) FROM vaults') . '</strong><span>Vaults</span></div>'
            . '<div class="card stat"><strong>' . (int) qv($pdo, 'SELECT COUNT(*) FROM vault_items') . '</strong><span>Encrypted items</span></div>'
            . '<div class="card stat"><strong>' . (int) qv($pdo, 'SELECT COUNT(*) FROM audit_logs') . '</strong><span>Audit events</span></div></div>'
            . '<div class="card"><h2>Users</h2><table><tr><th>Name</th><th>Email</th><th>Role</th><th>Vault</th><th>Items</th><th>Status</th><th></th></tr>';
        foreach (q($pdo, 'SELECT u.*, (SELECT COUNT(*) FROM vaults v WHERE v.user_id=u.id) has_vault, (SELECT COUNT(*) FROM vault_items i WHERE i.user_id=u.id) ni FROM users u ORDER BY u.id') as $row) {
            echo '<tr><td>' . e($row['name']) . '</td><td>' . e($row['email']) . '</td><td>' . e($row['role']) . '</td>'
                . '<td>' . ($row['has_vault'] ? 'yes' : 'no') . '</td><td>' . $row['ni'] . '</td><td>' . ($row['is_active'] ? 'active' : 'disabled') . '</td><td>'
                . ((int) $row['id'] !== (int) $u['id'] ? '<form method="post" action="' . url('admin_toggle_user') . '" class="inline">' . csrf_field() . '<input type="hidden" name="id" value="' . $row['id'] . '"><button class="btn small ghost" type="submit">' . ($row['is_active'] ? 'Disable' : 'Enable') . '</button></form>' : '')
                . '</td></tr>';
        }
        echo '</table></div><div class="card"><h2>Audit log (latest 50, account events only)</h2><table><tr><th>When (UTC)</th><th>User</th><th>Action</th><th>Detail</th></tr>';
        foreach (q($pdo, 'SELECT a.*, u.email FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 50') as $row)
            echo '<tr><td>' . e($row['created_at']) . '</td><td>' . e($row['email'] ?? '—') . '</td><td>' . e($row['action']) . '</td><td>' . e($row['detail']) . '</td></tr>';
        echo '</table></div>';
        page_foot(); return true;
    }
    if ($r === 'admin_toggle_user' && $method === 'POST') {
        $u = require_admin(); csrf_check();
        $id = (int) ($_POST['id'] ?? 0);
        if ($id !== (int) $u['id']) {
            $pdo->prepare('UPDATE users SET is_active=1-is_active WHERE id=?')->execute([$id]);
            audit($pdo, (int) $u['id'], 'admin_toggle_user', (string) $id);
        }
        redirect('admin');
    }
    return false;
}

if (in_array($r, ['home', 'features', 'pricing', 'faq', 'privacy', 'terms'], true)) marketing_page($r);
elseif (api_routes($r, $pdo, $method)) { /* handled */ }
elseif (auth_routes($r, $pdo, $method)) { /* handled */ }
elseif (app_routes($r, $pdo, $method)) { /* handled */ }
elseif (admin_routes($r, $pdo, $method)) { /* handled */ }
else err_page(404, 'Page not found.');
