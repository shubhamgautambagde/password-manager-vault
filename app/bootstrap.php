<?php
declare(strict_types=1);
/* Shared core: config/demo fallback, PDO, schema, session, CSRF, auth, layout.
   No framework, no Composer, no external assets. */
define('APP_ROOT', dirname(__DIR__));
$GLOBALS['DEF'] = require APP_ROOT . '/app/definition.php';
$GLOBALS['CFG_FILE'] = APP_ROOT . '/config/config.php';
$GLOBALS['CFG'] = is_file($GLOBALS['CFG_FILE']) ? (array) require $GLOBALS['CFG_FILE'] : [];
function cfg(string $k, $d = null) { return $GLOBALS['CFG'][$k] ?? $d; }
function is_demo(): bool { return !is_file($GLOBALS['CFG_FILE']); }
function app_name(): string { return (string) cfg('app_name', $GLOBALS['DEF']['app_name']); }
function e($v): string { return htmlspecialchars((string) $v, ENT_QUOTES, 'UTF-8'); }
function now(): string { return gmdate('Y-m-d H:i:s'); }
function ip_hash(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'cli';
    return hash('sha256', (string) cfg('app_key', 'demo-key-change-me') . '|' . gmdate('Y-m-d') . '|' . $ip);
}

function db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $opt = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false];
    if (is_demo()) {
        $path = getenv('APP_SQLITE_PATH') ?: APP_ROOT . '/storage/demo.sqlite';
        $pdo = new PDO('sqlite:' . $path, null, null, $opt);
        $pdo->exec('PRAGMA foreign_keys=ON');
    } else {
        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', cfg('db_host', 'localhost'), (int) cfg('db_port', 3306), cfg('db_name', ''));
        $pdo = new PDO($dsn, (string) cfg('db_user', ''), (string) cfg('db_pass', ''), $opt);
    }
    create_schema($pdo);
    return $pdo;
}
function create_schema(PDO $pdo): void {
    $mysql = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
    $id = $mysql ? 'INT UNSIGNED AUTO_INCREMENT PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $tables = [
        "CREATE TABLE IF NOT EXISTS users (id $id, name VARCHAR(120) NOT NULL, email VARCHAR(190) NOT NULL UNIQUE, pass_hash VARCHAR(255) NOT NULL, role VARCHAR(20) NOT NULL DEFAULT 'user', is_active INT NOT NULL DEFAULT 1, created_at VARCHAR(19) NOT NULL)",
        "CREATE TABLE IF NOT EXISTS password_resets (id $id, user_id INT NOT NULL, token_hash VARCHAR(64) NOT NULL, expires_at VARCHAR(19) NOT NULL, used_at VARCHAR(19) NULL, created_at VARCHAR(19) NOT NULL)",
        "CREATE TABLE IF NOT EXISTS login_attempts (id $id, email VARCHAR(190) NOT NULL, ip_hash VARCHAR(64) NOT NULL, success INT NOT NULL DEFAULT 0, created_at VARCHAR(19) NOT NULL)",
        "CREATE TABLE IF NOT EXISTS audit_logs (id $id, user_id INT NULL, action VARCHAR(80) NOT NULL, detail VARCHAR(255) NOT NULL DEFAULT '', created_at VARCHAR(19) NOT NULL)",
    ];
    foreach ($GLOBALS['DEF']['tables'] as $t) $tables[] = str_replace('{ID}', $id, $t);
    foreach ($tables as $sql) $pdo->exec($sql);
}
function q(PDO $pdo, string $sql, array $p = []): array { $s = $pdo->prepare($sql); $s->execute($p); return $s->fetchAll(); }
function q1(PDO $pdo, string $sql, array $p = []) { $r = q($pdo, $sql, $p); return $r[0] ?? null; }
function qv(PDO $pdo, string $sql, array $p = []) { $s = $pdo->prepare($sql); $s->execute($p); $v = $s->fetchColumn(); return $v === false ? null : $v; }
function audit(PDO $pdo, ?int $uid, string $action, string $detail = ''): void {
    $pdo->prepare('INSERT INTO audit_logs(user_id,action,detail,created_at) VALUES(?,?,?,?)')->execute([$uid, $action, mb_substr($detail, 0, 255), now()]);
}

/* ---- session / CSRF / flash ---- */
if (PHP_SAPI !== 'cli' && session_status() === PHP_SESSION_NONE) {
    session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')]);
    session_start();
}
function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrf_field(): string { return '<input type="hidden" name="_csrf" value="' . e(csrf_token()) . '">'; }
function csrf_ok($given): bool { return is_string($given) && !empty($_SESSION['csrf']) && hash_equals($_SESSION['csrf'], $given); }
function csrf_check(): void {
    if (!csrf_ok($_POST['_csrf'] ?? ($_SERVER['HTTP_X_CSRF'] ?? null))) { http_response_code(419); exit('CSRF token mismatch. Go back and retry.'); }
}
function flash(string $msg, string $type = 'ok'): void { $_SESSION['flash'][] = [$type, $msg]; }
function flashes(): string {
    $out = '';
    foreach ($_SESSION['flash'] ?? [] as [$t, $m]) $out .= '<div class="alert ' . e($t) . '">' . e($m) . '</div>';
    $_SESSION['flash'] = [];
    return $out;
}
function url(string $r, array $p = []): string { return '?r=' . $r . ($p ? '&' . http_build_query($p) : ''); }
function redirect(string $r, array $p = []): void { header('Location: ' . url($r, $p)); exit; }
function abs_url(string $r, array $p = []): string {
    $base = rtrim((string) cfg('base_url', ''), '/');
    if ($base === '') {
        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $base = $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . rtrim(dirname($_SERVER['SCRIPT_NAME'] ?? '/'), '/');
    }
    return $base . '/' . url($r, $p);
}

/* ---- auth ---- */
function current_user(): ?array {
    if (empty($_SESSION['uid'])) return null;
    static $u = null;
    if ($u === null) $u = q1(db(), 'SELECT * FROM users WHERE id=? AND is_active=1', [(int) $_SESSION['uid']]) ?: false;
    return $u ?: null;
}
function require_login(): array { $u = current_user(); if (!$u) redirect('login'); return $u; }
function require_admin(): array { $u = require_login(); if ($u['role'] !== 'admin') { http_response_code(403); exit('Admins only.'); } return $u; }
function login_rate_limited(PDO $pdo, string $email): bool {
    $since = gmdate('Y-m-d H:i:s', time() - 900);
    return (int) qv($pdo, 'SELECT COUNT(*) FROM login_attempts WHERE email=? AND success=0 AND created_at>?', [$email, $since]) >= 10;
}
function valid_email(string $s): bool { return (bool) filter_var($s, FILTER_VALIDATE_EMAIL) && mb_strlen($s) <= 190; }

function send_headers(): void {
    if (headers_sent()) return;
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: same-origin');
}
function page_head(string $title, array $opts = []): void {
    send_headers();
    $u = current_user();
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">';
    if (!empty($opts['noindex'])) echo '<meta name="robots" content="noindex,nofollow">';
    echo '<title>' . e($title) . ' · ' . e(app_name()) . '</title>';
    if (!empty($opts['desc'])) echo '<meta name="description" content="' . e($opts['desc']) . '">';
    echo '<link rel="stylesheet" href="assets/style.css"></head><body>';
    if (is_demo()) echo '<div class="demo-banner">DEMO MODE — local SQLite, sample data only. Configure MySQL via install.php for production. Do not store real secrets here.</div>';
    echo '<header class="top"><a class="brand" href="' . url('home') . '">' . e(app_name()) . '</a><nav>';
    echo '<a href="' . url('features') . '">Features</a><a href="' . url('pricing') . '">Pricing</a><a href="' . url('faq') . '">FAQ</a>';
    if ($u) {
        foreach ($GLOBALS['DEF']['nav'] as [$r, $label]) echo '<a href="' . url($r) . '">' . e($label) . '</a>';
        if ($u['role'] === 'admin') echo '<a href="' . url('admin') . '">Admin</a>';
        echo '<a href="' . url('profile') . '">' . e($u['name']) . '</a>';
        echo '<form method="post" action="' . url('logout') . '" class="inline">' . csrf_field() . '<button class="linkbtn" type="submit">Logout</button></form>';
    } else {
        echo '<a href="' . url('login') . '">Login</a><a class="btn small" href="' . url('register') . '">Get started</a>';
    }
    echo '</nav></header><main class="wrap">' . flashes();
}
function page_foot(array $scripts = ['assets/app.js']): void {
    echo '</main><footer class="foot"><a href="' . url('privacy') . '">Privacy</a> · <a href="' . url('terms') . '">Terms</a> · '
        . e(app_name()) . ' (placeholder brand — rename in config). Pricing shown is sample pricing.</footer>';
    foreach ($scripts as $s) echo '<script src="' . e($s) . '" defer></script>';
    echo '</body></html>';
}
function err_page(int $code, string $msg): void {
    http_response_code($code);
    page_head('Error', ['noindex' => true]);
    echo '<div class="card"><h1>' . $code . '</h1><p>' . e($msg) . '</p><p><a href="' . url('home') . '">Home</a></p></div>';
    page_foot();
    exit;
}
