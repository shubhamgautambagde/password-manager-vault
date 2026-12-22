<?php
declare(strict_types=1);
/* One-time installer. Writes config/config.php for MySQL production use.
   DELETE this file after installing. Without it (and without config.php)
   the app runs in labeled DEMO mode on local SQLite. */
$root = dirname(__DIR__);
$configFile = $root . '/config/config.php';
$def = require $root . '/app/definition.php';
$msg = ''; $err = '';
$checks = [
    'PHP >= 8.1 (8.3 recommended)' => version_compare(PHP_VERSION, '8.1', '>='),
    'pdo_mysql' => extension_loaded('pdo_mysql'),
    'pdo_sqlite (demo mode)' => extension_loaded('pdo_sqlite'),
    'mbstring' => extension_loaded('mbstring'),
    'openssl' => extension_loaded('openssl'),
    'fileinfo' => extension_loaded('fileinfo'),
    'config/ writable' => is_writable($root . '/config'),
    'storage/ writable' => is_writable($root . '/storage'),
];
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (is_file($configFile)) {
        $err = 'config/config.php already exists. Delete it manually first if you really want to reinstall (this installer never overwrites or wipes data).';
    } elseif (($_POST['mode'] ?? '') === 'demo') {
        $msg = 'Demo mode needs no config: just open index.php. Data goes to storage/demo.sqlite. Delete install.php before sharing the site.';
    } else {
        $cfg = [
            'app_name' => trim((string) ($_POST['app_name'] ?? $def['app_name'])) ?: $def['app_name'],
            'base_url' => rtrim(trim((string) ($_POST['base_url'] ?? '')), '/'),
            'app_key' => bin2hex(random_bytes(24)),
            'db_host' => trim((string) ($_POST['db_host'] ?? 'localhost')),
            'db_port' => (int) ($_POST['db_port'] ?? 3306),
            'db_name' => trim((string) ($_POST['db_name'] ?? '')),
            'db_user' => trim((string) ($_POST['db_user'] ?? '')),
            'db_pass' => (string) ($_POST['db_pass'] ?? ''),
        ];
        try {
            $pdo = new PDO(sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $cfg['db_host'], $cfg['db_port'], $cfg['db_name']),
                $cfg['db_user'], $cfg['db_pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $pdo->query('SELECT 1');
            $php = "<?php\nreturn " . var_export($cfg, true) . ";\n";
            if (file_put_contents($configFile, $php) === false) throw new RuntimeException('Could not write config/config.php (check permissions).');
            $msg = 'Connected to MySQL and wrote config/config.php. Tables are created automatically on first load (or import database/schema.sql). Now DELETE public/install.php, open the site and register — the first user becomes admin.';
        } catch (Throwable $ex) {
            $err = 'Install failed: ' . $ex->getMessage();
        }
    }
}
?><!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Install · <?= htmlspecialchars($def['app_name']) ?></title><link rel="stylesheet" href="assets/style.css"></head><body>
<main class="wrap"><h1>Install <?= htmlspecialchars($def['app_name']) ?></h1>
<?php if ($msg): ?><div class="alert"><?= htmlspecialchars($msg) ?></div><?php endif; ?>
<?php if ($err): ?><div class="alert err"><?= htmlspecialchars($err) ?></div><?php endif; ?>
<div class="card"><h2>Environment checks</h2><table>
<?php foreach ($checks as $k => $ok): ?><tr><td><?= htmlspecialchars($k) ?></td><td><?= $ok ? 'OK' : '<strong>missing</strong>' ?></td></tr><?php endforeach; ?>
</table></div>
<div class="card narrow"><h2>Production (MySQL)</h2>
<form method="post"><input type="hidden" name="mode" value="mysql">
<label>App name (placeholder brand)<input name="app_name" value="<?= htmlspecialchars($def['app_name']) ?>"></label>
<label>Base URL (https://your-domain)<input name="base_url" placeholder="https://example.com"></label>
<label>DB host<input name="db_host" value="localhost"></label>
<label>DB port<input name="db_port" type="number" value="3306"></label>
<label>DB name<input name="db_name" required></label>
<label>DB user<input name="db_user" required></label>
<label>DB password<input name="db_pass" type="password"></label>
<button class="btn" type="submit">Connect &amp; write config</button></form></div>
<div class="card narrow"><h2>Demo (SQLite)</h2>
<p>No config needed — the app runs on <code>storage/demo.sqlite</code> with a DEMO banner. Sample data only.</p>
<form method="post"><input type="hidden" name="mode" value="demo"><button class="btn ghost" type="submit">Use demo mode</button></form></div>
<p class="muted"><strong>Delete public/install.php after installing.</strong></p>
</main></body></html>
