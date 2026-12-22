<?php
declare(strict_types=1);
/* Tests: php tests/run.php — PHP API tests (temp SQLite) + Node crypto tests
   (tests/vault.test.js, requires node). Non-zero exit on any failure. */
$tmp = sys_get_temp_dir() . '/vault040-test-' . getmypid() . '.sqlite';
@unlink($tmp);
putenv('APP_SQLITE_PATH=' . $tmp);
require dirname(__DIR__) . '/app/bootstrap.php';
require APP_ROOT . '/app/lib.php';

$pass = 0; $fail = 0;
function ok(bool $cond, string $label): void {
    global $pass, $fail;
    if ($cond) { $pass++; echo "ok - $label\n"; }
    else { $fail++; echo "FAIL - $label\n"; }
}
function eq($a, $b, string $label): void { ok($a === $b, $label . ($a === $b ? '' : ' (got ' . var_export($a, true) . ', want ' . var_export($b, true) . ')')); }
$b64 = fn(int $n) => base64_encode(random_bytes($n));
$record = fn() => ['salt' => $b64(16), 'iterations' => 310000, 'wrappedKey' => $b64(48), 'wrappedIv' => $b64(12),
    'verifierCt' => $b64(37), 'verifierIv' => $b64(12), 'recoveryWrapped' => $b64(48), 'recoveryIv' => $b64(12)];

$pdo = db();
foreach ([['Owner', 'owner@example.com', 'admin'], ['Other', 'other@example.com', 'user']] as [$n, $e, $role])
    $pdo->prepare('INSERT INTO users(name,email,pass_hash,role,created_at) VALUES(?,?,?,?,?)')
        ->execute([$n, $e, password_hash('password123', PASSWORD_DEFAULT), $role, now()]);
$uid = 1; $uid2 = 2;

/* setup validation */
[$st, $pl] = api_vault_setup($pdo, $uid, array_merge($record(), ['iterations' => 1000]));
eq($st, 422, 'setup with iterations below 310k rejected');
[$st] = api_vault_setup($pdo, $uid, array_merge($record(), ['masterPassword' => 'hunter2hunter2']));
eq($st, 422, 'setup containing masterPassword field rejected (plaintext guard)');
[$st] = api_vault_setup($pdo, $uid, array_merge($record(), ['salt' => 'not!!base64']));
eq($st, 422, 'setup with invalid base64 salt rejected');
$rec = $record();
[$st, $pl] = api_vault_setup($pdo, $uid, $rec);
eq($st, 201, 'vault setup accepted with wrapped-key material only');
eq($pl['vault']['iterations'], 310000, 'iterations stored');
ok($pl['vault']['hasRecovery'], 'recovery wrap stored');
[$st] = api_vault_setup($pdo, $uid, $record());
eq($st, 409, 'second vault setup refused');

/* items: ciphertext only */
$marker = 'PLAINTEXT-MARKER-040';
$ct = base64_encode(random_bytes(120)); $iv = $b64(12);
[$st] = api_item_create($pdo, $uid, ['ciphertext' => $ct, 'iv' => $iv, 'title' => 'Bank', 'password' => $marker]);
eq($st, 422, 'item with plaintext title/password fields rejected');
[$st] = api_item_create($pdo, $uid, ['ciphertext' => $ct, 'iv' => $b64(16)]);
eq($st, 422, 'item with wrong IV length rejected');
[$st, $pl] = api_item_create($pdo, $uid, ['ciphertext' => $ct, 'iv' => $iv]);
eq($st, 201, 'ciphertext item created');
$itemId = $pl['item']['id'];
[$st, $pl] = api_vault_get($pdo, $uid);
eq($pl['items'][0]['ciphertext'], $ct, 'ciphertext fetched back identical');
ok(!str_contains(json_encode($pl), $marker), 'vault GET response contains no plaintext marker');
$dbBytes = (string) file_get_contents($tmp);
ok(!str_contains($dbBytes, $marker), 'database file contains no plaintext marker');

/* ownership */
[$st] = api_item_update($pdo, $uid2, ['id' => $itemId, 'ciphertext' => $b64(80), 'iv' => $b64(12)]);
eq($st, 404, 'other user cannot update item (ownership)');
[$st] = api_item_delete($pdo, $uid2, ['id' => $itemId]);
eq($st, 404, 'other user cannot delete item (ownership)');
[$st, $pl] = api_vault_get($pdo, $uid2);
eq($pl['vault'], null, 'other user has no vault / sees nothing of owner');
eq(count($pl['items']), 0, 'other user item list empty');
$ct2 = base64_encode(random_bytes(90));
[$st] = api_item_update($pdo, $uid, ['id' => $itemId, 'ciphertext' => $ct2, 'iv' => $b64(12)]);
eq($st, 200, 'owner can update item ciphertext');

/* rewrap + recovery rotation */
$newWrap = ['salt' => $b64(16), 'iterations' => 600000, 'wrappedKey' => $b64(48), 'wrappedIv' => $b64(12)];
[$st, $pl] = api_vault_rewrap($pdo, $uid, $newWrap);
eq($st, 200, 'master-password rewrap accepted');
eq($pl['vault']['iterations'], 600000, 'rewrap stores new iterations');
eq($pl['vault']['wrappedKey'], $newWrap['wrappedKey'], 'rewrap stores new wrapped key');
[$st, $pl] = api_vault_get($pdo, $uid);
eq($pl['items'][0]['ciphertext'], $ct2, 'items untouched by rewrap');
[$st] = api_recovery_set($pdo, $uid, ['recoveryWrapped' => $b64(48), 'recoveryIv' => $b64(12)]);
eq($st, 200, 'recovery wrap rotation accepted');

/* backup export/import */
[$st, $backup] = api_backup_export($pdo, $uid);
eq($st, 200, 'backup export ok');
eq($backup['format'], 'vaultkeep-backup-v1', 'backup format tag');
ok(!str_contains(json_encode($backup), $marker), 'backup contains no plaintext marker');
ok(!isset($backup['items'][0]['title']), 'backup items have no title field');
[$st] = api_backup_import($pdo, $uid2, ['mode' => 'replace', 'backup' => $backup]);
eq($st, 422, 'import without confirm rejected');
[$st, $pl] = api_backup_import($pdo, $uid2, ['mode' => 'replace', 'confirm' => true, 'backup' => $backup]);
eq($st, 200, 'backup import (replace) into other account');
eq($pl['imported'], 1, 'imported item count');
[$st, $pl] = api_vault_get($pdo, $uid2);
eq($pl['items'][0]['ciphertext'], $ct2, 'imported ciphertext identical');
/* merge: same wrapped key works, different key refused */
[$st, $pl] = api_backup_import($pdo, $uid2, ['mode' => 'merge', 'confirm' => true, 'backup' => $backup]);
eq($st, 200, 'merge with same vault key accepted');
$foreign = $backup; $foreign['vault']['wrappedKey'] = $b64(48);
[$st] = api_backup_import($pdo, $uid2, ['mode' => 'merge', 'confirm' => true, 'backup' => $foreign]);
eq($st, 409, 'merge with different vault key refused with explanation');
$evil = $backup; $evil['items'][0]['password'] = $marker;
[$st] = api_backup_import($pdo, $uid2, ['mode' => 'replace', 'confirm' => true, 'backup' => $evil]);
eq($st, 422, 'backup containing plaintext field rejected');

/* stats + CSRF helper */
$stats = vault_stats($pdo, $uid);
ok($stats['has_vault'] && $stats['items'] === 1 && $stats['ciphertext_bytes'] > 0, 'vault stats from real data');
$_SESSION = [];
$tok = csrf_token();
ok(csrf_ok($tok) && !csrf_ok('wrong') && !csrf_ok(null), 'CSRF token check');
ok(login_rate_limited($pdo, 'nobody@example.com') === false, 'rate limiter quiet for fresh email');

@unlink($tmp);
echo "\nPHP: $pass passed, $fail failed\n";

/* Node crypto tests */
$node = trim((string) shell_exec('command -v node'));
if ($node === '') {
    echo "FAIL - node not found; crypto tests (tests/vault.test.js) not run\n";
    exit(1);
}
$out = [];
$code = 0;
exec('node ' . escapeshellarg(APP_ROOT . '/tests/vault.test.js') . ' 2>&1', $out, $code);
echo implode("\n", $out) . "\n";
if ($code !== 0) $fail++;
echo "\nTOTAL: PHP $pass passed; node suite " . ($code === 0 ? 'passed' : 'FAILED') . "\n";
exit($fail > 0 ? 1 : 0);
