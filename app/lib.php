<?php
declare(strict_types=1);
/* 040 vault API logic. ZERO-KNOWLEDGE: this code only ever handles ciphertext,
   salts, iteration counts and wrapped keys. The master password and plaintext
   items exist only in the browser (public/assets/vault-core.js).
   Every endpoint rejects payloads containing plaintext-looking fields. */

const PLAINTEXT_FIELDS = ['title','username','password','url','notes','note','totp','totp_secret','totpsecret',
    'secret','master_password','masterpassword','master','plaintext','folder','favorite','name','site','login'];
const MIN_ITERATIONS = 310000;
const MAX_ITERATIONS = 2000000;
const MAX_CIPHERTEXT_BYTES = 65536;

function find_plaintext_field($in, string $path = ''): ?string {
    if (!is_array($in)) return null;
    foreach ($in as $k => $v) {
        if (is_string($k) && in_array(strtolower($k), PLAINTEXT_FIELDS, true)) return $path . $k;
        if (is_array($v) && ($hit = find_plaintext_field($v, $path . $k . '.')) !== null) return $hit;
    }
    return null;
}
function b64_decoded_len($s): ?int {
    if (!is_string($s) || $s === '' || strlen($s) > 200000) return null;
    if (!preg_match('#^[A-Za-z0-9+/]+={0,2}$#', $s)) return null;
    $raw = base64_decode($s, true);
    return $raw === false ? null : strlen($raw);
}
function validate_wrapped(array $in): array {
    /* returns [cleanFields|null, error|null] for vault setup / rewrap / import */
    $saltLen = b64_decoded_len($in['salt'] ?? null);
    if ($saltLen === null || $saltLen < 16 || $saltLen > 32) return [null, 'salt must be base64 of 16-32 bytes.'];
    $iter = $in['iterations'] ?? null;
    if (!is_int($iter) || $iter < MIN_ITERATIONS || $iter > MAX_ITERATIONS)
        return [null, 'iterations must be an integer between ' . MIN_ITERATIONS . ' and ' . MAX_ITERATIONS . ' (PBKDF2-HMAC-SHA256).'];
    if (b64_decoded_len($in['wrappedKey'] ?? null) !== 48) return [null, 'wrappedKey must be base64 of 48 bytes (32-byte key + GCM tag).'];
    if (b64_decoded_len($in['wrappedIv'] ?? null) !== 12) return [null, 'wrappedIv must be base64 of 12 bytes.'];
    $out = ['salt' => $in['salt'], 'iterations' => $iter, 'wrapped_key' => $in['wrappedKey'], 'wrapped_iv' => $in['wrappedIv']];
    if (isset($in['verifierCt']) || isset($in['verifierIv'])) {
        $vlen = b64_decoded_len($in['verifierCt'] ?? null);
        if ($vlen === null || $vlen < 17 || $vlen > 256) return [null, 'verifierCt looks invalid.'];
        if (b64_decoded_len($in['verifierIv'] ?? null) !== 12) return [null, 'verifierIv must be base64 of 12 bytes.'];
        $out['verifier_ct'] = $in['verifierCt']; $out['verifier_iv'] = $in['verifierIv'];
    }
    if (!empty($in['recoveryWrapped']) || !empty($in['recoveryIv'])) {
        if (b64_decoded_len($in['recoveryWrapped'] ?? null) !== 48) return [null, 'recoveryWrapped must be base64 of 48 bytes.'];
        if (b64_decoded_len($in['recoveryIv'] ?? null) !== 12) return [null, 'recoveryIv must be base64 of 12 bytes.'];
        $out['recovery_wrapped'] = $in['recoveryWrapped']; $out['recovery_iv'] = $in['recoveryIv'];
    }
    return [$out, null];
}
function vault_row(PDO $pdo, int $uid): ?array {
    return q1($pdo, 'SELECT * FROM vaults WHERE user_id=?', [$uid]);
}
function vault_record_out(?array $v): ?array {
    if (!$v) return null;
    return ['salt' => $v['salt'], 'iterations' => (int) $v['iterations'], 'wrappedKey' => $v['wrapped_key'],
        'wrappedIv' => $v['wrapped_iv'], 'verifierCt' => $v['verifier_ct'], 'verifierIv' => $v['verifier_iv'],
        'hasRecovery' => $v['recovery_wrapped'] !== '', 'recoveryWrapped' => $v['recovery_wrapped'],
        'recoveryIv' => $v['recovery_iv'], 'createdAt' => $v['created_at'], 'updatedAt' => $v['updated_at']];
}
function items_out(PDO $pdo, int $uid): array {
    return array_map(fn($r) => ['id' => (int) $r['id'], 'ciphertext' => $r['ciphertext'], 'iv' => $r['iv'],
        'createdAt' => $r['created_at'], 'updatedAt' => $r['updated_at']],
        q($pdo, 'SELECT * FROM vault_items WHERE user_id=? ORDER BY id', [$uid]));
}
function guard_plaintext(array $in): ?array {
    $hit = find_plaintext_field($in);
    if ($hit !== null) return [422, ['error' => "Refusing payload containing plaintext field '$hit'. Items must be encrypted client-side; the server stores ciphertext only."]];
    return null;
}
function api_vault_get(PDO $pdo, int $uid): array {
    return [200, ['vault' => vault_record_out(vault_row($pdo, $uid)), 'items' => items_out($pdo, $uid)]];
}
function insert_vault(PDO $pdo, int $uid, array $f): void {
    $pdo->prepare('INSERT INTO vaults(user_id,salt,iterations,wrapped_key,wrapped_iv,verifier_ct,verifier_iv,recovery_wrapped,recovery_iv,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)')
        ->execute([$uid, $f['salt'], $f['iterations'], $f['wrapped_key'], $f['wrapped_iv'], $f['verifier_ct'], $f['verifier_iv'],
                   $f['recovery_wrapped'] ?? '', $f['recovery_iv'] ?? '', now(), now()]);
}
function api_vault_setup(PDO $pdo, int $uid, array $in): array {
    if ($g = guard_plaintext($in)) return $g;
    if (vault_row($pdo, $uid)) return [409, ['error' => 'Vault already exists. Delete it first (vault Security section) if you really want to start over — that destroys all items.']];
    [$f, $err] = validate_wrapped($in);
    if ($err) return [422, ['error' => $err]];
    if (!isset($f['verifier_ct'])) return [422, ['error' => 'verifierCt/verifierIv required at setup.']];
    insert_vault($pdo, $uid, $f);
    audit($pdo, $uid, 'vault_created', isset($f['recovery_wrapped']) ? 'with recovery wrap' : 'no recovery wrap');
    return [201, ['vault' => vault_record_out(vault_row($pdo, $uid))]];
}
function validate_item_payload(array $in): array {
    $len = b64_decoded_len($in['ciphertext'] ?? null);
    if ($len === null || $len < 17 || $len > MAX_CIPHERTEXT_BYTES) return [null, 'ciphertext must be base64, 17 bytes to 64 KB decoded.'];
    if (b64_decoded_len($in['iv'] ?? null) !== 12) return [null, 'iv must be base64 of 12 bytes (fresh random IV per item).'];
    return [['ciphertext' => $in['ciphertext'], 'iv' => $in['iv']], null];
}
function api_item_create(PDO $pdo, int $uid, array $in): array {
    if ($g = guard_plaintext($in)) return $g;
    if (!vault_row($pdo, $uid)) return [409, ['error' => 'Set up your vault first.']];
    [$f, $err] = validate_item_payload($in);
    if ($err) return [422, ['error' => $err]];
    $pdo->prepare('INSERT INTO vault_items(user_id,ciphertext,iv,created_at,updated_at) VALUES(?,?,?,?,?)')
        ->execute([$uid, $f['ciphertext'], $f['iv'], now(), now()]);
    $id = (int) $pdo->lastInsertId();
    audit($pdo, $uid, 'item_created', 'id ' . $id);
    return [201, ['item' => ['id' => $id, 'ciphertext' => $f['ciphertext'], 'iv' => $f['iv']]]];
}
function api_item_update(PDO $pdo, int $uid, array $in): array {
    if ($g = guard_plaintext($in)) return $g;
    $id = (int) ($in['id'] ?? 0);
    [$f, $err] = validate_item_payload($in);
    if ($err) return [422, ['error' => $err]];
    if (!q1($pdo, 'SELECT id FROM vault_items WHERE id=? AND user_id=?', [$id, $uid]))
        return [404, ['error' => 'Item not found.']];
    $pdo->prepare('UPDATE vault_items SET ciphertext=?, iv=?, updated_at=? WHERE id=? AND user_id=?')
        ->execute([$f['ciphertext'], $f['iv'], now(), $id, $uid]);
    audit($pdo, $uid, 'item_updated', 'id ' . $id);
    return [200, ['item' => ['id' => $id, 'ciphertext' => $f['ciphertext'], 'iv' => $f['iv']]]];
}
function api_item_delete(PDO $pdo, int $uid, array $in): array {
    $id = (int) ($in['id'] ?? 0);
    $s = $pdo->prepare('DELETE FROM vault_items WHERE id=? AND user_id=?');
    $s->execute([$id, $uid]);
    if ($s->rowCount() === 0) return [404, ['error' => 'Item not found.']];
    audit($pdo, $uid, 'item_deleted', 'id ' . $id);
    return [200, ['deleted' => $id]];
}
function api_vault_rewrap(PDO $pdo, int $uid, array $in): array {
    /* Change master password: client re-wraps the SAME vault key under a new KEK.
       Items are untouched. */
    if ($g = guard_plaintext($in)) return $g;
    if (!vault_row($pdo, $uid)) return [409, ['error' => 'No vault to rewrap.']];
    [$f, $err] = validate_wrapped($in);
    if ($err) return [422, ['error' => $err]];
    $pdo->prepare('UPDATE vaults SET salt=?, iterations=?, wrapped_key=?, wrapped_iv=?, updated_at=? WHERE user_id=?')
        ->execute([$f['salt'], $f['iterations'], $f['wrapped_key'], $f['wrapped_iv'], now(), $uid]);
    audit($pdo, $uid, 'master_password_changed', 'vault key re-wrapped');
    return [200, ['vault' => vault_record_out(vault_row($pdo, $uid))]];
}
function api_recovery_set(PDO $pdo, int $uid, array $in): array {
    if ($g = guard_plaintext($in)) return $g;
    if (!vault_row($pdo, $uid)) return [409, ['error' => 'No vault yet.']];
    if (b64_decoded_len($in['recoveryWrapped'] ?? null) !== 48 || b64_decoded_len($in['recoveryIv'] ?? null) !== 12)
        return [422, ['error' => 'recoveryWrapped (48 bytes) and recoveryIv (12 bytes) required, base64.']];
    $pdo->prepare('UPDATE vaults SET recovery_wrapped=?, recovery_iv=?, updated_at=? WHERE user_id=?')
        ->execute([$in['recoveryWrapped'], $in['recoveryIv'], now(), $uid]);
    audit($pdo, $uid, 'recovery_key_rotated');
    return [200, ['ok' => true]];
}
function api_backup_export(PDO $pdo, int $uid): array {
    $v = vault_row($pdo, $uid);
    if (!$v) return [409, ['error' => 'No vault to export.']];
    $items = items_out($pdo, $uid);
    audit($pdo, $uid, 'backup_exported', count($items) . ' items (ciphertext)');
    return [200, ['format' => 'vaultkeep-backup-v1', 'exportedAt' => now(),
        'info' => 'Encrypted backup. Useless without the vault master password (or recovery key). Contains no plaintext.',
        'vault' => vault_record_out($v), 'items' => $items]];
}
function api_backup_import(PDO $pdo, int $uid, array $in): array {
    if ($g = guard_plaintext($in)) return $g;
    if (empty($in['confirm'])) return [422, ['error' => 'confirm:true required — import can replace your vault.']];
    $mode = $in['mode'] ?? '';
    if (!in_array($mode, ['replace', 'merge'], true)) return [422, ['error' => 'mode must be replace or merge.']];
    $backup = $in['backup'] ?? null;
    if (!is_array($backup) || ($backup['format'] ?? '') !== 'vaultkeep-backup-v1' || !is_array($backup['vault'] ?? null) || !is_array($backup['items'] ?? null))
        return [422, ['error' => 'Not a vaultkeep-backup-v1 file.']];
    [$f, $err] = validate_wrapped($backup['vault']);
    if ($err) return [422, ['error' => 'Backup vault record invalid: ' . $err]];
    if (!isset($f['verifier_ct'])) return [422, ['error' => 'Backup is missing its verifier.']];
    $items = [];
    foreach ($backup['items'] as $it) {
        if (!is_array($it)) return [422, ['error' => 'Backup item malformed.']];
        [$vf, $verr] = validate_item_payload($it);
        if ($verr) return [422, ['error' => 'Backup item invalid: ' . $verr]];
        $items[] = $vf;
    }
    $existing = vault_row($pdo, $uid);
    if ($mode === 'merge' && $existing) {
        // Merging only works if items are encrypted under the same vault key,
        // i.e. the backup's wrapped key is identical to the current one.
        if (!hash_equals($existing['wrapped_key'], $f['wrapped_key']))
            return [409, ['error' => "Cannot merge: backup was encrypted under a different vault key. Use replace (you will need that backup's master password to unlock)."]];
        $pdo->beginTransaction();
        try {
            foreach ($items as $it)
                $pdo->prepare('INSERT INTO vault_items(user_id,ciphertext,iv,created_at,updated_at) VALUES(?,?,?,?,?)')
                    ->execute([$uid, $it['ciphertext'], $it['iv'], now(), now()]);
            $pdo->commit();
        } catch (Throwable $ex) { $pdo->rollBack(); throw $ex; }
        audit($pdo, $uid, 'backup_imported_merge', count($items) . ' items');
        return [200, ['imported' => count($items), 'mode' => 'merge']];
    }
    $pdo->beginTransaction();
    try {
        $pdo->prepare('DELETE FROM vault_items WHERE user_id=?')->execute([$uid]);
        $pdo->prepare('DELETE FROM vaults WHERE user_id=?')->execute([$uid]);
        insert_vault($pdo, $uid, $f);
        foreach ($items as $it)
            $pdo->prepare('INSERT INTO vault_items(user_id,ciphertext,iv,created_at,updated_at) VALUES(?,?,?,?,?)')
                ->execute([$uid, $it['ciphertext'], $it['iv'], now(), now()]);
        $pdo->commit();
    } catch (Throwable $ex) { $pdo->rollBack(); throw $ex; }
    audit($pdo, $uid, 'backup_imported_replace', count($items) . ' items');
    return [200, ['imported' => count($items), 'mode' => 'replace']];
}
function vault_stats(PDO $pdo, int $uid): array {
    $v = vault_row($pdo, $uid);
    return ['has_vault' => $v !== null, 'has_recovery' => $v !== null && $v['recovery_wrapped'] !== '',
        'items' => (int) qv($pdo, 'SELECT COUNT(*) FROM vault_items WHERE user_id=?', [$uid]),
        'ciphertext_bytes' => (int) qv($pdo, 'SELECT COALESCE(SUM(LENGTH(ciphertext)),0) FROM vault_items WHERE user_id=?', [$uid]),
        'updated_at' => $v['updated_at'] ?? null, 'iterations' => $v ? (int) $v['iterations'] : null];
}
