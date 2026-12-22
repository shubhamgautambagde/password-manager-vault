<?php
return [
    'app_name' => 'VaultKeep',
    'tagline' => 'Zero-knowledge password vault — encrypted in your browser, unreadable by the server.',
    'nav' => [['dashboard', 'Dashboard'], ['vault', 'Vault']],
    'tables' => [
        // Only wrapped-key material lives here. The master password and the raw
        // vault key NEVER reach the server.
        "CREATE TABLE IF NOT EXISTS vaults (id {ID}, user_id INT NOT NULL UNIQUE, salt VARCHAR(64) NOT NULL, iterations INT NOT NULL, wrapped_key TEXT NOT NULL, wrapped_iv VARCHAR(64) NOT NULL, verifier_ct TEXT NOT NULL, verifier_iv VARCHAR(64) NOT NULL, recovery_wrapped TEXT NOT NULL, recovery_iv VARCHAR(64) NOT NULL DEFAULT '', created_at VARCHAR(19) NOT NULL, updated_at VARCHAR(19) NOT NULL)",
        // Ciphertext only: title/username/password/URL/notes/folder/favorite/TOTP
        // are inside the encrypted JSON blob. Server sees id, size, timestamps.
        "CREATE TABLE IF NOT EXISTS vault_items (id {ID}, user_id INT NOT NULL, ciphertext TEXT NOT NULL, iv VARCHAR(64) NOT NULL, created_at VARCHAR(19) NOT NULL, updated_at VARCHAR(19) NOT NULL)",
    ],
];
