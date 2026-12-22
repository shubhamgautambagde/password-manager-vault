<?php
/* Copy to config/config.php (or run public/install.php), then delete install.php.
   Without config.php the app runs in DEMO mode on local SQLite — never store
   real passwords in demo mode or on a non-HTTPS deployment. */
return [
    'app_name' => 'VaultKeep',              // placeholder brand — rename freely
    'base_url' => 'https://example.com',    // HTTPS required in production (WebCrypto secure context)
    'app_key' => 'change-me-random-string', // salts IP hashes in login attempts
    'db_host' => 'localhost',
    'db_port' => 3306,
    'db_name' => 'online_password_manager',
    'db_user' => 'db_user',
    'db_pass' => 'db_password',
    // Email/SMTP, breach checking (HIBP) and payments are NOT connected in
    // this build. Account password reset cannot recover the vault. See README.
];
