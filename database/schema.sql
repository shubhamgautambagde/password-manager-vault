-- 040 Online Password Manager — MySQL 8 / InnoDB / utf8mb4
-- ZERO-KNOWLEDGE: vault tables hold wrapped keys + ciphertext ONLY.
-- Master passwords and plaintext items never reach the server.
SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE,
  pass_hash VARCHAR(255) NOT NULL,
  role VARCHAR(20) NOT NULL DEFAULT 'user',
  is_active INT NOT NULL DEFAULT 1,
  created_at VARCHAR(19) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS password_resets (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL, token_hash VARCHAR(64) NOT NULL,
  expires_at VARCHAR(19) NOT NULL, used_at VARCHAR(19) NULL,
  created_at VARCHAR(19) NOT NULL, INDEX idx_reset_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS login_attempts (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(190) NOT NULL, ip_hash VARCHAR(64) NOT NULL,
  success INT NOT NULL DEFAULT 0, created_at VARCHAR(19) NOT NULL,
  INDEX idx_attempts (email, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_logs (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT NULL, action VARCHAR(80) NOT NULL,
  detail VARCHAR(255) NOT NULL DEFAULT '', created_at VARCHAR(19) NOT NULL,
  INDEX idx_audit_time (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Wrapped-key material only: salt, PBKDF2 iterations, AES-GCM-wrapped vault
-- key (+IV), encrypted verifier, optional recovery-key wrap (+IV).
CREATE TABLE IF NOT EXISTS vaults (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL UNIQUE,
  salt VARCHAR(64) NOT NULL, iterations INT NOT NULL,
  wrapped_key TEXT NOT NULL, wrapped_iv VARCHAR(64) NOT NULL,
  verifier_ct TEXT NOT NULL, verifier_iv VARCHAR(64) NOT NULL,
  recovery_wrapped TEXT NOT NULL, recovery_iv VARCHAR(64) NOT NULL DEFAULT '',
  created_at VARCHAR(19) NOT NULL, updated_at VARCHAR(19) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Ciphertext only. Title/username/password/URL/notes/folder/favorite/TOTP
-- live inside the encrypted JSON blob; server sees id, size, timestamps.
CREATE TABLE IF NOT EXISTS vault_items (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL, ciphertext TEXT NOT NULL, iv VARCHAR(64) NOT NULL,
  created_at VARCHAR(19) NOT NULL, updated_at VARCHAR(19) NOT NULL,
  INDEX idx_items_user (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
