<div align="center">

# 🛡️ VaultKeep — Password Manager Vault

**A zero-knowledge password vault: items are encrypted in the browser with AES-GCM and the server stores ciphertext only — it cannot read your passwords.**

[![PHP](https://img.shields.io/badge/PHP-8.3%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![MySQL](https://img.shields.io/badge/MySQL-8-4479A1?logo=mysql&logoColor=white)](https://www.mysql.com/)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-Open%20in%20browser-14b8a6)](https://shubhamgautambagde.github.io/password-manager-vault/demo/)

### 🚀 [Live Demo →](https://shubhamgautambagde.github.io/password-manager-vault/demo/)

*Interactive browser demo — every tool works client-side with clearly labeled sample data and honest simulations where a server is required. The full app is Core PHP + MySQL for your own hosting.*

</div>

---


## ✨ Features

- **Zero-knowledge encryption** — random 256-bit vault key (AES-GCM) wrapped by a key derived from your master password (PBKDF2-HMAC-SHA256, ≥310,000 iterations); the master password never reaches the server
- **Two separate secrets** — the account password logs you in; the vault master password unlocks the vault. Account reset restores login only and cannot recover the vault
- **Recovery key** — a random 256-bit key shown once at setup that wraps the vault key a second time; store it offline, rotate it from Security settings
- **Encrypted items** — title/username/password/URL/notes/folder/favorite/TOTP secret are one JSON blob encrypted with a fresh IV per save; the API rejects any plaintext fields with HTTP 422
- **Client-side everything after unlock** — search/filter/sort, folders, favorites, show/hide, copy with a 30-second clipboard auto-clear attempt, URL open
- **Generator + strength meter** — length, character classes, pronounceable option, entropy estimate
- **TOTP codes** — HMAC-SHA1 (RFC 4226/6238) with a 30-second countdown, computed client-side
- **Weak/reused report** computed locally after unlock; **encrypted backup export/import** (replace, or merge with the same vault key); change master password by re-wrapping; auto-lock (1/5/15/30 min/never) + manual lock

### 🛡️ Platform (all apps in this series)
- **Auth** — register/login/logout with `password_hash`, session rotation, login rate limiting; the first registered user becomes admin
- **Admin panel** — user management, moderation, plans, and an audit log
- Landing / features / pricing (sample) / FAQ pages; privacy and terms are placeholders marked for owner review
- **No framework, no Composer, no CDN** — Core PHP, PDO prepared statements, CSRF on all POSTs, output escaping, vanilla CSS/JS

## 🛠 Tech Stack

| Layer | Technology |
|---|---|
| Backend | Core PHP 8.3 (8.1+ works), no framework, no Composer |
| Database | MySQL 8 via PDO prepared statements (InnoDB / utf8mb4) |
| Demo fallback | Labeled SQLite demo when `config/config.php` is absent |
| Frontend | Vanilla HTML/CSS/JS (no CDN) |
| Hosting | cPanel / shared hosting friendly |

## 💰 Pricing (sample — owner-editable)

| Plan | Price | Includes |
|---|---:|---|
| Free (sample) | ₹0/month | Private vault · generator + TOTP · encrypted backup |
| Premium (sample) | ₹149/month | More storage/devices · priority support |
| Team (sample) | ₹499/user/month | Team vaults (after security review) |

> Sample pricing only. **No payment gateway is connected** — nothing can be purchased online in this build; an admin assigns plans manually until the owner connects a gateway and sets real prices.

## 📦 Installation

### Quick demo (no MySQL needed)

```bash
php -S localhost:1831 -t public
```

Without `config/config.php` the app runs a clearly bannered **SQLite demo** with sample data. Register the first account to become admin.

### Production (cPanel / shared hosting)

1. Select **PHP 8.3+** with `pdo_mysql`, `openssl`, `mbstring`, `fileinfo` (plus `zip` where noted below). Create a MySQL database and a least-privilege user.
2. Upload the project; point the domain/subdomain document root at `public/` if possible (the root `.htaccess` is a shared-hosting fallback).
3. Open `public/install.php`, enter the database details, then **delete `public/install.php` afterwards**. Manual alternative: import `database/schema.sql` and copy `config/config.example.php` to `config/config.php` with real credentials (tables also auto-create on boot).
4. Enable HTTPS, register the first account (admin), and replace the sample pricing and privacy/terms placeholders before launch.
5. **HTTPS is mandatory** — WebCrypto requires a secure context. Optional daily cron prunes reset tokens/login attempts and never touches vault ciphertext.

## 🧪 Demo vs Full App — Honest Limits

| | Browser demo (`demo/`) | Full PHP app |
|---|---|---|
| Vault contents | **Fictional sample data, memory only — never enter real passwords** | Your real vault, encrypted client-side, ciphertext on the server |
| Generator / TOTP / health report | Fully working in the browser | Same, on your unlocked vault |
| Breach checking (Have I Been Pwned) | Labeled not connected | **Not connected** — no lookup is performed or claimed |
| Secure sharing / team vaults | Not implemented | Deliberately omitted pending expert security review |
| Email / payments | Not connected | Not connected — sample pricing; nothing can be purchased |

The MySQL path uses the same portable PDO code as the tested SQLite demo; it was not live-tested against a MySQL server in the build environment.

## 📁 Project Structure

```text
.gitignore
.htaccess
README.md
app/bootstrap.php
app/definition.php
app/lib.php
config/config.example.php
database/schema.sql
demo/index.html
public/assets/app.js
public/assets/style.css
public/assets/vault-core.js
public/index.php
public/install.php
scripts/cron.php
storage/.gitkeep
storage/logs/.gitkeep
storage/private/.gitkeep
tests/run.php
tests/vault.test.js
```

## 🔐 Security

- Server/DB compromise yields emails, password hashes, salts, iteration counts, wrapped keys, and ciphertext — offline guessing is slowed by PBKDF2 ≥310k, so use a long master password
- Admins see account metadata and item counts only; no item view exists. The API rejects plaintext payloads (HTTP 422)
- **HTTPS is required in production** (WebCrypto needs a secure context; without TLS an attacker could tamper with the served JS)
- Strict CSP (`default-src 'self'`, no inline scripts), HttpOnly + SameSite=Lax cookies, CSRF on every POST/API call, login rate limiting, `Cache-Control: no-store` on vault/API responses
- Honest caveat: like every web vault, XSS on this origin could capture the master password at unlock. Mitigations: no third-party scripts, strict CSP, `textContent`-only rendering. An independently audited design and native/extension client are recommended before high-risk use
- No live `config.php` or secrets in this repo; `.gitignore` blocks config, SQLite demo DB, private storage, and logs

## 🧪 Tests

`php tests/run.php` plus the Node suite `tests/vault.test.js` — crypto round-trips, wrap/unwrap, wrong-password failure, generator shape, TOTP vectors, plaintext-payload rejection, backup replace/merge rules, ownership. Run them before deploying changes; both suites exit non-zero on failure.

## 🗺 Roadmap / Owner Setup

- [ ] Set real pricing and connect a payment gateway with verified webhooks
- [ ] Connect an SMTP sender for password-reset and notification email
- [ ] Replace placeholder brand, privacy, and terms with reviewed text
- [ ] Serve over HTTPS and delete `public/install.php` after installing

---

<div align="center">

**Built by Shubham Bagde** · Pixelio, Nagpur

</div>
