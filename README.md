# Vault

Client-side encryption app with a **local Node.js backend**, **physical SQLite database** (via Node's built-in `node:sqlite`), and **login authentication**, served behind **IIS 10 ARR reverse proxy** at `https://localhost/vault/`.

- Encryption/decryption and the 12-character plain-text salt stay strictly in the browser (Web Crypto API) and are never sent to the server.
- SQLite runs on the local Node.js backend (`127.0.0.1:3100`) at a configurable physical disk path — **`C:\ProgramData\Vault\vault.db`** by default.
- Authentication uses `scrypt`-hashed passwords stored separately in `C:\ProgramData\Vault\auth.db`, `HttpOnly` + `Secure` + `SameSite=Strict` session cookies scoped to `/vault/`, CSRF tokens, rate limiting, and account lockout.

## Prerequisites
- Node.js 22.5+ (Node 26 recommended)
- IIS 10 with **URL Rewrite** and **Application Request Routing (ARR) 3.0**:
  ```powershell
  winget install --id Microsoft.IIS.ApplicationRequestRouting --exact
  ```

## Build & Test
```powershell
npm install
npm run build
npm test
```
A prebuilt `dist` folder is included.

## Deploy to IIS (`https://localhost/vault/`)
Run [deploy-iis.ps1](deploy-iis.ps1) from an **Administrator PowerShell** prompt:
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy-iis.ps1
```
What it does:
- Enables IIS ARR proxy (`enabled=true`, `preserveHostHeader=true`).
- Copies backend & compiled UI (`server\`, `dist\`, `package.json`) to `C:\Program Files\Vault`.
- Places **only** `web.config` (reverse proxy) inside `C:\inetpub\wwwroot\vault`.
- Stores mutable data in `C:\ProgramData\Vault\` (restricted to `Administrators` and `SYSTEM`):
  - `config.json` — runtime settings and active `dbPath` (default `C:\ProgramData\Vault\vault.db`)
  - `vault.db` — salt-free `encryptions` SQLite database
  - `auth.db` — user credentials (`scrypt` hashes) and session hashes
  - `initial-admin-password.txt` — one-time generated temporary password (created only on first run, deleted automatically after changing the password)
  - `logs\backend.log` and `backups\<timestamp>\`
- Registers and starts Scheduled Task `MyVaultBackend` (`NT AUTHORITY\SYSTEM`, starts at boot).

## First Login
1. Open `https://localhost/vault/`.
2. Sign in with username **`admin`** and the temporary password in `C:\ProgramData\Vault\initial-admin-password.txt` (Administrator shell: `Get-Content C:\ProgramData\Vault\initial-admin-password.txt`).
3. You are prompted to set a new password (minimum 12 characters). The temporary file is deleted automatically once changed.

## SQLite Storage & Settings
Open **Settings** after signing in to:
- View or change the **physical SQLite file path** (`.db`, `.sqlite`, or `.sqlite3`), with an option to copy the current database to the new path.
- **Export .db** / **Import .db** (validated against SQLite header and the salt-free `encryptions` schema; previous DB is backed up first).
- **Change login password**.

To pass a custom initial DB path during deployment:
```powershell
powershell -ExecutionPolicy Bypass -File .\deploy-iis.ps1 -DbPath "D:\VaultData\vault.db"
```

## Deploy to Vercel + Turso (Free, No Credit Card)
The repo also includes a serverless adapter ([api/index.mjs](api/index.mjs), [server/turso.mjs](server/turso.mjs), and [vercel.json](vercel.json)) so you can host Vault free on **Vercel Hobby** with persistent SQLite storage on **Turso** (libSQL) — no credit card required on either.

1. Create a free database on **Turso** (copy its `libsql://...` URL and create an auth token).
2. Push this repo to GitHub and import it into **Vercel**.
3. Set these **Environment Variables** in Vercel (see [.env.example](.env.example)):
   - `TURSO_DATABASE_URL` — your `libsql://...` database URL
   - `TURSO_AUTH_TOKEN` — your Turso auth token
   - `VAULT_INITIAL_USER` — optional (defaults to `admin`)
   - `VAULT_INITIAL_PASSWORD` — strong temporary password (used once to seed the admin account when `users` is empty; you can remove it after changing your password on first login)
4. Verify **Node.js Version** in Vercel Project Settings is `24.x` or `26.x` (Node 22.5+ is required for `node:sqlite` `.db` export/import).
5. Deploy — Vercel runs `npm run build`, serves `dist/`, and routes `/api/*` to `api/index.mjs`.
6. Open your `https://<project>.vercel.app/`, sign in with `admin` and `VAULT_INITIAL_PASSWORD`, and set a new password (min 12 chars).

> **Note:** On Vercel + Turso, the physical server path editor is hidden in **Settings**, while **Export `.db`** and **Import `.db`** still work with genuine SQLite 3 files (compatible with local IIS Vault; max upload 4 MB on Vercel).

## Security Notes
- **Inner layer (unchanged):** AES-256-GCM, PBKDF2-SHA256 (600,000 iterations), fresh random 12-byte IV per encryption. `VLT2`: `magic(4) | iv(12) | ciphertext+tag`. The 12-character printable ASCII salt is never embedded or stored.
- **Outer layer (optional on `pqc-layered` branch):** `VLTQ` wraps the `VLT2` result using **X-Wing (`ml_kem768_x25519` — hybrid ML-KEM-768 FIPS 203 + X25519 RFC 7748)** via `@noble/post-quantum`, deriving an outer AES-256-GCM key with HKDF-SHA256 bound to the header via AAD.
  - Layout: `"VLTQ"(4) | version(1)=1 | suite(1)=1 | kemCtLen(2)=1120 | kemCt(1120) | iv(12) | AES-256-GCM(outerKey, VLT2_bytes)`.
  - Generate a keypair in the UI (`vault-pqc.pub.json` for encrypting, `vault-pqc.key.json` for decrypting). Private keys stay strictly on your device and are never sent to the server or saved in SQLite.
  - Decrypting `VLTQ` unwraps the outer layer, verifies the inner `VLT2` payload, and then runs standard `VLT2` decryption.
- Existing `VLT2` payloads remain decrypt-compatible and savable; legacy `VLT1` payloads can still be decrypted locally and are rejected from SQLite.
- `vault.db` stores only `id`, `label`, `encryption`, and `encrypted_at`.
- `C:\ProgramData\Vault` and `C:\Program Files\Vault` are restricted to `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`.
