# Vault

Static client-side encryption app with **in-browser SQLite (`sql.js` WebAssembly)** — no backend server, no ARR proxy, and no Node.js background service required.

## Build (Node 18+)
    npm install
    npm run build
    npm test
A prebuilt `dist` folder (including self-hosted `dist/vendor/sql-wasm-browser.js` and `.wasm`) is included.

## Deploy to IIS 10 (`https://localhost/vault/`)
No ARR, ASP.NET Core Module, or Node service is needed — only IIS **Static Content** (and **URL Rewrite** for the HTTPS redirect).

Run [deploy-iis.ps1](deploy-iis.ps1) from an **Administrator PowerShell** prompt:
    powershell -ExecutionPolicy Bypass -File .\deploy-iis.ps1
It backs up the existing `/vault/` files and IIS config to `C:\ProgramData\Vault\backups\<timestamp>\`, copies `dist\` into the web root (e.g. `C:\inetpub\wwwroot\vault`), and sets read-only NTFS permissions for the application pool.

Manual deploy: copy the contents of `dist\` into your IIS folder (e.g. `C:\inetpub\wwwroot\vault`), use an application pool set to **"No Managed Code"**, and grant it read-only access.

## SQLite Storage & Settings
- SQLite runs locally in the browser using `sql.js` (WebAssembly) and stores a real SQLite 3 database in **IndexedDB** by default.
- Open **Settings** to:
  - **Open .db file** / **Save as linked .db** — link a real `.db`, `.sqlite`, or `.sqlite3` file on disk in Chromium browsers (Chrome/Edge) via the File System Access API.
  - **Export .db** / **Import .db** — save or load a standard `.db` file in any browser.
  - **Use browser storage** — switch back to IndexedDB storage.
- After reloading a page linked to a disk file, click **Reconnect file** in Settings to re-authorize browser file access.

## Security notes
- AES-256-GCM, PBKDF2-SHA256 (600,000 iterations), fresh random 12-byte IV per encryption.
- New format (`VLT2`): `magic(4) | iv(12) | ciphertext+tag`. The salt is **exact 12 plain-text printable ASCII characters**, entered by the user (with an optional unbiased random `Generate` button), and is **never** embedded in the output or stored in SQLite.
- SQLite table `encryptions` stores only `id`, `label`, `encryption`, and `encrypted_at`. Existing SQLite files with a mismatched `encryptions` schema or non-SQLite headers are rejected.
- Password/private key and salt are never stored anywhere.
- Legacy `VLT1` payloads (embedded 16-byte salt) can still be decrypted locally and are rejected from being saved into SQLite.
- Anyone who can modify files on the server can steal passwords/salts entered into the page, so restrict write access tightly.
