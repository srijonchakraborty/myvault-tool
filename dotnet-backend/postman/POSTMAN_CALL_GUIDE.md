# Mr. Vault — Postman Endpoint Call Guide (`.NET 10` Proxy + Blocks OS Functions)

This guide walks through starting [MrVault.Api](../MrVault.Api/Program.cs), importing the Postman collection & environment, authenticating requests, and calling every Mr. Vault endpoint.

---

## 1. Quick Start

1. **Start the `.NET` API locally** (in an interactive terminal outside any sandbox):
   ```powershell
   dotnet run --project dotnet-backend/MrVault.Api --launch-profile http
   ```
   - HTTP base URL: `http://localhost:5018`
   - HTTPS base URL (`--launch-profile https`): `https://localhost:7152`

2. **Import into Postman:**
   - Collection: [MrVault.Api.postman_collection.json](./MrVault.Api.postman_collection.json)
   - Environment: [MrVault.Local.postman_environment.json](./MrVault.Local.postman_environment.json) *(or your generated gitignored `MrVault.Local.secret.postman_environment.json` from [call-vault-endpoint.ps1](./call-vault-endpoint.ps1))*

3. **Set Authentication Token (`bearerToken`):**
   - **Option A — Browser User JWT (Required for Keystore, Encrypt/Decrypt, Entries, Files, Shares, Teams, Super-Admin):**
     1. Sign in at `https://dxtabn-exboa.slsblx.com`.
     2. Open DevTools (`F12`) -> **Network** -> select any `vault/*` call to `os.seliseblocks.com` -> copy the Bearer JWT from the `Authorization` header into `bearerToken` (and optional `refreshToken` for automatic refresh).
   - **Option B — M2M `client_credentials` (Development M2M smoke checks only):**
     Run **`01. Health & Auth -> POST Exchange M2M Token`** (requires `Blocks:ClientId` & `Blocks:ClientSecret` set via `dotnet user-secrets`). Note that `client_credentials` tokens lack a `userId` claim and only work on `vault/salt/generate` and `vault/mfa/status`.

See [TOKEN_SCRIPTS.md](./TOKEN_SCRIPTS.md) for copy-pasteable `Pre-request` and `Tests` scripts that auto-store `bearerToken`, `refreshToken`, `tokenExpiresAt`, and Vault IDs.

---

## 2. Standard Request Order (Happy Path)

1. **`GET /api/health`** -> confirms `ok: true` and `Blocks:TenantId`.
2. **`GET /api/endpoints`** -> lists all 44 routes exposed by `MrVault.Api`.
3. **`POST /api/vault/salt/generate`** -> generates a 12-char CSPRNG salt and saves `{{salt}}`.
4. **`POST /api/vault/keys/generate`** -> creates an envelope-sealed X-Wing keypair (`{{keyPairId}}`).
5. **`POST /api/vault/encrypt`** -> encrypts plaintext + `{{salt}}` + `{{keyPairId}}` into `VLTQ` (`{{entryId}}`).
6. *(When `MFA_STEP_UP_ENABLED=true`)* Request & verify step-up grant:
   - **`POST /api/vault/mfa/challenge`** (`purpose`, `resourceId`, `mfaType: 2`) -> captures `{{challengeId}}`
   - **`POST /api/vault/mfa/verify`** (`challengeId`, `verificationCode`) -> captures single-use `{{stepUpToken}}`
7. **`POST /api/vault/decrypt`** -> pass `entryId` + `password` + `salt` + `stepUpToken`.

---

## 3. Complete Endpoint Catalog (`44` Routes)

### 01. Health & Auth (`5` routes)

| Method & Path | Auth Needed | Body Example |
|---|---|---|
| `GET /api/health` | None | N/A |
| `GET /api/endpoints` | None | N/A |
| `GET /api/auth/token/status` | None | N/A |
| `POST /api/auth/token` | None (body/user-secrets) | `{"grantType":"refresh_token","refreshToken":"{{refreshToken}}","clientId":"{{oidcClientId}}"}` |
| `POST /api/auth/token/test` | Bearer or M2M | `{}` |

### 02. Salt & MFA Step-Up (`4` routes)

| Route | Purpose | Sample Request Body |
|---|---|---|
| `POST /api/vault/salt/generate` | 12-char backend CSPRNG salt | `{}` |
| `POST /api/vault/mfa/status` | Step-up enabled state & supported purposes | `{"action":"status"}` |
| `POST /api/vault/mfa/challenge` | Start TOTP (`1`) or Email OTP (`2`) challenge | `{"action":"challenge","purpose":"entry_access","resourceId":"{{entryId}}","mfaType":2}` |
| `POST /api/vault/mfa/verify` | Verify OTP/TOTP -> single-use `stepUpToken` | `{"action":"verify","challengeId":"{{challengeId}}","verificationCode":"123456"}` |

### 03. PQC Keystore (`7` routes)

| Route | Sample Request Body | Notes |
|---|---|---|
| `POST /api/vault/keys/list` | `{"action":"list","teamId":""}` | Empty `teamId` lists personal + accessible team keys |
| `POST /api/vault/keys/generate` | `{"action":"generate","label":"Postman PQC Key","passphrase":"optional-12-plus-pass"}` | Stores sealed envelope in `mr_vault_key_envelopes` |
| `POST /api/vault/keys/import` | `{"action":"import","label":"Imported","publicKeyJson":"...","secretKeyJson":"..."}` | Validates X-Wing keypair match server-side |
| `POST /api/vault/keys/code/request` | `{"action":"request-code","keyPairId":"{{keyPairId}}","operation":"download_zip"}` | Emails 6-digit code (`download_zip` or `send_zip_email`) |
| `POST /api/vault/keys/export` | `{"action":"export","keyPairId":"{{keyPairId}}","codeId":"{{codeId}}","verificationCode":"123456","stepUpToken":"{{stepUpToken}}"}` | Requires `key_export` MFA step-up when enabled |
| `POST /api/vault/keys/send-email` | `{"action":"send-email","keyPairId":"{{keyPairId}}","recipientEmail":"user@example.com","codeId":"{{codeId}}","verificationCode":"123456"}` | Emails `VaultKeyPairEmailShare` claim link |
| `POST /api/vault/keys/revoke` | `{"action":"revoke","keyPairId":"{{keyPairId}}"}` | Prevents future encryptions with revoked key |

### 04. VLTQ Encrypt & Decrypt (`2` routes)

- `POST /api/vault/encrypt`: `{"plaintext":"Secret text","saveLabel":"Note 1","password":"strong-12-plus-password","salt":"{{salt}}","keyPairId":"{{keyPairId}}"}`
- `POST /api/vault/decrypt`: `{"entryId":"{{entryId}}","password":"strong-12-plus-password","salt":"{{salt}}","stepUpToken":"{{stepUpToken}}"}`

### 05. Saved Entries & Private Files (`7` routes)

- `POST /api/vault/entries/list`: `{"action":"list","query":"","teamId":""}`
- `POST /api/vault/entries/get`: `{"action":"get","entryId":"{{entryId}}","stepUpToken":"{{stepUpToken}}"}`
- `POST /api/vault/entries/delete`: `{"action":"delete","entryId":"{{entryId}}"}`
- `POST /api/vault/files/list`: `{"action":"list","query":"","teamId":""}`
- `POST /api/vault/files/upload`: `{"action":"upload","fileName":"doc.txt.vault","encryptedBase64":"...","keyPairId":"{{keyPairId}}"}`
- `POST /api/vault/files/download`: `{"action":"download","vaultFileId":"{{fileId}}","stepUpToken":"{{stepUpToken}}"}`
- `POST /api/vault/files/delete`: `{"action":"delete","vaultFileId":"{{fileId}}"}`

### 06. Email Magic-Link Sharing (`5` routes)

- `POST /api/vault/share/list`: `{"action":"list"}`
- `POST /api/vault/share/create`: `{"action":"create","resourceType":"entry","resourceId":"{{entryId}}","recipientEmail":"user@example.com","expiresInHours":24,"maxUses":1,"sendEmail":true,"templatePurpose":"VaultCustomLinkShare"}`
- `POST /api/vault/share/inspect`: `{"action":"inspect","magicToken":"{{magicToken}}"}`
- `POST /api/vault/share/claim`: `{"action":"claim","magicToken":"{{magicToken}}","stepUpToken":"{{stepUpToken}}"}`
- `POST /api/vault/share/revoke`: `{"action":"revoke","shareId":"{{shareId}}"}`

### 07. Teams & Org Directory (`9` routes)

- `POST /api/vault/teams/list`: `{"action":"list"}`
- `POST /api/vault/teams/get`: `{"action":"get","teamId":"{{teamId}}"}`
- `POST /api/vault/teams/create`: `{"action":"create","name":"Blue Team","description":"Shared vault","visibility":"private"}`
- `POST /api/vault/teams/update`: `{"action":"update","teamId":"{{teamId}}","description":"Updated","visibility":"org"}`
- `POST /api/vault/teams/archive`: `{"action":"archive","teamId":"{{teamId}}"}`
- `POST /api/vault/teams/members/add`: `{"action":"members/add","teamId":"{{teamId}}","email":"teammate@example.com","role":"editor"}`
- `POST /api/vault/teams/members/role`: `{"action":"members/role","teamId":"{{teamId}}","userId":"{{targetUserId}}","role":"viewer"}`
- `POST /api/vault/teams/members/remove`: `{"action":"members/remove","teamId":"{{teamId}}","userId":"{{targetUserId}}"}`
- `POST /api/vault/teams/directory`: `{"action":"directory","search":""}`

### 08. Super-Admin Governance (`4` routes, `vault-super-admin` + `Default` Org)

- `POST /api/vault/super/users/list`: `{"action":"users/list","search":""}`
- `POST /api/vault/super/users/deactivate`: `{"action":"users/deactivate","userId":"{{targetUserId}}","reason":"Policy hold"}`
- `POST /api/vault/super/users/activate`: `{"action":"users/activate","userId":"{{targetUserId}}","reason":"Review cleared"}`
- `POST /api/vault/super/users/delete`: `{"action":"users/delete","userId":"{{targetUserId}}","reason":"Offboarded"}`

### 09. Audit Trail (`1` route)

- `POST /api/vault/audit/list`: `{"teamId":""}`

---

## 4. Common Status Codes

| Code | Meaning | Action |
|---|---|---|
| `401 FN_NO_TOKEN` | Missing/expired `bearerToken` | Set `bearerToken` or `refreshToken` in Postman environment |
| `403 VAULT_ACCOUNT_DISABLED` | Account deactivated or deleted by Super Admin | Blocked immediately across all Vault functions |
| `403 VAULT_SUPER_ADMIN_REQUIRED` | Caller lacks `vault-super-admin` | Use a Super-Admin JWT in Default Org |
| `400 VAULT_DEFAULT_ORG_REQUIRED` | Global `deactivate`/`activate`/`delete` called outside `default` org | Switch active organization back to `default` |
| `503 FN_WAKING` | Free-plan Functions pod is cold-starting | `BlocksFunctionsClient` automatically retries up to 90s |
