# Mr. Vault — .NET 10 Backend (`MrVault.Api`)

Standalone ASP.NET Core Minimal API (`net10.0`) demonstrating secure server-to-server communication with the deployed **SELISE Blocks OS Functions** for **Mr. Vault** (`D3624fe80c197453893d2dbc478e8e76d`, `https://os.seliseblocks.com/api/fn/*`).

## How Communication Works

### 1. `.NET Backend` → `Blocks OS Functions` (implemented)
All 11 `vault-*` functions are `visibility: "signed-in"` (per guardrail `G-08`), so callers outside the app must send:
- `x-blocks-key: D3624fe80c197453893d2dbc478e8e76d`
- `Authorization: Bearer <token>`

Two authentication modes are supported:
1. **User Bearer Token Pass-Through (recommended for user-scoped Vault calls):** Send the signed-in user's Blocks JWT to `MrVault.Api`; `BlocksFunctionsClient` forwards it without storing or logging it, preserving owner-only RLS, `requireActiveUser`, org/team checks, and MFA step-up.
2. **Machine-to-Machine `client_credentials` (configured locally via `user-secrets`):** Provision a credential in SELISE Blocks (always `--dry-run` before `--yes`), copy the one-time `itemId` + `clientSecret`, and store them locally with `dotnet user-secrets` (never commit secrets):
   ```powershell
   blocks auth client-credentials save --name "mr-vault-dotnet-be" --active --roles vault-member --dry-run --json
   # Review, then re-run with --yes --json and copy itemId + clientSecret into user-secrets:
   dotnet user-secrets set "Blocks:ClientId" "<ITEM_ID>" --project dotnet-backend/MrVault.Api
   dotnet user-secrets set "Blocks:ClientSecret" "<CLIENT_SECRET>" --project dotnet-backend/MrVault.Api
   ```
   *(Or pass environment variables `Blocks__ClientId` and `Blocks__ClientSecret`. Blocks IAM returns camelCase `accessToken` / `expiresIn` / `expiresUtc` / `tokenType`; `BlocksTokenProvider` supports both camelCase and snake_case. M2M `client_credentials` tokens have no `userId` claim, so only `vault/salt/generate` and `vault/mfa/status` accept them via `allowServiceClient: true` — user-scoped keystore/storage/entry/file/team/share/MFA-challenge/super-admin routes strictly require a signed-in human user JWT.)*

### 2. `Blocks OS Functions` → `.NET Backend` (bidirectional option)
Blocks Functions run in SELISE Blocks OS cloud and allow outbound **HTTPS** calls via `fetch(...)` (raw sockets are blocked with `FN_FETCH_BLOCKED`). They cannot reach `http://localhost:5018` on your PC directly — to call back into this `.NET` backend, expose it on a public HTTPS URL (e.g., deployed host or HTTPS tunnel) and call it from a Function (or register it with `blocks logic proxy` to keep upstream URLs and API keys secret).

## Run Locally

```powershell
dotnet build dotnet-backend/MrVault.Backend.slnx
dotnet run --project dotnet-backend/MrVault.Api --launch-profile https
```

Local URLs (`Properties/launchSettings.json`):
- `https://localhost:7152`
- `http://localhost:5018`

## Endpoints

| Local Endpoint | Blocks Function Route | Retry Policy |
|---|---|---|
| `GET /api/health` | Local only | N/A |
| `GET /api/auth/token/status` | Local cached M2M metadata (never returns secrets/tokens) | N/A |
| `POST /api/auth/token` | `iam.seliseblocks.com/api/oidc/token` (`client_credentials` or `refresh_token`) | Single call (raw server M2M token echoed only in `Development` + loopback) |
| `POST /api/auth/token/test` | Calls `vault/mfa/status` using Bearer or server M2M token | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/salt/generate` | `vault/salt/generate` | `FN_WAKING` + idempotent read retries (~63s / 90s cap) |
| `POST /api/vault/mfa/status` | `vault/mfa/status` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/keys/list` | `vault/keys/list` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/entries/list` | `vault/entries/list` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/files/list` | `vault/files/list` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/teams/list` | `vault/teams/list` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/audit/list` | `vault/audit/list` | `FN_WAKING` + idempotent read retries |
| `POST /api/vault/encrypt` | `vault/encrypt` | `FN_WAKING` only (no blind mutation retry) |
| `POST /api/vault/decrypt` | `vault/decrypt` | `FN_WAKING` only (no blind mutation retry) |

## Quick Smoke Test

```powershell
# Health check
Invoke-RestMethod http://localhost:5018/api/health

# Call a signed-in Function with a user JWT
$headers = @{ Authorization = "Bearer <USER_BLOCKS_JWT>" }
Invoke-RestMethod -Method Post -Uri http://localhost:5018/api/vault/salt/generate -Headers $headers -ContentType "application/json" -Body "{}"
```

## Security Notes
- Never commit `ClientSecret`, user JWTs, passwords, 12-char salts, plaintext, or private keys.
- Only allow-listed relative `vault/*` routes are exposed (no arbitrary URL proxy / SSRF).
- All `.NET` responses set `X-Content-Type-Options: nosniff` and `Cache-Control: no-store, max-age=0`.
- `dotnet-backend/` is listed in `.dockerignore` so the frontend Nginx container stays unaffected.
