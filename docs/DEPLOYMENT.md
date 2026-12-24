# Mr. Vault — Deployment Guide (`mr-vault` on SELISE Blocks OS)

## Critical Branch Constraint

> **Warning — Blocks Release Branch Mapping**
>
> Only branch **`mr-vault`** contains the SELISE Blocks application code.
> However, the linked Blocks Release repository `srijonchakraborty/myvault-tool` (`repoId: 58d0364d-d50e-4467-954b-641866490ec3`) is currently configured on branch **`dev`** (matching the `dev` environment of project `D3624fe80c197453893d2dbc478e8e76d`).
>
> Blocks Release enforces a `branch_environment_mismatch` guard: `dev` deploys from branch `dev`, `stg` from `stg`, and `prod` from `main`.
>
> Before running `blocks release deploy`:
> - **Option A (Recommended):** Promote `mr-vault` to branch `dev` (fast-forward push or PR from `mr-vault` -> `dev`), keeping `mr-vault` as the single source of truth for Blocks code and leaving `pqc-layered`, `vercel-static`, and `main` untouched.
> - **Option B:** Check the Blocks portal (`https://os.seliseblocks.com`) to confirm whether the release pipeline supports relinking directly to `mr-vault` (note: CLI `release deploy` will still enforce `branch_environment_mismatch` unless the branch name matches the environment).

## Prerequisites

- `@seliseblocks/cli-os` `>= 0.13.0` (`0.13.1` verified)
- Node.js `>= 22.5`
- Logged in and project selected:
  ```powershell
  blocks use D3624fe80c197453893d2dbc478e8e76d --json
  ```

## Step 1 — Enable Tenant MFA Policy

Always run `--dry-run` first, confirm, then `--yes`:

```powershell
blocks mfa config save --enable --user-mfa-type 1,2 --require-for-all-users --allow-user-opt-out=false --allow-backup-codes --backup-codes-count 10 --dry-run --json
blocks mfa config save --enable --user-mfa-type 1,2 --require-for-all-users --allow-user-opt-out=false --allow-backup-codes --backup-codes-count 10 --yes --json
```

## Step 2 — Register Public PKCE OIDC Client (with MFA Required)

```powershell
blocks auth oidc-clients save `
  --client-display-name "Mr. Vault" `
  --client-type public `
  --redirect-uris "https://dxtabn-exboa.slsblx.com/login/callback" `
  --require-pkce --require-mfa --allowed-mfa-methods 1,2 `
  --active --scope "openid profile" `
  --register-as-identity-provider `
  --dry-run --json
```

After user approval, re-run with `--yes --json`. Then verify the created provider:

```powershell
blocks auth idp list --json
blocks auth config get --json
```

Confirm:
- `isOidcEnabled: true`
- `authorizationUrl`, `tokenUrl`, and `userInfoUrl` are populated (not `null`).
- Update `src/lib/blocks/config.ts` (or Vite/build env vars) with the returned public `clientId` (public identifier, never a secret).

## Step 3 — Provision Blocks Secrets

Generate two independent 32-byte random keys into temp files outside the repo, upload via `--value-file`, and immediately delete the temp files. Never print the secret values.

```powershell
$tmpKek = Join-Path $env:TEMP ("kek-" + [guid]::NewGuid().ToString("N") + ".txt")
$tmpMfa = Join-Path $env:TEMP ("mfa-" + [guid]::NewGuid().ToString("N") + ".txt")
node -e "import fs from 'node:fs'; import c from 'node:crypto'; fs.writeFileSync(process.argv[1], c.randomBytes(32).toString('base64'));" "$tmpKek"
node -e "import fs from 'node:fs'; import c from 'node:crypto'; fs.writeFileSync(process.argv[1], c.randomBytes(32).toString('base64'));" "$tmpMfa"

blocks secrets set VAULT_KEY_ENCRYPTION_MASTER_KEY --value-file "$tmpKek" --description "Mr. Vault KEK for envelope-encrypted PQC private keys (v1)" --dry-run --json
blocks secrets set VAULT_MFA_GRANT_SECRET --value-file "$tmpMfa" --description "Mr. Vault HMAC-SHA256 secret for single-use MFA step-up grants" --dry-run --json
# After approval, re-run both with --yes --json, then securely remove temp files:
Remove-Item -LiteralPath "$tmpKek", "$tmpMfa" -Force
```

## Step 4 — Tighten Default Storage Config (Recommended)

Verify whether platform-managed `Default` allows updating upload settings:

```powershell
blocks storage config save --item-id 153310eb-821d-4920-ab73-181daf08cf8c --update `
  --download-url-expiry-seconds 60 `
  --upload-url-expiry-seconds 300 `
  --max-file-size-bytes 10485760 `
  --upload-completion-required-for Private `
  --dry-run --json
```

## Step 5 — Push Data Gateway Schemas & Owner-Only RLS Rules

```powershell
blocks data validate --json
blocks data sync --dry-run --json
blocks data sync --yes --json
```

## Step 6 — Push & Deploy Blocks Functions

1. Verify local build & types:
   ```powershell
   npm run typecheck:functions
   npm test
   ```
2. Push workspace:
   ```powershell
   blocks logic function push --dir functions-app --dry-run --json
   blocks logic function push --dir functions-app --yes --json
   ```
3. Allow secrets in the Function App:
   ```powershell
   blocks logic function secrets allow VAULT_KEY_ENCRYPTION_MASTER_KEY --dry-run --json
   blocks logic function secrets allow VAULT_KEY_ENCRYPTION_MASTER_KEY --yes --json
   blocks logic function secrets allow VAULT_MFA_GRANT_SECRET --dry-run --json
   blocks logic function secrets allow VAULT_MFA_GRANT_SECRET --yes --json
   ```
4. Deploy:
   ```powershell
   blocks logic function deploy --message "mr-vault v1 backend crypto, keystore, storage, and MFA guard" --dry-run --json
   blocks logic function deploy --message "mr-vault v1 backend crypto, keystore, storage, and MFA guard" --yes --json
   blocks logic function status --json
   ```

## Step 7 — Create End Users & Verify Isolation

Create two non-admin test users via `blocks iam users create` (with `--dry-run` first), sign into the app, complete MFA enrollment, and verify:
- User A cannot list, read, download, or delete User B's `VaultEntry`, `VaultKeyPair`, `VaultFile`, or `VaultAuditLog`.
- File download, stored entry fetch, stored decryption, and keypair ZIP export all fail with `403 MFA_STEP_UP_REQUIRED` without a fresh server-verified step-up token.
- Replaying a consumed `stepUpToken` fails with `403 MFA_STEP_UP_REQUIRED`.
- Using a token issued for File A against File B fails with `403 MFA_STEP_UP_REQUIRED`.

## Step 8 — Deploy Frontend Release

After resolving the `mr-vault` ↔ `dev` branch alignment above:

```powershell
blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --dry-run --json
blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --yes --wait --json
```

## Notes on Free Plan

- Function App sleeps after 30 minutes idle (`503 FN_WAKING`); the frontend retries automatically.
- HTTP timeout is 120s; max body limit is 10 MiB (`vault-encrypt`, `vault-decrypt`, `vault-files`).
- Files are capped at 5 MiB raw so Base64 transport stays well inside the 10 MiB body limit.
