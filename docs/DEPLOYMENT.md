# Mr. Vault — Deployment Guide (`mr-vault` on SELISE Blocks OS)

## Critical Branch Constraint

> **Warning — Blocks Release Branch Mapping**
>
> Only branch **`mr-vault`** contains the SELISE Blocks application code.
> However, the linked Blocks Release repository `<GITHUB_OWNER>/<REPO>` (`repoId: 58d0364d-d50e-4467-954b-641866490ec3`) is currently configured on branch **`dev`** (matching the `dev` environment of project `D3624fe80c197453893d2dbc478e8e76d`).
>
> Blocks Release enforces a `branch_environment_mismatch` guard: `dev` deploys from branch `dev`, `stg` from `stg`, and `prod` from `main`.
>
> Before running `blocks release deploy`:
> - **Option A (Recommended):** Fast-forward push `mr-vault` to `dev` (`git push origin mr-vault` and `git push origin mr-vault:dev`), keeping `mr-vault` as the single source of truth for Blocks code and leaving `pqc-layered`, `vercel-static`, and `main` untouched.
> - **Option B:** Check the Blocks portal (`https://os.seliseblocks.com`) to confirm whether the release pipeline supports relinking directly to `mr-vault` (note: CLI `release deploy` will still enforce `branch_environment_mismatch` unless the branch name matches the environment).

## Prerequisites

- `@seliseblocks/cli-os` `>= 0.13.0` (`0.13.1` verified)
- Node.js `>= 22.5`
- Logged in and project selected:
  ```powershell
  blocks use D3624fe80c197453893d2dbc478e8e76d --json
  ```

## Step 1 — Tenant MFA Policy

Always run `--dry-run` first, confirm, then `--yes`:

```powershell
blocks mfa config save --enable --user-mfa-type 1,2 --require-for-all-users --allow-user-opt-out=false --allow-backup-codes --backup-codes-count 10 --dry-run --json
blocks mfa config save --enable --user-mfa-type 1,2 --require-for-all-users --allow-user-opt-out=false --allow-backup-codes --backup-codes-count 10 --yes --json
```

*(If temporarily toggled off for SSO smoke-testing, re-enable both tenant MFA policy and `MFA_STEP_UP_ENABLED=true` before production use.)*

## Step 2 — Register Public PKCE OIDC Client

```powershell
blocks auth oidc-clients save `
  --client-display-name "Mr. Vault" `
  --client-type public `
  --redirect-uris "https://dxtabn-exboa.slsblx.com/login/callback" `
  --require-pkce --require-mfa --allowed-mfa-methods 1,2 `
  --active --scope "openid profile offline_access" `
  --register-as-identity-provider `
  --dry-run --json
```

After approval, re-run with `--yes --json`, then verify `blocks auth idp list --json` and `blocks auth config get --json`.
Update `src/lib/blocks/config.ts` (`oidcClientId`) if the client ID changes.

## Step 3 — Provision Blocks Secrets

Generate two independent 32-byte random keys into temp files outside the repo, upload via `--value-file`, and immediately delete the temp files. Never print the secret values.

```powershell
$tmpKek = Join-Path $env:TEMP ("kek-" + [guid]::NewGuid().ToString("N") + ".txt")
$tmpMfa = Join-Path $env:TEMP ("mfa-" + [guid]::NewGuid().ToString("N") + ".txt")
node -e "import fs from 'node:fs'; import c from 'node:crypto'; fs.writeFileSync(process.argv[1], c.randomBytes(32).toString('base64'));" "$tmpKek"
node -e "import fs from 'node:fs'; import c from 'node:crypto'; fs.writeFileSync(process.argv[1], c.randomBytes(32).toString('base64'));" "$tmpMfa"

blocks secrets set VAULT_KEY_ENCRYPTION_MASTER_KEY --value-file "$tmpKek" --description "Mr. Vault KEK for envelope-encrypted PQC private keys (v1)" --dry-run --json
blocks secrets set VAULT_MFA_GRANT_SECRET --value-file "$tmpMfa" --description "Mr. Vault HMAC-SHA256 secret for single-use MFA step-up grants and magic-link HMAC" --dry-run --json
# After approval, re-run both with --yes --json, then securely remove temp files:
Remove-Item -LiteralPath "$tmpKek", "$tmpMfa" -Force
```

## Step 4 — Provision Email Templates (`VaultCustomLinkShare`, `VaultKeyPairVerificationCode`, `VaultKeyPairEmailShare`, `VaultMagicShareLink`)

Create or update the custom mail templates on the `Default` mail configuration (`ee01ceae-6332-4e83-b5f3-92a5abd9b326`, `en-US`) using [blocks/mail/templates.mr-vault.json](../blocks/mail/templates.mr-vault.json):

```powershell
# Preview each template first (--dry-run --json), then confirm with --yes --json:
blocks mail template save --name VaultCustomLinkShare --configuration-id ee01ceae-6332-4e83-b5f3-92a5abd9b326 --language en-US --subject "..." --template-body "<html...>" --dry-run --json
blocks mail template save --name VaultKeyPairVerificationCode --configuration-id ee01ceae-6332-4e83-b5f3-92a5abd9b326 --language en-US --subject "..." --template-body "<html...>" --dry-run --json
blocks mail template save --name VaultKeyPairEmailShare --configuration-id ee01ceae-6332-4e83-b5f3-92a5abd9b326 --language en-US --subject "..." --template-body "<html...>" --dry-run --json
```

Verify with `blocks mail template list --json`.
End users sending magic-link or verification emails must hold a role permitting Blocks Mail sending (`blocks-logic::mail::manage` / `send-any`).

## Step 5 — Push Data Gateway Schemas & Owner-Only RLS Rules

```powershell
blocks data validate --json
blocks data sync --dry-run --json
blocks data sync --yes --json
```

Syncs `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, `VaultTeam`, `VaultTeamMember`, and `VaultAuditLog` with `accessLevel: 3` Custom RLS.

## Step 5b — Multi-Organization Policy & Custom RBAC Roles

Tenant policy `isMultiOrgEnabled: true`, `consentForMultiOrgEnable: true`, `isOrgNameUniquenessEnabled: true`, `allowOrgCreationFromPortal: true` is configured, along with three least-privilege custom roles (`vault-org-admin`, `vault-member`, `vault-viewer`). Manage organizations and users via the **SELISE Blocks OS Portal**, `blocks iam organizations|users *` CLI (`--dry-run` -> `--yes`), or the in-app **Orgs & Teams** tab.

## Step 6 — Push & Deploy Blocks Functions

1. Verify local build, types, and tests:
   ```powershell
   npm run build
   npm run typecheck:functions
   blocks data validate --json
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
   blocks logic function deploy --message "mr-vault: magic-link email sharing and VLTQ backend" --dry-run --json
   blocks logic function deploy --message "mr-vault: magic-link email sharing and VLTQ backend" --yes --json
   blocks logic function status --json
   ```

## Step 7 — Create End Users & Verify Isolation

Create two non-admin test users with role `vault-member` or `vault-org-admin` (or `clouduser`) via `blocks iam users create` (with `--dry-run` first), sign into the app, enroll MFA, and verify:
- User A cannot list, read, download, or delete User B's `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, or `VaultAuditLog`.
- File download, stored entry fetch, stored decryption, keypair ZIP export, share creation, and share claim all fail with `403 MFA_STEP_UP_REQUIRED` without a fresh server-verified step-up token (when `MFA_STEP_UP_ENABLED=true`).
- Replaying a consumed `stepUpToken` or a single-use magic link fails closed.
- Claiming User A's magic link for `userB@example.com` while signed in as `userC@example.com` fails closed with `403 VAULT_SHARE_RECIPIENT_MISMATCH`.

## Step 8 — Deploy Frontend Release

After committing and pushing `mr-vault` (and `mr-vault:dev`):

```powershell
blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --dry-run --json
blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --yes --wait --json
```

## Notes on Free Plan

- Function App sleeps after 30 minutes idle (`503 FN_WAKING` or transient TCP drop on wake-up); the frontend retries read-only calls automatically.
- HTTP timeout is 120s; max body limit is 10 MiB (`vault-encrypt`, `vault-decrypt`, `vault-files`, `vault-share`).
- Files are capped at 5 MiB raw so Base64 transport stays inside the 10 MiB body limit; shared payloads in `mr_vault_share_chunks` use 384 KiB chunks to stay under `ctx.db`'s 900 KB per-answer limit.
