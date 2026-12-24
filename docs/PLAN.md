# Mr. Vault — Blocks OS Migration & Build Plan (`mr-vault`)

## Objective

Convert Vault from a browser-side encryption app backed by local SQLite / Turso into a **SELISE Blocks OS** application on branch `mr-vault`, targeting project **`Mr. Vault`** (`D3624fe80c197453893d2dbc478e8e76d`, `dev` environment, `https://dxtabn-exboa.slsblx.com`), with:

1. **All crypto and critical business logic moved from frontend to backend** (`functions-app/` Blocks OS Function App).
2. **All vault data and encrypted files stored in Blocks Data Storage & Data Gateway** (private, owner-scoped).
3. **Secure envelope-encrypted storage of PQC public and private keys** (public key in Data Gateway `VaultKeyPair`, envelope-encrypted private key in backend-only collection `mr_vault_key_envelopes`, protected by a Blocks Secret KEK + optional user passphrase).
4. **Mandatory MFA** both at sign-in (tenant + OIDC policy) and via **server-verified single-use step-up MFA grants** before accessing/downloading files, fetching stored entries, decrypting stored items, or exporting keypairs.
5. **Branch isolation**: only `mr-vault` carries the Blocks OS application.
6. **Skills, guardrails, `AGENTS.md`, and docs** checked into `mr-vault`.

## Existing Project Baseline (Audited 2026-12-24)

| Area | Current State on `D3624fe80c197453893d2dbc478e8e76d` | Gap to Close |
|---|---|---|
| Project | `Mr. Vault`, `dev`, `https://dxtabn-exboa.slsblx.com` | Ready |
| Release repo | `srijonchakraborty/myvault-tool` (`58d0364d-d50e-4467-954b-641866490ec3`), linked branch **`dev`**, 0 builds | Align `mr-vault` ↔ `dev` before release deploy (see [DEPLOYMENT.md](./DEPLOYMENT.md)) |
| OIDC / SSO | 0 clients, 0 IdPs, `isOidcEnabled: false` | Register public PKCE OIDC client with `--require-mfa --register-as-identity-provider` and verify IdP endpoints |
| Users & Roles | 0 users, 1 role (`clouduser`) | Create initial user(s) after OIDC & mail readiness |
| MFA Policy | `enabled: false`, `allowedMethods: []`, `requireMfaForAllUsers: false` | Enable TOTP (`1`) + Email OTP (`2`), require for all users, allow backup codes |
| Data Gateway | 0 schemas (`data config get` returned 404; `data-source` secret exists) | Push `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultAuditLog` + owner-only RLS rules + reload |
| Storage | `Default` (platform-managed `Azure`), default upload settings | Verify/tighten download URL expiry (60s) and size limit (10 MiB) |
| Functions | 0 live functions, state `none`, `free` plan (384 MiB RAM, 30 min idle sleep, 120s HTTP timeout) | Provision secrets, push & deploy `functions-app/` |
| Secrets | 1 platform secret (`data-source`) | Create `VAULT_KEY_ENCRYPTION_MASTER_KEY` & `VAULT_MFA_GRANT_SECRET`, allow in Functions |
| Mail | `Default` (platform-managed, `blocks@selise.io`) | Ready for activation & Email OTP |
| Localization | `en-US` (default), `de-DE`, `bn-BD`; module `notifications` | Ready |

## Phased Delivery

### Phase 1 — Bootstrap, Branch, Docs, Skills & Guardrails (Local — Complete)
- Branch `mr-vault` created from `pqc-layered` (`b8534d1`).
- Vendored 24 SELISE Blocks skills into `.agents/skills/` and rules into `AGENTS.md` (commit `d6cc74dc36e70ff8b561bd3fdbd69ef11422fbed`, `reporting=opt-out`, `agents=antigravity`).
- Added project rules below `<!-- blocks-skills:end -->` in `AGENTS.md`.
- Added `.agents/skills/mr-vault-security/SKILL.md`.
- Added `docs/PLAN.md`, `docs/ARCHITECTURE.md`, `docs/GUARDRAILS.md`, and `docs/DEPLOYMENT.md`.
- Ran `blocks init`, pulled empty `functions-app/`, generated `functions-app/.blocks-types/`.

### Phase 2 — Backend Logic & Crypto in Blocks Functions (Local — Complete)
- Implemented `functions-app/lib/`:
  - `crypto.ts` (VLT2 inner AES-256-GCM + PBKDF2-SHA256 600k + CSPRNG salt)
  - `pqc.ts` (VLTQ outer X-Wing `ml_kem768_x25519` + HKDF-SHA256 + AAD-bound AES-256-GCM)
  - `envelope.ts` (DEK/KEK envelope encryption + optional user passphrase layer for private keys)
  - `zip.ts` (dependency-free PKZIP STORE archive builder for MFA-gated keypair export)
  - `validation.ts` (label, Base64, VLTQ binary header, file name/size, key JSON, safe UUID checks)
  - `audit.ts` (append-only `VaultAuditLog` writer with strict redaction)
  - `mfa-guard.ts` (HMAC-SHA256 step-up grant signing/verification, atomic single-use consume, rate limiting)
  - `auth.ts` (caller identity validation, ownership enforcement, error helper)
  - `storage.ts` (Blocks Data Storage private upload/download/delete + Data Gateway CRUD helpers)
- Implemented `functions-app/functions/*.ts` + `.blocks/functions/*.json` (all `signed-in`, firewall-compliant `export default async function` syntax):
  - `vault-salt.ts` (`POST /vault/salt/generate`)
  - `vault-mfa.ts` (`POST /vault/mfa/status|challenge|verify`)
  - `vault-keys.ts` (`POST /vault/keys/list|generate|import|revoke|export`)
  - `vault-encrypt.ts` (`POST /vault/encrypt`)
  - `vault-decrypt.ts` (`POST /vault/decrypt`)
  - `vault-entries.ts` (`POST /vault/entries/list|get|delete`)
  - `vault-files.ts` (`POST /vault/files/list|upload|download|delete`)
  - `vault-audit.ts` (`POST /vault/audit/list`)
- Added `functions-app/package.json` (`@noble/post-quantum`) and `functions-app/tsconfig.json`.

### Phase 3 — Data Model & Owner-Only Security Policies (Local — Complete)
- Authored `blocks/data/schemas/`:
  - `VaultEntry.json`
  - `VaultKeyPair.json`
  - `VaultFile.json`
  - `VaultAuditLog.json`
- Authored `blocks/data/rules.json` locking every schema to `accessLevel: 3` (`Custom`) with owner-only RLS policies and append-only audit logs.
- Validated locally via `blocks data validate --json`.

### Phase 4 — Zero-Crypto Frontend with `@seliseblocks/client` (Local — Complete)
- Removed `src/crypto.ts`, `src/pqc.ts`, and `src/zip.ts` from the frontend bundle.
- Added `src/lib/blocks/config.ts`, `src/lib/blocks/client.ts` (single shared `createBlocksClient()`), `src/lib/blocks/auth.ts` (OIDC redirect/callback + cookie session + token refresh), and `src/lib/blocks/api.ts` (typed wrappers over `blocksClient.logic.functions.call()` with `503 FN_WAKING` retry).
- Built `src/app.ts` + `public/index.html` + `public/style.css`:
  - Hosted OIDC SSO login + `/login/callback` handler + session guard.
  - Tabs: **Encrypt / Decrypt**, **Keys**, **Saved & Files**, **MFA & Security**, **Audit**.
  - Interactive **MFA Step-Up Modal** automatically triggered for file downloads, stored entry reads, decrypting stored records/files/keys, and keypair ZIP exports.
  - TOTP enrollment (QR/secret + verify), Email OTP test, backup code count & generation.

### Phase 5 — Automated Verification & Guardrails (Local — Complete)
- `test/functions.test.mjs` verifies VLT2, VLTQ, envelope encryption/decryption, tampering/wrong-KEK/wrong-passphrase/wrong-key rejection, ZIP generation, MFA grant HMAC signing/expiry/replay/wrong-user/wrong-purpose rejection, validators, and audit redaction.
- `test/guardrails.test.mjs` enforces zero crypto in `src/` & `dist/`, zero raw `api.seliseblocks.com` HTTP calls in `src/` & `dist/`, Blocks Function firewall syntax compliance, zero blocked Node imports, no leaked secrets, and intact `AGENTS.md` markers.

### Phase 6 — Cloud Provisioning & End-to-End Verification (Requires Explicit Approval)
Each mutating command runs `--dry-run --json` first and waits for confirmation before `--yes --json`:
1. Enable tenant MFA policy (`blocks mfa config save --enable --user-mfa-type 1,2 --require-for-all-users --allow-backup-codes --backup-codes-count 10`).
2. Create public PKCE OIDC client with `--require-mfa --allowed-mfa-methods 1,2 --register-as-identity-provider` and redirect URIs (`https://dxtabn-exboa.slsblx.com/login/callback` + local HTTPS dev callback if needed). Verify IdP `authorizationUrl`, `tokenUrl`, `userInfoUrl`.
3. Create Blocks Secrets `VAULT_KEY_ENCRYPTION_MASTER_KEY` and `VAULT_MFA_GRANT_SECRET` (generated locally into temp files, uploaded via `--value-file`, temp files deleted immediately — never printed).
4. Push Data Gateway schemas & RLS rules and reload (`blocks data sync`).
5. Push Functions workspace, allow secrets (`blocks logic function secrets allow`), and deploy (`blocks logic function deploy`).
6. Optionally tighten `Default` storage config (`--download-url-expiry-seconds 60`, `--max-file-size-bytes 10485760`, `--upload-completion-required-for Private`).
7. Create test user(s) via `blocks iam users create`, enroll MFA in-app, and verify cross-user RLS denial + MFA step-up enforcement end-to-end.
8. Align `mr-vault` ↔ `dev` branch for Blocks Release and deploy.

## Risk Register

| Risk | Mitigation |
|---|---|
| Blocks Release repo is linked to `dev`, not `mr-vault` | Explicitly documented in [DEPLOYMENT.md](./DEPLOYMENT.md); promote/relink only with user approval. |
| Free-plan Function App sleeps after 30 min idle (`503 FN_WAKING`) | Frontend retries automatically with backoff and shows waking banner. |
| Free-plan Function body limit (10 MiB max, 1 MiB default) | Configured `bodyLimitBytes: 10485760` on encrypt/decrypt/files functions; UI enforces 5 MiB plaintext cap (base64 overhead fits under 10 MiB). |
| TOTP step-up verification outside login in Blocks IAM | `vault-mfa` calls `ctx.blocks.mfa.generate` + `verify` server-side for Email OTP (`2`) and TOTP (`1`); if IAM does not support standalone TOTP `generate`, surfaces clear guidance to use Email OTP (`2`) for step-up rather than bypassing verification. |
| Impersonated CLI tokens bypass Data Gateway RLS | Test RLS isolation using two real non-admin user tokens after provisioning. |
| `VAULT_KEY_ENCRYPTION_MASTER_KEY` rotation | Key envelopes store `kekId` (`"v1"`); future rotation can re-wrap DEKs without re-encrypting PQC payloads. |
| User loses encryption password or 12-char salt | Salt and password are never stored anywhere; UI warns users explicitly to back them up offline. |
| User loses MFA device | Backup codes (`blocksClient.mfa.backupCodes`) are enabled in tenant policy; UI prompts saving them once at enrollment. |
