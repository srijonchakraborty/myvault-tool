# Mr. Vault — Blocks OS Migration & Build Plan (`mr-vault`)

## Objective

Convert Vault from a browser-side encryption app backed by local SQLite / Turso into a **SELISE Blocks OS** application on branch `mr-vault`, targeting project **`Mr. Vault`** (`D3624fe80c197453893d2dbc478e8e76d`, `dev` environment, `https://dxtabn-exboa.slsblx.com`), with:

1. **All crypto and critical business logic moved from frontend to backend** (`functions-app/` Blocks OS Function App).
2. **All vault data and encrypted files stored in Blocks Data Storage & Data Gateway** (private, owner-scoped).
3. **Secure envelope-encrypted storage of PQC public and private keys** (public key in Data Gateway `VaultKeyPair`, envelope-encrypted private key in backend-only collection `mr_vault_key_envelopes`, protected by a Blocks Secret KEK + optional user passphrase).
4. **Mandatory MFA** both at sign-in (tenant + OIDC policy) and via **server-verified single-use step-up MFA grants** before accessing/downloading files, fetching stored entries, decrypting stored items, exporting keypairs, or creating/claiming magic-link shares.
5. **Encrypted data sharing via email magic links** (`VaultMagicShareLink` via Blocks Mail + `vault-share` Function + chunked server-sealed storage in `mr_vault_share_chunks`, preserving zero-knowledge VLTQ and owner-only Data Gateway RLS).
6. **Branch isolation**: only `mr-vault` carries the Blocks OS application (synced to `origin/dev` for Blocks Release).
7. **Skills, guardrails, `AGENTS.md`, and docs** checked into `mr-vault`.

## Project Baseline (Updated 2026-12-25)

| Area | Current State on `D3624fe80c197453893d2dbc478e8e76d` | Status / Next Action |
|---|---|---|
| Project | `Mr. Vault`, `dev`, `https://dxtabn-exboa.slsblx.com` | Live (`4d5e17d`, build `942abf62`) |
| Release repo | `<GITHUB_OWNER>/<REPO>` (`58d0364d-d50e-4467-954b-641866490ec3`), linked branch **`dev`** | Sync `mr-vault` -> `dev` before `blocks release deploy` |
| OIDC / SSO | Public PKCE OIDC client `8db01e2d-14dc-4061-bd80-fbd844ed7d14`, `blocksapi.slsblx.com` + `iam.seliseblocks.com` | Live; enforce `--require-mfa --allowed-mfa-methods 1,2` |
| Users & Roles | Organization-scoped test accounts (`vault-org-admin`, `vault-member`, `vault-viewer`) | Least-privilege RBAC roles (`blocks iam roles`) |
| MFA Policy | `MFA_STEP_UP_ENABLED=false` (reversible toggle in Function config), tenant MFA policy temporarily off | Re-enable tenant MFA policy, OIDC `--require-mfa`, and `MFA_STEP_UP_ENABLED=true` after E2E smoke test |
| Data Gateway | `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultAuditLog` live with owner-only RLS (`accessLevel: 3`) | Add `VaultShareLink` schema + owner-only RLS + `blocks data sync` |
| Storage | `Default` (platform-managed `Azure`), Private creator-only uploads in `mr-vault-encrypted` | Live |
| Functions | 8 live functions (`free` plan, 384 MiB RAM, 30 min idle sleep, 120s timeout) | Add `vault-share` function + push & deploy `functions-app/` |
| Secrets | `VAULT_KEY_ENCRYPTION_MASTER_KEY`, `VAULT_MFA_GRANT_SECRET`, `oidc-client-secret`, `data-source` | Allowed in Functions (`VAULT_KEY_ENCRYPTION_MASTER_KEY`, `VAULT_MFA_GRANT_SECRET`) |
| Mail | `Default` (`Default` config `ee01ceae-6332-4e83-b5f3-92a5abd9b326`) + custom templates (`VaultCustomLinkShare`, `VaultKeyPairVerificationCode`, `VaultKeyPairEmailShare`, `VaultMagicShareLink`) | Provision templates via `blocks mail template save --dry-run` -> `--yes` |

## Delivered & Planned Phases

### Phase 1 — Bootstrap, Branch, Docs, Skills & Guardrails (Complete)
- Branch `mr-vault` created from `pqc-layered` (`b8534d1`).
- Vendored SELISE Blocks skills into `.agents/skills/` and rules into `AGENTS.md`.
- Added `.agents/skills/mr-vault-security/SKILL.md` and `docs/{PLAN,ARCHITECTURE,GUARDRAILS,DEPLOYMENT}.md`.
- Ran `blocks init`, pulled `functions-app/`, generated `functions-app/.blocks-types/`.

### Phase 2 — Backend Logic & Crypto in Blocks Functions (Complete)
- Implemented `functions-app/lib/` (`crypto.ts`, `pqc.ts`, `envelope.ts`, `zip.ts`, `validation.ts`, `audit.ts`, `mfa-guard.ts`, `auth.ts`, `storage.ts`) and 8 `signed-in` endpoints (`vault-salt`, `vault-mfa`, `vault-keys`, `vault-encrypt`, `vault-decrypt`, `vault-entries`, `vault-files`, `vault-audit`).

### Phase 3 — Data Model & Owner-Only Security Policies (Complete)
- Authored `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultAuditLog` schemas and `blocks/data/rules.json` (`accessLevel: 3`, owner-only RLS, append-only audit log).

### Phase 4 — Zero-Crypto Frontend & Release Hardening (Complete)
- Built `@seliseblocks/client` SPA (`src/app.ts`, `src/lib/blocks/*`, `public/index.html`, `public/style.css`), multi-stage `Dockerfile` + unprivileged non-root `nginx.conf` (port 8080), root-absolute assets (`/app.js`, `/style.css`), `iam.me()` envelope unwrapping, and `FN_WAKING` / transient drop retries (`4d5e17d`).

### Phase 5 — Automated Verification & Guardrails (Complete)
- `test/functions.test.mjs` and `test/guardrails.test.mjs` enforce VLT2/VLTQ crypto, envelope security, MFA grants, zero frontend crypto, firewall-safe exports, and Data Gateway RLS.

### Phase 6 — Initial Cloud Provisioning (Complete, MFA Pending Re-Enable)
- Provisioned secrets, OIDC client, Data Gateway schemas/rules, Functions deployment, and Blocks Release (`942abf62-cbb5-463c-a95c-ad151fdd250d`).
- Remaining from Phase 6: verify live browser flow, re-enable mandatory MFA (`MFA_STEP_UP_ENABLED=true`, tenant MFA policy, OIDC `--require-mfa`), and run two-user cross-account isolation tests.

### Phase 7 — Encrypted Data Sharing via Email Magic Links (Current Implementation)

#### Goal
Allow an authenticated Vault owner to share a stored VLTQ text entry (`VaultEntry`) or private VLTQ encrypted file (`VaultFile`) with a specific recipient email via a time-limited, claim-limited, HMAC-SHA256-signed **Magic Link** delivered by SELISE Blocks Mail (`VaultMagicShareLink`), without ever weakening Data Gateway RLS, exposing raw Storage URLs, or leaking passwords, 12-char salts, or private keys.

#### Architecture & Security Design
1. **Magic Link Token (`VLT_SHARE_v1`):**
   - Payload `{ v: 1, sid, jti, uid, rem, iat, exp }` signed with HMAC-SHA256 using a domain-separated key derived via `HKDF-SHA256(VAULT_MFA_GRANT_SECRET, salt="MRVAULT-MAGIC-SHARE-v1", info="magic-link-hmac")`.
   - Only SHA-256 `tokenHash` is persisted in `mr_vault_share_links`; the raw token is emailed once and returned once on creation.
   - Magic link URL uses the URL hash fragment: `https://dxtabn-exboa.slsblx.com/share#<token>` (fragment-only parsing), preventing browsers from leaking tokens in HTTP `Referer` headers or server access logs.
2. **Recipient Identity & Visibility:**
   - `vault-share` enforces `visibility: "signed-in"` (G-08 compliant).
   - Recipient opens the magic link -> SPA saves pending token in `sessionStorage` across hosted OIDC SSO login -> signs in -> `vault-share` verifies `caller.email.toLowerCase() === share.recipientEmail`.
3. **Chunked Server-Sealed Payload (`mr_vault_share_chunks`):**
   - Because `VaultEntry` and `VaultFile` enforce strict owner-only RLS (`CreatedBy == UserId`) and `ctx.db` document answers are capped at 900 KB, `vault-share` (`create`) reads the owner's VLTQ payload once, validates `VLTQ` header, and seals it in 384 KiB chunks inside backend-only `mr_vault_share_chunks` using a per-share random 32-byte DEK wrapped by `HKDF-SHA256(VAULT_KEY_ENCRYPTION_MASTER_KEY)`.
   - Revoking a share immediately sets `revokedAt` and deletes all sealed chunks from `mr_vault_share_chunks`.
4. **Two-Sided MFA Step-Up:**
   - `share_create` (sender creating a magic link for a stored entry/file) and `share_claim` (recipient claiming/downloading the shared VLTQ ciphertext/file) both enforce server-verified single-use `requireMfaStepUp` grants (`vault-mfa`).
   - `inspect` returns safe non-secret preview metadata only (never ciphertext or file bytes) without consuming a claim.
   - `claim` atomically increments `usesCount` with `usesCount < maxUses` and verifies SHA-256 integrity across reassembled chunks.
5. **Transactional Email via Blocks Mail (`VaultMagicShareLink`):**
   - `vault-share` (`create`) calls `ctx.blocks.mail.send` with `purpose: "VaultMagicShareLink"`, `language: "en-US"`, and redacted context fields (`SenderName`, `RecipientEmail`, `ResourceType`, `ResourceLabel`, `MagicLink`, `ExpiresAt`, `MaxUses`).
   - If mail sending fails (e.g., caller lacks `clouduser` role or transient mail error), `vault-share` audits the warning and still returns the one-time `magicLink` + `emailSent: false` so the sender sees the status clearly.
6. **Zero-Knowledge Guarantee:**
   - Shared payloads remain `VLTQ`-encrypted. Passwords, 12-char salts, and private keys are never stored, transmitted in links, or included in emails; the sender shares the password/salt out-of-band (and encrypts with the recipient's `.pub.json` when using asymmetric PQC keys).

#### Deliverables for Phase 7
- `blocks/data/schemas/VaultShareLink.json` + `blocks/data/rules.json` (owner-only RLS, `accessLevel: 3`).
- `functions-app/lib/share.ts` (HMAC magic token signing/verification + chunked server-sealed envelope encryption + validators).
- `functions-app/functions/vault-share.ts` + `.blocks/functions/vault-share.json` (`create`, `list`, `inspect`, `claim`, `revoke`).
- `vault-mfa.ts`, `mfa-guard.ts`, `audit.ts`, `auth.ts` updates for `share_create` / `share_claim`.
- Blocks Mail template `VaultMagicShareLink` (`en-US`).
- Frontend Share modal, Sent Shares management list, and Magic Link Claim workflow (`src/lib/blocks/api.ts`, `src/app.ts`, `public/index.html`, `public/style.css`).
- Unit tests (`test/functions.test.mjs`) and guardrail updates (`test/guardrails.test.mjs` G-06/G-10).

### Phase 8 — Multi-Organization Workspaces, Team Vaults & User Documentation (Implemented)
1. **Blocks Multi-Organization Support & Custom RBAC Roles:** Enabled `isMultiOrgEnabled: true` (`isOrgNameUniquenessEnabled: true`, `allowOrgCreationFromPortal: true`) and provisioned `vault-org-admin`, `vault-member`, and `vault-viewer` least-privilege roles. Added in-app Header Organization Switcher (`auth.switchOrganization`) plus **Orgs & Teams** management in both the app portal and SELISE Blocks Portal.
2. **Team Vaults (`VaultTeam` + `VaultTeamMember` + `vault-teams`):** Added organization-isolated Team Vaults with `owner` / `editor` / `viewer` role hierarchy, `EXISTS_IN` Data Gateway `Custom (3)` RLS, shared PQC keys (`mr_vault_key_envelopes` metadata), shared entries, private team Data Storage directory ACLs (`mr-vault-team-<teamId>`), and team-scoped audit events.
3. **User Guide & Process Flow Documentation:** Added [USER_GUIDE.md](./USER_GUIDE.md), [PROCESS_FLOWS.md](./PROCESS_FLOWS.md), and the interactive in-app **User Guide** (`#panel-guide`) tab (`src/features/guide-content.ts`).

### Phase 9 — Security Assessment & Remediation Hardening (Implemented)
1. **ARTEX Security Report ([docs/ARTEX_SECURITY_REPORT.md](./ARTEX_SECURITY_REPORT.md)):** Completed multi-stage assessment with zero PII/credentials.
2. **Backend Authorization & Storage Hardening (`C-02`, `H-01..H-05`, `M-02..M-05`, `L-01..L-03`):**
   - Moved team authorization (`requireTeamMembership`, `listUserActiveTeamMap`, `authorizeVaultResource`) exclusively to backend-only `ctx.db` (`mr_vault_teams` + `mr_vault_team_members`), and removed `userId == UserId` self-escalation from `blocks/data/rules.json`.
   - Added directory ACL revocation (`revokeTeamDirectoryMemberAccess`), org-membership verification in `handleAddMember` + `directory`, auto-revocation + team-owner visibility for team magic shares, paginated `listAllCollectionItems` queries, and `joinedAt`-scoped non-owner team audit history.
   - Added per-function `rateLimitPerMinute` + `ctx.cache.increment` throttling, expired record cleanup (`mr_vault_mfa_*`, `mr_vault_share_chunks`, `mr_vault_key_codes`), `functions-app/package-lock.json`, multi-KEK `v1`/`v2` lookup, pre-decode Base64 size validation, error-path zeroization, `no-store` HTML caching, frontend state/clipboard auto-clearing, fragment-only `#share` links, and legacy `server/`/`api/`/`web.config` hardening.

### Phase 10 — Custom Share Template, Keypair ZIP Email Delivery & Key Verification Codes (Complete)
1. **Custom Link Share Template (`VaultCustomLinkShare`):** Custom HTML link-share template (`en-US`) supporting workspace scope, key fingerprint badge, and sanitized optional `SenderNote`, while keeping `VaultMagicShareLink` selectable as classic fallback.
2. **Public & Private Keypair ZIP Email Delivery (`VaultKeyPairEmailShare`):** `vault-keys` action `send-email` seals `[vault-pqc.pub.json, vault-pqc.key.json]` ZIP bytes using `sealKeypairZipPayload` (`KEYSHARE` domain-separated chunk sealing), creates an email-bound single-use claim link (`/share#<token>`, `resourceType: "keypair"`), and delivers it via `VaultKeyPairEmailShare` without ever putting plaintext private keys in emails.
3. **Keypair ZIP Verification Codes (`VaultKeyPairVerificationCode`):** Both downloading (`download_zip`) and emailing (`send_zip_email`) Public & Private Keypair ZIPs require a CSPRNG 6-digit single-use verification code emailed to the key owner (`POST /vault/keys/code/request`) with `"Public & Private Key ZIP"` subject & purpose, stored hashed in `mr_vault_key_codes` (10 min TTL, max 5 attempts), paired with server-side MFA step-up when enabled.

### Phase 11 — Self Sign-Up, CAPTCHA, Personal Organizations/Teams & Super-User Control (In Progress — MFA & Portal hCaptcha Pending)
- Full plan & tracked To-Do checklist documented in [PHASE_11_PLAN.md](./PHASE_11_PLAN.md):
  - `[x]` Login CAPTCHA (`bcaptcha` `6b300331dd0b3938c5d2fef9` live) + dynamic hCaptcha frontend/CSP support (`8f45fdd`, live on `https://dxtabn-exboa.slsblx.com`). Pending manual step: add & enable hCaptcha site/secret keys in Blocks Portal and retire `bcaptcha`.
  - `[x]` Public self sign-up & email activation (`blocks iam signup-settings save`, `default-roles: vault-member`, `1e0171c`).
  - `[x]` Self-service Personal Organization & Team Vault creation (`allowOrgCreationFromSignup`, `allowOrgCreationFromCloud`, `switchOrganization`, `1e0171c`).
  - `[x]` Provision `vault-super-admin` user governance (`vault-super` + `mr_vault_user_blocks` immediate kill-switch, `1e0171c`).
  - `[ ]` Enable Layer-1/Layer-2 MFA rollout (`blocks mfa config save`, OIDC `--require-mfa`, `MFA_STEP_UP_ENABLED=true`) once accounts enroll (separate confirmation).

### Phase 12 — `.NET 10` Companion Backend (`MrVault.Api`) & Postman Tooling (Complete)
- Added standalone ASP.NET Core Minimal API (`dotnet-backend/MrVault.Backend.slnx`, `net10.0`) exposing 5 system/token endpoints + 39 allow-listed `vault/*` proxy routes (44 total), Singleton OAuth 2.0 `client_credentials` / `refresh_token` exchange (`BlocksTokenProvider` supporting camelCase/snake_case/nested `data`), free-plan cold-start retries (`BlocksFunctionsClient`), scoped M2M support (`allowServiceClient` on `vault-salt` and `vault-mfa` `status`), Postman collection (45 requests), and PowerShell helper (`call-vault-endpoint.ps1`).
- Ongoing session & task state is tracked in [HANDOFF.md](./HANDOFF.md).

## Risk Register

| Risk | Mitigation |
|---|---|
| Blocks Release repo is linked to `dev`, not `mr-vault` | Documented in [DEPLOYMENT.md](./DEPLOYMENT.md); push `mr-vault` -> `origin/mr-vault` and `mr-vault:dev` before `blocks release deploy`. |
| Free-plan Function App sleeps after 30 min idle (`503 FN_WAKING` / TCP drop) | Frontend retries `FN_WAKING` and transient network drops on read-only calls (`4d5e17d`). |
| `ctx.db` 900 KB per-answer limit on shared files & keypairs | `mr_vault_share_chunks` splits sealed VLTQ and keypair ZIP payloads into 384 KiB chunks (~512 KiB Base64), well below 900 KB. |
| Sender lacks `blocks-logic::mail::manage` / `send-any` permission | `sendTemplateMail` tries `mail.send` then `mail.sendToAny`; `vault-share` / `vault-keys` also surface one-time `magicLink` if email delivery fails. |
| Email client or OIDC redirect strips URL `#fragment` | `bootstrap()` saves pending `/share#<token>` to `sessionStorage` before hosted OIDC redirect and clears on logout. |
| Impersonated CLI tokens bypass Data Gateway RLS | Test RLS and share isolation using two real non-admin user tokens. |
| `VAULT_KEY_ENCRYPTION_MASTER_KEY` rotation | Key envelopes and share envelopes record `kekId` (`"v1"`/`"v2"`); `getMasterKekForVersion` supports dual-KEK reads via `VAULT_KEY_ENCRYPTION_MASTER_KEY_V2`. |
