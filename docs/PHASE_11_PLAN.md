# Mr. Vault — Phase 11 Implementation Plan: Self Sign-Up, Self-Service Personal Organizations/Teams & Super-User Governance

> **Target Branch:** `mr-vault` (`D3624fe80c197453893d2dbc478e8e76d`, `dev`)  
> **Status:** Implemented (Phase 11 active; MFA rollout deferred for separate confirmation)  
> **Platform Compatibility:** Verified against `@seliseblocks/client` (`auth.signup`, `auth.activate`, `auth.validateActivation`, `iam.organizations`, `iam.signupSettings`, `iam.users.*`) and `@seliseblocks/cli-os` (`iam signup-settings *`, `iam organizations *`, `iam users *`, `iam roles *`).

---

## 1. Objectives

1. **Public Self Sign-Up, Activation & CAPTCHA (`M-01`):** Protect hosted login and public signup with CAPTCHA (`blocks captcha save`: `bcaptcha`, `recaptcha`, or `hcaptcha`), allow visitors on `https://dxtabn-exboa.slsblx.com` to register (`email + password` or SSO) with least-privilege default role (`vault-member`), activate via email verification, and recover/reset passwords.
2. **Self-Service Personal Organization & Team Creation:** Allow every signed-in user (not only `vault-org-admin`) to create their own **Personal Organization** (switching into it seamlessly via `blocksClient.auth.switchOrganization`) and create **Team Vaults** scoped to that organization.
3. **Super-User Governance (Disable / Reactivate / Delete Access):** Provide a privileged **`vault-super-admin`** control plane backed by Blocks IAM (`users.deactivate`, `users.activate`, `users.revokeAccess`) **plus** an instant backend revocation registry (`mr_vault_user_blocks`) so deactivated or deleted users are blocked immediately across **every** backend endpoint—even before a live 15-minute JWT access token expires.

---

## 2. Verified Platform Baseline (Pre-Implementation Snapshot)

Captured from live SELISE Blocks project `D3624fe80c197453893d2dbc478e8e76d`:

| Control | Current Setting | Target Setting (Phase 11) |
|---|---|---|
| `blocks iam signup-settings get` | `isSignUpEnable: false`, `isEmailPasswordSignUpEnabled: false`, `isSSoSignUpEnabled: false`, `defaultRolesForNewUser: []` | `isEmailPasswordSignUpEnabled: true`, `isSSoSignUpEnabled: true`, `defaultRolesForNewUser: ["vault-member"]` |
| `blocks captcha list` | `activeForLogin: null`, `totalCount: 0` | Enabled login/signup CAPTCHA via `blocks captcha save` (`bcaptcha`, `recaptcha`, or `hcaptcha`) |
| `blocks iam organizations config get` | `isMultiOrgEnabled: true`, `isOrgNameUniquenessEnabled: true`, `allowOrgCreationFromPortal: true`, `allowOrgCreationFromSignup: false`, `allowOrgCreationFromCloud: false` | `allowOrgCreationFromSignup: true`, `allowOrgCreationFromCloud: true` (keeping `isMultiOrgEnabled: true` & `isOrgNameUniquenessEnabled: true`) |
| Custom IAM Roles | `vault-org-admin`, `vault-member` (without `blocks-iam::iam::users`), `vault-viewer` | Add **`vault-super-admin`** holding user lifecycle (`deactivate-users`, `activate-users`, `revoke-user-access`, `users`, `update-user-profiles`, `organizations`, `mutate-organizations`) |
| Mail Templates | `AccountActivation`, `VerifyEmail`, `RecoverAccount`, `VaultMagicShareLink`, `VaultCustomLinkShare`, `VaultKeyPairVerificationCode`, `VaultKeyPairEmailShare` | Reuse IAM's built-in `AccountActivation`, `VerifyEmail`, `RecoverAccount` templates cleanly |

---

## 3. Architecture & Implementation Workstreams

```mermaid
flowchart TB
  Visitor["New Visitor (Unauthenticated)"]
  Signup["SPA Sign-Up / Activate UI\nblocksClient.auth.signup() / activate()"]
  IAM["Blocks IAM\nAuto-assign vault-member ONLY\n+ Optional Login CAPTCHA"]
  PersonalOrg["Personal Org Creation\niam.organizations.create + auth.switchOrganization"]
  Teams["Team Vault Creation\nvault-teams create (any member in own org)"]
  SuperAdmin["Super User (vault-super-admin)\nDeactivate / Reactivate / Offboard-Delete"]
  RevokeDb["Function DB: mr_vault_user_blocks\n+ Team ACL / Share Revocation"]
  Guard["requireActiveUserGuard() in all 10 vault-* Functions\n-> Immediate 403 VAULT_ACCOUNT_DISABLED"]

  Visitor --> Signup --> IAM
  IAM --> PersonalOrg --> Teams
  SuperAdmin --> IAM
  SuperAdmin --> RevokeDb --> Guard
```

### Workstream A — Self Sign-Up, Account Activation, Recovery & Login CAPTCHA

1. **CAPTCHA Protection (`blocks-captcha`, CLI `--dry-run` -> `--yes`):**
   - Before opening public sign-up, configure and enable a login CAPTCHA (`bcaptcha`, `recaptcha`, or `hcaptcha`):
     ```powershell
     # Built-in bcaptcha (or --provider recaptcha|hcaptcha with --captcha-key/--captcha-secret):
     blocks captcha save --provider bcaptcha --generator HardCaptchaGenerator --enable --dry-run --json
     blocks captcha save --provider bcaptcha --generator HardCaptchaGenerator --enable --yes --json
     blocks captcha list --json   # confirm activeForLogin points to the enabled config
     ```
2. **IAM Signup Policy (`blocks-iam-organizations`, CLI with `--dry-run` -> `--yes`):**
   - Configure default role strictly as `vault-member` (`never` `clouduser`, `vault-org-admin`, or `vault-super-admin`):
     ```powershell
     blocks iam signup-settings save `
       --email-password-signup `
       --sso-signup `
       --default-roles vault-member `
       --dry-run --json
     ```
   - Verify password policy (`minLength: 12`, complexity enabled—already applied).
3. **Frontend Auth UI (`public/index.html`, `src/lib/blocks/auth.ts`, `src/app.ts`):**
   - Add **Create Account** form/modal on `#login-view`:
     - Inputs: email, password (>=12 chars with client-side confirm match only; never send `confirmPassword`), first name, last name, optional personal workspace name.
     - Calls `blocksClient.auth.signup(...)` and displays confirmation instructions to activate via the verification email.
     - Do **not** call `emailAvailable`/`exists` prior to authentication (they require authenticated permissions and leak account existence).
   - Add clean client-side route handling for:
     - `/oidc/activate` / `/activate?code=...`: `blocksClient.auth.validateActivation({ code })` -> `auth.activate({ code, password, firstName, lastName })` + resend button (`auth.resendActivation`).
     - `/resetpassword`: `auth.recover({ email })` and `auth.resetPassword({ code, password })`.
   - Call `blocksClient.auth.loginOptions()` on `#login-view` boot to render only tenant-enabled auth controls.

### Workstream B — Personal Organization & Team Creation for Any User

1. **Tenant Multi-Org Policy (`blocks-iam-organizations`, CLI `--dry-run` -> `--yes`):**
   ```powershell
   blocks iam organizations config save `
     --multi-org-enabled `
     --consent-for-multi-org-enable `
     --org-name-uniqueness `
     --allow-org-creation-from-signup `
     --allow-org-creation-from-cloud `
     --dry-run --json
   ```
2. **Least-Privilege Organization Creation Path:**
   - **Rule:** Never grant `blocks-iam::iam::mutate-organizations` or `blocks-iam::iam::users` tenant-wide to `vault-member` in a way that exposes *other* users or *other* organizations.
   - Check live IAM behavior of `allowOrgCreationFromCloud: true`:
     - If Blocks IAM allows standard users to call `blocksClient.iam.organizations.create({ name, description })` and assigns them org admin inside only their newly created org, wire **`Create Personal Organization`** directly for every signed-in user, followed immediately by `switchActiveOrganization(newOrgId)`.
     - If IAM still restricts `POST /iam/organizations/create` by `blocks-iam::iam::mutate-organizations` permission, implement a dedicated **`vault-orgs`** backend Function (`visibility: "signed-in"`, rate-limited e.g. max 3 personal orgs per user in `mr_vault_org_quotas`) or assign strictly bounded org-creation capability without `iam::users` enumeration, creating the personal org and immediately switching active context via `switchOrganization`.
3. **Any-User Team Creation & Collaboration (`vault-teams` + UI):**
   - `vault-teams` (`create`) already permits any signed-in user within an organization to create private or org-visible Team Vaults and automatically become team **`owner`**.
   - Update `#panel-teams` in [src/app.ts](file:///C:/Users/srijo/Downloads/vault-iis/src/app.ts) and [public/index.html](file:///C:/Users/srijo/Downloads/vault-iis/public/index.html):
     - Add a clear **Create Personal Organization** wizard in `Orgs & Teams` (and prompt newly signed-up users without a custom org to create one).
     - Ensure Team Vault creation, member invitation by exact email, role assignment (`owner` / `editor` / `viewer`), and switching remain usable for `vault-member` accounts without requiring `vault-org-admin`.
     - Note `vault-teams` `members/add` for `vault-member` without `iam::users`: verify whether `ctx.blocks.iam.users.exists(email)` is permitted cleanly or resolve via a strict server-side exact-email lookup (`vault-teams` resolves single exact email, never listing tenant-wide directory to non-admins).

### Workstream C — Super-User Control (Deactivate, Reactivate & Remove/Delete User Access)

1. **Super-User Role & Allowlist (`vault-super-admin`):**
   - Provision custom IAM role `vault-super-admin` (`blocks iam roles create --name "Vault Super Admin" --slug vault-super-admin --dry-run -> --yes`) holding only required user-governance permissions:
     - `blocks-iam::iam::users`
     - `blocks-iam::iam::update-user-profiles`
     - `blocks-iam::iam::activate-users`
     - `blocks-iam::iam::deactivate-users`
     - `blocks-iam::iam::manage-user-roles`
     - `blocks-iam::iam::revoke-user-access`
     - `blocks-iam::iam::organizations`
     - `blocks-iam::iam::mutate-organizations`
   - Never expose `vault-super-admin` in general org-invite dropdowns; assign explicitly by operator CLI or existing super-admin, and double-gate backend admin endpoints (`vault-super`) using **both** caller `vault-super-admin` role AND optional backend config `VAULT_SUPER_ADMIN_USER_IDS` allowlist.
2. **Backend Immediate Enforcement (`functions-app/lib/auth.ts` + new `vault-admin` / `vault-super` Function):**
   - Create Function DB collection **`mr_vault_user_blocks`**:
     `{ userId, status: "inactive" | "deleted" | "active", reason, updatedBy, updatedAt, purgedAt? }`
   - Extend `functions-app/lib/auth.ts` with `requireActiveUser(ctx)`:
     - Checks caller JWT (`requireUser(ctx)`), verifies `mr_vault_user_blocks` has no `"inactive"` / `"deleted"` record for `user.userId`, and denies immediately with `403 VAULT_ACCOUNT_DISABLED` ("Your account has been suspended or removed by an administrator.").
     - Wire `requireActiveUser(ctx)` into all 10 existing `vault-*.ts` functions (`vault-salt`, `vault-mfa`, `vault-keys`, `vault-encrypt`, `vault-decrypt`, `vault-entries`, `vault-files`, `vault-share`, `vault-teams`, `vault-audit`) so even an already-minted 15-minute access token stops working immediately upon deactivation/deletion!
   - Implement **`functions-app/functions/vault-super.ts`** (`POST /vault/super/users/list`, `/status`, `/delete`):
     - Requires `vault-super-admin` role and `requireMfaStepUp(ctx, { purpose: "super_user_admin", resourceId: targetUserId })`.
     - Prevents self-deactivation / self-deletion (`targetUserId !== caller.userId`) and prevents disabling the last super-admin.
     - **`deactivate`:**
       1. Calls `ctx.blocks.iam.users.deactivate({ userId: targetUserId })` (must run in `default` org context per `blocks-iam-users`).
       2. Inserts `{ userId: targetUserId, status: "inactive", ... }` into `mr_vault_user_blocks`.
       3. Revokes all active share links owned by `targetUserId` in `mr_vault_share_links` / `mr_vault_share_chunks`, and logs an append-only `VaultAuditLog` event.
     - **`activate`:**
       1. Requires non-empty `reason` (`blocks-iam-users` contract).
       2. Calls `ctx.blocks.iam.users.activate({ userId: targetUserId, reason })`.
       3. Clears `"inactive"` status in `mr_vault_user_blocks` (note: `"deleted"` accounts cannot be reactivated).
     - **`delete` (Permanent Offboard & Tombstone):**
       - Because Blocks IAM (`blocks-iam-users`) exposes `deactivate` + `revokeAccess` rather than a destructive hard-delete API route:
       1. Runs `ctx.blocks.iam.users.deactivate({ userId: targetUserId })` + `revokeAccess` across non-default organizations.
       2. Records `{ userId: targetUserId, status: "deleted", deletedAt: now }` in `mr_vault_user_blocks` so they can never reactivate or call any Vault Function.
       3. Removes `targetUserId` from every `mr_vault_teams` / `mr_vault_team_members` / `VaultTeamMember` record, revokes all team directory ACLs (`revokeTeamDirectoryMemberAccess`), revokes all active shares (`mr_vault_share_links` + `mr_vault_share_chunks`), and (when requested with confirmation) purges personal `mr_vault_key_envelopes`.
3. **Frontend Super-Admin Panel (`#panel-super`, shown only to `vault-super-admin`):**
   - Hidden completely unless `session.roles.includes("vault-super-admin")` (UX convenience; real security enforced server-side in IAM and `vault-super`).
   - Displays tenant user status (`Active`, `Inactive`, `Deleted`, `PendingVerification`), search filter, **Deactivate**, **Reactivate (with reason)**, and **Delete / Offboard (type email to confirm)** controls.

---

## 4. Planned File Changes (Next Implementation)

| Area | Files |
|---|---|
| Backend Functions | `functions-app/functions/vault-super.ts` + `.blocks/functions/vault-super.json`, `functions-app/lib/auth.ts` (`requireActiveUser`), `functions-app/functions/vault-*.ts` (active check), `functions-app/lib/mfa-guard.ts` (`super_user_admin` purpose) |
| Frontend Auth & UI | `public/index.html`, `src/lib/blocks/auth.ts` (`signup`, `activate`, `validateActivation`, `recover`, `resetPassword`, `loginOptions`), `src/lib/blocks/api.ts`, `src/app.ts` (`#login-view` signup/activation + Personal Org creation + `#panel-super` console), `src/features/guide-content.ts` |
| Cloud Config (`--dry-run` -> `--yes`) | `blocks iam signup-settings save`, `blocks iam organizations config save`, `blocks iam roles create/assign-permissions` (`vault-super-admin`), `blocks captcha save`, `blocks logic function push/deploy`, `blocks release deploy` |
| Tests & Docs | `test/helpers/mock-fn-context.mjs` (`activate`/`deactivate`/`signup`), `test/functions.test.mjs`, `test/handlers.test.mjs`, `test/frontend.test.mjs`, `test/guardrails.test.mjs`, `test/e2e/mr-vault.spec.ts`, [docs/ARCHITECTURE.md](./ARCHITECTURE.md), [docs/PROCESS_FLOWS.md](./PROCESS_FLOWS.md), [docs/USER_GUIDE.md](./USER_GUIDE.md) |

---

## 5. Verification Plan

1. **Unit & Handler Tests:**
   - Verify self-signup assigns only `vault-member` (never elevated roles).
   - Verify a `vault-member` can create a Personal Org and a Team Vault and add collaborators without `vault-org-admin`.
   - Verify non-super-admins receive `403` on every `vault-super` action.
   - Verify deactivated/deleted user receives `403 VAULT_ACCOUNT_DISABLED` across all 10 `vault-*` handlers even with a syntactically valid token, and loses directory ACLs + active share links.
2. **Playwright E2E:**
   - Visitor self-signs up -> activates -> creates Personal Organization -> switches workspace -> creates Team Vault.
   - Super-admin opens `#panel-super`, deactivates user, confirms deactivated user's API calls reject immediately, then reactivates (or deletes).
3. **Pre-Ship Gate:** Run `npm run build`, `npm run typecheck:functions`, `blocks data validate --json`, `npm test`, and `npm run test:e2e`.

---

## 6. Phase 11 Implementation To-Do List

- [x] **Enable Login & Signup CAPTCHA (`M-01`):** Configure `blocks captcha save --provider <bcaptcha|recaptcha|hcaptcha> --enable --dry-run -> --yes` and verify `activeForLogin` via `blocks captcha list --json`.
- [x] **Enable Public Self Sign-Up & Account Activation:** Configure `blocks iam signup-settings save --email-password-signup --sso-signup --default-roles vault-member` (`--dry-run -> --yes`), verify `auth.loginOptions()`, and add `Create Account` (`auth.signup`), `/oidc/activate` (`auth.validateActivation`, `auth.activate`, `auth.resendActivation`), and `/resetpassword` (`auth.recover`, `auth.resetPassword`) UI flows.
- [x] **Self-Service Personal Organization & Team Creation:** Enable `allowOrgCreationFromSignup` and `allowOrgCreationFromCloud` via `blocks iam organizations config save --dry-run -> --yes`; implement `Create Personal Organization` + `auth.switchOrganization` for any signed-in user and allow `vault-member` users to create Team Vaults and invite collaborators cleanly.
- [x] **Super-User Control (`vault-super-admin`):** Create custom IAM role `vault-super-admin`, build & deploy `vault-super` (`deactivate`, `activate`, `delete`) + `mr_vault_user_blocks` instant JWT kill-switch in `requireActiveUser`, revoke Team ACLs & shares on offboarding, and add the gated `#panel-super` console.
- [x] **Tests, Docs & Deployment:** Add unit/handler/E2E tests (`functions.test.mjs`, `handlers.test.mjs`, `frontend.test.mjs`, `mr-vault.spec.ts`), update user guide/architecture/process flow docs, run all local verification gates, push `mr-vault` & `dev`, and deploy Functions + Release.
- [ ] **MFA Lockout-Safe Rollout (Separate Confirmation):** Once users confirm login & TOTP/Email MFA enrollment, enable `blocks mfa config save`, OIDC `--require-mfa`, and `MFA_STEP_UP_ENABLED=true`.

