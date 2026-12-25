# Mr. Vault — ARTEX-Style Security Assessment Report (`mr-vault`)

> **Assessment Methodology:** ARTEX-style multi-stage security assessment (Surface Mapping -> Multi-Vector Recon -> Adversarial Attack-Chain Modeling -> Agentic & Behavioral Resilience Verification -> Prioritized Remediation)
> **Scope:** Deployed SELISE Blocks OS application (`mr-vault` branch), Functions runtime (`functions-app/`), Data Gateway schemas & RLS (`blocks/data/`), Frontend SPA (`src/`, `public/`), container/Nginx config (`Dockerfile`, `nginx.conf`), CI/SAST/SCA telemetry, and co-located legacy server code (`server/`, `api/`, `deploy-iis.ps1`, `public/web.config`).
> **Redaction & Confidentiality Notice:** Zero PII, personal names, email addresses, internal user/account UUIDs, tenant keys, OIDC client IDs, secret identifiers/values, certificates, bearer tokens, or private repository slugs are included in this committed report. Specific environment identifiers are replaced with `<REDACTED_*>` placeholders.

---

## 1. Executive Summary & Risk Scorecard

Mr. Vault's core cryptographic architecture (`VLTQ` hybrid `ml_kem768_x25519` + `VLT2` `PBKDF2-SHA256` 600,000-iteration AES-256-GCM envelope keystore, HTTP security headers, zero-crypto frontend isolation, and domain-separated HMAC magic-link sealing) provides strong cryptographic primitives. However, adversarial attack-chain analysis identified critical live-configuration and authorization-layer gaps that undermine those protections until remediated.

| Severity | Count | Primary Concentration |
|---|---:|---|
| **Critical** | **2** | Live MFA disabled (`MFA_STEP_UP_ENABLED="false"`, tenant MFA off, OIDC `requireMfa: false`); broken Data Gateway `VaultTeamMember` RLS enabling self-elevation/takeover |
| **High** | **5** | Unrevoked Data Storage directory ACLs on team removal/archive; cross-org user enumeration & missing target-org validation; over-privileged org-admin role + `clouduser` UI option; fixed `pageSize: 100` truncation; orphaned team magic shares after member removal |
| **Medium** | **5** | Weak IAM password policy + no login CAPTCHA; missing function rate limits + unbounded `ctx.db` growth; failed SAST Quality Gate (`ERROR`) & missing `functions-app/package-lock.json`; unbounded Base64 decode & error-path memory zeroization; co-located legacy server vulnerabilities (`api/`, `server/`) |
| **Low** | **3** | Frontend plaintext/clipboard/org-switch memory hygiene + `?share=` fallback; unpinned container tags & `no-cache` vs `no-store` + missing multi-KEK rotation; historical team audit visibility & long `rememberMe` token TTL + historical PII/identifier hygiene in other repo docs |

---

## 2. Phase 1 — Attack Surface & Asset Inventory

| Surface Layer | Observed Posture |
|---|---|
| **Edge HTTP & Headers** | Live origin served via `istio-envoy` + unprivileged Nginx `1.27-alpine` on port `8080`. Strict CSP (`default-src 'none'; script-src 'self'; frame-ancestors 'none'`), HSTS (`max-age=31536000; includeSubDomains`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy` verified live. Sensitive paths probed passively: `/healthz` (`200`), `/.git/HEAD` (`403`), `/.env` (`403`), `/web.config` (`403`), `/share` (`200`), `/login/callback` (`200`), SPA fallback (`200`). |
| **OIDC / IAM / MFA** | Hosted OIDC PKCE (`requirePkce: true`, `useTokensCookie: false`), `isMultiOrgEnabled: true`, signup disabled (`isSignUpEnable: false`). Live roles: `clouduser` (`146` perms), `vault-org-admin` (`30` perms), `vault-member` (`23` perms), `vault-viewer` (`7` perms). Tenant MFA `enabled: false`, `MFA_STEP_UP_ENABLED: "false"`, OIDC `requireMfa: false`, CAPTCHA `totalCount: 0`. |
| **Blocks Functions (`10`)** | All `functions-app/.blocks/functions/*.json` endpoints declare `"visibility": "signed-in"` and `"triggers": ["http"]`; zero `rateLimitPerMinute` limits and zero scheduled cleanup jobs configured. Function secrets allowed: `VAULT_KEY_ENCRYPTION_MASTER_KEY` and `VAULT_MFA_GRANT_SECRET` (`rotationCount: 0`). |
| **Data Gateway (`7` schemas)** | `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, `VaultAuditLog`, `VaultTeam`, `VaultTeamMember` all set `accessLevel: 3` (`Custom`) in `blocks/data/rules.json`. `VaultAuditLog` sets priority-`100` deny rules for EDIT/DELETE. |
| **Blocks Data Storage** | `Default` provider (`Azure`, platform-managed): `uploadUrlExpirySeconds: 300`, `downloadUrlExpirySeconds: 60`, `maxFileSizeInBytes: 10485760`, `uploadCompletionRequiredFor: ["Private"]`. |
| **SAST / SCA Pipeline** | Latest release SAST report (`status: Ready`): **`qualityGate: ERROR`**, `ncloc: 15460`, `vulnerabilities: 7`, `bugs: 8`, `code_smells: 325`, `security_rating: "4.0"`, `reliability_rating: "3.0"`, `coverage: "0.0"`, `overall: { total: 340, blocker: 0, high: 24, medium: 69, low: 251 }`, `newCode: { total: 149, high: 8, medium: 26, low: 116 }`. `sca-libraries`: `NotRun`; `dast` & `sca-container`: `null`. Root `npm audit`: `0` vulnerabilities (`35` deps); `functions-app/`: `ENOLOCK` (no lockfile). |
| **Co-Located Legacy Code** | `server/`, `api/`, `deploy-iis.ps1`, and `public/web.config` remain present on branch `mr-vault` and contribute to SAST surface and misconfiguration risk. |

---

## 3. Phase 2 & 3 — Adversarial Attack Chains & Detailed Findings

### Key Attack Chains (OODA Modeling)

1. **Chain A — Account Takeover to Unchallenged PQC Key & Vault Exfiltration (`C-01` + `M-01` + `M-02`):**
   Weak IAM password minimums (8 chars, no complexity) + absent login CAPTCHA facilitate credential stuffing -> successful login bypasses Layer-1 MFA (`enabled: false`, `requireMfa: false`) -> caller immediately invokes `vault-files/download`, `vault-entries/get`, `vault-keys/export`, `vault-decrypt`, and `vault-share/claim` while Layer-2 step-up enforcement short-circuits on `MFA_STEP_UP_ENABLED="false"`.
2. **Chain B — Direct Data Gateway Team Escalation & Takeover (`C-02` + `H-04`):**
   Using a normal authenticated OIDC token against Blocks Data Gateway, an attacker calls Data Gateway insert/update endpoints directly on `VaultTeamMember` (`vault-teammember-auth-write` / `vault-teammember-owner-edit`) to assign themselves `role: "owner", status: "active"` on a victim `teamId` -> both Data Gateway RLS and backend `requireTeamMembership` (`functions-app/lib/teams.ts:254-269`) accept the forged Data Gateway row as authoritative owner proof.
3. **Chain C — Offboarded Team Insider Persistence (`H-01` + `H-05` + `H-02`):**
   A removed team editor loses `VaultTeam` access in the UI -> still retains `Allow` object ACL on private folder `mr-vault-team-<teamId>` (exploitable directly via `blocks-data::file::download-file` held by `vault-viewer`/`vault-member`/`vault-org-admin`) AND still retains `ownerUserId` control over magic-link shares created prior to removal, which team owners cannot list or revoke.

---

### Critical Findings

#### C-01. Layer 1 Login MFA & Layer 2 Step-Up MFA Disabled in Live Environment
* **Locations & Controls:**
  * Cloud runtime config: `blocks logic function config list` -> `MFA_STEP_UP_ENABLED: "false"`
  * Cloud IAM MFA config: `blocks mfa config get` -> `enabled: false`, `requireMfaForAllUsers: false`, `allowUserOptOut: true`
  * OIDC client config: `<OIDC_CLIENT>` -> `requireMfa: false`; active users show `mfaEnabled: false`
  * Bypass code path: `functions-app/lib/mfa-guard.ts:369-395` (`isMfaStepUpEnabled`, `requireMfaStepUp`)
* **Impact:** All high-risk backend operations (`file_download`, `entry_access`, `key_export`, `vault_decrypt`, `share_create`, `share_claim`) currently succeed with `mfaVerified: false` without verifying a server-minted step-up grant.
* **CWE / ASVS:** CWE-306 / CWE-287; OWASP ASVS V2.8 / V4.1
* **Remediation:**
  1. Enable tenant MFA policy (`enabled: true`, `requireMfaForAllUsers: true`, `allowedMethods: [1, 2]`) via `blocks mfa config save`.
  2. Enforce `--require-mfa --allowed-mfa-methods 1,2` on the OIDC client via `blocks auth oidc-clients update`.
  3. Set `MFA_STEP_UP_ENABLED="true"` via `blocks logic function config set` and enroll MFA on all accounts.

#### C-02. Flawed Data Gateway RLS Policies on `VaultTeamMember` Allow Arbitrary Role Escalation & Team Forgery
* **Locations:**
  * `blocks/data/rules.json:770-786` (`vault-teammember-auth-write`, `operation: 1` INSERT)
  * `blocks/data/rules.json:788-854` (`vault-teammember-owner-edit` `operation: 2` & `vault-teammember-owner-delete` `operation: 3`)
  * `blocks/data/rules.json:40-733` (cross-schema `EXISTS_IN VaultTeamMember` & missing `OrganizationId` rule checks)
  * `functions-app/lib/teams.ts:249-269` (`requireTeamMembership`)
* **Evidence:**
  * `VaultTeamMember` INSERT allows any authenticated user (`UserId` non-empty) to create a `VaultTeamMember` row for any `teamId` with `role: "owner", status: "active"`.
  * `VaultTeamMember` UPDATE permits self-modification because `userId == UserId` is an unconditional `OR` branch alongside `VaultTeam.ownerUserId == UserId`, enabling a team `viewer` to promote themselves to `owner`.
  * Backend `requireTeamMembership` queries Data Gateway `VaultTeamMember` rather than trusting only backend-isolated Function DB `mr_vault_team_members`.
  * None of the `rules.json` rules bind `orgId` to token `OrganizationId`.
* **Impact:** Direct Data Gateway calls with a standard user's OIDC bearer token can forge or escalate team ownership, bypassing RLS across `VaultEntry`, `VaultFile`, `VaultKeyPair`, `VaultShareLink`, `VaultAuditLog`, and `VaultTeam`, and escalating privileges inside backend Functions (`vault-keys/export`, `vault-decrypt`, `vault-files/download`, `vault-teams/members/add`).
* **CWE:** CWE-639 / CWE-269 / CWE-284
* **Remediation:**
  1. Make backend-only Function DB collections (`mr_vault_teams`, `mr_vault_team_members` in `ctx.db`) the sole authoritative source for `requireTeamMembership`, `listUserActiveTeamMap`, and `authorizeVaultResource`.
  2. Restrict `VaultTeamMember` INSERT/UPDATE/DELETE in `blocks/data/rules.json` strictly to `EXISTS_IN VaultTeam` where `ownerUserId == UserId` (removing the `userId == UserId` branch on `operation: 2`) and validate `orgId` matching.

---

### High Findings

#### H-01. Removed or Archived Team Members Retain Blocks Data Storage Directory ACLs
* **Locations:** `functions-app/lib/storage.ts:107-132, 162`; `functions-app/functions/vault-teams.ts:337-395, 475-490`
* **Evidence:** `syncTeamDirectoryAccess` grants `Download`/`Owner` `Allow` policies on `mr-vault-team-<teamId>` (inherited by team `.vault` files via `inheritsParentAccess: true`), yet `handleRemoveMember` and `archive` never call `ctx.blocks.data.objects.revokeAccessPolicy`. Live IAM roles (`vault-viewer`, `vault-member`, `vault-org-admin`) all hold `blocks-data::object::search-objects`, `get-objects`, `file::get-file`, and `file::download-file`.
* **Impact:** Offboarded users retain storage-level permission to list and obtain 60s download URLs for raw encrypted `.vault` blobs belonging to teams they were removed from.
* **CWE:** CWE-285 / CWE-613
* **Remediation:** Enumerate directory ACLs via `objects.getAccessPolicies` and call `objects.revokeAccessPolicy` during `handleRemoveMember`, `archive`, and `syncTeamDirectoryAccess` reconciliation.

#### H-02. Cross-Organization User Enumeration & Unchecked Target-Org Membership on Team Invites
* **Locations:** `functions-app/functions/vault-teams.ts:36-120, 196-283, 504-538`
* **Evidence:** `vault-teams` action `directory` calls `ctx.blocks.iam.users.list({ pageNo: 1, pageSize: 50, search })` without scoping to `user.organizationId`, returning tenant-wide user records to any `vault-member` (`blocks-iam::iam::users`). Likewise, `resolveTargetUserByEmailOrId` and `handleAddMember` add any tenant account by email/userId without checking whether that account belongs to `team.orgId`.
* **Impact:** Cross-organization account/email enumeration and broken org-boundary validation on team membership.
* **CWE:** CWE-200 / CWE-862
* **Remediation:** Filter `iam.users.list` and returned records by `orgId`, validate target membership in `team.orgId` inside `handleAddMember`, and remove `blocks-iam::iam::users` from the standard `vault-member` role.

#### H-03. Over-Privileged `vault-org-admin` IAM Role & Client-Side `clouduser` Role Assignment Option
* **Locations:** Live IAM role `vault-org-admin`; `src/app.ts:1199`; `src/lib/blocks/auth.ts:321-331`
* **Evidence:** `vault-org-admin` (`30` permissions) holds `blocks-iam::iam::create-organizations`, `mutate-organizations`, `create-users`, `update-user-profiles`, `manage-user-roles`, `revoke-user-access`, and `roles`. The frontend org-admin dropdown (`src/app.ts:1199`) includes `"clouduser"` (`146` built-in permissions) and executes `blocksClient.iam.users.updateAccess` directly from browser code.
* **Impact:** A compromised or malicious `vault-org-admin` may attempt privilege escalation via `clouduser` assignment or cross-organization user/role changes depending on IAM server-side role-hierarchy enforcement. Also, pure `vault-viewer` users (`7` permissions) lack IAM org read / function-backed mail/storage permissions.
* **CWE:** CWE-269 / CWE-250
* **Remediation:** Remove `"clouduser"` from `src/app.ts:1199`, verify IAM assignable role constraints in the portal, and gate org user/role mutations through a backend function verifying caller org scope and an allowlist (`vault-org-admin`, `vault-member`, `vault-viewer`).

#### H-04. Hardcoded `pageNo: 1, pageSize: 100` Unsorted Reads Cause AuthZ & Audit Truncation
* **Locations:** `functions-app/lib/teams.ts:165-186, 254-258`; `functions-app/functions/vault-teams.ts:128-132, 210-214`; `vault-entries.ts:19-34`; `vault-files.ts:40-61`; `vault-keys.ts:78-96`; `vault-audit.ts:14-31`
* **Impact:** Beyond 100 rows in a collection, `requireTeamMembership` silently fails to recognize valid members, `handleAddMember` misses duplicate detection, and `vault-audit` / vault inventory views silently drop entries.
* **CWE:** CWE-284 / CWE-770
* **Remediation:** Replace `pageSize: 100` client-filtered scans with filtered/sorted GraphQL queries (`ctx.blocks.data.graphql()`), full page iteration, and `ctx.db` indexed queries for membership lookups.

#### H-05. Ex-Members Retain Active Team Magic-Link Shares Without Team-Owner Revocation Visibility
* **Locations:** `functions-app/functions/vault-share.ts:65, 100, 282-303, 374-469`
* **Evidence:** Team `editor` members can create magic-link shares for team items (`vault-share.ts:65, 100`), yet `handleListShares` (`line 376`) and `handleRevokeShare` (`lines 438, 446`) query only `{ ownerUserId: user.userId }` in `mr_vault_share_links`. Data Gateway `VaultShareLink.create` errors are also silently ignored (`lines 282-303`). Removing a team member does not revoke their created team shares or prompt team keypair rotation.
* **Impact:** An offboarded team editor's pre-created magic links remain active and unrevocable by team owners until expiration.
* **CWE:** CWE-613 / CWE-284
* **Remediation:** Grant team owners list/revoke access over all shares matching `teamId`, auto-revoke a removed member's team shares (and all team shares upon archive) inside `vault-teams.ts`, and reconcile Data Gateway `VaultShareLink` consistency.

---

### Medium Findings

#### M-01. Weak IAM Account Password Policy & Absent Login CAPTCHA
* **Locations:** Live IAM auth configuration (`blocks auth config get`) & CAPTCHA config (`blocks captcha list`)
* **Evidence:** `passwordPolicyMinLength: 8` with `RequireUppercase`, `RequireLowercase`, `RequireNumbers`, and `RequireSpecialChars` all `false`; `getNumberOfWrongAttemptsToLockTheAccount: 5` unlocks after `5` minutes; login CAPTCHA count is `0` (`activeForLogin: null`).
* **Remediation:** Raise minimum password length to >= 12 with character-class requirements and enable reCAPTCHA/hCaptcha on hosted login (`blocks captcha save` / `enable`).

#### M-02. Absent Endpoint Rate Limits, Audit/CPU Amplification, & Unbounded `ctx.db` Growth
* **Locations:** `functions-app/.blocks/functions/*.json`; `functions-app/functions/vault-salt.ts:5-16`; `vault-share.ts:554-715`; `vault-decrypt.ts`; `vault-encrypt.ts`; `vault-keys.ts`
* **Evidence:** No function manifest configures `rateLimitPerMinute` or scheduled cleanup triggers. `vault-salt/generate` writes an unthrottled `VaultAuditLog` record per request; `vault-decrypt`, `vault-encrypt`, and `vault-share` (`inspect`/`claim`) lack per-user `ctx.cache.increment` throttling despite executing 600,000-iteration PBKDF2-SHA256 derivation; expired `mr_vault_mfa_challenges`, `mr_vault_mfa_grants`, and expired share chunk/link documents are never TTL-purged against the 512 MB Function DB cap.
* **Remediation:** Add `rateLimitPerMinute` to function manifests, enforce `ctx.cache.increment` throttling on CPU/audit-heavy routes, and deploy a scheduled purge job for expired `ctx.db` records.

#### M-03. Failed SAST Quality Gate (`ERROR`), Disabled SCA, & Missing `functions-app/package-lock.json`
* **Locations:** Release build SAST/SCA telemetry; `functions-app/package.json`
* **Evidence:** SAST Quality Gate status is `ERROR` (`new_violations: 149` vs `0`; `new_coverage: "0.0"` vs `5`; `overall: 340` violations including `7` vulnerabilities, `8` bugs, `24` high issues, `security_rating: "4.0"`). `sca-libraries` status is `NotRun`; `sca-container` & `dast` are unpopulated. `npm audit --prefix functions-app --json` fails with `ENOLOCK` due to missing lockfile (root `npm audit` shows `0` vulnerabilities across `35` dependencies).
* **Remediation:** Triage and resolve the 7 SAST vulnerabilities / 24 high issues in the SAST dashboard, generate and commit `functions-app/package-lock.json`, and configure coverage/SCA reporting in the pipeline.

#### M-04. Unbounded Pre-Validation Decoding, Error-Path Memory Retention, & Weak VLT2 Password Check
* **Locations:** `functions-app/lib/pqc.ts:282-285`; `functions-app/functions/vault-decrypt.ts:120-126`; `vault-encrypt.ts:94`; `functions-app/lib/share.ts:103-127, 188-200`; `functions-app/lib/validation.ts:78-89`
* **Evidence:**
  * `unwrapWithPqc` throws when `!isVlt2(inner)` (`pqc.ts:282-285`) without calling `zeroize(inner)`.
  * `vault-decrypt` / `vault-encrypt` call `fromBase64` on payloads before size cap enforcement, and `extractMagicTokenInput` / `verifyMagicShareToken` lack character-length bounds before `URL`/JSON parsing.
  * `validateEncryptionPassword` accepts trivial >= 12-character strings (such as repeated characters).
* **Remediation:** Zeroize `inner` in `unwrapWithPqc` before throwing, reject oversized Base64/token strings prior to allocation/decode, and add entropy/repetition checks to `validateEncryptionPassword`.

#### M-05. Co-Located Legacy Server Stack (`server/`, `api/`, `deploy-iis.ps1`, `public/web.config`) Exposes Attack Surface
* **Locations:** `api/index.mjs:145-165`; `server/app.mjs:157-169, 183-197, 295-320, 465`; `server/auth.mjs:156-162`; `server/db.mjs:233-234`; `public/web.config:11-20`
* **Evidence:**
  * `api/index.mjs:148` uses `xff.split(",")[0].trim()` (client-spoofable leftmost IP) for `login_rate_limits`.
  * `checkSameOrigin` returns `true` when `Origin` is absent (`server/app.mjs:161`, `api/index.mjs:157`) while `/api/auth/login` lacks CSRF token enforcement.
  * `server/app.mjs:465` and `public/web.config:11, 16` construct URLs/redirects from unvalidated `Host` / `{HTTP_HOST}`; `loginHits` in `server/app.mjs` grows unboundedly without TTL cleanup.
  * `server/db.mjs:234` interpolates path into ``this.db.exec(`VACUUM INTO '${escaped}'`)``; `server/auth.mjs:156` writes plaintext `initial-admin-password.txt` on bootstrap.
* **Remediation:** Remove unused legacy `server/`, `api/`, `deploy-iis.ps1`, and `public/web.config` files from branch `mr-vault` to shrink the attack and SAST surface (or patch IP/Host handling in legacy branches).

---

### Low Findings

#### L-01. Frontend Secret Retention, Workspace Switching, Clipboard, & Magic-Link Query Fallback
* **Locations:** `src/app.ts:776-780, 991-1005, 1297-1322, 1540-1545, 1721-1725`; `src/lib/blocks/config.ts:18-47`
* **Evidence:** `handleSwitchOrganization` and `logoutBtn.onclick` do not clear `passwordInput`, `saltInput`, `inputText`, `outputText`, `vaultKeyPassphrase`, or `loadedExternalKeyJson`; no idle auto-lock wipes inputs; clipboard copies (`outputText`, `shareLinkOutput`) are not auto-cleared; `capturePendingMagicLinkFromUrl` still accepts `?share=<token>` query params (risking URL query logging if shared via query instead of `#<token>` fragment); `window.__MR_VAULT_BLOCKS_CONFIG__` runtime overrides do not validate allowed host domains (mitigated by live CSP).
* **Remediation:** Clear all credential/key/output inputs on org switch, sign-out, and an idle timeout; add optional timed clipboard clear; remove `?share=` query fallback; validate runtime config override hosts.

#### L-02. Unpinned Container Digests, `no-cache` Header Policy, KEK Versioning, & Historical Doc PII Hygiene
* **Locations:** `Dockerfile:1, 9-10`; `nginx.conf:14`; `functions-app/lib/envelope.ts:18`; `docs/PLAN.md`, `docs/DEPLOYMENT.md`
* **Evidence:**
  * `Dockerfile` uses mutable base image tags (`node:22-alpine`, `nginxinc/nginx-unprivileged:1.27-alpine`) rather than `@sha256:...` digests.
  * `nginx.conf` returns `Cache-Control: no-cache` instead of `no-store` for `index.html`.
  * `blocks secrets list` shows `rotationCount: 0` and `envelope.ts` hardcodes `CURRENT_KEK_ID = "v1"` without an active multi-version KEK map for seamless key rotation.
  * Earlier planning/deployment docs in `docs/` (`PLAN.md`, `DEPLOYMENT.md`) reference test account emails and repository owner handles that should be scrubbed before making the repository public.
* **Remediation:** Pin container digests by SHA256, apply `no-store` to HTML shell responses, add multi-version KEK resolution in `envelope.ts`/`share.ts`, and scrub non-anonymous identifiers from historical `docs/` pages if public-facing.

#### L-03. Team Historical Audit Log Scope & Long Remember-Me Refresh Window
* **Locations:** `functions-app/functions/vault-audit.ts:38-41`; live `blocks auth config get`
* **Evidence:** Newly added team members can inspect historical `VaultAuditLog` records for that `teamId` created prior to their join date (`actorUserId` / `reason` fields are visible to team members). `rememberMeRefreshTokenValidForNumberMinutes` is configured at `10080` (7 days), while active session access tokens are `15` minutes and refresh tokens `30` minutes.
* **Remediation:** Filter team audit history by member `joinedAt` (or restrict full team audit logs to team `owner` role) and review the 7-day `rememberMe` policy against organizational risk appetite.

---

## 4. Phase 4 — ARTEX Behavioral, Agentic & Supply-Chain Resilience Verification

| Control Domain | Verification Result | Notes |
|---|---|---|
| **Browser Crypto Isolation (`G-01`)** | **Verified Secure** | Recursive scan across `src/` found zero Web Crypto (`crypto.subtle`), zero `@noble/post-quantum`, and zero client encryption keys; tokens stay in JS memory (`src/lib/blocks/client.ts:7-8`). |
| **DOM XSS & Redirect Hygiene** | **Verified Secure** | Recursive scan across `src/` found zero `innerHTML`, `outerHTML`, `eval`, or `new Function`; all dynamic UI text uses `textContent` / DOM element builders. |
| **Email Template Escaping** | **Verified Secure** | Inspected live `VaultMagicShareLink` HTML template: uses double-braces (`{{SenderName}}`, `{{ResourceLabel}}`, `{{RecipientEmail}}`) with zero triple-brace unescaped placeholders. |
| **ZIP & Path Traversal Guards** | **Verified Secure** | `functions-app/lib/zip.ts:51` rejects empty, `/`-prefixed, `..`, and `\` entry names; `validation.ts:101-120` strips path separators and control characters. |
| **Function DB Sanitization & Firewall** | **Verified Secure** | Handlers use `export default async function`, sanitize dynamic query parameters via `ctx.db.safe(...)` and `SAFE_ID_RE`, and redact sensitive keys in `audit.ts:16-58`. |
| **AI/Agent Workspace Hygiene** | **Verified Clean** | `.agents/` contains no unauthorized scripts/hooks; `.blocks-reporting` is `reporting=opt-out`; `storage.ts:238` could be tightened from `/^https?:\/\//i` to `/^https:\/\//i` for strict TLS-only blob fetches. |
| **Machine-Speed Abuse Defense** | **Needs Hardening** | Mitigated partially on `mfa_challenge` & `share_create` (`ctx.cache.increment`), but missing global/endpoint `rateLimitPerMinute` and login CAPTCHA (**M-01**, **M-02**). |

---

## 5. Prioritized Remediation Roadmap

1. **P0 — Immediate (Same Day):**
   * Enable Layer 1 (`blocks mfa config save`, OIDC `--require-mfa`) and Layer 2 (`MFA_STEP_UP_ENABLED="true"`) MFA (**C-01**).
   * Switch `requireTeamMembership`, `listUserActiveTeamMap`, and `authorizeVaultResource` to read exclusively from backend-only `ctx.db` (`mr_vault_teams` / `mr_vault_team_members`), and lock down `VaultTeamMember` INSERT/EDIT/DELETE rules in `blocks/data/rules.json` (**C-02**).
2. **P1 — Short Term:**
   * Revoke directory ACLs via `objects.revokeAccessPolicy` on team member removal/archive (**H-01**).
   * Scope `vault-teams/directory` and `handleAddMember` to `team.orgId` and strip `blocks-iam::iam::users` from `vault-member` (**H-02**).
   * Remove `"clouduser"` from UI role selection and move org user/role mutations behind org-scoped backend verification (**H-03**).
   * Replace `pageSize: 100` reads with filtered pagination / `ctx.db` queries (**H-04**).
   * Allow team owners to list/revoke team shares and auto-revoke offboarded editors' team shares (**H-05**).
3. **P2 — Hardening & Hygiene:**
   * Configure CAPTCHA + >= 12-char IAM password policy (**M-01**), add `rateLimitPerMinute` + `ctx.db` TTL cleanup (**M-02**), resolve SAST vulnerabilities and commit `functions-app/package-lock.json` (**M-03**), fix `unwrapWithPqc` error-path zeroization and decode bounds (**M-04**), prune legacy `server/`/`api/` files from `mr-vault` (**M-05**), and harden frontend clearing, container digests, `no-store` caching, and historical doc scrubbing (**L-01..L-03**).
