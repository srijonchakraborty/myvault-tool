# Mr. Vault — Task & Session Handoff (`mr-vault`)

Living handoff log for branch **`mr-vault`** (SELISE Blocks OS project `Mr. Vault`, `D3624fe80c197453893d2dbc478e8e76d`, `dev` environment, `https://dxtabn-exboa.slsblx.com`).

## Rules for Keeping Handoffs

1. Update **Current Snapshot**, **Open / Pending Items**, and append a concise **Handoff Log** entry at the end of every significant task, commit, or cloud deployment.
2. **Zero secrets or PII:** never record passwords, 12-char salts, plaintext, raw private keys, `clientSecret`, `VAULT_*` secret values, bearer/refresh tokens, cookies, or personal emails in this file. Public identifiers (tenant IDs, commit hashes, build/deploy IDs, non-secret `itemId`s) are fine.
3. Keep entries factual and verified against tool output — mark items **done** only after checks/deploys succeed.

---

## Current Snapshot (2026-12-30)

| Surface | State | Reference |
|---|---|---|
| Git branch / sync | `mr-vault` (synced to `origin/dev` for Blocks Release) | `403e8b7` (keypair export retry + modal waking status) |
| Frontend Release | Live on `https://dxtabn-exboa.slsblx.com` | Build `34afe25c-41ca-46a4-ad01-4528f0b10073` (`403e8b7`, digest `sha256:4ab45ddd…e89a`), key export retry + modal waking status + hCaptcha dynamic UI + CSP |
| Blocks Functions | Deployed (`warnings: []`, `recordedInOs: true`) | Deploy `d78b595dd09c217d7a6d2`, `liveCommitId: 745b123a12f647818dd8d98da096dd9a`, free plan (`sleeping` when idle >30 min, ~50s wake-up) |
| CAPTCHA (Blocks IAM) | `hcaptcha` active (`activeForLogin`) | Record `6b3495d5a903b1d10543eb00` (`isEnable: true`, site key `aab05bd8-4e04-435a-b5fa-8dbc2d5430c0`); `bcaptcha` `6b300331dd0b3938c5d2fef9` disabled |
| MFA Policy | Temporarily relaxed (`MFA_STEP_UP_ENABLED=false`) | Pending separate user confirmation after accounts enroll TOTP/Email MFA |
| `.NET 10` Backend (`dotnet-backend/MrVault.Api`) | 5 system/token endpoints + 39 allow-listed `vault/*` proxy routes (44 total) | M2M credential `mr-vault-dotnet-be` (`e36c5896-0c26-4f68-ad7b-c7e625ba5e4b`, secret only in local `dotnet user-secrets`) |
| Postman Tooling (`dotnet-backend/postman/`) | 45-request collection + local env template + PowerShell token helper + guides | Secret env file `*.secret.postman_environment.json` and `*.token.json` are gitignored |
| Workflows / Skills / Guardrails | `G-01`–`G-15` automated guardrails + testing workflow + coding skill | `test/guardrails.test.mjs`, `.agents/workflows/{change-verification,testing}.md`, `.agents/skills/mr-vault-coding-best-practices/SKILL.md` |

---

## Open / Pending Items

- [x] **hCaptcha Portal & CLI activation:** `hcaptcha` (`6b3495d5a903b1d10543eb00`, site key `aab05bd8-4e04-435a-b5fa-8dbc2d5430c0`) enabled and `bcaptcha` (`6b300331dd0b3938c5d2fef9`) disabled (`activeForLogin: "6b3495d5a903b1d10543eb00"`, `uiConfig()` returns `provider: "hcaptcha"`). Verify live widget rendering in your browser on hosted login (`iam.seliseblocks.com`) and **Create Account** (`https://dxtabn-exboa.slsblx.com`), and decide if you also want an embedded login form on `#login-view`.
- [ ] **MFA Lockout-Safe Rollout (separate confirmation):** Once accounts confirm TOTP/Email MFA enrollment, enable `blocks mfa config save`, OIDC `--require-mfa --allowed-mfa-methods 1,2`, and `MFA_STEP_UP_ENABLED=true`.
- [ ] **Two-user live RLS isolation smoke test:** Verify owner/team/org isolation, `share_claim` recipient binding, and `vault-super` revocation using two real non-admin accounts (impersonated CLI tokens bypass RLS).
- [ ] **Optional `.NET` follow-ups:** Add `dotnet-backend/MrVault.Api.Tests` (xUnit + stub `HttpMessageHandler`), and optionally expose a reverse HTTPS callback endpoint (`Blocks Functions` → `.NET` via `blocks logic proxy` or `fetch` + Blocks Secret).
- [ ] **Optional cold-start elimination:** Upgrading the Blocks Function App off the `free` plan eliminates the 30-min idle sleep and ~50s wake-up window (already mitigated client-side in `api.ts` and `BlocksFunctionsClient.cs`).
- [ ] **Local machine note (non-repo):** Antigravity Remote Control daemon was configured with HKCU Run fallback (`my-pc-sjn`); run `agy remote-control start` in an elevated Administrator prompt for start-at-boot scheduled task persistence.

---

## Handoff Log

### 2026-12-30 — Embedded Login Form + hCaptcha Widget & Activation (`6b3495d5a903b1d10543eb00`)
- **Completed:**
  - Enabled `hcaptcha` (`6b3495d5a903b1d10543eb00`, `aab05bd8-4e04-435a-b5fa-8dbc2d5430c0`) and disabled `bcaptcha` (`6b300331dd0b3938c5d2fef9`) via `blocks captcha enable/disable --yes --json`.
  - Verified `blocks captcha list --json` reports `activeForLogin: "6b3495d5a903b1d10543eb00"` and `blocksClient.auth.idp.uiConfig()` returns `provider: "hcaptcha"`.
  - Added `#login-form` with `#login-captcha-widget` directly on `#login-view` (`signInWithPassword` in `src/lib/blocks/auth.ts` sending `captcha_code` for `/iam/v4/auth/login`, `extractAuthErrorText` for `errors` objects, `#login-status` moved right below `#login-form`, shared `createHCaptchaController` in `src/app.ts`) alongside **Sign in with SELISE Blocks SSO**, plus unit and Playwright E2E coverage.

### 2026-12-30 — Fix transient network retry on keypair ZIP export & modal waking status
- **Root cause:** `api.exportKeyPair`, `api.getEntry`, `api.downloadFile`, `api.decrypt`, and stateless `api.encrypt` (`saveToStorage: false`) used `writeOpts` (`retryNetwork: false`), so any browser `TypeError` (`Failed to fetch` from idle HTTP/2 reset, gateway 502/503 without CORS, or pod wake drop) failed immediately instead of retrying, and non-JSON 502/503/504 `BlocksApiError` responses were not retried. In addition, modal `onWaking` notices updated `#status` behind the `<dialog>` backdrop instead of the open modal's status banner.
- **Completed:**
  - Updated `src/lib/blocks/api.ts` (`callFn` retries `BlocksApiError` 502/503/504 when `retryNetwork` is enabled; switched single-use-token-guarded/stateless calls `exportKeyPair`, `getEntry`, `downloadFile`, `decrypt`, and stateless `encrypt` to `readOpts`).
  - Updated `src/app.ts` (`resolveWakingStatusEl()`) so waking/retry notices render in the active open modal's status banner (`#mfa-modal-status`, `#key-code-status`, `#key-send-status`, `#share-modal-status`).
  - Added retry/non-retry unit tests in `test/frontend.test.mjs` and Playwright transient-abort recovery assertion in `test/e2e/mr-vault.spec.ts`; rebuilt `dist/`.
- **Next:** Push `mr-vault` / `dev` and run `blocks release deploy` (pending user confirmation) so `https://dxtabn-exboa.slsblx.com` serves the updated bundle.

### 2026-12-28 — Complete `.NET` 44-route catalog, Postman tooling & start task handoffs
- **Completed:**
  - Verified and finalized uncommitted `dotnet-backend/` expansion: 39 allow-listed `vault/*` proxy routes + 5 system/token endpoints (`GET /api/endpoints` catalog, `44` total), `dotnet-backend/postman/` (45-request collection, local env template, `call-vault-endpoint.ps1`, `POSTMAN_CALL_GUIDE.md`, `TOKEN_SCRIPTS.md`), and `.gitignore` exclusions for `*.secret.postman_environment.json` and `*.token.json`.
  - Fixed 3-column markdown table separator in `dotnet-backend/README.md`.
  - Synced stale Phase 11 checkboxes and added Phase 12 summary in `docs/PLAN.md`.
  - Introduced `docs/HANDOFF.md` and wired handoff updates into `AGENTS.md` and `.agents/workflows/change-verification.md`.
- **Verification:** `dotnet build` (0 warnings/0 errors), `.NET` smoke tests (`/api/health`, `/api/endpoints`, `/api/auth/token/status`, `/api/vault/salt/generate`, user-only `401 FN_NO_TOKEN` check), full `npm run build`, `npm run typecheck:functions`, `blocks data validate --json`, `npm test`, and `npm run test:e2e`.
- **Next:** Activate hCaptcha in Blocks Portal and retire `bcaptcha` `6b300331dd0b3938c5d2fef9`; confirm MFA rollout when accounts are enrolled.

### 2026-12-27 — `.NET 10` backend, OAuth token flow & M2M service support (`78c9408`)
- Scaffolded `dotnet-backend/MrVault.Backend.slnx` + `MrVault.Api` (`net10.0`), excluded from Nginx image via `.dockerignore`.
- Provisioned M2M credential `mr-vault-dotnet-be` (`e36c5896-0c26-4f68-ad7b-c7e625ba5e4b`, role `vault-member`) and stored secret locally via `dotnet user-secrets`.
- Fixed camelCase IAM token response parsing (`accessToken`/`expiresIn`/`expiresUtc`/`tokenType`) and `AddSingleton<BlocksTokenProvider>()` caching bug.
- Deployed `functions-app/` (`version: 26`, deploy `d78b595dd09c217d7a6d2`, `liveCommitId: 745b123a12f647818dd8d98da096dd9a`) with opt-in `allowServiceClient` only on `vault-salt` and `vault-mfa` `action: "status"`.
- Verified live `.NET` → IAM → Blocks Functions round-trip (`hasCachedToken: true`, `vault/mfa/status` `200`, `vault/salt/generate` `200`, `vault/mfa` `challenge` `401 FN_NO_TOKEN`).

### 2026-12-27 — Left sidebar menu & cold-start retry fix (`796aa9b`)
- Converted horizontal tab bar to sticky vertical left sidebar (`.app-shell`, `aria-orientation="vertical"`, `ArrowUp`/`ArrowDown` nav, responsive wrap `<860px`).
- Diagnosed `os.seliseblocks.com` wake-up failures from live logs (~49–50s free-plan cold start vs old 14s client retry budget); expanded read-only/`FN_WAKING` retries to 11 attempts (~63s backoff, 90s cap) and fixed non-retry mutation error text.
- Deployed Release build `6e663a6e-4102-4a73-8499-e14f8e161983` (`Succeeded`), verified all 8 live routes (`200`), CSP, `.app-shell`, and retry code.

### 2026-12-27 — Testing workflow, coding best-practices skill & guardrails `G-13`–`G-15` (`804df76`)
- Added `.agents/workflows/testing.md`, `docs/TESTING.md`, `.agents/skills/mr-vault-coding-best-practices/SKILL.md`, and guardrails `G-13` (all handlers call `requireActiveUser`, zero `console.*`), `G-14` (zero `innerHTML`/hardcoded sitekey, strict CSP, dynamic CAPTCHA & non-2xx checks), and `G-15` (testing workflow & coding skill integrity).
- Deployed Release build `54daccac-9aaf-43a3-a096-56023179d5d2` (`Succeeded`).

### 2026-12-27 — Dynamic hCaptcha UI, `loginOptions()` fix & CSP (`8f45fdd`)
- Added dynamic `blocksClient.auth.idp.uiConfig()` hCaptcha loading on **Create Account** (`#signup-form`), `captchaCode` forwarding, non-2xx IAM error inspection, object-shaped `fetchLoginOptions()` parsing, and strict hCaptcha CSP origins in `nginx.conf`.
