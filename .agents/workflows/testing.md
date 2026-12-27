---
description: Testing Workflow — layered unit, handler, frontend SDK, guardrail, Playwright E2E, and post-deploy live verification for Mr. Vault (branch mr-vault)
---

# Mr. Vault — Testing Workflow (`testing`)

Run this workflow when verifying a change, adding tests for a new feature, investigating a failure, or validating a live deployment on branch `mr-vault`.

> **Pre-ship gate companion:** Pair this workflow with [.agents/workflows/change-verification.md](./change-verification.md) and [docs/TESTING.md](../../docs/TESTING.md).

## 1. Pre-Test Hygiene

- Build fresh frontend artifacts (`npm run build`) before running Playwright E2E or guardrails — `dist/` is tested directly (`G-01`, `G-02`, `G-09`, `G-11`).
- Generate ephemeral random keys/tokens at runtime inside tests; never read or hardcode live Blocks secrets, bearer tokens, cookies, or user passwords.
- Remember: `test/vault.test.mjs` is a **legacy** pre-Blocks test suite referencing `dist/crypto.js` and `dist/pqc.js`; it is intentionally excluded from `npm test`.

## 2. Layered Automated Test Execution

Run from the repo root in order (or run `npm run test:all` for build + typecheck + unit/guardrails + E2E):

```powershell
npm run build
npm run typecheck:functions
blocks data validate --json
npm test
npm run test:e2e
```

| Layer | Command / File | What Must Pass |
|---|---|---|
| Build & Types | `npm run build` / `npm run typecheck:functions` | Clean `tsc --noEmit`, bundled `dist/app.js`, copied `public/` assets (excluding `web.config`), clean `functions-app/` types against `.blocks-types/`. |
| Data Gateway Validation | `blocks data validate --json` | `ok: true`, zero errors across all 7 `Vault*` schemas. |
| Unit: Backend Libs | `node --test test/functions.test.mjs` | Every `functions-app/lib/*.ts` file (`crypto`, `pqc`, `envelope`, `zip`, `validation`, `audit`, `mfa-guard`, `auth`, `storage`, `share`, `teams`, `key-codes`) covered (`G-10`). |
| Integration: Handlers | `node --test test/handlers.test.mjs` | All 11 compiled `functions-app/functions/*.ts` handlers via `test/helpers/mock-fn-context.mjs`: auth, ownership/RLS, team roles & org isolation, MFA step-up fail-closed, magic-link sharing, keypair verification codes, `vault-super` kill-switch (`VAULT_ACCOUNT_DISABLED`), rate limits, audit logging (`G-10`). |
| Unit: Frontend SDK | `node --test test/frontend.test.mjs` | Every `src/lib/blocks/*.ts` file (`config`, `client`, `auth`, `api`): `blocksConfig`, token capture, `iam.me()` envelope unwrap, `FN_WAKING` retries, org switching, signup/activation/recovery, `fetchCaptchaConfig()`, object-shaped `fetchLoginOptions()`, `captchaCode` forwarding, super-admin calls (`G-10`). |
| Guardrails (`G-01`..`G-15`) | `npm run test:guardrails` | Zero frontend crypto, SDK-only calls, firewall-safe exports, no blocked Node built-ins, no hardcoded secrets / non-public functions, `Custom (3)` RLS, intact `AGENTS.md` markers, root-absolute SPA URLs, coverage parity, Playwright E2E + zero-crypto trap, workflow gate, `requireActiveUser` + zero `console.*`, DOM XSS/CSP/dynamic CAPTCHA, testing workflow & coding skill integrity. |
| Browser E2E | `npm run test:e2e` (`test/e2e/mr-vault.spec.ts`) | Real Chromium (`PW_CHANNEL`, default `chrome`) against freshly built `dist/` + compiled backend handlers + runtime `window.crypto.subtle.encrypt` trap. Covers SSO login, keygen, VLTQ encrypt/decrypt, MFA step-up, magic-link sharing, org switcher/teams/guide, self sign-up with hCaptcha (blocked unsolved submit, `captchaCode` sent, widget reset), activation, and `vault-super` kill-switch. |

Targeted quick commands:

```powershell
npm run test:unit
npm run test:guardrails
npm run test:all
```

## 3. Rules When Adding or Modifying Tests

1. **New backend library (`functions-app/lib/*.ts`):** add unit tests in `test/functions.test.mjs` (reference the filename so `G-10` passes).
2. **New backend function (`functions-app/functions/*.ts`):** add handler tests in `test/handlers.test.mjs` covering `401`/`403` auth, `requireActiveUser` / `VAULT_ACCOUNT_DISABLED`, ownership/team RLS, MFA step-up (when sensitive), error handling, and audit logging.
3. **New frontend SDK helper (`src/lib/blocks/*.ts`):** add tests in `test/frontend.test.mjs` covering both normal and error envelopes (remember `@seliseblocks/client` `auth.json()` does not throw on non-2xx error bodies).
4. **New UI flow or auth/CAPTCHA change:** add or extend Playwright assertions in `test/e2e/mr-vault.spec.ts` using mocked IAM routes (including `/iam/v4/idp/oidc-ui-config` and `/iam/v4/auth/login-options` live object shapes). Never call live `api.seliseblocks.com` or solve real CAPTCHAs in automated tests.
5. **External browser scripts/frames (e.g., hCaptcha):** verify `nginx.conf` `Content-Security-Policy` allows the required origin(s) without weakening `default-src 'none'`, `base-uri 'none'`, or `frame-ancestors 'none'`.

## 4. Post-Deploy Live Verification Checklist (Read-Only / Non-Admin Accounts)

Run after cloud deployment (never commit credentials or tokens):

1. **Routes & headers:** Check `/`, `/healthz` (`200 ok`), `/app.js`, `/style.css`, `/login/callback`, `/share`, `/oidc/activate`, `/resetpassword`, and `Content-Security-Policy` / `Cache-Control: no-store`.
2. **Live Blocks IAM config (read-only CLI):**
   ```powershell
   blocks captcha list --json
   blocks iam signup-settings get --json
   blocks iam organizations config get --json
   blocks auth config get --json
   blocks auth oidc-clients list --json
   blocks logic function status --json
   ```
   Confirm `activeForLogin` matches the intended CAPTCHA provider (`hcaptcha` when using the portal-visible widget; note `bcaptcha` is adaptive on failed logins and hidden in the portal UI).
3. **Two-user isolation:** Impersonated CLI tokens bypass Data Gateway RLS — always test owner/team/org isolation, `share_claim` recipient binding, MFA step-up, and `vault-super` revocation with **two real non-admin accounts**.
4. **Live CAPTCHA check (manual in browser):** Confirm the hCaptcha widget loads without CSP console errors on hosted login (`iam.seliseblocks.com`) and **Create Account** (`https://dxtabn-exboa.slsblx.com`), rejects unsolved/invalid submissions, and resets after submit.

## 5. Failure Triage Checklist

| Symptom | Likely Cause | Fix |
|---|---|---|
| E2E or `G-01`/`G-02`/`G-09` sees old code | Stale `dist/` | Run `npm run build` before `npm test` / `npm run test:e2e`. |
| `G-10` fails after adding a file | Missing test coverage reference | Add tests in `test/functions.test.mjs`, `test/handlers.test.mjs`, or `test/frontend.test.mjs`. |
| `loginOptions` hint empty or wrong | Assumed array shape | IAM returns `{ allowedGrantTypes, signIn: { oidc, embedded } }`; handle object shape in `fetchLoginOptions()`. |
| Signup shows success despite IAM error | `auth.json()` returns non-2xx JSON without throwing | Inspect `res.error`, `res.error_description`, and `res.isSuccess === false`. |
| hCaptcha missing on Create Account | `activeForLogin` still points to `bcaptcha`, empty `key`, or CSP block | Check `blocks captcha list --json`, `uiConfig()`, and `nginx.conf` CSP. |
| `FN_BUILD_LINT` fails at deploy | Complexity / `prefer-const` / export shape | Decompose helper functions, use `const`, keep `export default async function (input, ctx)`. |
| `FN_DB_TOO_LARGE` on share/file | `ctx.db` answer exceeds 900 KB | Chunk payloads (`384 KiB` in `mr_vault_share_chunks`) and read per chunk. |
| `test/vault.test.mjs` fails | Legacy pre-Blocks test suite | Run `npm test` (Blocks suites), not `node --test test/vault.test.mjs`. |
