# Mr. Vault — Testing Guide (`mr-vault`)

This guide documents how Mr. Vault is tested across backend cryptography, compiled Blocks Functions, `@seliseblocks/client` frontend modules, automated security guardrails, Playwright browser E2E, and post-deploy live verification. The matching agent workflow lives at [.agents/workflows/testing.md](../.agents/workflows/testing.md).

## Test Architecture

```mermaid
flowchart TB
  L1["Layer 1: Unit Tests\ntest/functions.test.mjs (functions-app/lib/*)"] --> L2["Layer 2: Handler Integration\ntest/handlers.test.mjs (11 compiled vault-* handlers)"]
  L2 --> L3["Layer 3: Frontend SDK Unit Tests\ntest/frontend.test.mjs (src/lib/blocks/*)"]
  L3 --> L4["Layer 4: Guardrails G-01..G-15\ntest/guardrails.test.mjs"]
  L4 --> L5["Layer 5: Playwright Browser E2E\ntest/e2e/mr-vault.spec.ts (real dist/ + zero-crypto trap)"]
  L5 --> L6["Layer 6: Post-Deploy Live Checks\nCLI config audit + CSP + two-user RLS + manual CAPTCHA"]
```

## Quick Commands

```powershell
# Full pre-ship verification sequence
npm run build
npm run typecheck:functions
blocks data validate --json
npm test
npm run test:e2e

# Convenience shortcuts
npm run test:unit        # functions + handlers + frontend SDK
npm run test:guardrails  # G-01..G-15 security & platform guardrails
npm run test:all         # build + typecheck:functions + npm test + test:e2e
```

## Suite Breakdown

| Suite | Scope | Key Assertions |
|---|---|---|
| [test/functions.test.mjs](../test/functions.test.mjs) | `functions-app/lib/*.ts` | VLT2/VLTQ encryption, salt rules, PQC keystore envelope encryption, multi-KEK lookup, MFA grant signing/verification, audit redaction, PKZIP packaging, magic-link HMAC/chunk sealing, team auth helpers, keypair verification codes. |
| [test/handlers.test.mjs](../test/handlers.test.mjs) | All 11 `functions-app/functions/*.ts` handlers | Compiled via `esbuild` with `test/helpers/mock-fn-context.mjs`. Verifies auth, `requireActiveUser` kill-switch (`VAULT_ACCOUNT_DISABLED`), owner/team/org RLS, MFA step-up fail-closed, magic-link sharing, keypair ZIP codes, `vault-teams` role hierarchy, `vault-super` governance, rate limits, and append-only audit logs. |
| [test/frontend.test.mjs](../test/frontend.test.mjs) | `src/lib/blocks/*.ts` | `blocksConfig`, in-memory token capture, `iam.me()` envelope unwrapping, `FN_WAKING` retries, `MfaRequiredError` mapping, org switching, `fetchCaptchaConfig()`, object-shaped `fetchLoginOptions()`, `captchaCode` forwarding on `signUpAccount()`, activation/recovery, and super-admin SDK calls. |
| [test/guardrails.test.mjs](../test/guardrails.test.mjs) | Repo & build artifacts | Enforces `G-01`..`G-15` (see [GUARDRAILS.md](./GUARDRAILS.md)). |
| [test/e2e/mr-vault.spec.ts](../test/e2e/mr-vault.spec.ts) | Built `dist/` in Chromium | Uses `playwright.config.ts` (`PW_CHANNEL`, default `chrome`). Injects a `window.crypto.subtle.encrypt` runtime trap; covers SSO login, keygen, VLTQ encrypt/decrypt, MFA step-up, magic-link sharing, org switcher/teams/guide, self sign-up with hCaptcha (mocked `uiConfig()` + stub `window.hcaptcha`), activation, and `vault-super` deactivation/kill-switch. |

> **Legacy note:** `test/vault.test.mjs` targets the pre-Blocks architecture (`dist/crypto.js`, `dist/pqc.js`, `server/`, `api/`) and is intentionally excluded from `npm test`.

## Post-Deploy Live Verification

Automated tests never hit production APIs or hold live secrets. After deploying:

1. Verify hosted routes (`/`, `/healthz`, `/app.js`, `/style.css`, `/login/callback`, `/share`, `/oidc/activate`, `/resetpassword`) and HTTP security headers (`Content-Security-Policy` including `https://hcaptcha.com https://*.hcaptcha.com`, `Cache-Control: no-store`).
2. Run read-only CLI checks: `blocks captcha list --json`, `blocks iam signup-settings get --json`, `blocks iam organizations config get --json`, `blocks auth config get --json`, `blocks auth oidc-clients list --json`, and `blocks logic function status --json`.
3. Validate Data Gateway RLS, MFA step-up, share recipient binding, and `vault-super` revocation with **two real non-admin user accounts** (CLI impersonation tokens bypass RLS).
4. Manually verify the live CAPTCHA widget in a browser on hosted login (`iam.seliseblocks.com`) and **Create Account** (`https://dxtabn-exboa.slsblx.com`), confirming no CSP errors and rejection of unsolved/invalid challenges.
