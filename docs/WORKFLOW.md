# Mr. Vault — Pre-Ship Verification Gate (`Safe Change & Deploy Workflow`)

> **Workflow Name:** `Pre-Ship Verification Gate` (`change-verification.md`)
> **Testing Companion:** [TESTING.md](./TESTING.md) and [.agents/workflows/testing.md](../.agents/workflows/testing.md)
> **Scope:** Mandatory for every agent or developer modifying `mr-vault`.

## Why This Workflow Exists (Observed Failure-Mode Analysis)

During the Blocks OS migration and Magic-Link Email Sharing implementation on branch `mr-vault`, several real failure modes occurred that static TypeScript checks alone did not catch:

1. **Deploy-time Lint Failure (`FN_BUILD_LINT`):** Blocks Functions run an extra server-side lint pass at `blocks logic function deploy` (`prefer-const`, `complexity`, `max-lines-per-function`, firewall export shape). `tsc --noEmit` passed locally, yet `deploy` failed until helper decomposition and `prefer-const` were enforced.
2. **Function DB Answer Cap (`900 KB`):** `ctx.db.collection(...).find(...)` answers cap at `900 KB`. Fetching multi-megabyte shared `.vault` files in one query would fail with `FN_DB_TOO_LARGE` unless chunked (`384 KiB` chunks in `mr_vault_share_chunks`, read via per-chunk `findOne`).
3. **Frontend Build Drift (`src/` vs `dist/`):** Modifying `src/` or `public/` without running `npm run build` leaves `dist/` stale, causing Playwright E2E, `G-01`/`G-02`/`G-09` guardrails, and Nginx container builds to test or ship outdated assets.
4. **SDK Envelope & Auth Contract Mismatches:**
   - `@seliseblocks/client` `idp.initiate` checks `redirect_uri` / `redirectUri`; `iam.me()` wraps records in `{ data }`; `BlocksFunctionsClient` throws `BlocksFunctionError` only for `{ code, message, fix, requestId }` bodies.
   - URL hash fragments (`/share#<token>`) must be saved into `sessionStorage` before hosted OIDC redirects.
5. **Cross-Boundary Security Regressions:** Leaving a function `public`, introducing `crypto.subtle` in `src/`, bypassing `requireMfaStepUp`, skipping `requireActiveUser` (`mr_vault_user_blocks` revocation check) in a backend handler, or adding a `Vault*` schema without `accessLevel: 3` owner/team-scoped RLS silently breaks Mr. Vault's security boundary.
6. **IAM Auth, CAPTCHA & CSP Mismatches:**
   - `@seliseblocks/client` `auth.json()` intentionally does **not** throw on non-2xx error bodies — signup/auth callers must inspect `error`, `error_description`, and `isSuccess === false`.
   - `blocksClient.auth.loginOptions()` returns an object (`{ allowedGrantTypes, signIn: { oidc, embedded } }`), not an array.
   - `bcaptcha` is adaptive (triggers only after failed login attempts) and is not shown in the Blocks Portal UI (`recaptcha` and `hcaptcha` only); check `activeForLogin` via `blocks captcha list --json` and `blocksClient.auth.idp.uiConfig()`.
   - Strict `nginx.conf` `Content-Security-Policy` blocks external CAPTCHA widgets unless `https://hcaptcha.com https://*.hcaptcha.com` is permitted in `script-src`, `frame-src`, `style-src`, `connect-src`, and `img-src`.

---

## Mandatory Agent Workflow for Any New Change

Every agent (or developer) making changes on `mr-vault` **must** follow this sequence before pushing or deploying:

```mermaid
flowchart TD
  S1["1. Scope & Skill Routing\nRead AGENTS.md, SKILL.md, docs/*"] --> S2["2. Schema & RLS Check\nIf Data Gateway changes -> rules.json accessLevel:3 + blocks data validate"]
  S2 --> S3["3. Backend Functions Check\nexport default async function + requireActiveUser + no blocked imports + <=200 lines/fn"]
  S3 --> S4["4. Frontend Zero-Crypto & CSP Build\nNo crypto/secrets in src/ + CSP check -> npm run build -> fresh dist/"]
  S4 --> S5["5. Testing Workflow (Unit + 11 Handlers + SDK)\nRun test/functions, handlers, frontend (.agents/workflows/testing.md)"]
  S5 --> S6["6. Guardrail Suite (G-01..G-15)\nnpm run test:guardrails (coverage, E2E presence, workflow, CSP, kill-switch, security)"]
  S6 --> S7["7. Playwright E2E Suite\nnpm run test:e2e (real dist/ + real backend handlers in Chrome)"]
  S7 --> S8["8. Docs & Workflow Sync\nUpdate PLAN, ARCHITECTURE, GUARDRAILS, DEPLOYMENT, TESTING, WORKFLOW"]
  S8 --> S9["9. Blocks CLI Dry-Run & Explicit Approval\n--dry-run --json -> approve -> --yes --json"]
  S9 --> S10["10. Git Branch Sync, Release & Live Verify\nPush mr-vault + mr-vault:dev -> release deploy -> live checks"]
```

### Step-by-Step Verification Gates

| Gate | Command / Check | Failure Action |
|---|---|---|
| 1. Build `dist/` | `npm run build` | Fix TS/esbuild errors; never ship stale `dist/`. |
| 2. Backend Typecheck | `npm run typecheck:functions` | Fix `functions-app/` types against `.blocks-types/`. |
| 3. Data Gateway Schema & RLS | `blocks data validate --json` | Ensure `"ok": true` and `accessLevel: 3` on every `Vault*` schema. |
| 4. Unit + Handler + Frontend + Guardrails | `npm test` | Must pass 100% of suites (`functions`, `handlers`, `frontend`, `guardrails`). |
| 5. Playwright Browser E2E | `npm run test:e2e` | Must pass in real Chromium against freshly built `dist/`. |
| 6. Blocks Functions Dry-Run & Push | `blocks logic function push --dir functions-app --dry-run --json` -> approve -> `--yes --json` | Check `findings: []` and zero lint/complexity errors on `deploy`. |
| 7. IAM / CAPTCHA Config Check | `blocks captcha list --json` (`--dry-run` before `--yes` on changes) | Confirm `activeForLogin` points to the intended provider (`hcaptcha` for portal/widget visibility). |
| 8. Git Branch Sync | `git push origin mr-vault` & `git push origin mr-vault:dev` | Keep `mr-vault` and `dev` aligned for Blocks Release (`branch_environment_mismatch`). |
| 9. Blocks Release Deploy | `blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --dry-run --json` -> approve -> `--yes --wait --json` | Verify live endpoints (`/` `/healthz` `/app.js` `/style.css` `/login/callback` `/share` `/oidc/activate` `/resetpassword`), CSP, and two-user RLS per [TESTING.md](./TESTING.md). |

### Rules When Adding a New Feature or Endpoint

1. **Every new `functions-app/lib/*.ts` file** must have unit tests in `test/functions.test.mjs` (enforced by guardrail `G-10`).
2. **Every new `functions-app/functions/*.ts` endpoint** must enforce `requireActiveUser`, keep `visibility` non-public, and have handler integration tests in `test/handlers.test.mjs` covering auth, ownership/team RLS, MFA step-up (if sensitive), error paths, and audit logging (enforced by `G-10`).
3. **Every new `src/lib/blocks/*.ts` helper** must have unit tests in `test/frontend.test.mjs` covering normal and non-2xx/error envelopes (enforced by `G-10`).
4. **Every new user-facing UI, auth, or CAPTCHA flow** must add or extend a Playwright E2E assertion in `test/e2e/*.spec.ts` (enforced by `G-11`).
5. **Every new `functions-app/functions/*.ts` handler** must keep each function concise (`<= 200` lines, low cyclomatic complexity, `const` over `let` where un-reassigned) to pass Blocks OS remote `FN_BUILD_LINT`.
6. **Documentation must stay current:** Update `docs/PLAN.md`, `docs/ARCHITECTURE.md`, `docs/GUARDRAILS.md`, `docs/DEPLOYMENT.md`, `docs/TESTING.md`, and `docs/WORKFLOW.md` in the same commit as the code change.
