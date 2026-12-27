---
name: mr-vault-coding-best-practices
description: >-
  Project-specific TypeScript, Blocks Functions, @seliseblocks/client frontend,
  DOM/CSP, error-handling, and testing best practices for Mr. Vault (branch
  mr-vault). Use when writing, refactoring, reviewing, or debugging code under
  src/, public/, functions-app/, nginx.conf, or test/. Pair with
  mr-vault-security for crypto, keystore, MFA, storage, and RLS invariants.
---

# Mr. Vault — Coding Best Practices (`mr-vault`)

Use this skill alongside [mr-vault-security](../mr-vault-security/SKILL.md) (security invariants) and the workflows in [change-verification.md](../../workflows/change-verification.md) and [testing.md](../../workflows/testing.md).

## 1. Change Discipline & TypeScript Hygiene

- **Keep changes minimal and cohesive:** reuse existing helpers in `functions-app/lib/*` and `src/lib/blocks/*` before introducing new modules or abstractions.
- **Strict TypeScript:** keep both `tsc --noEmit` (frontend) and `tsc -p functions-app/tsconfig.json --noEmit` (backend) clean. Prefer explicit interfaces/narrowing over `any` when reading external JSON payloads.
- **Never edit `dist/` directly:** modify `src/` and `public/`, then regenerate `dist/` with `npm run build`.
- **No AI attribution** in source files, comments, docs, or commit messages.

## 2. Backend Blocks Functions (`functions-app/`)

- **Remote `FN_BUILD_LINT` compliance:** `tsc` alone does not catch deploy-time lint rules. Always:
  - Use `export default async function (input, ctx) { ... }` directly (`G-03`; never `const h = ...; export default h;`).
  - Use `const` for bindings that are never reassigned (`prefer-const`).
  - Keep functions concise (`<= 200` lines, low cyclomatic complexity) by extracting cohesive helpers.
  - Remove unused imports and variables immediately.
  - Never import blocked Node built-ins (`G-04`).
- **Stateless execution:** never store request data, user IDs, tokens, keys, passwords, or salts in module-scope variables.
- **Fail closed & consistent authorization:**
  - Validate authentication and call `requireActiveUser` on every `vault-*` handler so `mr_vault_user_blocks` revocations apply before JWT expiry.
  - Validate ownership, team role, and `orgId` from backend-only collections (`mr_vault_teams`, `mr_vault_team_members`), never trusting client-sent role/flag booleans.
  - Wrap user-provided filter and update values in `ctx.db.safe(...)`.
  - Throw structured errors via `ctx.throwError(status, code, message, fix)` without echoing secrets, tokens, or stack traces.
- **Runtime limits & memory safety:**
  - Respect `ctx.db`'s 900 KB per-answer cap: paginate queries (`listAllCollectionItems`) and chunk large payloads (`384 KiB` in `mr_vault_share_chunks`, read per chunk).
  - Validate Base64 / string / payload size **before** decoding or allocating buffers.
  - Zero temporary sensitive `Uint8Array` buffers with `.fill(0)` inside `finally` blocks (including error paths).
  - Never log `password`, `salt`, `plaintext`, `secretKey`, `wrappedDek`, `verificationCode`, `stepUpToken`, `magicToken`, `authorization`, `cookie`, or `VAULT_*` values.
- **Keep dependencies deterministic:** update `functions-app/package-lock.json` whenever `functions-app/package.json` changes.

## 3. Frontend SPA & `@seliseblocks/client` (`src/`, `public/`, `nginx.conf`)

- **Respect hard boundaries:** zero cryptography in `src/` or `dist/` (`G-01`); zero raw `fetch`/`curl` against `api.seliseblocks.com` (`G-02`).
- **Verify real `@seliseblocks/client` response contracts:**
  - `iam.me()` returns a `{ data }` envelope — unwrap `data` before reading roles/org/profile.
  - `auth.loginOptions()` returns an object (`{ allowedGrantTypes, ssoInfo, signIn: { oidc, embedded } }`), not an array.
  - `auth.json()` endpoints (`auth.signup`, `auth.activate`, `auth.idp.callback`, etc.) intentionally **do not throw** on non-2xx error bodies — explicitly check `error`, `error_description`, and `isSuccess === false`.
  - Retry `503 FN_WAKING` and transient wake-up network drops **only on idempotent/read-only calls**, never blindly on state-changing mutations.
- **Safe DOM, URLs, and transient browser state:**
  - Populate dynamic text with `textContent` and DOM element builders; avoid unsanitized `innerHTML`.
  - Use root-absolute asset URLs (`/style.css`, `/app.js`) so nested routes (`/login/callback`, `/share`, `/oidc/activate`, `/resetpassword`) resolve properly (`G-09`).
  - Pass sensitive one-time link tokens via URL `#fragment`, move them into `sessionStorage` immediately, strip the URL via `history.replaceState`, and clear them on sign-out.
  - Clear password inputs and single-use tokens/widget state in `finally` blocks after submit.
- **External widgets & strict CSP (`nginx.conf`):**
  - Read public provider settings (such as hCaptcha site keys) dynamically from `blocksClient.auth.idp.uiConfig()` — never hardcode site keys or secrets.
  - Lazy-load external widget scripts only when the active provider requires them, prevent duplicate renders/loads with an in-flight promise guard, and reset single-use tokens after every submit attempt.
  - Keep `nginx.conf` CSP minimal (`default-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, no `'unsafe-inline'` or `'unsafe-eval'`) while allowing exact required origins (e.g., `https://hcaptcha.com https://*.hcaptcha.com`).

## 4. Data Gateway, Cloud CLI & Testing Parity

- **Data Gateway RLS:** keep all `Vault*` schemas at `accessLevel: 3` (`Custom`) with owner/team policies (`G-06`) and keep `VaultAuditLog` append-only.
- **Two-step CLI mutations:** always inspect `--dry-run --json` output and get approval before running `--yes --json` on any mutating `blocks` CLI command.
- **Ship tests with every change (`G-10`, `G-11`):**
  - `functions-app/lib/*.ts` → unit tests in `test/functions.test.mjs`
  - `functions-app/functions/*.ts` → handler integration tests in `test/handlers.test.mjs`
  - `src/lib/blocks/*.ts` → SDK tests in `test/frontend.test.mjs` (test real object shapes and non-2xx error bodies)
  - UI/auth/CAPTCHA flows → Playwright tests in `test/e2e/mr-vault.spec.ts` using mocked IAM routes (never live API calls)
- **Verify before finishing** (see [testing.md](../../workflows/testing.md)):
  ```powershell
  npm run build
  npm run typecheck:functions
  blocks data validate --json
  npm test
  npm run test:e2e
  ```
- **Sync docs** (`docs/PLAN.md`, `docs/ARCHITECTURE.md`, `docs/GUARDRAILS.md`, `docs/DEPLOYMENT.md`, `docs/TESTING.md`, `docs/WORKFLOW.md`) in the same change when behavior, config, or architecture changes.
