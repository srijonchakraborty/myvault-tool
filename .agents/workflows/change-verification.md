---
description: Pre-Ship Verification Gate — mandatory change-verification workflow for any feature, bugfix, or refactor on Mr. Vault (branch mr-vault)
---

# Mr. Vault — Pre-Ship Verification Gate (`change-verification`)

Follow this workflow on every code, schema, function, or documentation change in `mr-vault`:

1. **Stage 1 — Scope & Security Contract**
   - Read [AGENTS.md](../../AGENTS.md) and [.agents/skills/mr-vault-security/SKILL.md](../skills/mr-vault-security/SKILL.md).
   - If the change touches Blocks Mail, Data Gateway, Functions, IAM, MFA, Storage, or Release, read the matching `.agents/skills/blocks-*/SKILL.md`.

2. **Stage 2 — Security & Platform Guardrail Boundaries**
   - Keep **zero cryptography** in `src/` and `dist/` (`G-01`).
   - Keep all `Vault*` Data Gateway schemas at `accessLevel: 3` owner-only RLS (`G-06`).
   - Keep all Blocks Functions `visibility: "signed-in"` or `"restricted"` (`G-08`), using `export default async function (input, ctx)` (`G-03`) and `const` for un-reassigned bindings to pass remote `FN_BUILD_LINT`.
   - Never log or store passwords, 12-char salts, plaintext, raw private keys, wrapped DEKs, or raw magic tokens.

3. **Stage 3 — Implementation + Mandatory Test & Doc Coverage**
   - Add/update unit tests in `test/functions.test.mjs` for any `functions-app/lib/*.ts` changes (`G-10`).
   - Add/update handler integration tests in `test/handlers.test.mjs` for any `functions-app/functions/*.ts` changes (`G-10`).
   - Add/update SDK tests in `test/frontend.test.mjs` for any `src/lib/blocks/*.ts` changes (`G-10`).
   - Add/update Playwright E2E coverage in `test/e2e/mr-vault.spec.ts` for any UI or user-flow changes (`G-11`).
   - Update `docs/PLAN.md`, `docs/ARCHITECTURE.md`, `docs/GUARDRAILS.md`, and `docs/DEPLOYMENT.md`.

4. **Stage 4 — Local Build, Typecheck, Unit, Guardrail & Playwright Gates**
   ```powershell
   npm run build
   npm run typecheck:functions
   blocks data validate --json
   npm test
   npm run test:e2e
   ```
   Do not commit or deploy if any gate fails.

5. **Stage 5 — Cloud Dry-Run, Branch Sync & Release Deploy**
   - Data changes: `blocks data sync --dry-run --json` -> confirm -> `--yes --json`.
   - Function changes: `blocks logic function push --dir functions-app --dry-run --json` -> `--yes --json`, then `blocks logic function deploy --message "..." --dry-run --json` -> `--yes --json`.
   - Git alignment: commit on `mr-vault`, push `origin mr-vault` and `origin mr-vault:dev`.
   - Frontend release: `blocks release deploy --repo 58d0364d-d50e-4467-954b-641866490ec3 --register-callback --dry-run --json` -> confirm -> `--yes --wait --timeout 900 --json`.
