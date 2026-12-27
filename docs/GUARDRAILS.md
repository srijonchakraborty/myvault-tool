# Mr. Vault — Security & Engineering Guardrails (`mr-vault`)

These guardrails are mandatory on branch `mr-vault`. Automated checks live in [test/guardrails.test.mjs](../test/guardrails.test.mjs) and run as part of `npm test`.

## 1. Automated Guardrails (CI / `npm test`)

| ID | Guardrail Name | Rule | How Enforced |
|---|---|---|---|
| G-01 | **Zero Frontend Cryptography** | Zero cryptography libraries or Web Crypto calls in `src/` or `dist/` (`@noble/post-quantum`, `ml_kem768_x25519`, `PBKDF2`, `HKDF`, `crypto.subtle`, `AES-GCM`). | `test/guardrails.test.mjs` |
| G-02 | **SDK-Only Platform Requests** | Zero raw `fetch`/`curl` calls to `api.seliseblocks.com` in `src/` or `dist/`. All calls use `@seliseblocks/client`. | `test/guardrails.test.mjs` |
| G-03 | **Firewall-Safe Function Exports** | Every handler in `functions-app/functions/*.ts` uses `export default async function (input, ctx)` (prevents `FN_FIREWALL_REFUSED`). | `test/guardrails.test.mjs` |
| G-04 | **No Blocked Node Built-ins** | Zero blocked Node built-in modules (`http`, `https`, `http2`, `net`, `tls`, `dgram`, `dns`, `child_process`, `worker_threads`, `cluster`, `vm`, `inspector`, `v8`, `module`, `repl`, `wasi`, `trace_events`) in `functions-app/`. | `test/guardrails.test.mjs` |
| G-05 | **No Hardcoded Secrets or Tokens** | Zero hardcoded secrets, private keys, JWTs, or client secrets in `src/`, `dist/`, `functions-app/`, or `blocks/`. | `test/guardrails.test.mjs` |
| G-06 | **Owner & Team-Scoped Data Gateway RLS** | `blocks/data/rules.json` enforces `accessLevel: 3` (`Custom`) on all 7 `Vault*` schemas (`VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, `VaultAuditLog`, `VaultTeam`, `VaultTeamMember`) with `CreatedBy == UserId` and active `EXISTS_IN VaultTeamMember` policies — never `Public` (`2`) or `User` (`1`). | `test/guardrails.test.mjs` + `blocks data validate` |
| G-07 | **Intact Agent Rules & Docs Structure** | `AGENTS.md` preserves exactly one `<!-- blocks-skills:start -->` and one `<!-- blocks-skills:end -->`, with zero leaked `blocks-skills:distributable` markers. | `test/guardrails.test.mjs` |
| G-08 | **Authenticated-Only Vault Functions** | `functions-app/.blocks/functions/*.json` never sets `visibility: "public"` for any vault endpoint. | `test/guardrails.test.mjs` |
| G-09 | **Root-Absolute SPA Asset URLs** | `public/index.html` and `dist/index.html` use root-absolute asset URLs (`/style.css`, `/app.js`) so nested SPA routes (`/login/callback`, `/share`) load assets cleanly. | `test/guardrails.test.mjs` |
| G-10 | **Full Module & Handler Test Coverage** | Every backend library (`functions-app/lib/*.ts`), every handler (`functions-app/functions/*.ts`), and every frontend SDK module (`src/lib/blocks/*.ts`) has corresponding unit/handler test coverage in `test/`. | `test/guardrails.test.mjs` |
| G-11 | **Playwright Browser E2E & Zero-Crypto Trap** | `playwright.config.ts`, `test/e2e/*.spec.ts`, `test:e2e` / `test:all` scripts, `@playwright/test`, and browser zero-crypto assertions exist and stay intact. | `test/guardrails.test.mjs` |
| G-12 | **Pre-Ship Verification Workflow Gate** | `docs/WORKFLOW.md` and `.agents/workflows/change-verification.md` exist and require build, typecheck, `blocks data validate`, unit/guardrail tests, and Playwright E2E before push/deploy. | `test/guardrails.test.mjs` |
| G-13 | **Active-User Kill-Switch & Zero `console.*` in Functions** | Every handler in `functions-app/functions/*.ts` calls `requireActiveUser()` (enforcing `mr_vault_user_blocks` revocations immediately), and `functions-app/{functions,lib}/*.ts` contains zero `console.*` calls to prevent runtime log leaks. | `test/guardrails.test.mjs` |
| G-14 | **DOM XSS Hygiene, Strict CSP & Dynamic CAPTCHA** | Zero `innerHTML`/`outerHTML`/`document.write` sinks or hardcoded CAPTCHA `sitekey` literals in `src/`; `nginx.conf` preserves `default-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, omits `'unsafe-inline'`/`'unsafe-eval'`, and permits `https://hcaptcha.com https://*.hcaptcha.com`; `auth.ts`/`app.ts` load CAPTCHA dynamically, forward `captchaCode`, and inspect non-2xx `auth.json()` error bodies. | `test/guardrails.test.mjs` |
| G-15 | **Testing Workflow & Coding Skill Integrity** | `.agents/workflows/testing.md`, `docs/TESTING.md`, and `.agents/skills/mr-vault-coding-best-practices/SKILL.md` (with valid frontmatter) exist, include the required verification commands, and are linked from `AGENTS.md`. | `test/guardrails.test.mjs` |

## 1b. Unit Test & Playwright E2E Guardrails

- **Real compiled backend & `dist/` artifacts:** `test/handlers.test.mjs` and `test/e2e/mr-vault.spec.ts` compile the real TypeScript sources (`functions-app/` and `dist/`) via `esbuild` instead of testing mocked business logic.
- **No live cloud secrets in tests:** Unit and Playwright tests generate ephemeral random test keys at runtime and never read or hardcode production secrets, tokens, or user passwords.
- **Browser zero-crypto assertion:** `test/e2e/mr-vault.spec.ts` injects a runtime trap on `window.crypto.subtle.encrypt` so any accidental frontend cryptography fails Playwright immediately.
- **Single-source test runner scripts:** Run `npm test` for unit + handler + frontend + guardrail suites and `npm run test:e2e` (or `npm run test:all`) for Playwright E2E.

## 2. Cryptographic Guardrails

- **VLTQ-only:** Reject `VLT1`, standalone `VLT2`, and `VLT3` in validation, encryption, decryption, storage, entry creation, and magic-link sharing.
- **No salt persistence:** The 12-character printable ASCII salt must never be embedded in payloads, stored in any DB/storage/cache/log/share link/email, or returned by list/get endpoints.
- **No plaintext private keys at rest:** Every stored PQC private key is encrypted using a random per-keypair 32-byte DEK wrapped with `HKDF-SHA256(VAULT_KEY_ENCRYPTION_MASTER_KEY)` plus optional user passphrase layer (PBKDF2-SHA256, 600,000 iterations).
- **AAD binding:** Both `VLTQ` outer AES-GCM, keystore envelope AES-GCM, and share-chunk AES-GCM bind immutable header/metadata fields as Additional Authenticated Data (AAD).
- **Best-effort memory clearing:** Zero temporary `Uint8Array` key/DEK buffers with `.fill(0)` in `finally` blocks.
- **Strict keypair validation:** On import, execute an encapsulate/decapsulate round-trip self-check before accepting a keypair into the keystore.

## 3. Authentication & MFA Guardrails

- **Fail closed:** Missing/invalid token, missing secret, missing/expired/replayed/mismatched `stepUpToken`, or IAM verification error must deny access immediately (`401`/`403`/`503`).
- **No client-trusted MFA state:** Never accept booleans like `mfaVerified: true` from request bodies or headers.
- **Resource binding:** Step-up grants are bound to exact `(userId, purpose, resourceId)`. A grant issued for file A cannot download file B, export a keypair, or claim another share.
- **Single-use consumption:** Grants are atomically marked `consumedAt = now` via conditional `updateOne` before sensitive data is released.
- **Rate limiting:** Max 5 verification attempts per MFA challenge (plus per-user sliding window via `ctx.cache.increment`). Challenges expire in 5 minutes.
- **OIDC public client:** Always configure browser client with `--client-type public` and `--require-pkce`. Never put a client secret in frontend code.

## 4. Magic-Link Email Sharing Guardrails

- **Signed-in + recipient email binding:** `vault-share` must stay `visibility: "signed-in"`. Every `inspect` and `claim` checks `caller.email.toLowerCase() === share.recipientEmail` (or email-shaped `userName` when email claim is omitted).
- **Hash-only token persistence:** Store only `SHA-256(magicToken)` (`tokenHash`) in `mr_vault_share_links`. Never store raw magic tokens in Data Gateway, Function DB, or audit logs.
- **Fragment transport:** Magic links use fragment-only `/share#<token>` URLs so browsers do not send the token in `Referer` headers or web server access logs; the SPA clears the URL fragment into `sessionStorage` immediately on load and clears it on sign-out.
- **Never share secrets:** Passwords, 12-char salts, plaintext contents, and unsealed private keys are never included in plain magic links, custom share emails (`VaultCustomLinkShare` / `VaultMagicShareLink`), or keypair delivery emails (`VaultKeyPairEmailShare`).
- **Keypair verification code:** Both downloading and emailing a Public & Private Keypair ZIP require an email-delivered 6-digit single-use verification code (`VaultKeyPairVerificationCode`, hashed in `mr_vault_key_codes`, 10-min TTL, max 5 attempts) in addition to MFA step-up when enabled.
- **Chunked server sealing & immediate revocation:** Shared VLTQ bytes are sealed into 384 KiB chunks in `mr_vault_share_chunks` with a KEK-wrapped DEK; revoking a share sets `revokedAt` and deletes all chunks immediately.
- **Atomic claim limits:** `claim` validates expiry, non-revocation, and SHA-256 integrity, and atomically increments `usesCount` under `usesCount < maxUses` before returning bytes.
- **Two-sided MFA step-up:** `share_create` (on stored resources) and `share_claim` both require `requireMfaStepUp`.

## 5. Storage & Data Guardrails

- Every personal file uploaded to Blocks Data Storage uses `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, and `inheritsParentAccess: false`; team `.vault` files live in dedicated private team directories (`mr-vault-team-<teamId>`) with explicit `User` ACLs (`objects.grantAccess`) restricted to active team members.
- Use `completeUpload` whenever `uploadCompletionRequired` is `true`, and persist metadata only after `verificationStatus === "Verified"`.
- Sanitize all filenames (strip path separators, traversal sequences, control characters) and enforce allowed extension `.vault` and maximum payload size (5 MiB raw / 10 MiB HTTP body limit on free plan).
- Wrap all user-provided values placed into `ctx.db` queries/updates with `ctx.db.safe(...)`.

## 6. Logging & Audit Guardrails

- **Never log:** `password`, `salt`, `plaintext`, `secretKey`, `publicKeyJson` (omit full blob; log `keyFingerprint` only), `encryptedSecretKey`, `wrappedDek`, `verificationCode`, `stepUpToken`, `magicToken`, `magicLink`, `passphrase`, `authorization`, `cookie`, or any `VAULT_*` secret.
- Audit log entries (`VaultAuditLog`) are append-only: no edit or delete policies exist, and callers can read only their own records.

## 7. Operational Guardrails

- Always run `--dry-run --json` before `--yes --json` on every mutating `blocks` CLI command.
- Never print or read Blocks CLI local storage files (`config.json`, `secrets.json`, token files).
- Secret rotation runbook:
  - `VAULT_MFA_GRANT_SECRET`: rotate via `blocks secrets rotate <id> --value-file ...` (immediately invalidates in-flight 5-min step-up grants and outstanding magic links signed with the previous HMAC key).
  - `VAULT_KEY_ENCRYPTION_MASTER_KEY`: **never overwrite in place** without first re-wrapping existing envelopes under a new `kekId` (`v2`), or stored private keys and active share chunks become unreadable! Keep `v1` available until migration completes.
