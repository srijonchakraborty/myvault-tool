# Mr. Vault — Security & Engineering Guardrails (`mr-vault`)

These guardrails are mandatory on branch `mr-vault`. Automated checks live in [test/guardrails.test.mjs](../test/guardrails.test.mjs) and run as part of `npm test`.

## 1. Automated Guardrails (CI / `npm test`)

| ID | Rule | How Enforced |
|---|---|---|
| G-01 | Zero cryptography libraries or Web Crypto calls in `src/` or `dist/` (`@noble/post-quantum`, `ml_kem768_x25519`, `PBKDF2`, `HKDF`, `crypto.subtle`, `AES-GCM`). | `test/guardrails.test.mjs` |
| G-02 | Zero raw `fetch`/`curl` calls to `api.seliseblocks.com` in `src/` or `dist/`. All calls use `@seliseblocks/client`. | `test/guardrails.test.mjs` |
| G-03 | Every handler in `functions-app/functions/*.ts` uses `export default async function (input, ctx)` (prevents `FN_FIREWALL_REFUSED`). | `test/guardrails.test.mjs` |
| G-04 | Zero blocked Node built-ins (`http`, `https`, `http2`, `net`, `tls`, `dgram`, `dns`, `child_process`, `worker_threads`, `cluster`, `vm`, `inspector`, `v8`, `module`, `repl`, `wasi`, `trace_events`) in `functions-app/`. | `test/guardrails.test.mjs` |
| G-05 | Zero hardcoded secrets, private keys, JWTs, or client secrets in `src/`, `dist/`, `functions-app/`, or `blocks/`. | `test/guardrails.test.mjs` |
| G-06 | `blocks/data/rules.json` enforces `accessLevel: 3` (`Custom`) on all `Vault*` schemas with at least one allow policy per granted operation — never `Public` (`2`) or `User` (`1`). | `test/guardrails.test.mjs` + `blocks data validate` |
| G-07 | `AGENTS.md` preserves exactly one `<!-- blocks-skills:start -->` and one `<!-- blocks-skills:end -->`, with zero leaked `blocks-skills:distributable` markers. | `test/guardrails.test.mjs` |
| G-08 | `functions-app/.blocks/functions/*.json` never sets `visibility: "public"` for any vault endpoint. | `test/guardrails.test.mjs` |

## 2. Cryptographic Guardrails

- **VLTQ-only:** Reject `VLT1`, standalone `VLT2`, and `VLT3` in validation, encryption, decryption, storage, and entry creation.
- **No salt persistence:** The 12-character printable ASCII salt must never be embedded in payloads, stored in any DB/storage/cache/log, or returned by list/get endpoints.
- **No plaintext private keys at rest:** Every stored PQC private key is encrypted using a random per-keypair 32-byte DEK wrapped with `HKDF-SHA256(VAULT_KEY_ENCRYPTION_MASTER_KEY)` plus optional user passphrase layer (PBKDF2-SHA256, 600,000 iterations).
- **AAD binding:** Both `VLTQ` outer AES-GCM and keystore envelope AES-GCM bind immutable header/metadata fields as Additional Authenticated Data (AAD).
- **Best-effort memory clearing:** Zero temporary `Uint8Array` key/DEK buffers with `.fill(0)` in `finally` blocks.
- **Strict keypair validation:** On import, execute an encapsulate/decapsulate round-trip self-check before accepting a keypair into the keystore.

## 3. Authentication & MFA Guardrails

- **Fail closed:** Missing/invalid token, missing secret, missing/expired/replayed/mismatched `stepUpToken`, or IAM verification error must deny access immediately (`401`/`403`/`503`).
- **No client-trusted MFA state:** Never accept booleans like `mfaVerified: true` from request bodies or headers.
- **Resource binding:** Step-up grants are bound to exact `(userId, purpose, resourceId)`. A grant issued for file A cannot download file B or export a keypair.
- **Single-use consumption:** Grants are atomically marked `consumedAt = now` via conditional `updateOne` before sensitive data is released.
- **Rate limiting:** Max 5 verification attempts per challenge (plus per-user sliding window via `ctx.cache.increment`). Challenges expire in 5 minutes.
- **OIDC public client:** Always configure browser client with `--client-type public` and `--require-pkce --require-mfa`. Never put a client secret in frontend code.

## 4. Storage & Data Guardrails

- Every file uploaded to Blocks Data Storage uses `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, and `inheritsParentAccess: false`.
- Use `completeUpload` whenever `uploadCompletionRequired` is `true`, and persist metadata only after `verificationStatus === "Verified"`.
- Sanitize all filenames (strip path separators, traversal sequences, control characters) and enforce allowed extension `.vault` and maximum payload size (5 MiB raw / 10 MiB HTTP body limit on free plan).
- Wrap all user-provided values placed into `ctx.db` queries/updates with `ctx.db.safe(...)`.

## 5. Logging & Audit Guardrails

- **Never log:** `password`, `salt`, `plaintext`, `secretKey`, `publicKeyJson` (omit full blob; log `keyFingerprint` only), `encryptedSecretKey`, `wrappedDek`, `verificationCode`, `stepUpToken`, `passphrase`, `authorization`, `cookie`, or any `VAULT_*` secret.
- Audit log entries (`VaultAuditLog`) are append-only: no edit or delete policies exist, and callers can read only their own records.

## 6. Operational Guardrails

- Always run `--dry-run --json` before `--yes --json` on every mutating `blocks` CLI command.
- Never print or read Blocks CLI local storage files (`config.json`, `secrets.json`, token files).
- Secret rotation runbook:
  - `VAULT_MFA_GRANT_SECRET`: rotate via `blocks secrets rotate <id> --value-file ...` (immediately invalidates in-flight 5-min step-up grants; safe and zero data loss).
  - `VAULT_KEY_ENCRYPTION_MASTER_KEY`: **never overwrite in place** without first re-wrapping existing envelopes under a new `kekId` (`v2`), or stored private keys become unreadable! Keep `v1` available until migration completes.
