---
name: mr-vault-security
description: "Project-specific security, architecture, and deployment guide for Mr. Vault on branch mr-vault (SELISE Blocks OS project D3624fe80c197453893d2dbc478e8e76d). Use when modifying backend crypto (VLT2/VLTQ), the Blocks Functions workspace (functions-app/), envelope-encrypted PQC key storage, Blocks Data Storage encrypted file uploads/downloads, server-verified MFA step-up grants, Data Gateway schemas/RLS rules, the zero-crypto frontend (src/), or deploying branch mr-vault to Blocks OS."
---

# Mr. Vault — Security & Blocks Architecture Skill

This skill encodes the non-negotiable security invariants, workspace layout, and operational workflow for **Mr. Vault** on branch `mr-vault`.

## Project Identity

| Field | Value |
|---|---|
| Branch | `mr-vault` (exclusive branch for Blocks OS work) |
| Blocks Tenant ID (`x-blocks-key`) | `D3624fe80c197453893d2dbc478e8e76d` |
| Project Name / Environment | `Mr. Vault` / `dev` |
| Platform Domain | `https://dxtabn-exboa.slsblx.com` |
| Linked Release Repo | `srijonchakraborty/myvault-tool` (`58d0364d-d50e-4467-954b-641866490ec3`, branch `dev`) |
| Storage Provider | `Default` (platform-managed `Azure`) |

## Non-Negotiable Security Invariants

1. **Zero crypto in frontend (`src/` and `dist/`).**
   - No `@noble/post-quantum`, no `ml_kem768_x25519`, no `crypto.subtle`, no PBKDF2/HKDF/AES-GCM, no raw private keys in browser memory (except transient user-chosen file import/export explicitly initiated by the user).
   - Verified automatically by `test/guardrails.test.mjs`.

2. **VLTQ-only cryptography in `functions-app/lib/`.**
   - Inner layer: `VLT2` (`"VLT2"(4) | iv(12) | AES-256-GCM(PBKDF2-SHA256(pw, salt, 600_000), plaintext, aad=header)`).
   - Outer layer: `VLTQ` (`"VLTQ"(4) | ver(1)=1 | suite(1)=1 | kemCtLen(2)=1120 | kemCt(1120) | iv(12) | AES-256-GCM(HKDF-SHA256(XWing_ss, iv), VLT2_bytes, aad=header)`).
   - Reject `VLT1`, standalone `VLT2`, and `VLT3` everywhere.
   - Never embed or store the 12-character plain-text salt.

3. **Envelope-encrypted PQC keystore.**
   - Required Blocks Secrets (allowed via `blocks logic function secrets allow`):
     - `VAULT_KEY_ENCRYPTION_MASTER_KEY` — 32 random bytes, base64-encoded (server KEK).
     - `VAULT_MFA_GRANT_SECRET` — 32 random bytes, base64-encoded (HMAC-SHA256 signing key for step-up grants).
   - Data Gateway schema `VaultKeyPair` stores metadata + `publicKeyJson` + `keyFingerprint` + `envelopeRef` ONLY (never private key material or wrapped DEKs).
   - Data Gateway schema `VaultShareLink` stores owner-scoped metadata for email magic-link shares (never raw magic tokens, passwords, salts, or private keys).
   - Backend-only Function DB collection `mr_vault_key_envelopes` stores `{ envelopeRef, keyPairId, ownerUserId, encryptedSecretKey, wrappedDek, dekIv, dataIv, hasPassphraseLayer, passphraseSalt, kekId, createdAt }`.
   - Backend-only Function DB collections `mr_vault_share_links` and `mr_vault_share_chunks` store SHA-256 `tokenHash`, atomic claim counters, and KEK-wrapped 384 KiB sealed VLTQ chunks.
   - Encryption pipeline:
     1. Optional passphrase layer: if user supplies a key-protection passphrase, encrypt `secretKey` with `AES-256-GCM(PBKDF2-SHA256(passphrase, passphraseSalt, 600_000))`.
     2. Generate random 32-byte per-keypair DEK; encrypt payload with `AES-256-GCM(dek, dataIv, aad=keyPairId|ownerUserId|keyFingerprint|kekId)`.
     3. Derive `recordKek = HKDF-SHA256(masterKek, salt=envelopeRef, info="MRVAULT-KEYSTORE-KEK-v1:" + ownerUserId)`.
     4. Wrap DEK with `AES-256-GCM(recordKek, dekIv, aad=keyPairId|ownerUserId|envelopeRef|kekId)`.

4. **Two-layer MFA enforcement.**
   - **Layer 1 (Login):** Tenant MFA policy (`enableMfa: true`, `userMfaType: [1, 2]`, `requireMfaForAllUsers: true`, `allowBackupCodes: true`) plus OIDC client `--require-mfa --allowed-mfa-methods 1,2`.
   - **Layer 2 (Per-resource step-up):** Any access/download of:
     - stored encrypted files (`purpose: "file_download"`, `resourceId: fileId`)
     - stored encrypted entries (`purpose: "entry_access"`, `resourceId: entryId`)
     - keypair export / private key download (`purpose: "key_export"`, `resourceId: keyPairId`)
     - decryption using a Vault-stored file, entry, or keypair (`purpose: "vault_decrypt"`, `resourceId: targetId`)
     - creating an email magic-link share (`purpose: "share_create"`, `resourceId: resourceId`)
     - claiming an email magic-link share (`purpose: "share_claim"`, `resourceId: shareId`)
     requires a valid `stepUpToken` minted by `vault-mfa` after **server-side** `ctx.blocks.mfa.verify(...)` succeeds.
   - Grants are HMAC-SHA256 signed, expire in 5 minutes, are stored in `mr_vault_mfa_grants` (hashed `jti`), and are consumed atomically (single-use).
   - Wrong user, wrong purpose, wrong resourceId, expired grant, replayed grant, or invalid signature fails closed with `403 MFA_STEP_UP_REQUIRED`.

5. **Private Blocks Data Storage.**
   - Upload encrypted `.vault` bytes using `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, `inheritsParentAccess: false`.
   - Run `completeUpload` when `uploadCompletionRequired` is `true` and accept only `verificationStatus === "Verified"`.
   - Proxy encrypted file downloads through `vault-files` so every download enforces MFA and emits a `VaultAuditLog` record.

6. **Owner & team-scoped Data Gateway RLS.**
   - Schemas `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, `VaultTeam`, `VaultTeamMember`, and `VaultAuditLog` all use `accessLevel: 3` (`Custom`) with owner (`CreatedBy == UserId`) and active team membership (`EXISTS_IN VaultTeamMember`) allow policies, plus organization isolation (`orgId`).
   - `VaultAuditLog` has no EDIT or DELETE allow policies (append-only).
   - Never switch a schema to `Public` (`2`) or plain `User` (`1`).

7. **Blocks Functions firewall & runtime rules.**
   - Every file in `functions-app/functions/*.ts` MUST export `export default async function (input, ctx) { ... }`. Never use `const h = ...; export default h;` (`FN_FIREWALL_REFUSED`).
   - Never import blocked Node modules (`http`, `https`, `net`, `tls`, `dns`, `child_process`, `worker_threads`, `vm`, etc.).
   - Never store request state, user tokens, keys, passwords, or salts at module scope.
   - Always sanitize filter/update inputs with `ctx.db.safe(...)`.

## Verification Checklist

Run before every push or deploy:

```powershell
npm run build
npm run typecheck:functions
blocks data validate --json
npm test
npm run test:e2e
```

Follow [.agents/workflows/change-verification.md](../../workflows/change-verification.md) and [docs/WORKFLOW.md](../../../docs/WORKFLOW.md) on every change.

For cloud mutations, follow the two-step discipline:
1. Run with `--dry-run --json` and inspect output.
2. Obtain explicit user approval, then run with `--yes --json`.

For Data Gateway policies, remember impersonated CLI tokens bypass RLS; test isolation with two real non-admin user tokens.
