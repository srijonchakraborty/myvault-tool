# Mr. Vault — Architecture (`mr-vault`)

## High-Level Component Diagram

```mermaid
flowchart TB
  Browser["Browser SPA (Zero-Crypto FE)\n@seliseblocks/client"]
  IAM["SELISE Blocks IAM\nOIDC SSO + MFA (TOTP / Email OTP)"]
  FnApp["Blocks OS Function App (functions-app/)\nVLT2/VLTQ + Envelope Keystore + MFA Guard"]
  Secrets["Blocks Secrets\nVAULT_KEY_ENCRYPTION_MASTER_KEY\nVAULT_MFA_GRANT_SECRET"]
  FnDb["Function App DB (Backend-Only)\nmr_vault_key_envelopes\nmr_vault_mfa_challenges\nmr_vault_mfa_grants"]
  Gateway["Blocks Data Gateway (Owner-Only RLS)\nVaultEntry | VaultKeyPair\nVaultFile | VaultAuditLog"]
  Storage["Blocks Data Storage (Azure, Private)\nCreator-only, no parent inheritance\nEncrypted .vault files"]

  Browser -->|"1. Hosted OIDC + MFA Login"| IAM
  Browser -->|"2. blocksClient.logic.functions.call()"| FnApp
  Browser -->|"3. MFA Enrollment (blocksClient.mfa.*)"| IAM
  FnApp -->|"Verify MFA step-up (caller token)"| IAM
  FnApp -->|"Read KEK & HMAC key"| Secrets
  FnApp -->|"Envelope-encrypted private keys & grants"| FnDb
  FnApp -->|"Metadata, public keys, VLTQ entries, audit"| Gateway
  FnApp -->|"Encrypted .vault file bytes"| Storage
```

## Security Boundaries

1. **Browser (untrusted client):**
   - Renders UI, manages OIDC session via `@seliseblocks/client`, sends requests exclusively to Blocks IAM and Blocks Functions.
   - Contains **zero** cryptography libraries, **zero** KEKs, **zero** raw private key generation/decryption logic, and **zero** raw `api.seliseblocks.com` HTTP calls.
2. **Blocks IAM (identity & MFA authority):**
   - Layer 1: Enforces hosted OIDC login with PKCE + mandatory MFA (`requireMfaForAllUsers: true`, OIDC client `--require-mfa`).
   - Layer 2: Verifies per-action OTP/TOTP challenges when invoked server-side by `vault-mfa`.
3. **Blocks OS Function App (trusted crypto boundary):**
   - Holds no persistent secrets in code or config; loads `VAULT_KEY_ENCRYPTION_MASTER_KEY` and `VAULT_MFA_GRANT_SECRET` from Blocks Secrets at runtime.
   - Runs all `VLT2`, `VLTQ` (`ml_kem768_x25519`), DEK/KEK envelope encryption, salt generation, and ZIP packaging.
   - Proxies encrypted file uploads/downloads so every download enforces MFA step-up and writes an audit event.
4. **Backend-only Function DB (`ctx.db`):**
   - Completely unreachable directly from browsers or GraphQL.
   - Stores `mr_vault_key_envelopes` (wrapped DEK + encrypted private key), `mr_vault_mfa_challenges`, and `mr_vault_mfa_grants` (hashed single-use `jti`).
5. **Blocks Data Gateway (owner-only RLS):**
   - `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultAuditLog` all enforce `accessLevel: 3` (`Custom`) matching `ownerUserId == UserId` (or `actorUserId == UserId`).
   - Never holds plaintext passwords, salts, raw private keys, or wrapped private-key envelopes.
6. **Blocks Data Storage (private object tree):**
   - Stores only `VLTQ`-encrypted binary `.vault` files.
   - `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, `inheritsParentAccess: false`.

## VLTQ Encryption & Decryption Format

- **Inner layer (`VLT2`):**
  `"VLT2"(4) | iv(12) | AES-256-GCM(PBKDF2-SHA256(pw, salt, 600_000), plaintext, aad=header)`
  - Salt: exact 12 printable ASCII characters (`0x20..0x7E`), never stored or embedded.
- **Outer layer (`VLTQ`):**
  `"VLTQ"(4) | version(1)=1 | suite(1)=1 | kemCtLen(2,BE)=1120 | kemCt(1120) | iv(12) | AES-256-GCM(HKDF-SHA256(XWing_ss, iv), VLT2_bytes, aad=header)`
  - Suite `1` = `ml_kem768_x25519` (X-Wing hybrid ML-KEM-768 FIPS 203 + X25519 RFC 7748).

## Keypair Storage Envelope

```mermaid
flowchart LR
  SK["X-Wing Private Key (32 B)"]
  Pass{"Optional Passphrase?"}
  PL["Layer A: AES-256-GCM\nPBKDF2-SHA256 (600k, random salt)"]
  DEK["Random 32 B DEK\nper keypair"]
  ENC_SK["encryptedSecretKey\nAES-256-GCM(DEK, dataIv, AAD)"]
  KEK["Blocks Secret KEK\nHKDF-SHA256(masterKek, envelopeRef, ownerUserId)"]
  W_DEK["wrappedDek\nAES-256-GCM(KEK, dekIv, AAD)"]
  Store["mr_vault_key_envelopes\n(Function DB, backend-only)"]

  SK --> Pass
  Pass -->|"Yes"| PL --> ENC_SK
  Pass -->|"No"| ENC_SK
  DEK --> ENC_SK
  DEK --> W_DEK
  KEK --> W_DEK
  ENC_SK --> Store
  W_DEK --> Store
```

## MFA Step-Up Flow

```mermaid
sequenceDiagram
  actor User
  participant FE as Browser SPA
  participant FnMfa as vault-mfa
  participant IAM as Blocks IAM
  participant FnRes as vault-files / vault-entries / vault-keys / vault-decrypt
  participant FnDb as Function DB

  User->>FE: Click Download / Decrypt / Export Key
  FE->>FnMfa: POST /vault/mfa/challenge { purpose, resourceId, mfaType }
  FnMfa->>IAM: mfa.generate({ mfaType }) [caller token]
  IAM-->>FnMfa: { mfaId } (sends OTP / challenge)
  FnMfa->>FnDb: Store bound challenge (5 min TTL, attempts=0)
  FnMfa-->>FE: { challengeId, mfaType, expiresAt }
  User->>FE: Enter 6-digit code
  FE->>FnMfa: POST /vault/mfa/verify { challengeId, verificationCode }
  FnMfa->>IAM: mfa.verify({ mfaId, verificationCode, authType }) [caller token]
  IAM-->>FnMfa: Verified
  FnMfa->>FnDb: Mark challenge used; store hashed grant jti (single-use, 5 min)
  FnMfa-->>FE: { stepUpToken, expiresAt }
  FE->>FnRes: Request resource with stepUpToken
  FnRes->>FnDb: Atomically consume grant (userId + purpose + resourceId + !consumedAt)
  FnRes-->>FE: Encrypted bytes / entry / decrypted output / keypair ZIP
```

## Data Gateway Schemas

| Schema | Collection | Purpose | RLS |
|---|---|---|---|
| `VaultEntry` | `VaultEntries` | Salt-free `VLTQ` ciphertext entries (text) | Owner-only READ/WRITE/EDIT/DELETE |
| `VaultKeyPair` | `VaultKeyPairs` | Public key JSON, fingerprint, status, `envelopeRef` | Owner-only READ/WRITE/EDIT/DELETE |
| `VaultFile` | `VaultFiles` | Metadata for encrypted `.vault` files in Data Storage | Owner-only READ/WRITE/EDIT/DELETE |
| `VaultAuditLog` | `VaultAuditLogs` | Append-only audit trail (redacted, no secrets) | Owner-only READ, signed-in WRITE, no EDIT/DELETE |

## Blocks Functions Inventory

| Function ID | Routes | Visibility | Body Limit | MFA Step-Up |
|---|---|---|---|---|
| `vault-salt` | `POST /vault/salt/generate` | `signed-in` | default | No (CSPRNG helper) |
| `vault-mfa` | `POST /vault/mfa/status`, `POST /vault/mfa/challenge`, `POST /vault/mfa/verify` | `signed-in` | default | Issues grants |
| `vault-keys` | `POST /vault/keys/list`, `POST /vault/keys/generate`, `POST /vault/keys/import`, `POST /vault/keys/revoke`, `POST /vault/keys/export` | `signed-in` | 1 MiB | Required for `export` (`key_export`) |
| `vault-encrypt` | `POST /vault/encrypt` | `signed-in` | 10 MiB | No (encrypt-only; uses public key) |
| `vault-decrypt` | `POST /vault/decrypt` | `signed-in` | 10 MiB | Required when using stored `entryId`, `fileId`, or `keyPairId` (`vault_decrypt`) |
| `vault-entries` | `POST /vault/entries/list`, `POST /vault/entries/get`, `POST /vault/entries/delete` | `signed-in` | 2 MiB | Required for `get` (`entry_access`) |
| `vault-files` | `POST /vault/files/list`, `POST /vault/files/upload`, `POST /vault/files/download`, `POST /vault/files/delete` | `signed-in` | 10 MiB | Required for `download` (`file_download`) |
| `vault-audit` | `POST /vault/audit/list` | `signed-in` | default | No (own metadata only) |
