# Mr. Vault — Architecture (`mr-vault`)

## High-Level Component Diagram

```mermaid
flowchart TB
  Browser["Browser SPA (Zero-Crypto FE)\n@seliseblocks/client"]
  IAM["SELISE Blocks IAM\nSignup, CAPTCHA, OIDC SSO + MFA"]
  Mail["SELISE Blocks Mail\nVaultCustomLinkShare | VaultMagicShareLink\nVaultKeyPairVerificationCode | VaultKeyPairEmailShare"]
  FnApp["Blocks OS Function App (functions-app/)\nVLT2/VLTQ + Keystore + MFA Guard + Super Admin"]
  Secrets["Blocks Secrets\nVAULT_KEY_ENCRYPTION_MASTER_KEY (_V2)\nVAULT_MFA_GRANT_SECRET"]
  FnDb["Function App DB (Backend-Only)\nmr_vault_key_envelopes | mr_vault_key_codes\nmr_vault_user_blocks | mr_vault_user_profiles\nmr_vault_teams | mr_vault_team_members\nmr_vault_mfa_challenges | mr_vault_mfa_grants\nmr_vault_share_links | mr_vault_share_chunks"]
  Gateway["Blocks Data Gateway (Custom RLS)\nVaultEntry | VaultKeyPair | VaultFile\nVaultShareLink | VaultTeam | VaultTeamMember | VaultAuditLog"]
  Storage["Blocks Data Storage (Azure, Private)\nPersonal (Creator-only) & Team ACL Dirs\nEncrypted .vault files"]

  Browser -->|"1. Hosted OIDC + MFA Login"| IAM
  Browser -->|"2. blocksClient.logic.functions.call()"| FnApp
  Browser -->|"3. MFA Enrollment (blocksClient.mfa.*)"| IAM
  FnApp -->|"Verify MFA step-up (caller token)"| IAM
  FnApp -->|"Send magic-link notification"| Mail
  FnApp -->|"Read KEK & HMAC keys"| Secrets
  FnApp -->|"Key envelopes, MFA grants, sealed share chunks"| FnDb
  FnApp -->|"Metadata, public keys, VLTQ entries, share index, audit"| Gateway
  FnApp -->|"Encrypted .vault file bytes"| Storage
```

## Security Boundaries

1. **Browser (untrusted client):**
   - Renders UI, manages OIDC session via `@seliseblocks/client`, captures pending `/share#<token>` links across OIDC redirects in `sessionStorage`, and sends requests exclusively to Blocks IAM and Blocks Functions.
   - Contains **zero** cryptography libraries, **zero** KEKs, **zero** raw private key generation/decryption logic, and **zero** raw `api.seliseblocks.com` HTTP calls.
2. **Blocks IAM (identity & MFA authority):**
   - Layer 1: Hosted OIDC login with PKCE + MFA policy.
   - Layer 2: Verifies per-action OTP/TOTP challenges when invoked server-side by `vault-mfa`.
3. **Blocks OS Function App (trusted crypto & sharing boundary):**
   - Holds no persistent secrets in code or config; loads `VAULT_KEY_ENCRYPTION_MASTER_KEY` and `VAULT_MFA_GRANT_SECRET` from Blocks Secrets at runtime.
   - Runs all `VLT2`, `VLTQ` (`ml_kem768_x25519`), DEK/KEK envelope encryption, salt generation, ZIP packaging, and magic-link share sealing/claiming.
   - Proxies encrypted file downloads and shared item claims so every access enforces MFA step-up and writes an audit event.
4. **Backend-only Function DB (`ctx.db`):**
   - Completely unreachable directly from browsers or GraphQL.
   - Authoritative store for `mr_vault_user_blocks` (immediate Super-Admin kill-switch checked by `requireActiveUser` across every `vault-*` endpoint) & `mr_vault_user_profiles` (org-scoped team invite exact-match index), `mr_vault_teams` & `mr_vault_team_members`, plus `mr_vault_key_envelopes`, `mr_vault_key_codes` (SHA-256 hashed 6-digit Public & Private Key ZIP verification codes), `mr_vault_mfa_challenges`, `mr_vault_mfa_grants`, `mr_vault_share_links` (hashed magic token + claim counters), and `mr_vault_share_chunks` (server-sealed 384 KiB VLTQ or keypair ZIP chunks).
5. **Blocks Data Gateway (owner & team-scoped RLS):**
   - `VaultEntry`, `VaultKeyPair`, `VaultFile`, `VaultShareLink`, `VaultTeam`, `VaultTeamMember`, and `VaultAuditLog` all enforce `accessLevel: 3` (`Custom`) using `CreatedBy == UserId` and `EXISTS_IN VaultTeamMember` rules plus organization scoping (`orgId`).
   - Never holds plaintext passwords, salts, raw private keys, raw magic tokens, or wrapped envelopes.
6. **Blocks Data Storage (private object tree):**
   - Personal `.vault` files use `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, `inheritsParentAccess: false`.
   - Team `.vault` files live in dedicated private team directories (`mr-vault-team-<teamId>`) with explicit `User` ACL synchronization (`objects.grantAccess`) for active team members only.

For complete visual end-to-end diagrams covering all 9 project flows (SSO + Org Switcher, Org/RBAC Provisioning, Team ACLs, Keypair Lifecycle, VLTQ, MFA Step-Up, Magic-Link Sharing, Audit, Verification/Deploy), see [PROCESS_FLOWS.md](./PROCESS_FLOWS.md).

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
  participant FnRes as vault-files / vault-entries / vault-keys / vault-decrypt / vault-share
  participant FnDb as Function DB

  User->>FE: Click Download / Decrypt / Export Key / Share / Claim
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
  FnRes-->>FE: Encrypted bytes / entry / decrypted output / keypair ZIP / magic share
```

## Magic-Link Email Sharing Flow

```mermaid
sequenceDiagram
  actor Sender
  actor Recipient
  participant FE as Browser SPA
  participant FnShare as vault-share
  participant FnDb as Function DB (mr_vault_share_*)
  participant Mail as Blocks Mail (VaultMagicShareLink)

  Sender->>FE: Click Share (Email) on Entry or File + MFA step-up
  FE->>FnShare: POST /vault/share/create { resourceType, resourceId, recipientEmail, expiresInHours, maxUses, stepUpToken }
  FnShare->>FnShare: Verify owner + VLTQ header; seal 384 KiB chunks with KEK-wrapped DEK
  FnShare->>FnDb: Insert mr_vault_share_links (tokenHash) + mr_vault_share_chunks
  FnShare->>Mail: ctx.blocks.mail.send({ to: [recipientEmail], purpose: "VaultMagicShareLink", MagicLink: ".../share#<token>" })
  FnShare-->>FE: { share, magicLink, emailSent }
  Recipient->>FE: Open .../share#<token> -> Sign in via Blocks OIDC SSO
  FE->>FnShare: POST /vault/share/inspect { magicToken }
  FnShare-->>FE: Safe metadata (checks caller email == recipientEmail, status)
  Recipient->>FE: Complete MFA step-up (purpose="share_claim")
  FE->>FnShare: POST /vault/share/claim { magicToken, stepUpToken }
  FnShare->>FnDb: Verify chunks, unseal VLTQ payload, atomically increment usesCount (< maxUses)
  FnShare-->>FE: VLTQ entry ciphertext or .vault file bytes (decrypts with out-of-band password+salt+key)
```

## Data Gateway Schemas

| Schema | Collection | Purpose | RLS |
|---|---|---|---|
| `VaultEntry` | `VaultEntries` | Salt-free `VLTQ` ciphertext entries (personal or team `teamId`) | Owner or active Team READ; EDIT (`owner`/`editor`); DELETE (`owner`) |
| `VaultKeyPair` | `VaultKeyPairs` | Public key JSON, fingerprint, status, `envelopeRef`, `teamId`, `orgId` | Owner or active Team READ; EDIT/DELETE (`owner`) |
| `VaultFile` | `VaultFiles` | Metadata for encrypted `.vault` files in Data Storage | Owner or active Team READ; EDIT (`owner`/`editor`); DELETE (`owner`) |
| `VaultShareLink` | `VaultShareLinks` | Owner/team index of email magic-link shares (no raw tokens/secrets) | Owner or active Team READ; EDIT (`owner`/`editor`); DELETE (`owner`) |
| `VaultTeam` | `VaultTeams` | Organization-scoped Team Vaults (`orgId`, `memberUserIds`, `visibility`) | Creator or active Member READ; EDIT/DELETE (`owner`) |
| `VaultTeamMember` | `VaultTeamMembers` | Per-team member roster (`owner` \| `editor` \| `viewer`) | Self, Creator, or Team Owner READ/EDIT/DELETE |
| `VaultAuditLog` | `VaultAuditLogs` | Append-only audit trail (redacted, `teamId`, `orgId`, no secrets) | Owner/Team READ, signed-in WRITE, EDIT/DELETE explicitly denied |

## Blocks Functions Inventory

| Function ID | Routes | Visibility | Body Limit | MFA Step-Up |
|---|---|---|---|---|
| `vault-salt` | `POST /vault/salt/generate` | `signed-in` | default | No (CSPRNG helper) |
| `vault-mfa` | `POST /vault/mfa/status`, `POST /vault/mfa/challenge`, `POST /vault/mfa/verify` | `signed-in` | default | Issues grants |
| `vault-keys` | `POST /vault/keys/list`, `generate`, `import`, `revoke`, `export` | `signed-in` | 1 MiB | Required for `export` (`key_export`) |
| `vault-encrypt` | `POST /vault/encrypt` | `signed-in` | 10 MiB | No (encrypt-only; uses public key) |
| `vault-decrypt` | `POST /vault/decrypt` | `signed-in` | 10 MiB | Required when using stored `entryId`, `fileId`, or `keyPairId` (`vault_decrypt`) |
| `vault-entries` | `POST /vault/entries/list`, `get`, `delete` | `signed-in` | 2 MiB | Required for `get` (`entry_access`) |
| `vault-files` | `POST /vault/files/list`, `upload`, `download`, `delete` | `signed-in` | 10 MiB | Required for `download` (`file_download`) |
| `vault-share` | `POST /vault/share/create`, `list`, `inspect`, `claim`, `revoke` | `signed-in` | 10 MiB | Required for `create` (`share_create`) and `claim` (`share_claim`) |
| `vault-teams` | `POST /vault/teams/list`, `get`, `create`, `update`, `archive`, `members/*`, `directory` | `signed-in` | 1 MiB | Role-gated (`owner` / `editor` / `viewer`) |
| `vault-super` | `POST /vault/super/users/list`, `deactivate`, `activate`, `delete` | `signed-in` | 128 KiB | Required (`vault-super-admin` + Default Org + `super_user_admin`) |
| `vault-audit` | `POST /vault/audit/list` | `signed-in` | default | No (own + team metadata only) |
