# Mr. Vault — Project Process Flows (`mr-vault`)

This document captures **every end-to-end process flow** in **Mr. Vault** across authentication, multi-organization isolation, team collaboration, post-quantum cryptography, MFA step-up, magic-link sharing, audit logging, and deployment.

---

## 1. Self Sign-Up, CAPTCHA Authentication & Multi-Org Workspace Switching Flow

```mermaid
sequenceDiagram
  actor User
  participant FE as Browser SPA (@seliseblocks/client)
  participant IAM as SELISE Blocks IAM (CAPTCHA + Signup)
  participant API as Mr. Vault Functions

  opt New User Self Sign-Up
    User->>FE: Open #login-view -> Create Account
    FE->>IAM: auth.signup({ email, firstName, lastName, password })
    IAM-->>User: Email activation link (/oidc/activate?code=...)
    User->>FE: Complete activation (auth.validateActivation + auth.activate)
  end

  User->>FE: Click Sign in with SELISE Blocks SSO
  FE->>IAM: auth.idp.redirectToProvider() [PKCE + State + CAPTCHA]
  IAM-->>User: Hosted SSO Login (+ Layer 1 MFA if enabled)
  User->>FE: Redirect to /login/callback?code=...&state=...
  FE->>IAM: auth.idp.callback(url)
  IAM-->>FE: access_token + refresh_token (in memory) + session cookie
  FE->>IAM: iam.organizations.my()
  IAM-->>FE: Organization list (default, personal org, ...)
  FE->>API: Refresh keys, entries, files, shares, teams, audit for active org

  Note over User,API: Switching Organization Workspace
  User->>FE: Select organization in Header Switcher (#org-switcher)
  FE->>IAM: auth.switchOrganization({ organizationId })
  IAM-->>FE: Org-scoped tokens
  FE->>API: Re-query Vault data scoped to new OrganizationId
```

---

## 2. Personal Organization Provisioning & Super-Admin Governance Flow

```mermaid
flowchart TD
  Start["Signed-In User (vault-member / vault-org-admin / vault-super-admin)"]
  MultiOrg["Tenant Policy: isMultiOrgEnabled + allowOrgCreationFromCloud"]
  CreateOrg["Create Personal or Workspace Organization\niam.organizations.create() + auth.switchOrganization()"]
  Roles["Custom RBAC Roles:\n- vault-super-admin (Tenant User Lifecycle)\n- vault-org-admin (Org Admin)\n- vault-member (Self Sign-Up Default + Teams + Personal Orgs)\n- vault-viewer (Read + Claim Only)"]
  Super["vault-super Function (Default Org + MFA Step-Up):\nDeactivate / Activate / Delete-Offboard"]
  KillSwitch["mr_vault_user_blocks + requireActiveUser()\nin all 11 vault-* Functions -> Immediate 403 VAULT_ACCOUNT_DISABLED"]

  Start --> MultiOrg --> CreateOrg --> Roles
  Roles --> Super --> KillSwitch
```

---

## 3. Team Vault Lifecycle & Data Storage ACL Sync Flow

```mermaid
flowchart LR
  Owner["Team Owner (Org Member)"]
  FnTeams["vault-teams Function"]
  GwTeam["Data Gateway\nVaultTeam + VaultTeamMember\n(accessLevel: 3 Custom RLS)"]
  FnDb["Function DB\nmr_vault_team_members"]
  Storage["Blocks Data Storage\nPrivate Dir: mr-vault-team-&lt;teamId&gt;"]

  Owner -->|"1. createTeam(name, visibility)"| FnTeams
  FnTeams -->|"Create team + owner row"| GwTeam
  FnTeams -->|"Sync active roster mirror"| FnDb
  FnTeams -->|"Create private dir + Owner ACL"| Storage

  Owner -->|"2. addTeamMember(email, owner|editor|viewer)"| FnTeams
  FnTeams -->|"Verify IAM user exists"| GwTeam
  FnTeams -->|"Update memberUserIds & VaultTeamMember"| GwTeam
  FnTeams -->|"objects.grantAccess(Directory, User)"| Storage
```

---

## 4. PQC Keypair Generation, Envelope Sealing & Export Flow

```mermaid
flowchart TD
  Req["Keys Tab: Choose Personal or Team (editor/owner)"]
  GenOrImport{"Generate or Import?"}
  XWing["Generate X-Wing Keypair\n(ML-KEM-768 + X25519)"]
  VerifyMatch["Parse .pub.json + .key.json\nand verify keypair match"]
  PassCheck{"Passphrase >= 12 chars?"}
  PassLayer["AES-256-GCM(PBKDF2-SHA256 600k)"]
  Seal["Generate 32 B DEK\nEncrypt SK with DEK + Wrap DEK with\nHKDF-SHA256(VAULT_KEY_ENCRYPTION_MASTER_KEY)"]
  GwPub["Store Public Key Metadata\nData Gateway: VaultKeyPair (no SK)"]
  DbEnv["Store Sealed Envelope\nFunction DB: mr_vault_key_envelopes"]
  Export["Download .zip (Code) or Send Keypair (Email)\n1. Email 6-digit code (VaultKeyPairVerificationCode)\n2. Verify code + MFA Step-Up -> Download or Email ZIP"]

  Req --> GenOrImport
  GenOrImport -->|"Generate"| XWing --> PassCheck
  GenOrImport -->|"Import"| VerifyMatch --> PassCheck
  PassCheck -->|"Yes"| PassLayer --> Seal
  PassCheck -->|"No"| Seal
  Seal --> GwPub
  Seal --> DbEnv
  DbEnv -->|"Single-use 6-digit code + stepUpToken"| Export
```

---

## 5. Dual-Layer `VLTQ` Encryption, Storage & Decryption Flow

```mermaid
flowchart LR
  Input["Plaintext or File (&lt;= 5 MB)"]
  Scope{"Personal or Team (editor/owner)?"}
  Inner["Inner Layer VLT2:\nPBKDF2-SHA256 (pw, 12-char salt, 600,000)\n+ AES-256-GCM (AAD=header)"]
  Outer["Outer Layer VLTQ:\nX-Wing KEM Encapsulate (pubKey)\n+ HKDF-SHA256 + AES-256-GCM (AAD=header)"]
  SaveText["VaultEntry (Personal or Team teamId)"]
  SaveFile["Blocks Data Storage (.vault)\nPersonal: Creator-only no inherit\nTeam: mr-vault-team-&lt;teamId&gt; inherit ACL\n+ VaultFile metadata"]
  Decrypt["Decrypt (MFA Step-Up if stored):\nVerify team/owner + org -> unwrap SK ->\nverify VLTQ header -> unwrap VLT2 -> plaintext"]

  Input --> Scope --> Inner --> Outer
  Outer -->|"Text + label"| SaveText
  Outer -->|"File + store"| SaveFile
  SaveText --> Decrypt
  SaveFile --> Decrypt
```

---

## 6. Two-Layer & Single-Use Step-Up MFA Flow

```mermaid
sequenceDiagram
  actor User
  participant FE as Browser SPA
  participant FnMfa as vault-mfa
  participant IAM as Blocks IAM
  participant Db as mr_vault_mfa_*
  participant Target as vault-entries / vault-files / vault-keys / vault-decrypt / vault-share

  User->>FE: Trigger sensitive action (download, entry load, export, decrypt stored, share create/claim)
  FE->>FnMfa: POST /vault/mfa/challenge { purpose, resourceId, mfaType: 1|2 }
  FnMfa->>IAM: blocks.mfa.generate({ mfaType })
  FnMfa->>Db: Insert challenge (5 min TTL, attempts=0, used=false)
  FnMfa-->>FE: { challengeId, expiresAt }
  User->>FE: Submit TOTP / Email OTP code
  FE->>FnMfa: POST /vault/mfa/verify { challengeId, verificationCode }
  FnMfa->>IAM: blocks.mfa.verify({ mfaId, verificationCode })
  IAM-->>FnMfa: Verified
  FnMfa->>Db: Atomically mark challenge used; store hashed grant (jtiHash, tokenHash)
  FnMfa-->>FE: { stepUpToken } (HMAC-SHA256 bound to uid+pur+rid)
  FE->>Target: Call target with stepUpToken
  Target->>Db: Atomically updateOne({ consumedAt: null, exp > now }) -> set consumedAt
  Target-->>FE: Execute authorized operation (403 on wrong user, purpose, resource, or replay)
```

---

## 7. Magic-Link Email Sharing & Claim Flow

```mermaid
flowchart TD
  S1["Sender (Owner or Team Editor/Owner)\nclicks Share (Email) + completes MFA (share_create)\nor Send Keypair (Email) after 6-digit email code + MFA"]
  S2["vault-share / vault-keys seals VLTQ or Keypair ZIP payload\nin 384 KiB chunks under VAULT_KEY_ENCRYPTION_MASTER_KEY"]
  S3["Persist VaultShareLink (Gateway metadata)\n+ mr_vault_share_links + mr_vault_share_chunks"]
  S4["Sign HMAC magicToken bound to\n(shareId, recipientEmail, ownerUserId, expiresAt)"]
  S5["Dispatch VaultCustomLinkShare, VaultMagicShareLink,\nor VaultKeyPairEmailShare via Blocks Mail"]
  R1["Recipient opens /share#&lt;token&gt;\nToken preserved in sessionStorage across OIDC login"]
  R2["vault-share inspect verifies exact recipient email\n& displays safe non-secret preview"]
  R3["Recipient completes MFA step-up (share_claim)\n-> atomic usesCount &lt; maxUses + SHA-256 verify -> VLTQ payload or Keypair ZIP"]

  S1 --> S2 --> S3 --> S4 --> S5 --> R1 --> R2 --> R3
```

---

## 8. Append-Only Audit Trail Flow

```mermaid
flowchart LR
  Actors["All 11 vault-* Functions"]
  Sanitize["audit.ts redactLogData & sanitizeAuditReason\n(Strips passwords, salts, keys, tokens, Bearer)"]
  GwAudit["Data Gateway VaultAuditLog\n(accessLevel: 3, CREATE + READ only;\nEDIT/DELETE explicitly denied)"]
  Query["vault-audit Function\nFilter by active orgId + personal or active teamId"]

  Actors --> Sanitize --> GwAudit --> Query
```

---

## 9. Pre-Ship Verification Gate & Deployment Pipeline Flow

```mermaid
flowchart LR
  Edit["Code / Schema / Doc Edit\non branch mr-vault"]
  Gate1["1. npm run build (dist/)\n2. npm run typecheck:functions\n3. blocks data validate --json"]
  Gate2["4. npm test (unit + handler + FE + guardrails G-01..G-12)\n5. npm run test:e2e (Playwright Chromium)"]
  DeployData["If blocks/data/* changed:\nblocks data sync --dry-run -> --yes"]
  DeployFn["If functions-app/* changed:\nblocks logic function push + deploy"]
  PushRel["git push origin mr-vault &amp;&amp; git push origin mr-vault:dev\n-> blocks release deploy --wait"]
  VerifyLive["Verify live HTTP checks + endpoints"]

  Edit --> Gate1 --> Gate2 --> DeployData --> DeployFn --> PushRel --> VerifyLive
```
