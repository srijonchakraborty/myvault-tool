# Mr. Vault — User & Team Administrator Guide

> **Live App:** `https://dxtabn-exboa.slsblx.com`  
> **Architecture & Security Model:** Zero frontend cryptography · `VLTQ` hybrid post-quantum encryption (`ML-KEM-768` + `X25519` + `VLT2` `PBKDF2-SHA256` 600,000 iterations + `AES-256-GCM`) · Server-verified single-use MFA step-up · Private SELISE Blocks Data Storage · Multi-Org & Team Vault isolation.

For complete visual end-to-end process diagrams, see [PROCESS_FLOWS.md](./PROCESS_FLOWS.md) and [ARCHITECTURE.md](./ARCHITECTURE.md).

---

## 1. Getting Started, Self Sign-Up & Account Recovery

1. Open `https://dxtabn-exboa.slsblx.com` over **HTTPS** (required for SELISE Blocks hosted SSO cookies).
2. **New users:** Click **Create Account** on the login card, enter your name, email, and strong password (`>= 12` characters), then open your activation email (`/oidc/activate?code=...`) or click **Activate Account** to verify your account. Self sign-up starts with least-privilege `vault-member` permissions.
3. **Existing users:** Click **Sign in with SELISE Blocks SSO** to authenticate via CAPTCHA-protected OIDC PKCE (`/login/callback`), or use **Reset Password** (`/resetpassword`) to recover a forgotten password.
4. Once inside, inspect the header bar:
   - **Workspace switcher dropdown** (`Default Organization` or your Personal / Team organizations)
   - **Signed-in identity & active org badge**
   - **Tabs:** `Encrypt / Decrypt`, `Keys`, `Saved & Files`, `Orgs & Teams`, `MFA & Security`, `Audit`, `User Guide` (plus `Super Admin` when holding `vault-super-admin`)

---

## 2. Setting Up Multi-Factor Authentication (Layer 1 & Layer 2)

Every sensitive vault read, download, decryption of a stored item, keypair ZIP export, and magic-link share create/claim requires a **single-use, 5-minute MFA step-up grant** (Layer 2) when `MFA_STEP_UP_ENABLED=true`.

1. Open **MFA & Security**.
2. To enroll an authenticator app (**TOTP**):
   - Click **Start TOTP Setup**.
   - Scan the QR URI or copy the secret into Google Authenticator / 1Password / Authy.
   - Enter the 6-digit code and click **Verify & Activate TOTP**.
3. Switch your preferred method at any time with **Use TOTP** or **Use Email OTP**.
4. Click **Generate new backup codes** and store the printed codes offline immediately (they are displayed once).

---

## 3. Switching Organizations & Managing Org Members

Mr. Vault runs in **Multi-Organization mode** (`isMultiOrgEnabled: true`). Each organization isolates its users, teams, keys, entries, encrypted files, shares, and audit trails.

### Switching your active workspace
1. Use the **Workspace organization** dropdown in the top header (or click **Switch Workspace** inside **Orgs & Teams**).
2. Mr. Vault exchanges your active session context (`blocksClient.auth.switchOrganization`) and refreshes all tabs for the chosen organization.

### Creating Personal Organizations & assigning RBAC roles
Any signed-in user (`vault-member`, `vault-org-admin`, or `vault-super-admin`) can create a **Personal or Workspace Organization** right inside **Orgs & Teams**, or administrators can use the **SELISE Blocks OS Portal**:
- **Any Signed-In User (`vault-member`+):** Open **Orgs & Teams → Create Personal or Workspace Organization**, enter an organization name, confirm creation, and accept the prompt to switch into the new workspace (`auth.switchOrganization`).
- **Organization Admins (`vault-org-admin`)** can also invite new teammates into an organization and assign project roles:
  - `vault-super-admin`: Super-User Governance tab — globally list, deactivate, reactivate, and delete/offboard user accounts (Default Org + MFA required).
  - `vault-org-admin`: Full organization admin + user/role management + Team Vaults + Magic-Link Mail.
  - `vault-member`: Self sign-up default — Personal Organizations, Team Vaults, PQC keys, encryption, storage, Magic-Link Mail, self-service password changes.
  - `vault-viewer`: Read-only / Share-claim member — can decrypt shared team resources with MFA + out-of-band credentials, cannot upload or send share emails.

---

## 4. Team Vaults: Collaborating Safely

Teams live **inside** an organization (`VaultTeam` + `VaultTeamMember`) and share PQC keypairs, encrypted entries, and private encrypted `.vault` files without sharing raw credentials or disabling MFA.

### Creating a Team Vault
1. Open **Orgs & Teams → Team Vaults**.
2. Enter a **Team name**, choose visibility (**Private** or **Organization**), add an optional description, and click **Create Team Vault**.
3. You are automatically assigned the team **`owner`** role and added to the team's private Data Storage directory ACL.

### Managing team members & roles
1. Click **Members & Settings** on any active team.
2. As **`owner`**, enter an organization teammate's email in **Add teammate by email** (autocomplete comes from the organization directory), choose their role, and click **Add Team Member**:
   - **`owner`**: Full control — update/archive team, add/remove members, change member roles, revoke or export team keypairs (MFA), delete team entries/files.
   - **`editor`**: Generate/import team keys, encrypt & store entries/files into the team vault, create Magic-Link shares, decrypt & download.
   - **`viewer`**: View team roster, MFA-download/load and decrypt existing team items (when given the encryption password + 12-char salt out-of-band), and view team audit logs. Cannot encrypt, upload, delete, export keys, or create share links.
3. At least one active `owner` must always remain on a team. Non-owners can click **Leave** at any time.

---

## 5. Managing Post-Quantum Keypairs (`Keys` Tab)

Mr. Vault uses hybrid **X-Wing (`ml_kem768_x25519`)** keypairs. Private keys are sealed on the backend using a per-keypair 256-bit DEK + `VAULT_KEY_ENCRYPTION_MASTER_KEY`.

1. **Generate & Seal Keypair:**
   - Choose **Keystore owner** (`Personal Keystore` or a `Team` where you are `editor`/`owner`).
   - Optionally supply a **key-protection passphrase** (`>= 12` chars) for an extra PBKDF2-SHA256 layer.
   - Click **Generate & Seal Keypair**.
2. **Import Existing Keypair:** Upload matching `.pub.json` and `.key.json` files; the backend verifies the cryptographic match before sealing.
3. **Share Public Key (`.pub.json`):** Click **Public .json** to download and give your public key to anyone encrypting data for you.
4. **Download Keypair Backup (`.zip`, Verification Code + MFA):** Team owners or personal owners click **Download .zip (Code)** -> backend emails a single-use 6-digit code (`VaultKeyPairVerificationCode`, subject/purpose explicitly for *Public & Private Key ZIP Download*) -> enter code and complete MFA step-up -> download `.zip` containing `.pub.json` and `.key.json`.
5. **Send Public & Private Keypair ZIP to Email (`Send Keypair (Email)`):** Owners click **Send Keypair (Email)** -> enter recipient email, expiry, and claim limit -> click **Send Verification Code to My Email** (`VaultKeyPairVerificationCode`, purpose *Send Public & Private Keypair ZIP*) -> enter the 6-digit code and complete MFA step-up -> backend seals the ZIP in `mr_vault_share_chunks` and emails a single-use magic claim link via `VaultKeyPairEmailShare` (raw private key bytes are never placed inside emails).
6. **Revoke:** Blocks future encryptions with that keypair while preserving MFA-gated decryption of legacy payloads.

---

## 6. Encrypting, Storing & Decrypting Data (`Encrypt / Decrypt` & `Saved & Files`)

### Encrypting text or files
1. Open **Encrypt / Decrypt**.
2. Click **Generate** beside **Salt** to create a fresh 12-character CSPRNG salt on the backend. **Save the password (`>= 12` chars) and 12-character salt in your password manager — Mr. Vault never stores them.**
3. Under **Outer PQC key selection**, pick a **Vault-stored keypair** (Personal or Team) or upload an external `.pub.json` file.
4. Choose **Vault workspace target**: `Personal Vault (owner-only)` or a `Team` where you are `editor`/`owner`.
5. Either:
   - **Text:** Enter plaintext, optionally enter a **Label** to save to `VaultEntry`, and click **Encrypt (BE)**; or
   - **File (`<= 5 MB`):** Choose a file, keep **Store encrypted `.vault` file** checked (saved in Private Blocks Data Storage) or uncheck to download ephemerally, and click **Encrypt (BE)**.

### Decrypting stored entries & files
1. Open **Saved & Files** (filter by `All personal + team vaults`, `Personal Vault only`, or a specific Team).
2. Click **Decrypt** on an entry or file (or **Load (MFA)** / **Download (MFA)** to inspect ciphertext or download `.vault` bytes).
3. Enter the **Encryption password**, **12-char Salt**, and **Key-protection passphrase** (if the keypair has one), then click **Decrypt (BE)** and complete the **MFA Step-Up** modal.

---

## 7. Email Magic-Link Sharing (`Share (Email)`)

1. On any saved entry or encrypted file (where you are owner or team `editor`/`owner`), click **Share (Email)**.
2. Enter the **Recipient email address**, expiry (**1 hour – 7 days**), **Max claims** (**1 – 10**), choose **Email template** (**`VaultCustomLinkShare`** with custom styled HTML + optional **Sender Note**, or classic **`VaultMagicShareLink`**), and complete **MFA Step-Up**.
3. The backend seals the `VLTQ` payload in 384 KiB chunks, creates an HMAC-signed magic link (`/share#<token>`), and emails it via SELISE Blocks Mail. If email delivery fails (`emailSent: false`), copy the one-time link shown once.
4. Send the **Encryption password** and **12-character salt** to the recipient **out-of-band** (never in the link or email).
5. When the recipient opens `https://dxtabn-exboa.slsblx.com/share#<token>`:
   - They sign in via SELISE Blocks SSO with the **exact matching recipient email**.
   - Click **Inspect** -> **Claim & Load / Download (MFA)** -> complete MFA step-up -> receive the VLTQ entry, `.vault` file, or Public & Private Keypair ZIP (`keypair` shares auto-download the `.zip`).

---

## 8. Reading the Audit Trail & Common Messages

- Open **Audit** and optionally filter by a specific Team Vault. All records are **append-only** and secret-redacted.
- **Common messages:**
  - `MFA_STEP_UP_REQUIRED`: Complete the Email/TOTP challenge in the modal; each token is valid for 5 minutes and single-use.
  - `VAULT_TEAM_ROLE_DENIED`: Your team role (`viewer`) cannot create, upload, share, or delete; ask a team `owner` to upgrade you to `editor` or `owner`.
  - `VAULT_SHARE_RECIPIENT_MISMATCH`: Sign in with the exact email address the magic link was issued to.
  - `Waking Vault backend…`: Normal free-plan wake-up after 30 minutes of idle; read-only calls retry automatically.
  - `VAULT_ACCOUNT_DISABLED`: Your account was suspended or removed by a Super Admin. Contact a `vault-super-admin` operator.

---

## 9. Super-Admin Governance (`Super Admin` Tab)

1. Accounts assigned **`vault-super-admin`** see the **Super Admin** tab.
2. Switch the header workspace to **Default Organization** before executing global account lifecycle actions.
3. Search any user and select:
   - **Deactivate (MFA):** Calls IAM `deactivate`, inserts `{ status: "inactive" }` in `mr_vault_user_blocks` (blocking every backend `vault-*` call immediately even before existing JWTs expire), and revokes active Magic Shares.
   - **Activate (Reason + MFA):** Clears the suspension with an explicit audit reason (`iam.users.activate`).
   - **Delete / Offboard (MFA):** Globally deactivates the user, revokes org memberships, strips Team Vault memberships & private storage directory ACLs, revokes active shares, and purges personal key envelopes (`status: "deleted"` is permanent).
