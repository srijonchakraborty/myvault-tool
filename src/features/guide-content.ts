// Structured User Guide & Process Flows rendered cleanly inside Mr. Vault (#panel-guide).

export interface ProcessFlowCard {
  id: string;
  title: string;
  summary: string;
  steps: string[];
  guardrail: string;
}

export const PROCESS_FLOW_CARDS: ProcessFlowCard[] = [
  {
    id: "flow-auth-org",
    title: "1. Self Sign-Up, CAPTCHA Sign-In & Multi-Org Switching",
    summary: "Public self sign-up with Blocks IAM CAPTCHA protection, account activation, hosted OIDC PKCE login, and workspace switching.",
    steps: [
      "Open https://dxtabn-exboa.slsblx.com over HTTPS: create a new account (Create Account), activate via email (/oidc/activate), or click Sign in with SELISE Blocks SSO.",
      "Self-registered accounts start strictly with the least-privilege vault-member role (never admin or super-admin).",
      "In the app header, select an active workspace from the Workspace dropdown (calls blocksClient.auth.switchOrganization)."
    ],
    guardrail: "Never stores raw tokens in localStorage; multi-org data stays isolated per OrganizationId."
  },
  {
    id: "flow-orgs-teams",
    title: "2. Personal Organizations & Any-User Team Vaults",
    summary: "Any signed-in user can create their own Personal Organization or Team Vault, add active org teammates, and collaborate with role-gated ACLs.",
    steps: [
      "Open Orgs & Teams to create your Personal Organization (isolated IAM workspace) or invite teammates if holding vault-org-admin.",
      "Inside any active organization, any vault-member user can create a Team Vault (Private or Org-visible) and become its initial owner.",
      "Team owners add org teammates by email as owner (manage team/keys/members), editor (encrypt/upload/share), or viewer (decrypt/download/inspect)."
    ],
    guardrail: "Enforced by both backend Team ACL checks and Data Gateway Custom (accessLevel: 3) EXISTS_IN RLS policies."
  },
  {
    id: "flow-key-lifecycle",
    title: "3. Post-Quantum Keypair Lifecycle (X-Wing)",
    summary: "Generate, import, export, or revoke hybrid post-quantum keypairs without ever exposing raw private keys in browser code.",
    steps: [
      "Open Keys, choose Personal Keystore or a Team Vault (editor/owner), add an optional >=12-char key passphrase, and generate or import (.pub.json + .key.json).",
      "Backend seals private keys using a unique per-keypair wrapping key derived from VAULT_KEY_ENCRYPTION_MASTER_KEY in mr_vault_key_envelopes.",
      "Use Public .json freely for encrypting; both Download .zip (Code) and Send Keypair (Email) require a 6-digit Public & Private Key ZIP verification code emailed to your account plus MFA step-up."
    ],
    guardrail: "Private keys remain zeroized after use and never leave the backend unless exported with single-use MFA."
  },
  {
    id: "flow-encrypt-decrypt",
    title: "4. VLTQ Encryption, Storage & Decryption Flow",
    summary: "Dual-layer hybrid encryption: password-hardened inner VLT2 layer (600,000 iterations) wrapped by outer X-Wing post-quantum protection.",
    steps: [
      "In Encrypt / Decrypt, pick Personal Vault or a Team Vault target, generate a backend CSPRNG 12-char salt, and enter a >=12-char password.",
      "Choose a stored Personal/Team keypair or external .pub.json, then encrypt text (optionally saved to VaultEntry) or files up to 5 MB (stored in Private Blocks Data Storage).",
      "To decrypt stored items, open Saved & Files, click Decrypt or Load/Download (MFA), supply password + 12-char salt (+ key passphrase if set), and decrypt on backend."
    ],
    guardrail: "Legacy VLT1, standalone VLT2, and VLT3 formats are rejected; the 12-char salt is never embedded or stored."
  },
  {
    id: "flow-mfa-stepup",
    title: "5. Two-Layer & Per-Resource MFA Step-Up",
    summary: "Every sensitive read, download, export, decrypt of stored data, or magic-link share requires an atomic single-use HMAC grant.",
    steps: [
      "Enroll an Authenticator App (TOTP) or Email OTP in MFA & Security and save offline Recovery Backup Codes.",
      "When accessing protected resources, Mr. Vault requests a challenge from vault-mfa bound to (userId, purpose, resourceId).",
      "After IAM verifies the OTP/TOTP code, a 5-minute single-use stepUpToken is consumed atomically on use."
    ],
    guardrail: "Client-sent booleans are never trusted; wrong user, purpose, or replayed token fails closed with 403."
  },
  {
    id: "flow-magic-share",
    title: "6. Email Magic-Link Sharing Flow",
    summary: "Share an encrypted text entry or file with a recipient email via a time-limited, claim-limited magic link.",
    steps: [
      "Click Share (Email) on any saved entry or file (requires personal ownership or team editor/owner role + MFA step-up), choose VaultCustomLinkShare (with optional sender note) or VaultMagicShareLink, or use Send Keypair (Email) on a stored keypair after 6-digit verification code + MFA.",
      "Backend seals payloads in 384 KiB KEK-wrapped chunks, mints an HMAC magic token, and sends the selected Blocks Mail template (VaultCustomLinkShare, VaultMagicShareLink, or VaultKeyPairEmailShare).",
      "The signed-in recipient opens /share#<token>, completes MFA step-up, verifies SHA-256 integrity, and receives the VLTQ payload or sealed keypair ZIP."
    ],
    guardrail: "Magic links and emails never carry passwords, salts, plaintext, or private keys."
  },
  {
    id: "flow-audit-verify",
    title: "7. Audit Trail & Verification Flow",
    summary: "Append-only security audit logging across personal and team vaults plus automated verification gates before deployment.",
    steps: [
      "Open Audit to filter events across Personal Vault or active Team Vaults (VaultAuditLog allows read/create only; edit/delete denied).",
      "Contributors run npm run build, npm run typecheck:functions, blocks data validate --json, unit/guardrail tests, and Playwright E2E tests.",
      "Deploy verified changes in order: Data sync (if schema changed) -> Functions deploy -> Release deploy to dev."
    ],
    guardrail: "All audit reasons pass secret redaction; zero crypto and zero hardcoded secrets enforced by automated guardrails."
  }
];

export const ROLE_CAPABILITY_ROWS: Array<{
  surface: string;
  role: string;
  capabilities: string;
}> = [
  {
    surface: "Blocks IAM",
    role: "vault-super-admin",
    capabilities: "View tenant user directory, deactivate/reactivate accounts, and permanently delete/offboard users (requires Default Org + MFA)"
  },
  {
    surface: "Blocks IAM",
    role: "vault-org-admin",
    capabilities: "View/create/manage organizations, invite/update/revoke org users, assign roles, store & email share items"
  },
  {
    surface: "Blocks IAM",
    role: "vault-member",
    capabilities: "Self sign-up default role: switch orgs, create Personal Orgs & Team Vaults, store keys/files, send Magic Links, change password"
  },
  {
    surface: "Blocks IAM",
    role: "vault-viewer",
    capabilities: "Read/download/decrypt shared team items and claim received Magic Links after MFA"
  },
  {
    surface: "Team Vault",
    role: "owner",
    capabilities: "Edit/archive team, add/remove members, change member roles, revoke/export team keys (MFA), delete team entries/files"
  },
  {
    surface: "Team Vault",
    role: "editor",
    capabilities: "Generate/import team keys, encrypt & upload entries/files to the team, create Magic-Link shares, decrypt & download"
  },
  {
    surface: "Team Vault",
    role: "viewer",
    capabilities: "Inspect team roster, decrypt/load/download existing team entries and files (with MFA + password/salt), inspect team audit log"
  }
];
