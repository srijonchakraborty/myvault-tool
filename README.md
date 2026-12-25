# Mr. Vault (SELISE Blocks OS — `mr-vault`)

Branch **`mr-vault`** runs **Mr. Vault** on **SELISE Blocks OS** (project `D3624fe80c197453893d2dbc478e8e76d`, `dev`, `https://dxtabn-exboa.slsblx.com`).

- **Zero-crypto frontend (`src/`):** Uses `@seliseblocks/client` exclusively for hosted SSO/OIDC login, MFA enrollment, and invoking deployed Blocks Functions.
- **Backend cryptography (`functions-app/`):** All `VLT2` (AES-256-GCM + PBKDF2-SHA256 600,000 iterations), `VLTQ` (`ml_kem768_x25519` hybrid ML-KEM-768 + X25519 + HKDF-SHA256 + AAD-bound AES-256-GCM), CSPRNG salt generation, DEK/KEK envelope encryption, keypair ZIP packaging, and magic-link share sealing run exclusively in Blocks OS Functions.
- **Secure PQC keystore:** Public keys and metadata live in Data Gateway schema `VaultKeyPair` (owner-only RLS). Envelope-encrypted private keys live exclusively in the backend-only collection `mr_vault_key_envelopes`, wrapped using `VAULT_KEY_ENCRYPTION_MASTER_KEY` from Blocks Secrets plus an optional user passphrase.
- **Private Data Storage:** Encrypted `.vault` files are stored in Blocks Data Storage (`Azure`, `Default`, `accessModifier: "Private"`, `objectAccessLevel: "Creator"`, `inheritsParentAccess: false`).
- **Magic-Link Email Sharing:** Senders can share saved `VLTQ` entries or private `.vault` files to a specific recipient email via HMAC-SHA256-signed, expiring, claim-limited magic links delivered by SELISE Blocks Mail (`VaultMagicShareLink`). Recipients authenticate via Blocks SSO, verify exact email match and MFA step-up, and claim the `VLTQ` payload without ever exposing passwords, 12-char salts, or private keys.
- **Multi-Organization & Team Vaults:** Tenant multi-organization workspaces (`isMultiOrgEnabled: true`) with in-app workspace switching (`auth.switchOrganization`), custom RBAC roles (`vault-org-admin`, `vault-member`, `vault-viewer`), and shared **Team Vaults** (`VaultTeam` + `VaultTeamMember`) with `owner` / `editor` / `viewer` permissions across keys, entries, private team Data Storage folders, and audit trails.
- **Interactive User Guide & Process Flows:** In-app **User Guide** tab (`#panel-guide`) paired with [docs/USER_GUIDE.md](./docs/USER_GUIDE.md) and visual end-to-end Mermaid diagrams in [docs/PROCESS_FLOWS.md](./docs/PROCESS_FLOWS.md).
- **Two-layer MFA:**
  1. Hosted login enforces MFA via tenant policy + OIDC client `--require-mfa`.
  2. File downloads, stored entry reads, stored decryptions, keypair exports, and magic-link share creation/claims require a **single-use, 5-minute, HMAC-signed step-up grant** minted only after server-side `ctx.blocks.mfa.verify` succeeds.

## Documentation

- [AGENTS.md](./AGENTS.md) — Blocks routing rules and `mr-vault` project rules.
- [.agents/skills/mr-vault-security/SKILL.md](./.agents/skills/mr-vault-security/SKILL.md) — Project-specific security & architecture skill.
- [docs/USER_GUIDE.md](./docs/USER_GUIDE.md) — End-user & Team Admin handbook (SSO, MFA, Multi-Org switching, Teams, Keystore, VLTQ, Sharing).
- [docs/PROCESS_FLOWS.md](./docs/PROCESS_FLOWS.md) — End-to-end Mermaid diagrams for all project process flows.
- [docs/PLAN.md](./docs/PLAN.md) — Implementation plan, project baseline, Phase 7 magic-link, Phase 8 org/team roadmap, and risk register.
- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Diagrams, schemas, functions, MFA flow, magic-link sharing flow, and envelope keystore.
- [docs/GUARDRAILS.md](./docs/GUARDRAILS.md) — Automated and operational security guardrails.
- [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md) — Deployment runbook (including the `mr-vault` ↔ `dev` branch alignment note).
- [docs/WORKFLOW.md](./docs/WORKFLOW.md) — Change-verification analysis and mandatory agent workflow.

## Build, Typecheck & Verify

```powershell
npm install
npm run build
npm run typecheck:functions
blocks data validate --json
npm test
npm run test:e2e
```

> **Branch note:** Only branch `mr-vault` carries the SELISE Blocks OS implementation. Before running `blocks release deploy`, see the branch-environment alignment section in [docs/DEPLOYMENT.md](./docs/DEPLOYMENT.md).
