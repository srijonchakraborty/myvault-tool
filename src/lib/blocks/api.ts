// Typed RPC client calling deployed Blocks Functions through @seliseblocks/client.
// Contains zero cryptography and zero raw fetch calls against api.seliseblocks.com.
import { BlocksApiError, BlocksFunctionError } from "@seliseblocks/client";
import { functionsClient } from "./client.js";

export type MfaPurpose =
  | "file_download"
  | "entry_access"
  | "key_export"
  | "vault_decrypt"
  | "share_create"
  | "share_claim"
  | "super_user_admin";

export interface KeyPairSummary {
  id: string;
  label: string;
  suite: string;
  version: number;
  keyFingerprint: string;
  publicKeyJson: string;
  hasPassphraseLayer: boolean;
  kekId: string;
  status: string;
  teamId?: string;
  teamName?: string;
  myRole?: "owner" | "editor" | "viewer";
  ownerUserId?: string;
  createdAt: string;
}

export interface EntrySummary {
  id: string;
  label: string;
  format: string;
  suite: string;
  keyPairId: string;
  keyFingerprint: string;
  teamId?: string;
  teamName?: string;
  myRole?: "owner" | "editor" | "viewer";
  ownerUserId?: string;
  encryptedAt: string;
}

export interface EntryDetail extends EntrySummary {
  encryption: string;
}

export interface VaultFileSummary {
  id: string;
  fileId: string;
  originalFileName: string;
  storedFileName: string;
  mimeType: string;
  sizeBytes: number;
  encryptedSizeBytes: number;
  sha256: string;
  format: string;
  suite: string;
  keyPairId: string;
  keyFingerprint: string;
  teamId?: string;
  teamName?: string;
  myRole?: "owner" | "editor" | "viewer";
  ownerUserId?: string;
  uploadedAt: string;
}

export interface AuditLogItem {
  id: string;
  action: string;
  outcome: string;
  resourceType: string;
  resourceId: string;
  mfaVerified: boolean;
  reason: string;
  requestId: string;
  actorUserId?: string;
  teamId?: string;
  teamName?: string;
  occurredAt: string;
}

export type TeamRole = "owner" | "editor" | "viewer";

export interface VaultTeamSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  orgId: string;
  visibility: "private" | "org";
  status: string;
  ownerUserId: string;
  memberUserIds: string[];
  memberCount: number;
  myRole: TeamRole;
  createdAt: string;
}

export interface VaultTeamMemberSummary {
  id: string;
  teamId: string;
  teamName: string;
  orgId: string;
  userId: string;
  email: string;
  displayName: string;
  role: TeamRole;
  status: string;
  addedByUserId: string;
  joinedAt: string;
}

export interface TeamDirectoryUser {
  userId: string;
  email: string;
  displayName: string;
  active: boolean;
  accountState: string;
  roles: string[];
}

export interface SuperUserSummary {
  userId: string;
  email: string;
  displayName: string;
  active: boolean;
  iamActive: boolean;
  accountState: string;
  blockStatus: string;
  blockReason: string;
  roles: string[];
  organizations: string[];
  updatedAt: string;
}

export interface ShareLinkSummary {
  shareId: string;
  resourceType: "entry" | "file" | "keypair";
  resourceId: string;
  resourceLabel: string;
  templatePurpose?: string;
  recipientEmail: string;
  keyFingerprint: string;
  teamId?: string;
  maxUses: number;
  usesCount: number;
  emailSent: boolean;
  status: "active" | "revoked" | "expired" | "exhausted";
  createdAt: string;
  expiresAt: string;
  lastClaimedAt?: string | null;
  revokedAt?: string | null;
}

export interface ShareCreateResult {
  share: ShareLinkSummary;
  magicLink: string;
  emailSent: boolean;
  emailWarning?: string;
}

export interface KeyVerificationCodeResult {
  codeId: string;
  operation: "download_zip" | "send_zip_email";
  keyPairId: string;
  recipientEmail: string;
  emailSent: boolean;
  expiresAt: string;
}

export interface ShareInspectResult {
  share: {
    shareId: string;
    resourceType: "entry" | "file" | "keypair";
    resourceLabel: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    keyFingerprint: string;
    senderDisplayName: string;
    recipientEmail: string;
    expiresAt: string;
    maxUses: number;
    usesCount: number;
    remainingUses: number;
    status: "active" | "revoked" | "expired" | "exhausted";
  };
}

export interface ShareClaimResult {
  mode: "entry" | "file" | "keypair";
  shareId: string;
  resourceLabel: string;
  keyFingerprint: string;
  ciphertextBase64?: string;
  fileName?: string;
  mimeType?: string;
  sha256?: string;
  encryptedBase64?: string;
  zipBase64?: string;
  remainingUses: number;
  expiresAt: string;
}

export interface MfaChallengeResult {
  challengeId: string;
  mfaType: number;
  expiresAt: string;
}

export interface MfaVerifyResult {
  stepUpToken: string;
  purpose: MfaPurpose;
  resourceId: string;
  expiresAt: string;
}

export class MfaRequiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MfaRequiredError";
  }
}

type StatusListener = (msg: string) => void;

interface CallFnOptions {
  retryNetwork?: boolean;
  onWaking?: StatusListener;
}

function isTransientNetworkError(err: unknown): boolean {
  if (!(err instanceof TypeError)) return false;
  return /networkerror|failed to fetch|fetch failed|load failed|network request failed/i.test(err.message);
}

function isRetryableGatewayError(err: unknown): err is BlocksApiError {
  return (
    err instanceof BlocksApiError &&
    !(err instanceof BlocksFunctionError) &&
    (err.status === 502 || err.status === 503 || err.status === 504)
  );
}

async function callFn<T>(
  target: string,
  body: Record<string, unknown>,
  options: CallFnOptions = {}
): Promise<T> {
  // Free-plan Function pods take ~50s between `runtime ready` and first HTTP routing after idle sleep.
  const backoffMs = [1500, 2500, 4000, 5000, 6000, 8000, 8000, 8000, 10000, 10000];
  const maxAttempts = backoffMs.length + 1;
  const maxWakeWindowMs = 90_000;
  const startedAt = Date.now();
  let retried = false;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await functionsClient.logic.functions.call<T>(target, {
        method: "POST",
        body,
      });
    } catch (err) {
      const withinBudget = attempt < maxAttempts && Date.now() - startedAt < maxWakeWindowMs;
      if (err instanceof BlocksFunctionError) {
        if (err.code === "MFA_STEP_UP_REQUIRED") {
          throw new MfaRequiredError(err.message);
        }
        const canRetryFn = err.code === "FN_WAKING" || (options.retryNetwork && err.retryable && err.status !== 429);
        if (canRetryFn && withinBudget) {
          retried = true;
          options.onWaking?.(`Waking Vault backend (free-plan cold start can take ~50s)… retry ${attempt}/${maxAttempts - 1}.`);
          const delayMs = Math.max(backoffMs[attempt - 1] ?? 6000, (err.retryAfterSeconds ?? 0) * 1000);
          await new Promise((resolve) => setTimeout(resolve, delayMs));
          continue;
        }
      } else if ((options.retryNetwork && (isTransientNetworkError(err) || isRetryableGatewayError(err))) && withinBudget) {
        retried = true;
        options.onWaking?.(`Connecting to Vault backend (waking from idle, ~50s typical)… retry ${attempt}/${maxAttempts - 1}.`);
        await new Promise((resolve) => setTimeout(resolve, backoffMs[attempt - 1] ?? 6000));
        continue;
      }
      if (isTransientNetworkError(err)) {
        throw new Error(
          retried
            ? "Could not reach the Vault backend (os.seliseblocks.com) after retrying. The Function pod may still be waking up, or a network/firewall/browser extension may be blocking os.seliseblocks.com."
            : "Could not reach the Vault backend (os.seliseblocks.com). This action was not automatically retried to avoid duplicate changes; wait a moment if the Function pod is waking up and try again."
        );
      }
      throw err;
    }
  }
  throw new Error("Vault backend did not respond in time.");
}

export function createVaultFunctionsApi(onWaking?: StatusListener) {
  const readOpts: CallFnOptions = { onWaking, retryNetwork: true };
  const writeOpts: CallFnOptions = { onWaking, retryNetwork: false };
  return {
    generateSalt(): Promise<{ salt: string; length: number }> {
      return callFn("vault/salt/generate", {}, readOpts);
    },

    mfaStatus(): Promise<{
      userId: string;
      stepUpEnabled?: boolean;
      stepUpTtlSeconds: number;
      purposes: MfaPurpose[];
      supportedMethods: Array<{ id: number; name: string; label: string }>;
      tenantPolicy: Record<string, unknown> | null;
    }> {
      return callFn("vault/mfa/status", { action: "status" }, readOpts);
    },

    requestMfaChallenge(params: {
      purpose: MfaPurpose;
      resourceId: string;
      mfaType: number;
    }): Promise<MfaChallengeResult> {
      return callFn("vault/mfa/challenge", { action: "challenge", ...params }, writeOpts);
    },

    verifyMfaChallenge(params: {
      challengeId: string;
      verificationCode: string;
    }): Promise<MfaVerifyResult> {
      return callFn("vault/mfa/verify", { action: "verify", ...params }, writeOpts);
    },

    listKeys(teamId = ""): Promise<{ items: KeyPairSummary[] }> {
      return callFn("vault/keys/list", { action: "list", teamId }, readOpts);
    },

    generateKeyPair(params: {
      label: string;
      passphrase?: string;
      teamId?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/generate", { action: "generate", ...params }, writeOpts);
    },

    importKeyPair(params: {
      label: string;
      publicKeyJson: string;
      secretKeyJson: string;
      passphrase?: string;
      teamId?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/import", { action: "import", ...params }, writeOpts);
    },

    revokeKeyPair(keyPairId: string): Promise<{ ok: boolean; id: string; status: string }> {
      return callFn("vault/keys/revoke", { action: "revoke", keyPairId }, writeOpts);
    },

    requestKeyVerificationCode(params: {
      keyPairId: string;
      operation: "download_zip" | "send_zip_email";
      recipientEmail?: string;
    }): Promise<KeyVerificationCodeResult> {
      return callFn("vault/keys/code/request", { action: "request-code", ...params }, writeOpts);
    },

    exportKeyPair(params: {
      keyPairId: string;
      codeId: string;
      verificationCode: string;
      stepUpToken?: string;
      passphrase?: string;
    }): Promise<{ fileName: string; contentType: string; zipBase64: string; keyFingerprint: string }> {
      return callFn("vault/keys/export", { action: "export", ...params }, readOpts);
    },

    sendKeyPairByEmail(params: {
      keyPairId: string;
      recipientEmail: string;
      expiresInHours?: number;
      maxUses?: number;
      codeId: string;
      verificationCode: string;
      passphrase?: string;
      stepUpToken?: string;
    }): Promise<ShareCreateResult & { fileName: string }> {
      return callFn("vault/keys/send-email", { action: "send-email", ...params }, writeOpts);
    },

    encrypt(params: {
      plaintext?: string;
      fileBase64?: string;
      fileName?: string;
      mimeType?: string;
      saveToStorage?: boolean;
      saveLabel?: string;
      password: string;
      salt: string;
      keyPairId?: string;
      publicKeyJson?: string;
      teamId?: string;
    }): Promise<Record<string, unknown>> {
      return callFn("vault/encrypt", params, params.saveToStorage ? writeOpts : readOpts);
    },

    decrypt(params: {
      ciphertextBase64?: string;
      fileBase64?: string;
      fileName?: string;
      entryId?: string;
      vaultFileId?: string;
      keyPairId?: string;
      secretKeyJson?: string;
      passphrase?: string;
      stepUpToken?: string;
      password: string;
      salt: string;
    }): Promise<Record<string, unknown>> {
      return callFn("vault/decrypt", params, readOpts);
    },

    listEntries(query = "", teamId = ""): Promise<{ items: EntrySummary[] }> {
      return callFn("vault/entries/list", { action: "list", query, teamId }, readOpts);
    },

    getEntry(entryId: string, stepUpToken: string): Promise<{ item: EntryDetail }> {
      return callFn("vault/entries/get", { action: "get", entryId, stepUpToken }, readOpts);
    },

    deleteEntry(entryId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/entries/delete", { action: "delete", entryId }, writeOpts);
    },

    listFiles(query = "", teamId = ""): Promise<{ items: VaultFileSummary[] }> {
      return callFn("vault/files/list", { action: "list", query, teamId }, readOpts);
    },

    uploadEncryptedFile(params: {
      fileName: string;
      mimeType?: string;
      sizeBytes?: number;
      encryptedBase64: string;
      keyPairId?: string;
      keyFingerprint?: string;
      teamId?: string;
    }): Promise<{ item: VaultFileSummary }> {
      return callFn("vault/files/upload", { action: "upload", ...params }, writeOpts);
    },

    downloadFile(vaultFileId: string, stepUpToken: string): Promise<{
      fileName: string;
      contentType: string;
      sha256: string;
      encryptedBase64: string;
    }> {
      return callFn("vault/files/download", { action: "download", vaultFileId, stepUpToken }, readOpts);
    },

    deleteFile(vaultFileId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/files/delete", { action: "delete", vaultFileId }, writeOpts);
    },

    listAudit(teamId = ""): Promise<{ items: AuditLogItem[] }> {
      return callFn("vault/audit/list", { teamId }, readOpts);
    },

    listTeams(): Promise<{ orgId: string; teams: VaultTeamSummary[] }> {
      return callFn("vault/teams/list", { action: "list" }, readOpts);
    },

    getTeam(teamId: string): Promise<{ team: VaultTeamSummary; members: VaultTeamMemberSummary[] }> {
      return callFn("vault/teams/get", { action: "get", teamId }, readOpts);
    },

    createTeam(params: {
      name: string;
      description?: string;
      visibility?: "private" | "org";
    }): Promise<{ team: VaultTeamSummary; members: VaultTeamMemberSummary[] }> {
      return callFn("vault/teams/create", { action: "create", ...params }, writeOpts);
    },

    updateTeam(params: {
      teamId: string;
      name?: string;
      description?: string;
      visibility?: "private" | "org";
    }): Promise<{ team: VaultTeamSummary }> {
      return callFn("vault/teams/update", { action: "update", ...params }, writeOpts);
    },

    archiveTeam(teamId: string): Promise<{ ok: boolean; id: string; status: string }> {
      return callFn("vault/teams/archive", { action: "archive", teamId }, writeOpts);
    },

    addTeamMember(params: {
      teamId: string;
      email?: string;
      userId?: string;
      role: TeamRole;
    }): Promise<{ team: VaultTeamSummary; members: VaultTeamMemberSummary[] }> {
      return callFn("vault/teams/members/add", { action: "members/add", ...params }, writeOpts);
    },

    updateTeamMemberRole(params: {
      teamId: string;
      userId: string;
      role: TeamRole;
    }): Promise<{ team: VaultTeamSummary; members: VaultTeamMemberSummary[] }> {
      return callFn("vault/teams/members/role", { action: "members/role", ...params }, writeOpts);
    },

    removeTeamMember(params: {
      teamId: string;
      userId?: string;
    }): Promise<{ ok: boolean; team: VaultTeamSummary; members: VaultTeamMemberSummary[] }> {
      return callFn("vault/teams/members/remove", { action: "members/remove", ...params }, writeOpts);
    },

    listTeamDirectory(search = ""): Promise<{ orgId: string; users: TeamDirectoryUser[]; available: boolean }> {
      return callFn("vault/teams/directory", { action: "directory", search }, readOpts);
    },

    createShare(params: {
      resourceType: "entry" | "file";
      resourceId: string;
      recipientEmail: string;
      expiresInHours?: number;
      maxUses?: number;
      sendEmail?: boolean;
      templatePurpose?: "VaultCustomLinkShare" | "VaultMagicShareLink";
      customNote?: string;
      stepUpToken?: string;
    }): Promise<ShareCreateResult> {
      return callFn("vault/share/create", { action: "create", ...params }, writeOpts);
    },

    listShares(): Promise<{ items: ShareLinkSummary[] }> {
      return callFn("vault/share/list", { action: "list" }, readOpts);
    },

    inspectShare(magicToken: string): Promise<ShareInspectResult> {
      return callFn("vault/share/inspect", { action: "inspect", magicToken }, readOpts);
    },

    claimShare(magicToken: string, stepUpToken?: string): Promise<ShareClaimResult> {
      return callFn("vault/share/claim", { action: "claim", magicToken, stepUpToken }, writeOpts);
    },

    revokeShare(shareId: string): Promise<{ ok: boolean; shareId: string; status: string }> {
      return callFn("vault/share/revoke", { action: "revoke", shareId }, writeOpts);
    },

    listSuperUsers(search = ""): Promise<{ totalCount: number; users: SuperUserSummary[] }> {
      return callFn("vault/super/users/list", { action: "users/list", search }, readOpts);
    },

    deactivateSuperUser(params: {
      userId: string;
      reason?: string;
      stepUpToken?: string;
    }): Promise<{ ok: boolean; userId: string; status: string; iamDeactivated: boolean }> {
      return callFn("vault/super/users/deactivate", { action: "users/deactivate", ...params }, writeOpts);
    },

    activateSuperUser(params: {
      userId: string;
      reason: string;
      stepUpToken?: string;
    }): Promise<{ ok: boolean; userId: string; status: string; iamActivated: boolean }> {
      return callFn("vault/super/users/activate", { action: "users/activate", ...params }, writeOpts);
    },

    deleteSuperUser(params: {
      userId: string;
      reason?: string;
      stepUpToken?: string;
    }): Promise<{
      ok: boolean;
      userId: string;
      status: string;
      cleanedTeams: number;
      revokedShares: number;
      purgedKeyEnvelopes: number;
    }> {
      return callFn("vault/super/users/delete", { action: "users/delete", ...params }, writeOpts);
    },
  };
}
