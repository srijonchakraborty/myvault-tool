// Typed RPC client calling deployed Blocks Functions through @seliseblocks/client.
// Contains zero cryptography and zero raw fetch calls against api.seliseblocks.com.
import { BlocksFunctionError } from "@seliseblocks/client";
import { functionsClient } from "./client.js";

export type MfaPurpose =
  | "file_download"
  | "entry_access"
  | "key_export"
  | "vault_decrypt"
  | "share_create"
  | "share_claim";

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
  createdAt: string;
}

export interface EntrySummary {
  id: string;
  label: string;
  format: string;
  suite: string;
  keyPairId: string;
  keyFingerprint: string;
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
  occurredAt: string;
}

export interface ShareLinkSummary {
  shareId: string;
  resourceType: "entry" | "file";
  resourceId: string;
  resourceLabel: string;
  recipientEmail: string;
  keyFingerprint: string;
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

export interface ShareInspectResult {
  share: {
    shareId: string;
    resourceType: "entry" | "file";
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
  mode: "entry" | "file";
  shareId: string;
  resourceLabel: string;
  keyFingerprint: string;
  ciphertextBase64?: string;
  fileName?: string;
  mimeType?: string;
  sha256?: string;
  encryptedBase64?: string;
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
  return /networkerror|failed to fetch|load failed|network request failed/i.test(err.message);
}

async function callFn<T>(
  target: string,
  body: Record<string, unknown>,
  options: CallFnOptions = {}
): Promise<T> {
  const maxAttempts = 5;
  const backoffMs = [1500, 2500, 4000, 6000];
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await functionsClient.logic.functions.call<T>(target, {
        method: "POST",
        body,
      });
    } catch (err) {
      if (err instanceof BlocksFunctionError) {
        if (err.code === "MFA_STEP_UP_REQUIRED") {
          throw new MfaRequiredError(err.message);
        }
        const canRetryFn = err.code === "FN_WAKING" || (options.retryNetwork && err.retryable && err.status !== 429);
        if (canRetryFn && attempt < maxAttempts) {
          options.onWaking?.(`Waking Vault backend… retry ${attempt}/${maxAttempts - 1}.`);
          const delayMs = Math.max(backoffMs[attempt - 1] ?? 4000, (err.retryAfterSeconds ?? 0) * 1000);
          await new Promise((resolve) => setTimeout(resolve, delayMs));
          continue;
        }
      } else if (options.retryNetwork && isTransientNetworkError(err) && attempt < maxAttempts) {
        options.onWaking?.(`Connecting to Vault backend (waking from idle)… retry ${attempt}/${maxAttempts - 1}.`);
        await new Promise((resolve) => setTimeout(resolve, backoffMs[attempt - 1] ?? 4000));
        continue;
      }
      if (isTransientNetworkError(err)) {
        throw new Error(
          "Could not reach the Vault backend (os.seliseblocks.com) after retrying. The Function pod may still be waking up, or a network/firewall/browser extension may be blocking os.seliseblocks.com."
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

    listKeys(): Promise<{ items: KeyPairSummary[] }> {
      return callFn("vault/keys/list", { action: "list" }, readOpts);
    },

    generateKeyPair(params: {
      label: string;
      passphrase?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/generate", { action: "generate", ...params }, writeOpts);
    },

    importKeyPair(params: {
      label: string;
      publicKeyJson: string;
      secretKeyJson: string;
      passphrase?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/import", { action: "import", ...params }, writeOpts);
    },

    revokeKeyPair(keyPairId: string): Promise<{ ok: boolean; id: string; status: string }> {
      return callFn("vault/keys/revoke", { action: "revoke", keyPairId }, writeOpts);
    },

    exportKeyPair(params: {
      keyPairId: string;
      stepUpToken: string;
      passphrase?: string;
    }): Promise<{ fileName: string; contentType: string; zipBase64: string; keyFingerprint: string }> {
      return callFn("vault/keys/export", { action: "export", ...params }, writeOpts);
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
    }): Promise<Record<string, unknown>> {
      return callFn("vault/encrypt", params, writeOpts);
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
      return callFn("vault/decrypt", params, writeOpts);
    },

    listEntries(query = ""): Promise<{ items: EntrySummary[] }> {
      return callFn("vault/entries/list", { action: "list", query }, readOpts);
    },

    getEntry(entryId: string, stepUpToken: string): Promise<{ item: EntryDetail }> {
      return callFn("vault/entries/get", { action: "get", entryId, stepUpToken }, writeOpts);
    },

    deleteEntry(entryId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/entries/delete", { action: "delete", entryId }, writeOpts);
    },

    listFiles(query = ""): Promise<{ items: VaultFileSummary[] }> {
      return callFn("vault/files/list", { action: "list", query }, readOpts);
    },

    uploadEncryptedFile(params: {
      fileName: string;
      mimeType?: string;
      sizeBytes?: number;
      encryptedBase64: string;
      keyPairId?: string;
      keyFingerprint?: string;
    }): Promise<{ item: VaultFileSummary }> {
      return callFn("vault/files/upload", { action: "upload", ...params }, writeOpts);
    },

    downloadFile(vaultFileId: string, stepUpToken: string): Promise<{
      fileName: string;
      contentType: string;
      sha256: string;
      encryptedBase64: string;
    }> {
      return callFn("vault/files/download", { action: "download", vaultFileId, stepUpToken }, writeOpts);
    },

    deleteFile(vaultFileId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/files/delete", { action: "delete", vaultFileId }, writeOpts);
    },

    listAudit(): Promise<{ items: AuditLogItem[] }> {
      return callFn("vault/audit/list", {}, readOpts);
    },

    createShare(params: {
      resourceType: "entry" | "file";
      resourceId: string;
      recipientEmail: string;
      expiresInHours?: number;
      maxUses?: number;
      sendEmail?: boolean;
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
  };
}
