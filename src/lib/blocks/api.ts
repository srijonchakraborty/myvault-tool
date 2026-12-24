// Typed RPC client calling deployed Blocks Functions through @seliseblocks/client.
// Contains zero cryptography and zero raw fetch calls against api.seliseblocks.com.
import { BlocksFunctionError } from "@seliseblocks/client";
import { functionsClient } from "./client.js";

export type MfaPurpose = "file_download" | "entry_access" | "key_export" | "vault_decrypt";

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

async function callFn<T>(
  target: string,
  body: Record<string, unknown>,
  onWaking?: StatusListener
): Promise<T> {
  const maxAttempts = 3;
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
        if (err.code === "FN_WAKING" && attempt < maxAttempts) {
          onWaking?.("Waking Vault backend… retrying automatically.");
          const delayMs = Math.max(1500, (err.retryAfterSeconds ?? 3) * 1000);
          await new Promise((resolve) => setTimeout(resolve, delayMs));
          continue;
        }
      }
      throw err;
    }
  }
  throw new Error("Vault backend did not respond in time.");
}

export function createVaultFunctionsApi(onWaking?: StatusListener) {
  return {
    generateSalt(): Promise<{ salt: string; length: number }> {
      return callFn("vault/salt/generate", {}, onWaking);
    },

    mfaStatus(): Promise<{
      userId: string;
      stepUpEnabled?: boolean;
      stepUpTtlSeconds: number;
      purposes: MfaPurpose[];
      supportedMethods: Array<{ id: number; name: string; label: string }>;
      tenantPolicy: Record<string, unknown> | null;
    }> {
      return callFn("vault/mfa/status", { action: "status" }, onWaking);
    },

    requestMfaChallenge(params: {
      purpose: MfaPurpose;
      resourceId: string;
      mfaType: number;
    }): Promise<MfaChallengeResult> {
      return callFn("vault/mfa/challenge", { action: "challenge", ...params }, onWaking);
    },

    verifyMfaChallenge(params: {
      challengeId: string;
      verificationCode: string;
    }): Promise<MfaVerifyResult> {
      return callFn("vault/mfa/verify", { action: "verify", ...params }, onWaking);
    },

    listKeys(): Promise<{ items: KeyPairSummary[] }> {
      return callFn("vault/keys/list", { action: "list" }, onWaking);
    },

    generateKeyPair(params: {
      label: string;
      passphrase?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/generate", { action: "generate", ...params }, onWaking);
    },

    importKeyPair(params: {
      label: string;
      publicKeyJson: string;
      secretKeyJson: string;
      passphrase?: string;
    }): Promise<{ item: KeyPairSummary }> {
      return callFn("vault/keys/import", { action: "import", ...params }, onWaking);
    },

    revokeKeyPair(keyPairId: string): Promise<{ ok: boolean; id: string; status: string }> {
      return callFn("vault/keys/revoke", { action: "revoke", keyPairId }, onWaking);
    },

    exportKeyPair(params: {
      keyPairId: string;
      stepUpToken: string;
      passphrase?: string;
    }): Promise<{ fileName: string; contentType: string; zipBase64: string; keyFingerprint: string }> {
      return callFn("vault/keys/export", { action: "export", ...params }, onWaking);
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
      return callFn("vault/encrypt", params, onWaking);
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
      return callFn("vault/decrypt", params, onWaking);
    },

    listEntries(query = ""): Promise<{ items: EntrySummary[] }> {
      return callFn("vault/entries/list", { action: "list", query }, onWaking);
    },

    getEntry(entryId: string, stepUpToken: string): Promise<{ item: EntryDetail }> {
      return callFn("vault/entries/get", { action: "get", entryId, stepUpToken }, onWaking);
    },

    deleteEntry(entryId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/entries/delete", { action: "delete", entryId }, onWaking);
    },

    listFiles(query = ""): Promise<{ items: VaultFileSummary[] }> {
      return callFn("vault/files/list", { action: "list", query }, onWaking);
    },

    uploadEncryptedFile(params: {
      fileName: string;
      mimeType?: string;
      sizeBytes?: number;
      encryptedBase64: string;
      keyPairId?: string;
      keyFingerprint?: string;
    }): Promise<{ item: VaultFileSummary }> {
      return callFn("vault/files/upload", { action: "upload", ...params }, onWaking);
    },

    downloadFile(vaultFileId: string, stepUpToken: string): Promise<{
      fileName: string;
      contentType: string;
      sha256: string;
      encryptedBase64: string;
    }> {
      return callFn("vault/files/download", { action: "download", vaultFileId, stepUpToken }, onWaking);
    },

    deleteFile(vaultFileId: string): Promise<{ ok: boolean; id: string }> {
      return callFn("vault/files/delete", { action: "delete", vaultFileId }, onWaking);
    },

    listAudit(): Promise<{ items: AuditLogItem[] }> {
      return callFn("vault/audit/list", {}, onWaking);
    },
  };
}
