import { writeAuditEvent } from "@lib/audit";
import {
  asInputObject,
  getMasterKekForVersion,
  requireActiveUser,
} from "@lib/auth";
import { fromBase64, toBase64, zeroize } from "@lib/crypto";
import { openPrivateKey, type PrivateKeyEnvelope } from "@lib/envelope";
import { requireMfaStepUp } from "@lib/mfa-guard";
import { decryptVltQ, parseSecretKeyJson, validateVltQHeader } from "@lib/pqc";
import {
  KEY_ENVELOPES_COLLECTION,
  downloadPrivateVaultFileBytes,
  extractSingleItem,
} from "@lib/storage";
import { authorizeVaultResource, normalizeOrgId } from "@lib/teams";
import {
  MAX_FILE_BYTES,
  validateBase64InputSize,
  validateEncryptionPassword,
  validateResourceId,
} from "@lib/validation";

const decoder = new TextDecoder();

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = await requireActiveUser(ctx);
  const decRate = await ctx.cache.increment(`decrypt:${user.userId}`, 1, 60);
  if (decRate > 40) {
    ctx.throwError(429, "VAULT_DECRYPT_RATE_LIMITED", "Too many decryption requests. Wait a minute.");
  }
  const input = asInputObject(rawInput);
  const callerOrg = normalizeOrgId(user.organizationId);

  let password = "";
  const salt = typeof input.salt === "string" ? input.salt : "";
  try {
    password = validateEncryptionPassword(input.password, false);
  } catch (err) {
    ctx.throwError(400, "VAULT_PASSWORD_INVALID", err instanceof Error ? err.message : "Invalid password.");
  }

  const vaultFileIdRaw = typeof input.vaultFileId === "string" ? input.vaultFileId.trim() : "";
  const entryIdRaw = typeof input.entryId === "string" ? input.entryId.trim() : "";
  const keyPairIdRaw = typeof input.keyPairId === "string" ? input.keyPairId.trim() : "";
  const passphrase = typeof input.passphrase === "string" ? input.passphrase : undefined;

  // Enforce server-verified single-use MFA step-up whenever touching any stored Vault resource.
  const mfaTargetId = vaultFileIdRaw || entryIdRaw || keyPairIdRaw;
  const requiresMfa = Boolean(mfaTargetId);
  if (requiresMfa) {
    let targetId = "";
    try {
      targetId = validateResourceId(mfaTargetId, "resource ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid resource ID.");
    }
    await requireMfaStepUp(ctx, {
      userId: user.userId,
      purpose: "vault_decrypt",
      resourceId: targetId,
      stepUpToken: input.stepUpToken,
      auditAction: "vault_decrypt",
      resourceType: vaultFileIdRaw ? "file" : entryIdRaw ? "entry" : "key",
    });
  }

  let payloadBytes: Uint8Array<ArrayBuffer>;
  let isFile = false;
  let outputFileName = "decrypted-file";
  let outputMimeType = "application/octet-stream";
  let defaultKeyPairId = keyPairIdRaw;
  let resolvedTeamId = "";

  if (vaultFileIdRaw) {
    const vaultFileId = validateResourceId(vaultFileIdRaw, "vault file ID");
    const filesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultFile");
    const fileRec = extractSingleItem(
      await filesCol.get(vaultFileId, {
        fields: [
          "fileId",
          "originalFileName",
          "mimeType",
          "keyPairId",
          "configurationName",
          "ownerUserId",
          "teamId",
          "orgId",
          "OrganizationId",
        ],
      }),
      "VaultFile"
    );
    if (!fileRec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Encrypted file not found.");
    }
    const fileAuthz = await authorizeVaultResource(ctx, fileRec, user, "File", "viewer");
    resolvedTeamId = fileAuthz.teamId;
    payloadBytes = await downloadPrivateVaultFileBytes(
      ctx,
      String(fileRec.fileId),
      String(fileRec.configurationName || "Default")
    );
    isFile = true;
    outputFileName = String(fileRec.originalFileName || "decrypted-file");
    outputMimeType = String(fileRec.mimeType || "application/octet-stream");
    if (!defaultKeyPairId && typeof fileRec.keyPairId === "string" && fileRec.keyPairId) {
      defaultKeyPairId = fileRec.keyPairId;
    }
  } else if (entryIdRaw) {
    const entryId = validateResourceId(entryIdRaw, "entry ID");
    const entriesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");
    const entryRec = extractSingleItem(
      await entriesCol.get(entryId, {
        fields: ["encryption", "keyPairId", "ownerUserId", "teamId", "orgId", "OrganizationId"],
      }),
      "VaultEntry"
    );
    if (!entryRec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Saved entry not found.");
    }
    const entryAuthz = await authorizeVaultResource(ctx, entryRec, user, "Entry", "viewer");
    resolvedTeamId = entryAuthz.teamId;
    payloadBytes = fromBase64(String(entryRec.encryption || ""));
    if (!defaultKeyPairId && typeof entryRec.keyPairId === "string" && entryRec.keyPairId) {
      defaultKeyPairId = entryRec.keyPairId;
    }
  } else if (typeof input.fileBase64 === "string" && input.fileBase64.length > 0) {
    try {
      validateBase64InputSize(input.fileBase64, MAX_FILE_BYTES + 32_768, "fileBase64");
      payloadBytes = fromBase64(input.fileBase64);
    } catch (err) {
      ctx.throwError(413, "VAULT_FILE_SIZE", err instanceof Error ? err.message : "File payload too large.");
    }
    isFile = true;
    const rawName = typeof input.fileName === "string" ? input.fileName : "file.vault";
    outputFileName = rawName.endsWith(".vault") ? rawName.slice(0, -6) : `decrypted-${rawName}`;
  } else if (typeof input.ciphertextBase64 === "string" && input.ciphertextBase64.trim()) {
    try {
      validateBase64InputSize(input.ciphertextBase64, MAX_FILE_BYTES + 32_768, "ciphertextBase64");
      payloadBytes = fromBase64(input.ciphertextBase64);
    } catch (err) {
      ctx.throwError(413, "VAULT_TEXT_TOO_LARGE", err instanceof Error ? err.message : "Ciphertext payload too large.");
    }
  } else {
    ctx.throwError(400, "VAULT_INPUT_REQUIRED", "Select a stored entry/file or provide a VLTQ payload to decrypt.");
  }

  try {
    validateVltQHeader(payloadBytes);
  } catch (err) {
    ctx.throwError(400, "VAULT_FORMAT_REJECTED", err instanceof Error ? err.message : "Only VLTQ payloads are accepted.");
  }

  let secretKey: Uint8Array<ArrayBuffer> | null = null;
  let kekBytes: Uint8Array<ArrayBuffer> | null = null;
  let plainBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    if (defaultKeyPairId && !(typeof input.secretKeyJson === "string" && input.secretKeyJson.trim())) {
      const keyPairId = validateResourceId(defaultKeyPairId, "keyPair ID");
      const keysCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair");
      const keyRec = extractSingleItem(
        await keysCol.get(keyPairId, {
          fields: ["envelopeRef", "ownerUserId", "hasPassphraseLayer", "teamId", "orgId", "OrganizationId"],
        }),
        "VaultKeyPair"
      );
      if (!keyRec) {
        ctx.throwError(404, "VAULT_NOT_FOUND", "Keypair not found.");
      }
      const keyAuthz = await authorizeVaultResource(ctx, keyRec, user, "Keypair", "viewer");
      if (!resolvedTeamId) resolvedTeamId = keyAuthz.teamId;

      const envelopeDoc = await ctx.db.collection(KEY_ENVELOPES_COLLECTION).findOne({
        envelopeRef: ctx.db.safe(String(keyRec.envelopeRef || "")),
        keyPairId: ctx.db.safe(keyPairId),
        ...(keyAuthz.isTeam ? {} : { ownerUserId: user.userId }),
      });
      if (!envelopeDoc || String(envelopeDoc.teamId || "") !== keyAuthz.teamId) {
        ctx.throwError(404, "VAULT_ENVELOPE_MISSING", "Encrypted private key envelope not found.");
      }
      kekBytes = await getMasterKekForVersion(
        ctx,
        typeof envelopeDoc.kekId === "string" ? envelopeDoc.kekId : undefined
      );
      const sealingOwnerUserId = String(envelopeDoc.ownerUserId || keyRec.ownerUserId || user.userId);
      secretKey = await openPrivateKey(
        envelopeDoc as unknown as PrivateKeyEnvelope,
        toBase64(kekBytes),
        sealingOwnerUserId,
        passphrase
      );
    } else if (typeof input.secretKeyJson === "string" && input.secretKeyJson.trim()) {
      secretKey = parseSecretKeyJson(input.secretKeyJson);
    } else {
      ctx.throwError(400, "VAULT_KEY_REQUIRED", "Select a Vault keypair or supply your PQC private key (.key.json).");
    }

    plainBytes = await decryptVltQ(payloadBytes, password, salt, secretKey);

    await writeAuditEvent(ctx, {
      action: isFile ? "decrypt_file" : "decrypt_text",
      outcome: "success",
      resourceType: vaultFileIdRaw ? "file" : entryIdRaw ? "entry" : "crypto",
      resourceId: mfaTargetId || undefined,
      mfaVerified: requiresMfa,
      actorUserId: user.userId,
      teamId: resolvedTeamId,
      orgId: callerOrg,
    });

    if (isFile) {
      return {
        mode: "file",
        format: "VLTQ",
        fileName: outputFileName,
        mimeType: outputMimeType,
        sizeBytes: plainBytes.byteLength,
        fileBase64: toBase64(plainBytes),
      };
    }

    return {
      mode: "text",
      format: "VLTQ",
      plaintext: decoder.decode(plainBytes),
    };
  } catch (err) {
    await writeAuditEvent(ctx, {
      action: isFile ? "decrypt_file" : "decrypt_text",
      outcome: "denied",
      resourceType: vaultFileIdRaw ? "file" : entryIdRaw ? "entry" : "crypto",
      resourceId: mfaTargetId || undefined,
      mfaVerified: requiresMfa,
      reason: err instanceof Error ? err.message : "decrypt_failed",
      actorUserId: user.userId,
      teamId: resolvedTeamId,
      orgId: callerOrg,
    });
    ctx.throwError(400, "VAULT_DECRYPT_FAILED", err instanceof Error ? err.message : "Decryption failed.");
  } finally {
    zeroize(secretKey);
    zeroize(kekBytes);
    zeroize(plainBytes);
    zeroize(payloadBytes);
  }
}
