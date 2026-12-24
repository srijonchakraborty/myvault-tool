import { writeAuditEvent } from "@lib/audit";
import { asInputObject, assertOwner, requireUser } from "@lib/auth";
import { fromBase64, sha256Hex, toBase64, toBytes, zeroize } from "@lib/crypto";
import {
  VLTQ_SUITE_NAME,
  computeKeyFingerprint,
  encryptVltQ,
  parsePublicKeyJson,
} from "@lib/pqc";
import {
  extractCreatedId,
  extractSingleItem,
  uploadPrivateVaultFile,
} from "@lib/storage";
import {
  MAX_FILE_BYTES,
  MAX_TEXT_BYTES,
  sanitizeFileName,
  sanitizeMimeType,
  toStoredVaultFileName,
  validateEncryptionPassword,
  validateLabel,
  validateResourceId,
} from "@lib/validation";

const encoder = new TextEncoder();

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);

  let password = "";
  const salt = typeof input.salt === "string" ? input.salt : "";
  try {
    password = validateEncryptionPassword(input.password, true);
  } catch (err) {
    ctx.throwError(400, "VAULT_PASSWORD_INVALID", err instanceof Error ? err.message : "Invalid password.");
  }

  let publicKey: Uint8Array<ArrayBuffer>;
  let keyPairId = "";
  let keyFingerprint = "";

  if (typeof input.keyPairId === "string" && input.keyPairId.trim()) {
    try {
      keyPairId = validateResourceId(input.keyPairId, "keyPair ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid keyPair ID.");
    }
    const keysCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair");
    const rec = extractSingleItem(
      await keysCol.get(keyPairId, { fields: ["publicKeyJson", "ownerUserId", "status", "keyFingerprint"] }),
      "VaultKeyPair"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Keypair not found.");
    }
    assertOwner(ctx, rec.ownerUserId, user.userId, "Keypair");
    if (rec.status === "revoked") {
      ctx.throwError(400, "VAULT_KEY_REVOKED", "This keypair is revoked and cannot be used for new encryptions.");
    }
    publicKey = parsePublicKeyJson(String(rec.publicKeyJson || ""));
    keyFingerprint = String(rec.keyFingerprint || await computeKeyFingerprint(publicKey));
  } else if (typeof input.publicKeyJson === "string" && input.publicKeyJson.trim()) {
    try {
      publicKey = parsePublicKeyJson(input.publicKeyJson);
      keyFingerprint = await computeKeyFingerprint(publicKey);
    } catch (err) {
      ctx.throwError(400, "VAULT_KEY_INVALID", err instanceof Error ? err.message : "Invalid public key JSON.");
    }
  } else {
    ctx.throwError(400, "VAULT_KEY_REQUIRED", "Select a Vault keypair or supply a PQC public key (.pub.json).");
  }

  // File encryption path
  if (typeof input.fileBase64 === "string" && input.fileBase64.length > 0) {
    let originalFileName = "";
    let fileBytes: Uint8Array<ArrayBuffer>;
    try {
      originalFileName = sanitizeFileName(input.fileName);
      fileBytes = fromBase64(input.fileBase64);
    } catch (err) {
      ctx.throwError(400, "VAULT_FILE_INVALID", err instanceof Error ? err.message : "Invalid file upload.");
    }
    if (fileBytes.byteLength === 0 || fileBytes.byteLength > MAX_FILE_BYTES) {
      zeroize(fileBytes);
      ctx.throwError(413, "VAULT_FILE_SIZE", `Choose a file between 1 byte and ${MAX_FILE_BYTES / (1024 * 1024)} MB.`);
    }

    let encryptedBytes: Uint8Array<ArrayBuffer> | null = null;
    try {
      encryptedBytes = await encryptVltQ(fileBytes, password, salt, publicKey);
      const saveToStorage = input.saveToStorage !== false;
      const mimeType = sanitizeMimeType(input.mimeType);
      const sha256 = await sha256Hex(encryptedBytes);
      const nowIso = new Date().toISOString();

      if (!saveToStorage) {
        await writeAuditEvent(ctx, {
          action: "encrypt_file_ephemeral",
          outcome: "success",
          resourceType: "crypto",
          resourceId: keyPairId || undefined,
          mfaVerified: false,
          actorUserId: user.userId,
        });
        return {
          mode: "file",
          format: "VLTQ",
          suite: VLTQ_SUITE_NAME,
          keyFingerprint,
          fileName: `${originalFileName}.vault`,
          encryptedBase64: toBase64(encryptedBytes),
          encryptedSizeBytes: encryptedBytes.byteLength,
          sha256,
        };
      }

      const storedFileName = toStoredVaultFileName(originalFileName, `${ctx.requestId}${Date.now()}`);
      const uploaded = await uploadPrivateVaultFile(ctx, {
        storedFileName,
        encryptedBytes,
      });

      const filesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultFile");
      const metaRes = await filesCol.create({
        fileId: uploaded.fileId,
        fileVersionId: uploaded.fileVersionId,
        originalFileName,
        storedFileName,
        mimeType,
        sizeBytes: fileBytes.byteLength,
        encryptedSizeBytes: encryptedBytes.byteLength,
        sha256,
        format: "VLTQ",
        suite: VLTQ_SUITE_NAME,
        keyPairId,
        keyFingerprint,
        configurationName: uploaded.configurationName,
        ownerUserId: user.userId,
        uploadedAt: nowIso,
      });
      const vaultFileId = extractCreatedId(metaRes);

      await writeAuditEvent(ctx, {
        action: "file_upload",
        outcome: "success",
        resourceType: "file",
        resourceId: vaultFileId || uploaded.fileId,
        mfaVerified: false,
        reason: `bytes=${encryptedBytes.byteLength}`,
        actorUserId: user.userId,
      });

      return {
        mode: "file",
        saved: true,
        format: "VLTQ",
        suite: VLTQ_SUITE_NAME,
        keyFingerprint,
        vaultFile: {
          id: vaultFileId,
          fileId: uploaded.fileId,
          originalFileName,
          storedFileName,
          sizeBytes: fileBytes.byteLength,
          encryptedSizeBytes: encryptedBytes.byteLength,
          sha256,
          keyPairId,
          keyFingerprint,
          uploadedAt: nowIso,
        },
      };
    } catch (err) {
      ctx.throwError(400, "VAULT_ENCRYPT_FAILED", err instanceof Error ? err.message : "File encryption failed.");
    } finally {
      zeroize(fileBytes);
      zeroize(encryptedBytes);
    }
  }

  // Text encryption path
  const plaintext = typeof input.plaintext === "string" ? input.plaintext : "";
  if (!plaintext) {
    ctx.throwError(400, "VAULT_INPUT_REQUIRED", "Enter text to encrypt or choose a file.");
  }
  const plainBytes = toBytes(encoder.encode(plaintext));
  if (plainBytes.byteLength > MAX_TEXT_BYTES) {
    zeroize(plainBytes);
    ctx.throwError(413, "VAULT_TEXT_TOO_LARGE", `Text exceeds ${MAX_TEXT_BYTES / 1024} KiB limit.`);
  }

  let encryptedBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    encryptedBytes = await encryptVltQ(plainBytes, password, salt, publicKey);
    const ciphertextBase64 = toBase64(encryptedBytes);
    const saveLabelRaw = typeof input.saveLabel === "string" ? input.saveLabel.trim() : "";

    if (saveLabelRaw) {
      const label = validateLabel(saveLabelRaw);
      const nowIso = new Date().toISOString();
      const entriesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");
      const created = await entriesCol.create({
        label,
        encryption: ciphertextBase64,
        format: "VLTQ",
        suite: VLTQ_SUITE_NAME,
        keyPairId,
        keyFingerprint,
        encryptedAt: nowIso,
        ownerUserId: user.userId,
      });
      const entryId = extractCreatedId(created);
      await writeAuditEvent(ctx, {
        action: "entry_save",
        outcome: "success",
        resourceType: "entry",
        resourceId: entryId,
        mfaVerified: false,
        actorUserId: user.userId,
      });
      return {
        mode: "text",
        saved: true,
        format: "VLTQ",
        suite: VLTQ_SUITE_NAME,
        keyFingerprint,
        ciphertextBase64,
        entry: {
          id: entryId,
          label,
          keyPairId,
          keyFingerprint,
          encryptedAt: nowIso,
        },
      };
    }

    await writeAuditEvent(ctx, {
      action: "encrypt_text",
      outcome: "success",
      resourceType: "crypto",
      resourceId: keyPairId || undefined,
      mfaVerified: false,
      actorUserId: user.userId,
    });

    return {
      mode: "text",
      saved: false,
      format: "VLTQ",
      suite: VLTQ_SUITE_NAME,
      keyFingerprint,
      ciphertextBase64,
    };
  } catch (err) {
    ctx.throwError(400, "VAULT_ENCRYPT_FAILED", err instanceof Error ? err.message : "Text encryption failed.");
  } finally {
    zeroize(plainBytes);
    zeroize(encryptedBytes);
  }
}
