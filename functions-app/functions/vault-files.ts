import { writeAuditEvent } from "@lib/audit";
import { asInputObject, assertOwner, requireUser, resolveAction } from "@lib/auth";
import { fromBase64, sha256Hex, toBase64, zeroize } from "@lib/crypto";
import { requireMfaStepUp } from "@lib/mfa-guard";
import { VLTQ_SUITE_NAME, validateVltQHeader } from "@lib/pqc";
import {
  deletePrivateVaultFile,
  downloadPrivateVaultFileBytes,
  extractCreatedId,
  extractItemId,
  extractItems,
  extractSingleItem,
  uploadPrivateVaultFile,
} from "@lib/storage";
import {
  MAX_FILE_BYTES,
  sanitizeFileName,
  sanitizeMimeType,
  toStoredVaultFileName,
  validateResourceId,
} from "@lib/validation";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");
  const filesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultFile");

  if (action === "list") {
    const query = typeof input.query === "string" ? input.query.trim().toLowerCase() : "";
    const res = await filesCol.list({
      pageNo: 1,
      pageSize: 100,
      fields: [
        "fileId",
        "originalFileName",
        "storedFileName",
        "mimeType",
        "sizeBytes",
        "encryptedSizeBytes",
        "sha256",
        "format",
        "suite",
        "keyPairId",
        "keyFingerprint",
        "ownerUserId",
        "uploadedAt",
      ],
    });
    const items = extractItems(res, "VaultFile")
      .filter((rec) => rec.ownerUserId === user.userId)
      .filter((rec) => !query || String(rec.originalFileName || "").toLowerCase().includes(query))
      .map((rec) => ({
        id: extractItemId(rec),
        fileId: String(rec.fileId || ""),
        originalFileName: String(rec.originalFileName || ""),
        storedFileName: String(rec.storedFileName || ""),
        mimeType: String(rec.mimeType || "application/octet-stream"),
        sizeBytes: Number(rec.sizeBytes || 0),
        encryptedSizeBytes: Number(rec.encryptedSizeBytes || 0),
        sha256: String(rec.sha256 || ""),
        format: String(rec.format || "VLTQ"),
        suite: String(rec.suite || VLTQ_SUITE_NAME),
        keyPairId: String(rec.keyPairId || ""),
        keyFingerprint: String(rec.keyFingerprint || ""),
        uploadedAt: String(rec.uploadedAt || rec.CreatedDate || ""),
      }));
    items.sort((a, b) => b.uploadedAt.localeCompare(a.uploadedAt));
    return { items };
  }

  if (action === "upload") {
    // Only pre-encrypted VLTQ blobs are accepted for direct encrypted file upload.
    let originalFileName = "";
    let encryptedBytes: Uint8Array<ArrayBuffer>;
    try {
      originalFileName = sanitizeFileName(input.fileName);
      encryptedBytes = fromBase64(String(input.encryptedBase64 || ""));
      validateVltQHeader(encryptedBytes);
    } catch (err) {
      ctx.throwError(400, "VAULT_FILE_REJECTED", err instanceof Error ? err.message : "Only VLTQ encrypted files may be stored.");
    }
    if (encryptedBytes.byteLength > MAX_FILE_BYTES + 16_384) {
      zeroize(encryptedBytes);
      ctx.throwError(413, "VAULT_FILE_SIZE", "Encrypted file exceeds maximum storage limit.");
    }

    const storedFileName = toStoredVaultFileName(originalFileName, `${ctx.requestId}${Date.now()}`);
    const sha256 = await sha256Hex(encryptedBytes);
    const uploaded = await uploadPrivateVaultFile(ctx, { storedFileName, encryptedBytes });
    const nowIso = new Date().toISOString();

    const metaRes = await filesCol.create({
      fileId: uploaded.fileId,
      fileVersionId: uploaded.fileVersionId,
      originalFileName: originalFileName.endsWith(".vault") ? originalFileName.slice(0, -6) : originalFileName,
      storedFileName,
      mimeType: sanitizeMimeType(input.mimeType),
      sizeBytes: Number(input.sizeBytes || encryptedBytes.byteLength),
      encryptedSizeBytes: encryptedBytes.byteLength,
      sha256,
      format: "VLTQ",
      suite: VLTQ_SUITE_NAME,
      keyPairId: typeof input.keyPairId === "string" ? input.keyPairId : "",
      keyFingerprint: typeof input.keyFingerprint === "string" ? input.keyFingerprint : "",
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
      actorUserId: user.userId,
    });

    return {
      item: {
        id: vaultFileId,
        fileId: uploaded.fileId,
        originalFileName: originalFileName.endsWith(".vault") ? originalFileName.slice(0, -6) : originalFileName,
        storedFileName,
        encryptedSizeBytes: encryptedBytes.byteLength,
        sha256,
        uploadedAt: nowIso,
      },
    };
  }

  if (action === "download") {
    let vaultFileId = "";
    try {
      vaultFileId = validateResourceId(input.vaultFileId, "vault file ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid vault file ID.");
    }

    await requireMfaStepUp(ctx, {
      userId: user.userId,
      purpose: "file_download",
      resourceId: vaultFileId,
      stepUpToken: input.stepUpToken,
      auditAction: "file_download",
      resourceType: "file",
    });

    const rec = extractSingleItem(
      await filesCol.get(vaultFileId, {
        fields: ["fileId", "originalFileName", "storedFileName", "mimeType", "configurationName", "sha256", "ownerUserId"],
      }),
      "VaultFile"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "File not found.");
    }
    assertOwner(ctx, rec.ownerUserId, user.userId, "File");

    const bytes = await downloadPrivateVaultFileBytes(
      ctx,
      String(rec.fileId),
      String(rec.configurationName || "Default")
    );
    validateVltQHeader(bytes);
    const actualSha = await sha256Hex(bytes);
    if (rec.sha256 && String(rec.sha256) !== actualSha) {
      await writeAuditEvent(ctx, {
        action: "file_download",
        outcome: "error",
        resourceType: "file",
        resourceId: vaultFileId,
        mfaVerified: true,
        reason: "integrity_hash_mismatch",
        actorUserId: user.userId,
      });
      ctx.throwError(500, "VAULT_INTEGRITY_ERROR", "Stored file failed SHA-256 integrity verification.");
    }

    await writeAuditEvent(ctx, {
      action: "file_download",
      outcome: "success",
      resourceType: "file",
      resourceId: vaultFileId,
      mfaVerified: true,
      actorUserId: user.userId,
    });

    return {
      fileName: String(rec.storedFileName || `${rec.originalFileName || "file"}.vault`),
      contentType: "application/octet-stream",
      sha256: actualSha,
      encryptedBase64: toBase64(bytes),
    };
  }

  if (action === "delete") {
    let vaultFileId = "";
    try {
      vaultFileId = validateResourceId(input.vaultFileId, "vault file ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid vault file ID.");
    }
    const rec = extractSingleItem(
      await filesCol.get(vaultFileId, { fields: ["fileId", "configurationName", "ownerUserId"] }),
      "VaultFile"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "File not found.");
    }
    assertOwner(ctx, rec.ownerUserId, user.userId, "File");

    await deletePrivateVaultFile(ctx, String(rec.fileId), String(rec.configurationName || "Default"), false);
    await filesCol.delete(vaultFileId, { hardDelete: true });
    await writeAuditEvent(ctx, {
      action: "file_delete",
      outcome: "success",
      resourceType: "file",
      resourceId: vaultFileId,
      mfaVerified: false,
      actorUserId: user.userId,
    });
    return { ok: true, id: vaultFileId };
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: list, upload, download, or delete.");
}
