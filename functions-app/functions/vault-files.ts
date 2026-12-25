import { writeAuditEvent } from "@lib/audit";
import { asInputObject, requireUser, resolveAction } from "@lib/auth";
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
  authorizeVaultResource,
  listUserActiveTeamMap,
  normalizeOrgId,
  requireTeamMembership,
} from "@lib/teams";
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
  const callerOrg = normalizeOrgId(user.organizationId);

  if (action === "list") {
    const query = typeof input.query === "string" ? input.query.trim().toLowerCase() : "";
    const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
    const [res, teamMap] = await Promise.all([
      filesCol.list({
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
          "teamId",
          "orgId",
          "OrganizationId",
          "uploadedAt",
        ],
      }),
      listUserActiveTeamMap(ctx, user),
    ]);

    const items = extractItems(res, "VaultFile")
      .filter((rec) => normalizeOrgId(rec.orgId ?? rec.OrganizationId) === callerOrg)
      .filter((rec) => {
        const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
        if (filterTeamId === "__personal__") return !tid && rec.ownerUserId === user.userId;
        if (filterTeamId) return tid === filterTeamId && teamMap.has(tid);
        return tid ? teamMap.has(tid) : rec.ownerUserId === user.userId;
      })
      .filter((rec) => !query || String(rec.originalFileName || "").toLowerCase().includes(query))
      .map((rec) => {
        const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
        const team = tid ? teamMap.get(tid) : undefined;
        return {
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
          teamId: tid,
          teamName: team?.name || "",
          myRole: team?.myRole || "owner",
          ownerUserId: String(rec.ownerUserId || ""),
          uploadedAt: String(rec.uploadedAt || rec.CreatedDate || ""),
        };
      });
    items.sort((a, b) => b.uploadedAt.localeCompare(a.uploadedAt));
    return { items };
  }

  if (action === "upload") {
    const requestedTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
    let teamInfo = null as Awaited<ReturnType<typeof requireTeamMembership>> | null;
    if (requestedTeamId) {
      teamInfo = await requireTeamMembership(ctx, user, requestedTeamId, "editor");
    }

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
    const uploaded = await uploadPrivateVaultFile(ctx, {
      storedFileName,
      encryptedBytes,
      teamId: teamInfo?.id,
      memberUserIds: teamInfo?.memberUserIds,
      ownerUserIds: teamInfo ? [teamInfo.ownerUserId] : undefined,
    });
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
      teamId: teamInfo?.id || "",
      orgId: callerOrg,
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
      teamId: teamInfo?.id || "",
      orgId: callerOrg,
    });

    return {
      item: {
        id: vaultFileId,
        fileId: uploaded.fileId,
        originalFileName: originalFileName.endsWith(".vault") ? originalFileName.slice(0, -6) : originalFileName,
        storedFileName,
        encryptedSizeBytes: encryptedBytes.byteLength,
        sha256,
        teamId: teamInfo?.id || "",
        teamName: teamInfo?.name || "",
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
        fields: [
          "fileId",
          "originalFileName",
          "storedFileName",
          "mimeType",
          "configurationName",
          "sha256",
          "ownerUserId",
          "teamId",
          "orgId",
          "OrganizationId",
        ],
      }),
      "VaultFile"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "File not found.");
    }
    const authz = await authorizeVaultResource(ctx, rec, user, "File", "viewer");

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
        teamId: authz.teamId,
        orgId: authz.orgId,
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
      teamId: authz.teamId,
      orgId: authz.orgId,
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
      await filesCol.get(vaultFileId, {
        fields: ["fileId", "configurationName", "ownerUserId", "teamId", "orgId", "OrganizationId"],
      }),
      "VaultFile"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "File not found.");
    }
    const authz = await authorizeVaultResource(ctx, rec, user, "File", "owner");

    await deletePrivateVaultFile(ctx, String(rec.fileId), String(rec.configurationName || "Default"), false);
    await filesCol.delete(vaultFileId, { hardDelete: true });
    await writeAuditEvent(ctx, {
      action: "file_delete",
      outcome: "success",
      resourceType: "file",
      resourceId: vaultFileId,
      mfaVerified: false,
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
    });
    return { ok: true, id: vaultFileId };
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: list, upload, download, or delete.");
}
