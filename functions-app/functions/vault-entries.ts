import { writeAuditEvent } from "@lib/audit";
import { asInputObject, assertOwner, requireUser, resolveAction } from "@lib/auth";
import { requireMfaStepUp } from "@lib/mfa-guard";
import { extractItemId, extractItems, extractSingleItem } from "@lib/storage";
import { validateResourceId } from "@lib/validation";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");
  const col = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");

  if (action === "list") {
    const query = typeof input.query === "string" ? input.query.trim().toLowerCase() : "";
    const res = await col.list({
      pageNo: 1,
      pageSize: 100,
      fields: ["label", "format", "suite", "keyPairId", "keyFingerprint", "encryptedAt", "ownerUserId"],
    });
    const items = extractItems(res, "VaultEntry")
      .filter((rec) => rec.ownerUserId === user.userId)
      .filter((rec) => !query || String(rec.label || "").toLowerCase().includes(query))
      .map((rec) => ({
        id: extractItemId(rec),
        label: String(rec.label || ""),
        format: String(rec.format || "VLTQ"),
        suite: String(rec.suite || "ml_kem768_x25519"),
        keyPairId: String(rec.keyPairId || ""),
        keyFingerprint: String(rec.keyFingerprint || ""),
        encryptedAt: String(rec.encryptedAt || rec.CreatedDate || ""),
      }));
    items.sort((a, b) => b.encryptedAt.localeCompare(a.encryptedAt));
    return { items };
  }

  if (action === "get") {
    let entryId = "";
    try {
      entryId = validateResourceId(input.entryId, "entry ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid entry ID.");
    }
    await requireMfaStepUp(ctx, {
      userId: user.userId,
      purpose: "entry_access",
      resourceId: entryId,
      stepUpToken: input.stepUpToken,
      auditAction: "entry_access",
      resourceType: "entry",
    });

    const rec = extractSingleItem(
      await col.get(entryId, {
        fields: ["label", "encryption", "format", "suite", "keyPairId", "keyFingerprint", "encryptedAt", "ownerUserId"],
      }),
      "VaultEntry"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Entry not found.");
    }
    assertOwner(ctx, rec.ownerUserId, user.userId, "Entry");

    await writeAuditEvent(ctx, {
      action: "entry_access",
      outcome: "success",
      resourceType: "entry",
      resourceId: entryId,
      mfaVerified: true,
      actorUserId: user.userId,
    });

    return {
      item: {
        id: extractItemId(rec),
        label: String(rec.label || ""),
        encryption: String(rec.encryption || ""),
        format: String(rec.format || "VLTQ"),
        suite: String(rec.suite || "ml_kem768_x25519"),
        keyPairId: String(rec.keyPairId || ""),
        keyFingerprint: String(rec.keyFingerprint || ""),
        encryptedAt: String(rec.encryptedAt || rec.CreatedDate || ""),
      },
    };
  }

  if (action === "delete") {
    let entryId = "";
    try {
      entryId = validateResourceId(input.entryId, "entry ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid entry ID.");
    }
    const rec = extractSingleItem(
      await col.get(entryId, { fields: ["ownerUserId", "label"] }),
      "VaultEntry"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Entry not found.");
    }
    assertOwner(ctx, rec.ownerUserId, user.userId, "Entry");
    await col.delete(entryId, { hardDelete: true });
    await writeAuditEvent(ctx, {
      action: "entry_delete",
      outcome: "success",
      resourceType: "entry",
      resourceId: entryId,
      mfaVerified: false,
      actorUserId: user.userId,
    });
    return { ok: true, id: entryId };
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: list, get, or delete.");
}
