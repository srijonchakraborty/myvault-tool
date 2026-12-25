import { writeAuditEvent } from "@lib/audit";
import { asInputObject, requireUser, resolveAction } from "@lib/auth";
import { requireMfaStepUp } from "@lib/mfa-guard";
import { extractItemId, extractItems, extractSingleItem } from "@lib/storage";
import { authorizeVaultResource, listUserActiveTeamMap, normalizeOrgId } from "@lib/teams";
import { validateResourceId } from "@lib/validation";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");
  const col = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");

  if (action === "list") {
    const query = typeof input.query === "string" ? input.query.trim().toLowerCase() : "";
    const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
    const callerOrg = normalizeOrgId(user.organizationId);
    const [res, teamMap] = await Promise.all([
      col.list({
        pageNo: 1,
        pageSize: 100,
        fields: [
          "label",
          "format",
          "suite",
          "keyPairId",
          "keyFingerprint",
          "encryptedAt",
          "ownerUserId",
          "teamId",
          "orgId",
          "OrganizationId",
        ],
      }),
      listUserActiveTeamMap(ctx, user),
    ]);

    const items = extractItems(res, "VaultEntry")
      .filter((rec) => normalizeOrgId(rec.orgId ?? rec.OrganizationId) === callerOrg)
      .filter((rec) => {
        const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
        if (filterTeamId === "__personal__") return !tid && rec.ownerUserId === user.userId;
        if (filterTeamId) return tid === filterTeamId && teamMap.has(tid);
        return tid ? teamMap.has(tid) : rec.ownerUserId === user.userId;
      })
      .filter((rec) => !query || String(rec.label || "").toLowerCase().includes(query))
      .map((rec) => {
        const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
        const team = tid ? teamMap.get(tid) : undefined;
        return {
          id: extractItemId(rec),
          label: String(rec.label || ""),
          format: String(rec.format || "VLTQ"),
          suite: String(rec.suite || "ml_kem768_x25519"),
          keyPairId: String(rec.keyPairId || ""),
          keyFingerprint: String(rec.keyFingerprint || ""),
          encryptedAt: String(rec.encryptedAt || rec.CreatedDate || ""),
          teamId: tid,
          teamName: team?.name || "",
          myRole: team?.myRole || "owner",
          ownerUserId: String(rec.ownerUserId || ""),
        };
      });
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
        fields: [
          "label",
          "encryption",
          "format",
          "suite",
          "keyPairId",
          "keyFingerprint",
          "encryptedAt",
          "ownerUserId",
          "teamId",
          "orgId",
          "OrganizationId",
        ],
      }),
      "VaultEntry"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Entry not found.");
    }
    const authz = await authorizeVaultResource(ctx, rec, user, "Entry", "viewer");

    await writeAuditEvent(ctx, {
      action: "entry_access",
      outcome: "success",
      resourceType: "entry",
      resourceId: entryId,
      mfaVerified: true,
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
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
        teamId: authz.teamId,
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
      await col.get(entryId, { fields: ["ownerUserId", "label", "teamId", "orgId", "OrganizationId"] }),
      "VaultEntry"
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Entry not found.");
    }
    const authz = await authorizeVaultResource(ctx, rec, user, "Entry", "owner");
    await col.delete(entryId, { hardDelete: true });
    await writeAuditEvent(ctx, {
      action: "entry_delete",
      outcome: "success",
      resourceType: "entry",
      resourceId: entryId,
      mfaVerified: false,
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
    });
    return { ok: true, id: entryId };
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: list, get, or delete.");
}
