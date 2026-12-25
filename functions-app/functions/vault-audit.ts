import { requireUser } from "@lib/auth";
import { asInputObject } from "@lib/auth";
import { extractItemId, extractItems } from "@lib/storage";
import { listUserActiveTeamMap, normalizeOrgId } from "@lib/teams";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
  const callerOrg = normalizeOrgId(user.organizationId);
  const col = ctx.blocks.data.collection<Record<string, unknown>>("VaultAuditLog");

  const [res, teamMap] = await Promise.all([
    col.list({
      pageNo: 1,
      pageSize: 100,
      fields: [
        "action",
        "outcome",
        "resourceType",
        "resourceId",
        "mfaVerified",
        "reason",
        "requestId",
        "actorUserId",
        "teamId",
        "orgId",
        "OrganizationId",
        "occurredAt",
      ],
    }),
    listUserActiveTeamMap(ctx, user),
  ]);

  const items = extractItems(res, "VaultAuditLog")
    .filter((rec) => normalizeOrgId(rec.orgId ?? rec.OrganizationId) === callerOrg)
    .filter((rec) => {
      const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
      if (filterTeamId) return tid === filterTeamId && teamMap.has(tid);
      return rec.actorUserId === user.userId || (Boolean(tid) && teamMap.has(tid));
    })
    .map((rec) => {
      const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
      const team = tid ? teamMap.get(tid) : undefined;
      return {
        id: extractItemId(rec),
        action: String(rec.action || ""),
        outcome: String(rec.outcome || ""),
        resourceType: String(rec.resourceType || ""),
        resourceId: String(rec.resourceId || ""),
        mfaVerified: Boolean(rec.mfaVerified),
        reason: String(rec.reason || ""),
        requestId: String(rec.requestId || ""),
        actorUserId: String(rec.actorUserId || ""),
        teamId: tid,
        teamName: team?.name || "",
        occurredAt: String(rec.occurredAt || rec.CreatedDate || ""),
      };
    });
  items.sort((a, b) => b.occurredAt.localeCompare(a.occurredAt));
  return { items };
}
