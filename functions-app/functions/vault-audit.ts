import { asInputObject, requireActiveUser } from "@lib/auth";
import { extractItemId, listAllCollectionItems } from "@lib/storage";
import { getUserTeamJoinedAtMap, listUserActiveTeamMap, normalizeOrgId } from "@lib/teams";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = await requireActiveUser(ctx);
  const input = asInputObject(rawInput);
  const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
  const callerOrg = normalizeOrgId(user.organizationId);

  const [rows, teamMap, joinedMap] = await Promise.all([
    listAllCollectionItems(ctx, "VaultAuditLog", [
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
    ]),
    listUserActiveTeamMap(ctx, user),
    getUserTeamJoinedAtMap(ctx, user),
  ]);

  const canSeeAuditRecord = (rec: Record<string, unknown>, tid: string, occurredAt: string): boolean => {
    if (filterTeamId) {
      if (tid !== filterTeamId) return false;
    } else if (!tid) {
      return rec.actorUserId === user.userId;
    }
    const team = teamMap.get(tid);
    if (!team) return false;
    if (rec.actorUserId === user.userId || team.myRole === "owner") return true;
    const joinedAt = joinedMap.get(tid) || "";
    return !joinedAt || !occurredAt || occurredAt >= joinedAt;
  };

  const items = rows
    .filter((rec) => normalizeOrgId(rec.orgId ?? rec.OrganizationId) === callerOrg)
    .filter((rec) => {
      const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
      const occurredAt = String(rec.occurredAt || rec.CreatedDate || "");
      return canSeeAuditRecord(rec, tid, occurredAt);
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
