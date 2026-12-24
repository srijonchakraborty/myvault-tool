import { requireUser } from "@lib/auth";
import { extractItemId, extractItems } from "@lib/storage";

export default async function (_input: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const col = ctx.blocks.data.collection<Record<string, unknown>>("VaultAuditLog");
  const res = await col.list({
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
      "occurredAt",
    ],
  });

  const items = extractItems(res, "VaultAuditLog")
    .filter((rec) => rec.actorUserId === user.userId)
    .map((rec) => ({
      id: extractItemId(rec),
      action: String(rec.action || ""),
      outcome: String(rec.outcome || ""),
      resourceType: String(rec.resourceType || ""),
      resourceId: String(rec.resourceId || ""),
      mfaVerified: Boolean(rec.mfaVerified),
      reason: String(rec.reason || ""),
      requestId: String(rec.requestId || ""),
      occurredAt: String(rec.occurredAt || rec.CreatedDate || ""),
    }));
  items.sort((a, b) => b.occurredAt.localeCompare(a.occurredAt));
  return { items };
}
