import { writeAuditEvent } from "@lib/audit";
import { requireActiveUser } from "@lib/auth";
import { SALT_LENGTH, generateSalt } from "@lib/crypto";

export default async function (_input: Record<string, unknown>, ctx: FnContext) {
  const user = await requireActiveUser(ctx, { allowServiceClient: true });
  const rateCount = await ctx.cache.increment(`salt:gen:${user.userId}`, 1, 60);
  if (rateCount > 30) {
    ctx.throwError(429, "VAULT_SALT_RATE_LIMITED", "Too many salt generation requests. Wait a minute.");
  }
  const salt = generateSalt();
  await writeAuditEvent(ctx, {
    action: "salt_generate",
    outcome: "success",
    resourceType: "salt",
    mfaVerified: false,
    actorUserId: user.userId,
  });
  return { salt, length: SALT_LENGTH };
}
