import { writeAuditEvent } from "@lib/audit";
import { requireUser } from "@lib/auth";
import { SALT_LENGTH, generateSalt } from "@lib/crypto";

export default async function (_input: Record<string, unknown>, ctx: FnContext) {
  const user = requireUser(ctx);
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
