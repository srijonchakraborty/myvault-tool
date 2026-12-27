// Append-only audit log writer with strict secret redaction.
export type AuditOutcome = "success" | "denied" | "error";

export interface AuditEventInput {
  action: string;
  outcome: AuditOutcome;
  resourceType: "entry" | "file" | "key" | "crypto" | "mfa" | "salt" | "share" | "team" | "org" | "user";
  resourceId?: string;
  mfaVerified: boolean;
  reason?: string;
  actorUserId: string;
  teamId?: string;
  orgId?: string;
}

const REDACTED_KEYS = new Set([
  "password",
  "salt",
  "plaintext",
  "secretkey",
  "encryptedsecretkey",
  "wrappeddek",
  "passphrase",
  "verificationcode",
  "code",
  "stepuptoken",
  "magictoken",
  "magiclink",
  "sharetoken",
  "token",
  "authorization",
  "cookie",
  "mfaid",
  "dek",
  "kek",
]);

export function sanitizeAuditReason(raw?: string): string {
  if (!raw) return "";
  return raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [REDACTED]")
    .replace(/[A-Za-z0-9+/]{80,}={0,2}/g, "[REDACTED]")
    .slice(0, 240);
}

export function redactLogData(data: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(data)) {
    if (REDACTED_KEYS.has(k.toLowerCase())) {
      out[k] = "[REDACTED]";
    } else if (typeof v === "string") {
      out[k] = v.length > 200 ? `${v.slice(0, 40)}...[TRUNCATED]` : v;
    } else {
      out[k] = v;
    }
  }
  return out;
}

export async function writeAuditEvent(ctx: FnContext, event: AuditEventInput): Promise<void> {
  const doc = {
    action: event.action.slice(0, 64),
    outcome: event.outcome,
    resourceType: event.resourceType,
    resourceId: (event.resourceId || "").slice(0, 128),
    mfaVerified: Boolean(event.mfaVerified),
    reason: sanitizeAuditReason(event.reason),
    requestId: ctx.requestId.slice(0, 128),
    actorUserId: event.actorUserId.slice(0, 128),
    teamId: (event.teamId || "").slice(0, 128),
    orgId: (event.orgId || ctx.user?.organizationId || "default").slice(0, 128),
    occurredAt: new Date().toISOString(),
  };

  try {
    const col = ctx.blocks.data.collection("VaultAuditLog");
    await col.create(doc);
  } catch (err) {
    // Log metadata only; never fail the primary security denial because audit storage errored.
    ctx.log.warn("audit_write_failed", redactLogData({
      action: doc.action,
      outcome: doc.outcome,
      resourceType: doc.resourceType,
      error: err instanceof Error ? err.message : "unknown",
    }));
  }
}
