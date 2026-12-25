// Verification code issuance & atomic validation for Public/Private Keypair ZIP operations.
// Codes are stored ONLY as domain-separated SHA-256 hashes in backend-only ctx.db (`mr_vault_key_codes`),
// emailed to the owner via custom template `VaultKeyPairVerificationCode`, and never returned or logged.
import { writeAuditEvent } from "./audit.js";
import { type AuthenticatedUser, resolveCallerEmail, sendTemplateMail } from "./auth.js";
import { randomIdHex, sha256Hex, timingSafeEqualBytes, zeroize } from "./crypto.js";
import { validateRecipientEmail } from "./share.js";

const encoder = new TextEncoder();

export const KEY_CODES_COLLECTION = "mr_vault_key_codes";
export const KEY_CODE_LENGTH = 6;
export const KEY_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const KEY_CODE_MAX_ATTEMPTS = 5;
export const KEY_CODE_RATE_LIMIT = 10; // per 5 min per user
export const KEY_VERIFICATION_MAIL_PURPOSE = "VaultKeyPairVerificationCode";
export const KEY_SHARE_MAIL_PURPOSE = "VaultKeyPairEmailShare";

export type KeyVerificationOperation = "download_zip" | "send_zip_email";

export function isValidKeyOperation(raw: unknown): raw is KeyVerificationOperation {
  return raw === "download_zip" || raw === "send_zip_email";
}

export function generateNumericKeyCode(length = KEY_CODE_LENGTH): string {
  const limit = 250; // largest multiple of 10 <= 255 to avoid modulo bias
  const buf = new Uint8Array(length * 4);
  let out = "";
  while (out.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i++) {
      if (buf[i] < limit) {
        out += String(buf[i] % 10);
      }
    }
  }
  zeroize(buf);
  return out;
}

export async function hashKeyVerificationCode(params: {
  codeId: string;
  userId: string;
  keyPairId: string;
  operation: KeyVerificationOperation;
  recipientEmail: string;
  code: string;
}): Promise<string> {
  const canonical = [
    "MRVAULT-KEYCODE-v1",
    params.codeId,
    params.userId,
    params.keyPairId,
    params.operation,
    params.recipientEmail,
    params.code.trim(),
  ].join("|");
  return sha256Hex(encoder.encode(canonical));
}

export async function purgeExpiredKeyVerificationCodes(ctx: FnContext, now = Date.now()): Promise<void> {
  try {
    await ctx.db.collection(KEY_CODES_COLLECTION).deleteMany({ expiresAt: { $lt: now } });
  } catch {
    // Non-fatal cleanup.
  }
}

export async function createAndSendKeyVerificationCode(
  ctx: FnContext,
  user: AuthenticatedUser,
  params: {
    keyPairId: string;
    keyLabel: string;
    keyFingerprint: string;
    operation: KeyVerificationOperation;
    recipientEmail?: string;
    teamId?: string;
    orgId?: string;
  }
): Promise<{
  codeId: string;
  operation: KeyVerificationOperation;
  keyPairId: string;
  recipientEmail: string;
  emailSent: boolean;
  expiresAt: string;
}> {
  let targetRecipient = "";
  if (params.operation === "send_zip_email") {
    try {
      targetRecipient = validateRecipientEmail(params.recipientEmail);
    } catch (err) {
      ctx.throwError(400, "VAULT_EMAIL_INVALID", err instanceof Error ? err.message : "Enter a valid recipient email.");
    }
  }

  const rateKey = `key:code:req:${user.userId}`;
  const count = await ctx.cache.increment(rateKey, 1, 300);
  if (count > KEY_CODE_RATE_LIMIT) {
    await writeAuditEvent(ctx, {
      action: "key_verification_code",
      outcome: "denied",
      resourceType: "key",
      resourceId: params.keyPairId,
      mfaVerified: false,
      reason: "rate_limited",
      actorUserId: user.userId,
      teamId: params.teamId,
      orgId: params.orgId,
    });
    ctx.throwError(429, "VAULT_KEY_CODE_RATE_LIMITED", "Too many verification codes requested. Wait a few minutes.");
  }

  const callerEmail = await resolveCallerEmail(ctx, user);
  if (!callerEmail) {
    ctx.throwError(
      400,
      "VAULT_USER_EMAIL_MISSING",
      "Your signed-in account does not have a verified email address to receive the verification code."
    );
  }

  const now = Date.now();
  await purgeExpiredKeyVerificationCodes(ctx, now);

  const codeId = randomIdHex(16);
  const code = generateNumericKeyCode(KEY_CODE_LENGTH);
  const expiresAt = now + KEY_CODE_TTL_MS;
  const codeHash = await hashKeyVerificationCode({
    codeId,
    userId: user.userId,
    keyPairId: params.keyPairId,
    operation: params.operation,
    recipientEmail: targetRecipient,
    code,
  });

  await ctx.db.collection(KEY_CODES_COLLECTION).insertOne({
    codeId,
    codeHash,
    userId: user.userId,
    keyPairId: params.keyPairId,
    operation: params.operation,
    recipientEmail: targetRecipient,
    attempts: 0,
    maxAttempts: KEY_CODE_MAX_ATTEMPTS,
    createdAt: now,
    expiresAt,
    consumedAt: null,
  });

  const actionPurpose =
    params.operation === "send_zip_email"
      ? `Send Public & Private Keypair ZIP to ${targetRecipient}`
      : "Download Public & Private Keypair ZIP";

  try {
    await sendTemplateMail(ctx, {
      to: [callerEmail],
      purpose: KEY_VERIFICATION_MAIL_PURPOSE,
      language: "en-US",
      subjectDataContext: {
        KeyLabel: params.keyLabel,
        ActionShort:
          params.operation === "send_zip_email"
            ? "Public & Private Key ZIP Email Delivery"
            : "Public & Private Key ZIP Download",
      },
      bodyDataContext: {
        UserName: user.displayName || callerEmail,
        KeyLabel: params.keyLabel,
        KeyFingerprint: params.keyFingerprint,
        VerificationCode: code,
        ActionPurpose: actionPurpose,
        TargetRecipient: targetRecipient || callerEmail,
        ExpiresMinutes: "10",
      },
    });
  } catch (err) {
    await ctx.db.collection(KEY_CODES_COLLECTION).deleteOne({ codeId });
    await writeAuditEvent(ctx, {
      action: "key_verification_code",
      outcome: "error",
      resourceType: "key",
      resourceId: params.keyPairId,
      mfaVerified: false,
      reason: err instanceof Error ? err.message : "mail_delivery_failed",
      actorUserId: user.userId,
      teamId: params.teamId,
      orgId: params.orgId,
    });
    ctx.throwError(
      502,
      "VAULT_KEY_CODE_EMAIL_FAILED",
      "Could not email the verification code for Public & Private Key ZIP access.",
      "Ensure the VaultKeyPairVerificationCode email template is provisioned and your role permits Blocks Mail sending."
    );
  }

  await writeAuditEvent(ctx, {
    action: "key_verification_code",
    outcome: "success",
    resourceType: "key",
    resourceId: params.keyPairId,
    mfaVerified: false,
    reason: `op=${params.operation}`,
    actorUserId: user.userId,
    teamId: params.teamId,
    orgId: params.orgId,
  });

  return {
    codeId,
    operation: params.operation,
    keyPairId: params.keyPairId,
    recipientEmail: targetRecipient,
    emailSent: true,
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

export async function verifyAndConsumeKeyVerificationCode(
  ctx: FnContext,
  user: AuthenticatedUser,
  params: {
    codeIdRaw: unknown;
    verificationCodeRaw: unknown;
    keyPairId: string;
    operation: KeyVerificationOperation;
    recipientEmail?: string;
    teamId?: string;
    orgId?: string;
  }
): Promise<void> {
  const codeId = typeof params.codeIdRaw === "string" ? params.codeIdRaw.trim() : "";
  const code = typeof params.verificationCodeRaw === "string" ? params.verificationCodeRaw.trim() : "";
  if (!/^[a-f0-9]{16,64}$/i.test(codeId) || !/^\d{6,8}$/.test(code)) {
    ctx.throwError(
      403,
      "VAULT_KEY_CODE_REQUIRED",
      "Enter a valid verification code sent to your email for Public & Private Key ZIP verification."
    );
  }

  const expectedRecipient =
    params.operation === "send_zip_email" && params.recipientEmail
      ? params.recipientEmail.trim().toLowerCase()
      : "";
  const safeCodeId = ctx.db.safe(codeId);
  const col = ctx.db.collection(KEY_CODES_COLLECTION);
  const doc = await col.findOne({ codeId: safeCodeId, userId: user.userId });
  const now = Date.now();

  if (
    !doc ||
    doc.consumedAt !== null ||
    Number(doc.expiresAt) <= now ||
    String(doc.keyPairId || "") !== params.keyPairId ||
    String(doc.operation || "") !== params.operation ||
    String(doc.recipientEmail || "") !== expectedRecipient
  ) {
    await writeAuditEvent(ctx, {
      action: "key_verification_check",
      outcome: "denied",
      resourceType: "key",
      resourceId: params.keyPairId,
      mfaVerified: false,
      reason: "code_missing_expired_or_mismatched",
      actorUserId: user.userId,
      teamId: params.teamId,
      orgId: params.orgId,
    });
    ctx.throwError(
      403,
      "VAULT_KEY_CODE_INVALID",
      "Verification code is missing, expired, or does not match this keypair action. Request a fresh code."
    );
  }

  const attempts = Number(doc.attempts || 0);
  if (attempts >= KEY_CODE_MAX_ATTEMPTS) {
    ctx.throwError(429, "VAULT_KEY_CODE_MAX_ATTEMPTS", "Too many wrong verification codes. Request a new code.");
  }

  await col.updateOne({ codeId: safeCodeId, userId: user.userId }, { $inc: { attempts: 1 } });

  const candidateHash = await hashKeyVerificationCode({
    codeId,
    userId: user.userId,
    keyPairId: params.keyPairId,
    operation: params.operation,
    recipientEmail: expectedRecipient,
    code,
  });
  const storedHash = String(doc.codeHash || "");
  if (
    !storedHash ||
    !timingSafeEqualBytes(encoder.encode(candidateHash), encoder.encode(storedHash))
  ) {
    await writeAuditEvent(ctx, {
      action: "key_verification_check",
      outcome: "denied",
      resourceType: "key",
      resourceId: params.keyPairId,
      mfaVerified: false,
      reason: "wrong_verification_code",
      actorUserId: user.userId,
      teamId: params.teamId,
      orgId: params.orgId,
    });
    ctx.throwError(403, "VAULT_KEY_CODE_INVALID", "Incorrect verification code.");
  }

  const consumed = await col.updateOne(
    {
      codeId: safeCodeId,
      userId: user.userId,
      consumedAt: null,
      expiresAt: { $gt: now },
      attempts: { $lt: KEY_CODE_MAX_ATTEMPTS },
    },
    { $set: { consumedAt: now } }
  );
  if (consumed.modifiedCount !== 1) {
    ctx.throwError(403, "VAULT_KEY_CODE_INVALID", "Verification code was already consumed or expired.");
  }

  await writeAuditEvent(ctx, {
    action: "key_verification_check",
    outcome: "success",
    resourceType: "key",
    resourceId: params.keyPairId,
    mfaVerified: false,
    reason: `op=${params.operation}`,
    actorUserId: user.userId,
    teamId: params.teamId,
    orgId: params.orgId,
  });
}
