// Server-verified MFA step-up grant engine.
// Grants are minted ONLY after ctx.blocks.mfa.verify succeeds server-side.
// Each grant is HMAC-SHA256 signed, stored (hashed) in mr_vault_mfa_grants,
// bound to (userId, purpose, resourceId), expires in 5 min, and consumed atomically once.
import {
  type SubtleCryptoKey,
  fromBase64Url,
  randomIdHex,
  sha256Hex,
  timingSafeEqualBytes,
  toBase64Url,
  toBytes,
  zeroize,
} from "./crypto.js";
import { writeAuditEvent } from "./audit.js";
import { SECRET_MFA_GRANT, getRequiredSecretBytes } from "./auth.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MFA_STEP_UP_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const MFA_MAX_VERIFY_ATTEMPTS = 5;
export const MFA_CHALLENGE_RATE_LIMIT = 10; // per 5 min per user
export const CHALLENGES_COLLECTION = "mr_vault_mfa_challenges";
export const GRANTS_COLLECTION = "mr_vault_mfa_grants";

export const MFA_PURPOSES = [
  "file_download",
  "entry_access",
  "key_export",
  "vault_decrypt",
  "share_create",
  "share_claim",
  "super_user_admin",
] as const;

export type MfaPurpose = (typeof MFA_PURPOSES)[number];

export interface StepUpTokenPayload {
  v: 1;
  jti: string;
  uid: string;
  pur: MfaPurpose;
  rid: string;
  iat: number;
  exp: number;
}

export function isValidMfaPurpose(raw: unknown): raw is MfaPurpose {
  return typeof raw === "string" && (MFA_PURPOSES as readonly string[]).includes(raw);
}

async function importHmacKey(secretBytes: Uint8Array): Promise<SubtleCryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    toBytes(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

export async function signStepUpToken(
  payload: StepUpTokenPayload,
  secretBytes: Uint8Array
): Promise<string> {
  const payloadBytes = toBytes(encoder.encode(JSON.stringify(payload)));
  const payloadPart = toBase64Url(payloadBytes);
  const key = await importHmacKey(secretBytes);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, toBytes(encoder.encode(payloadPart)))
  );
  return `${payloadPart}.${toBase64Url(sig)}`;
}

export async function verifyStepUpToken(
  token: string,
  secretBytes: Uint8Array,
  now = Date.now()
): Promise<StepUpTokenPayload | null> {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(parts[1]);
  } catch {
    return null;
  }

  const key = await importHmacKey(secretBytes);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, toBytes(encoder.encode(parts[0])))
  );
  if (!timingSafeEqualBytes(sigBytes, expectedSig)) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(decoder.decode(fromBase64Url(parts[0])));
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const p = parsed as Record<string, unknown>;
  if (
    p.v !== 1 ||
    typeof p.jti !== "string" ||
    p.jti.length < 16 ||
    typeof p.uid !== "string" ||
    !p.uid ||
    !isValidMfaPurpose(p.pur) ||
    typeof p.rid !== "string" ||
    !p.rid ||
    typeof p.iat !== "number" ||
    typeof p.exp !== "number"
  ) {
    return null;
  }
  if (p.exp <= now || p.iat > now + 30_000) return null;
  return {
    v: 1,
    jti: p.jti,
    uid: p.uid,
    pur: p.pur,
    rid: p.rid,
    iat: p.iat,
    exp: p.exp,
  };
}

export function isIamMfaVerifySuccess(res: unknown): boolean {
  if (!res || typeof res !== "object" || Array.isArray(res)) return false;
  const obj = res as Record<string, unknown>;
  if (obj.isSuccess === false || obj.success === false || obj.verified === false || obj.isValid === false) {
    return false;
  }
  if (typeof obj.error === "string" && obj.error.trim()) return false;
  if (obj.errors && typeof obj.errors === "object" && Object.keys(obj.errors as object).length > 0) {
    return false;
  }
  return obj.isSuccess === true || obj.success === true || obj.verified === true || obj.isValid === true;
}

function extractMfaId(res: unknown): string | null {
  if (!res || typeof res !== "object" || Array.isArray(res)) return null;
  const obj = res as Record<string, unknown>;
  const direct = obj.mfaId ?? obj.mfa_id;
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  const data = obj.data;
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const nested = (data as Record<string, unknown>).mfaId ?? (data as Record<string, unknown>).mfa_id;
    if (typeof nested === "string" && nested.trim()) return nested.trim();
  }
  return null;
}

export async function purgeExpiredMfaRecords(ctx: FnContext, now = Date.now()): Promise<void> {
  try {
    await Promise.all([
      ctx.db.collection(CHALLENGES_COLLECTION).deleteMany({ expiresAt: { $lt: now } }),
      ctx.db.collection(GRANTS_COLLECTION).deleteMany({ expiresAt: { $lt: now } }),
    ]);
  } catch {
    // Best-effort cleanup of expired MFA state.
  }
}

export async function createAndStoreMfaChallenge(
  ctx: FnContext,
  params: { userId: string; purpose: MfaPurpose; resourceId: string; mfaType: number }
): Promise<{ challengeId: string; mfaType: number; expiresAt: string }> {
  if (params.mfaType !== 1 && params.mfaType !== 2) {
    ctx.throwError(400, "MFA_METHOD_UNSUPPORTED", "Select TOTP (1) or Email OTP (2).");
  }

  const rateKey = `mfa:chal:${params.userId}`;
  const count = await ctx.cache.increment(rateKey, 1, 300);
  if (count > MFA_CHALLENGE_RATE_LIMIT) {
    await writeAuditEvent(ctx, {
      action: "mfa_challenge",
      outcome: "denied",
      resourceType: "mfa",
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: "rate_limited",
      actorUserId: params.userId,
    });
    ctx.throwError(429, "MFA_RATE_LIMITED", "Too many MFA challenges requested. Wait a few minutes and try again.");
  }

  let iamRes: Record<string, unknown>;
  try {
    iamRes = await ctx.blocks.mfa.generate({ mfaType: params.mfaType });
  } catch (err) {
    await writeAuditEvent(ctx, {
      action: "mfa_challenge",
      outcome: "error",
      resourceType: "mfa",
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: err instanceof Error ? err.message : "iam_generate_failed",
      actorUserId: params.userId,
    });
    ctx.throwError(
      400,
      "MFA_CHALLENGE_FAILED",
      "Could not start MFA challenge for the selected method.",
      "Ensure MFA is enabled on the tenant and enrolled on your account (try Email OTP if TOTP generate is unavailable)."
    );
  }

  const mfaId = extractMfaId(iamRes);
  if (!mfaId) {
    ctx.throwError(
      400,
      "MFA_CHALLENGE_NO_ID",
      "IAM did not return an MFA challenge ID for this method.",
      "Use Email OTP (method 2) or confirm your MFA enrollment in MFA & Security."
    );
  }

  const challengeId = randomIdHex(16);
  const now = Date.now();
  const expiresAt = now + MFA_STEP_UP_TTL_MS;
  await purgeExpiredMfaRecords(ctx, now);
  await ctx.db.collection(CHALLENGES_COLLECTION).insertOne({
    challengeId,
    mfaId,
    userId: params.userId,
    purpose: params.purpose,
    resourceId: params.resourceId,
    authType: params.mfaType,
    attempts: 0,
    used: false,
    createdAt: now,
    expiresAt,
  });

  await writeAuditEvent(ctx, {
    action: "mfa_challenge",
    outcome: "success",
    resourceType: "mfa",
    resourceId: params.resourceId,
    mfaVerified: false,
    reason: `method=${params.mfaType};purpose=${params.purpose}`,
    actorUserId: params.userId,
  });

  return {
    challengeId,
    mfaType: params.mfaType,
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

export async function verifyMfaChallengeAndMintGrant(
  ctx: FnContext,
  params: { userId: string; challengeId: string; verificationCode: string }
): Promise<{ stepUpToken: string; purpose: MfaPurpose; resourceId: string; expiresAt: string }> {
  const code = params.verificationCode.trim();
  if (!/^[A-Za-z0-9]{4,12}$/.test(code)) {
    ctx.throwError(400, "MFA_CODE_INVALID", "Enter the MFA verification code.");
  }

  const safeChallengeId = ctx.db.safe(params.challengeId);
  const col = ctx.db.collection(CHALLENGES_COLLECTION);
  const challenge = await col.findOne({ challengeId: safeChallengeId, userId: params.userId });
  const now = Date.now();
  if (!challenge || challenge.used === true || Number(challenge.expiresAt) <= now) {
    await writeAuditEvent(ctx, {
      action: "mfa_verify",
      outcome: "denied",
      resourceType: "mfa",
      resourceId: String(challenge?.resourceId || ""),
      mfaVerified: false,
      reason: "challenge_missing_or_expired",
      actorUserId: params.userId,
    });
    ctx.throwError(403, "MFA_CHALLENGE_EXPIRED", "MFA challenge is invalid or expired. Request a new code.");
  }

  const attempts = Number(challenge.attempts || 0);
  if (attempts >= MFA_MAX_VERIFY_ATTEMPTS) {
    await col.updateOne({ challengeId: safeChallengeId, userId: params.userId }, { $set: { used: true } });
    ctx.throwError(429, "MFA_MAX_ATTEMPTS", "Too many wrong MFA codes. Request a new challenge.");
  }

  await col.updateOne(
    { challengeId: safeChallengeId, userId: params.userId },
    { $inc: { attempts: 1 } }
  );

  let verifyRes: Record<string, unknown>;
  try {
    verifyRes = await ctx.blocks.mfa.verify({
      mfaId: String(challenge.mfaId),
      verificationCode: code,
      authType: Number(challenge.authType),
      isFromTokenCall: false,
    });
  } catch {
    await writeAuditEvent(ctx, {
      action: "mfa_verify",
      outcome: "denied",
      resourceType: "mfa",
      resourceId: String(challenge.resourceId || ""),
      mfaVerified: false,
      reason: "iam_verify_rejected",
      actorUserId: params.userId,
    });
    ctx.throwError(403, "MFA_CODE_REJECTED", "Invalid MFA verification code.");
  }

  if (!isIamMfaVerifySuccess(verifyRes)) {
    await writeAuditEvent(ctx, {
      action: "mfa_verify",
      outcome: "denied",
      resourceType: "mfa",
      resourceId: String(challenge.resourceId || ""),
      mfaVerified: false,
      reason: "iam_verify_false",
      actorUserId: params.userId,
    });
    ctx.throwError(403, "MFA_CODE_REJECTED", "MFA verification was not accepted by IAM.");
  }

  // Atomically mark challenge as used so a single challenge cannot mint two grants.
  const mark = await col.updateOne(
    { challengeId: safeChallengeId, userId: params.userId, used: false },
    { $set: { used: true, verifiedAt: now } }
  );
  if (mark.modifiedCount !== 1) {
    ctx.throwError(403, "MFA_CHALLENGE_USED", "This MFA challenge was already consumed.");
  }

  const purpose = String(challenge.purpose) as MfaPurpose;
  const resourceId = String(challenge.resourceId);
  const jti = randomIdHex(16);
  const expiresAt = now + MFA_STEP_UP_TTL_MS;
  const secretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);
  let stepUpToken: string;
  try {
    stepUpToken = await signStepUpToken(
      { v: 1, jti, uid: params.userId, pur: purpose, rid: resourceId, iat: now, exp: expiresAt },
      secretBytes
    );
  } finally {
    zeroize(secretBytes);
  }

  const jtiHash = await sha256Hex(encoder.encode(jti));
  const tokenHash = await sha256Hex(encoder.encode(stepUpToken));
  await ctx.db.collection(GRANTS_COLLECTION).insertOne({
    jtiHash,
    tokenHash,
    userId: params.userId,
    purpose,
    resourceId,
    createdAt: now,
    expiresAt,
    consumedAt: null,
  });

  await writeAuditEvent(ctx, {
    action: "mfa_verify",
    outcome: "success",
    resourceType: "mfa",
    resourceId,
    mfaVerified: true,
    reason: `purpose=${purpose}`,
    actorUserId: params.userId,
  });

  return {
    stepUpToken,
    purpose,
    resourceId,
    expiresAt: new Date(expiresAt).toISOString(),
  };
}

export function isMfaStepUpEnabled(ctx: { config: Readonly<Record<string, string>> }): boolean {
  return ctx.config.MFA_STEP_UP_ENABLED !== "false";
}

export async function requireMfaStepUp(
  ctx: FnContext,
  params: {
    userId: string;
    purpose: MfaPurpose;
    resourceId: string;
    stepUpToken: unknown;
    auditAction: string;
    resourceType: "entry" | "file" | "key" | "crypto" | "share" | "user";
  }
): Promise<void> {
  if (!isMfaStepUpEnabled(ctx)) {
    await writeAuditEvent(ctx, {
      action: params.auditAction,
      outcome: "success",
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: "mfa_temporarily_disabled",
      actorUserId: params.userId,
    });
    return;
  }

  const token = typeof params.stepUpToken === "string" ? params.stepUpToken.trim() : "";
  if (!token) {
    await writeAuditEvent(ctx, {
      action: params.auditAction,
      outcome: "denied",
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: "mfa_step_up_missing",
      actorUserId: params.userId,
    });
    ctx.throwError(
      403,
      "MFA_STEP_UP_REQUIRED",
      "MFA verification is required before accessing or downloading this resource.",
      "Complete an MFA step-up challenge for this action and retry with the issued stepUpToken."
    );
  }

  const secretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);
  let payload: StepUpTokenPayload | null = null;
  try {
    payload = await verifyStepUpToken(token, secretBytes, Date.now());
  } finally {
    zeroize(secretBytes);
  }

  if (
    !payload ||
    payload.uid !== params.userId ||
    payload.pur !== params.purpose ||
    payload.rid !== params.resourceId
  ) {
    await writeAuditEvent(ctx, {
      action: params.auditAction,
      outcome: "denied",
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: "mfa_step_up_mismatch_or_expired",
      actorUserId: params.userId,
    });
    ctx.throwError(
      403,
      "MFA_STEP_UP_REQUIRED",
      "MFA verification token is invalid, expired, or scoped to a different resource.",
      "Request a fresh MFA step-up challenge for this exact resource."
    );
  }

  const jtiHash = await sha256Hex(encoder.encode(payload.jti));
  const tokenHash = await sha256Hex(encoder.encode(token));
  const now = Date.now();
  const res = await ctx.db.collection(GRANTS_COLLECTION).updateOne(
    {
      jtiHash,
      tokenHash,
      userId: params.userId,
      purpose: params.purpose,
      resourceId: params.resourceId,
      consumedAt: null,
      expiresAt: { $gt: now },
    },
    { $set: { consumedAt: now } }
  );

  if (res.modifiedCount !== 1) {
    await writeAuditEvent(ctx, {
      action: params.auditAction,
      outcome: "denied",
      resourceType: params.resourceType,
      resourceId: params.resourceId,
      mfaVerified: false,
      reason: "mfa_step_up_replayed_or_missing",
      actorUserId: params.userId,
    });
    ctx.throwError(
      403,
      "MFA_STEP_UP_REQUIRED",
      "MFA verification token has already been used or expired.",
      "Complete a fresh MFA step-up challenge."
    );
  }
}
