import { asInputObject, requireActiveUser, resolveAction } from "@lib/auth";
import {
  MFA_PURPOSES,
  MFA_STEP_UP_TTL_MS,
  createAndStoreMfaChallenge,
  isMfaStepUpEnabled,
  isValidMfaPurpose,
  verifyMfaChallengeAndMintGrant,
} from "@lib/mfa-guard";
import { validateResourceId } from "@lib/validation";

export default async function (rawInput: unknown, ctx: FnContext) {
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "status");
  const user = await requireActiveUser(ctx, { allowServiceClient: action === "status" });

  if (action === "status") {
    let policy: Record<string, unknown> | null = null;
    try {
      policy = (await ctx.blocks.mfa.config()) as Record<string, unknown>;
    } catch {
      // Non-admin end users lack blocks-iam::iam::mfa-configs; report defaults cleanly.
      policy = null;
    }
    return {
      userId: user.userId,
      stepUpEnabled: isMfaStepUpEnabled(ctx),
      stepUpTtlSeconds: Math.floor(MFA_STEP_UP_TTL_MS / 1000),
      purposes: MFA_PURPOSES,
      supportedMethods: [
        { id: 1, name: "TOTP", label: "Authenticator App (TOTP)" },
        { id: 2, name: "Email", label: "Email One-Time Password (OTP)" },
      ],
      tenantPolicy: policy,
    };
  }

  if (action === "challenge") {
    if (!isValidMfaPurpose(input.purpose)) {
      ctx.throwError(
        400,
        "MFA_PURPOSE_INVALID",
        `Invalid MFA purpose. Use one of: ${MFA_PURPOSES.join(", ")}.`
      );
    }
    let resourceId = "";
    try {
      resourceId = validateResourceId(input.resourceId, "MFA resource ID");
    } catch (err) {
      ctx.throwError(400, "MFA_RESOURCE_INVALID", err instanceof Error ? err.message : "Invalid resource ID.");
    }
    const mfaType = Number(input.mfaType ?? 2);
    return createAndStoreMfaChallenge(ctx, {
      userId: user.userId,
      purpose: input.purpose,
      resourceId,
      mfaType,
    });
  }

  if (action === "verify") {
    const challengeId = typeof input.challengeId === "string" ? input.challengeId.trim() : "";
    const verificationCode = typeof input.verificationCode === "string" ? input.verificationCode : "";
    if (!challengeId || !/^[a-f0-9]{16,64}$/i.test(challengeId)) {
      ctx.throwError(400, "MFA_CHALLENGE_INVALID", "Invalid MFA challenge ID.");
    }
    return verifyMfaChallengeAndMintGrant(ctx, {
      userId: user.userId,
      challengeId,
      verificationCode,
    });
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: status, challenge, or verify.");
}
