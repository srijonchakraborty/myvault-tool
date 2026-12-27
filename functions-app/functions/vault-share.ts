import { writeAuditEvent } from "@lib/audit";
import {
  type AuthenticatedUser,
  SECRET_MFA_GRANT,
  asInputObject,
  getMasterKekForVersion,
  getRequiredSecretBytes,
  requireActiveUser,
  resolveAction,
  resolveCallerEmail,
  sendTemplateMail,
} from "@lib/auth";
import {
  fromBase64,
  randomIdHex,
  sha256Hex,
  toBase64,
  zeroize,
} from "@lib/crypto";
import { isMfaStepUpEnabled, requireMfaStepUp } from "@lib/mfa-guard";
import { validateVltQHeader } from "@lib/pqc";
import {
  type MagicShareTokenPayload,
  SHARE_CHUNKS_COLLECTION,
  SHARE_CREATE_RATE_LIMIT,
  SHARE_LINKS_COLLECTION,
  SHARE_TEMPLATE_CUSTOM,
  type SealedShareChunk,
  buildMagicShareUrl,
  computeShareStatus,
  extractMagicTokenInput,
  openKeypairShareChunks,
  openShareChunks,
  sanitizeShareTemplatePurpose,
  sealSharePayload,
  signMagicShareToken,
  validateRecipientEmail,
  validateShareMaxUses,
  validateShareTtlHours,
  verifyMagicShareToken,
} from "@lib/share";
import {
  downloadPrivateVaultFileBytes,
  extractCreatedId,
  extractSingleItem,
} from "@lib/storage";
import { resolveSafeAppOrigin, validateOptionalNote, validateResourceId } from "@lib/validation";
import { TEAMS_DB_COLLECTION, authorizeVaultResource, listUserActiveTeamMap, normalizeOrgId } from "@lib/teams";

const encoder = new TextEncoder();
const MAIL_TEMPLATE_LANGUAGE = "en-US";

async function loadOwnerResourceForShare(
  ctx: FnContext,
  user: AuthenticatedUser,
  resourceType: "entry" | "file",
  resourceId: string
) {
  if (resourceType === "entry") {
    const entriesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");
    const rec = extractSingleItem(
      await entriesCol.get(resourceId, {
        fields: ["label", "encryption", "keyFingerprint", "ownerUserId", "teamId", "orgId", "OrganizationId"],
      }),
      "VaultEntry"
    );
    if (!rec) ctx.throwError(404, "VAULT_NOT_FOUND", "Saved entry not found.");
    const authz = await authorizeVaultResource(ctx, rec, user, "Entry", "editor");
    const payloadBytes = fromBase64(String(rec.encryption || ""));
    return {
      resourceLabel: String(rec.label || "Encrypted Text"),
      fileName: "",
      mimeType: "text/plain; charset=utf-8",
      sizeBytes: payloadBytes.byteLength,
      keyFingerprint: String(rec.keyFingerprint || ""),
      teamId: authz.teamId,
      orgId: authz.orgId,
      payloadBytes,
    };
  }

  const filesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultFile");
  const rec = extractSingleItem(
    await filesCol.get(resourceId, {
      fields: [
        "fileId",
        "originalFileName",
        "storedFileName",
        "mimeType",
        "sizeBytes",
        "sha256",
        "keyFingerprint",
        "configurationName",
        "ownerUserId",
        "teamId",
        "orgId",
        "OrganizationId",
      ],
    }),
    "VaultFile"
  );
  if (!rec) ctx.throwError(404, "VAULT_NOT_FOUND", "Encrypted file not found.");
  const authz = await authorizeVaultResource(ctx, rec, user, "File", "editor");
  const resourceLabel = String(rec.originalFileName || "Encrypted File");
  const payloadBytes = await downloadPrivateVaultFileBytes(
    ctx,
    String(rec.fileId),
    String(rec.configurationName || "Default")
  );
  const actualSha = await sha256Hex(payloadBytes);
  if (rec.sha256 && String(rec.sha256) !== actualSha) {
    zeroize(payloadBytes);
    ctx.throwError(500, "VAULT_INTEGRITY_ERROR", "Stored file failed SHA-256 integrity verification.");
  }
  return {
    resourceLabel,
    fileName: String(rec.storedFileName || `${resourceLabel}.vault`),
    mimeType: String(rec.mimeType || "application/octet-stream"),
    sizeBytes: Number(rec.sizeBytes || 0),
    keyFingerprint: String(rec.keyFingerprint || ""),
    teamId: authz.teamId,
    orgId: authz.orgId,
    payloadBytes,
  };
}

async function trySendShareEmail(
  ctx: FnContext,
  user: AuthenticatedUser,
  params: {
    shareId: string;
    templatePurpose: string;
    recipientEmail: string;
    senderDisplayName: string;
    resourceLabel: string;
    resourceType: "entry" | "file";
    workspaceScope: string;
    keyFingerprint: string;
    customNote: string;
    magicLink: string;
    expiresAtIso: string;
    maxUses: number;
  }
): Promise<{ emailSent: boolean; emailWarning: string }> {
  const resourceKindLabel = params.resourceType === "file" ? "Encrypted File" : "Encrypted Text";
  try {
    await sendTemplateMail(ctx, {
      to: [params.recipientEmail],
      purpose: params.templatePurpose,
      language: MAIL_TEMPLATE_LANGUAGE,
      subjectDataContext: {
        SenderName: params.senderDisplayName,
        ResourceLabel: params.resourceLabel,
        ResourceType: resourceKindLabel,
        ExpiresAt: params.expiresAtIso,
      },
      bodyDataContext: {
        SenderName: params.senderDisplayName,
        RecipientEmail: params.recipientEmail,
        ResourceLabel: params.resourceLabel,
        ResourceType: resourceKindLabel,
        WorkspaceScope: params.workspaceScope,
        KeyFingerprint: params.keyFingerprint || "External / Custom",
        SenderNote: params.customNote || "No additional note provided.",
        MagicLink: params.magicLink,
        ExpiresAt: params.expiresAtIso,
        MaxUses: String(params.maxUses),
      },
    });
    return { emailSent: true, emailWarning: "" };
  } catch (err) {
    const emailWarning = err instanceof Error ? err.message : "Blocks Mail could not deliver the email.";
    await writeAuditEvent(ctx, {
      action: "share_email_failed",
      outcome: "error",
      resourceType: "share",
      resourceId: params.shareId,
      mfaVerified: isMfaStepUpEnabled(ctx),
      reason: emailWarning,
      actorUserId: user.userId,
    });
    return { emailSent: false, emailWarning };
  }
}

async function handleCreateShare(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const resourceType = input.resourceType === "file" ? "file" : input.resourceType === "entry" ? "entry" : "";
  if (!resourceType) {
    ctx.throwError(400, "VAULT_SHARE_TYPE_INVALID", "Specify resourceType as 'entry' or 'file'.");
  }

  let resourceId = "";
  let recipientEmail = "";
  let ttlHours = 24;
  let maxUses = 1;
  let templatePurpose = SHARE_TEMPLATE_CUSTOM;
  let customNote = "";
  try {
    resourceId = validateResourceId(input.resourceId, "resource ID");
    recipientEmail = validateRecipientEmail(input.recipientEmail);
    ttlHours = validateShareTtlHours(input.expiresInHours);
    maxUses = validateShareMaxUses(input.maxUses);
    templatePurpose = sanitizeShareTemplatePurpose(input.templatePurpose);
    customNote = validateOptionalNote(input.customNote);
  } catch (err) {
    ctx.throwError(400, "VAULT_SHARE_INPUT_INVALID", err instanceof Error ? err.message : "Invalid share parameters.");
  }

  const rateCount = await ctx.cache.increment(`share:create:${user.userId}`, 1, 300);
  if (rateCount > SHARE_CREATE_RATE_LIMIT) {
    await writeAuditEvent(ctx, {
      action: "share_create",
      outcome: "denied",
      resourceType: "share",
      resourceId,
      mfaVerified: false,
      reason: "rate_limited",
      actorUserId: user.userId,
    });
    ctx.throwError(429, "VAULT_SHARE_RATE_LIMITED", "Too many share links created recently. Try again in a few minutes.");
  }

  await requireMfaStepUp(ctx, {
    userId: user.userId,
    purpose: "share_create",
    resourceId,
    stepUpToken: input.stepUpToken,
    auditAction: "share_create",
    resourceType: "share",
  });

  let payloadBytes: Uint8Array<ArrayBuffer> | null = null;
  let kekBytes: Uint8Array<ArrayBuffer> | null = null;
  let grantSecretBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    const loaded = await loadOwnerResourceForShare(ctx, user, resourceType, resourceId);
    payloadBytes = loaded.payloadBytes;

    try {
      validateVltQHeader(payloadBytes);
    } catch (err) {
      ctx.throwError(400, "VAULT_FORMAT_REJECTED", err instanceof Error ? err.message : "Only VLTQ payloads may be shared.");
    }

    const shareId = randomIdHex(16);
    const jti = randomIdHex(16);
    const now = Date.now();
    const expiresAt = now + ttlHours * 3600_000;
    const nowIso = new Date(now).toISOString();
    const expiresAtIso = new Date(expiresAt).toISOString();

    kekBytes = await getMasterKekForVersion(ctx, "v1");
    grantSecretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);

    const sealed = await sealSharePayload(payloadBytes, {
      shareId,
      ownerUserId: user.userId,
      recipientEmail,
      masterKekBase64: toBase64(kekBytes),
    });

    const chunksCol = ctx.db.collection(SHARE_CHUNKS_COLLECTION);
    for (const chunk of sealed.chunks) {
      await chunksCol.insertOne({
        shareId,
        chunkIndex: chunk.chunkIndex,
        iv: chunk.iv,
        ciphertext: chunk.ciphertext,
        createdAt: now,
      });
    }

    const magicToken = await signMagicShareToken(
      { v: 1, sid: shareId, jti, uid: user.userId, rem: recipientEmail, iat: now, exp: expiresAt },
      grantSecretBytes
    );
    const tokenHash = await sha256Hex(encoder.encode(magicToken));
    const magicLink = buildMagicShareUrl(resolveSafeAppOrigin(ctx.request.headers["origin"]), magicToken);
    const senderDisplayName = user.displayName || user.email || "Vault user";

    const workspaceScope = loaded.teamId ? `Team (${loaded.teamId.slice(0, 8)})` : "Personal Vault";
    const mailOutcome =
      input.sendEmail !== false
        ? await trySendShareEmail(ctx, user, {
            shareId,
            templatePurpose,
            recipientEmail,
            senderDisplayName,
            resourceLabel: loaded.resourceLabel,
            resourceType,
            workspaceScope,
            keyFingerprint: loaded.keyFingerprint,
            customNote,
            magicLink,
            expiresAtIso,
            maxUses,
          })
        : { emailSent: false, emailWarning: "" };

    let gatewayItemId = "";
    try {
      const gwCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultShareLink");
      const createdGw = await gwCol.create({
        shareId,
        resourceType,
        resourceId,
        resourceLabel: loaded.resourceLabel,
        recipientEmail,
        keyFingerprint: loaded.keyFingerprint,
        expiresAt: expiresAtIso,
        maxUses,
        status: "active",
        ownerUserId: user.userId,
        teamId: loaded.teamId,
        orgId: normalizeOrgId(loaded.orgId),
        createdAt: nowIso,
      });
      gatewayItemId = extractCreatedId(createdGw);
    } catch {
      // Primary share state lives in mr_vault_share_links; keep share functional if Data Gateway sync lags.
    }

    await ctx.db.collection(SHARE_LINKS_COLLECTION).insertOne({
      shareId,
      gatewayItemId,
      tokenHash,
      ownerUserId: user.userId,
      teamId: loaded.teamId,
      orgId: normalizeOrgId(loaded.orgId),
      senderDisplayName,
      recipientEmail,
      resourceType,
      resourceId,
      resourceLabel: loaded.resourceLabel,
      templatePurpose,
      fileName: loaded.fileName,
      mimeType: loaded.mimeType,
      sizeBytes: loaded.sizeBytes,
      keyFingerprint: loaded.keyFingerprint,
      wrappedDek: sealed.wrappedDek,
      dekIv: sealed.dekIv,
      kekId: sealed.kekId,
      chunkCount: sealed.chunkCount,
      payloadByteLength: sealed.payloadByteLength,
      payloadSha256: sealed.payloadSha256,
      maxUses,
      usesCount: 0,
      emailSent: mailOutcome.emailSent,
      createdAt: now,
      expiresAt,
      lastClaimedAt: null,
      revokedAt: null,
    });

    await writeAuditEvent(ctx, {
      action: "share_create",
      outcome: "success",
      resourceType: "share",
      resourceId: shareId,
      mfaVerified: isMfaStepUpEnabled(ctx),
      reason: `type=${resourceType};emailSent=${String(mailOutcome.emailSent)}`,
      actorUserId: user.userId,
      teamId: loaded.teamId,
      orgId: normalizeOrgId(loaded.orgId),
    });

    return {
      share: {
        shareId,
        resourceType,
        resourceId,
        resourceLabel: loaded.resourceLabel,
        recipientEmail,
        keyFingerprint: loaded.keyFingerprint,
        templatePurpose,
        maxUses,
        usesCount: 0,
        status: "active",
        emailSent: mailOutcome.emailSent,
        createdAt: nowIso,
        expiresAt: expiresAtIso,
      },
      magicLink,
      emailSent: mailOutcome.emailSent,
      emailWarning: mailOutcome.emailWarning || undefined,
    };
  } finally {
    zeroize(payloadBytes);
    zeroize(kekBytes);
    zeroize(grantSecretBytes);
  }
}

async function handleListShares(ctx: FnContext, user: AuthenticatedUser) {
  const now = Date.now();
  try {
    await ctx.db.collection(SHARE_CHUNKS_COLLECTION).deleteMany({ createdAt: { $lt: now - 8 * 86_400_000 } });
  } catch {
    // Non-fatal chunk retention cleanup.
  }

  const [ownedDocs, teamMap] = await Promise.all([
    ctx.db.collection(SHARE_LINKS_COLLECTION).find(
      { ownerUserId: user.userId },
      {
        sort: { createdAt: -1 },
        limit: 50,
        projection: {
          shareId: 1,
          resourceType: 1,
          resourceId: 1,
          resourceLabel: 1,
          templatePurpose: 1,
          recipientEmail: 1,
          keyFingerprint: 1,
          teamId: 1,
          maxUses: 1,
          usesCount: 1,
          emailSent: 1,
          createdAt: 1,
          expiresAt: 1,
          lastClaimedAt: 1,
          revokedAt: 1,
        },
      }
    ),
    listUserActiveTeamMap(ctx, user),
  ]);

  const byShareId = new Map<string, Record<string, unknown>>();
  for (const doc of ownedDocs) {
    byShareId.set(String(doc.shareId || ""), doc);
  }
  const ownerTeamIds = [...teamMap.values()].filter((t) => t.myRole === "owner").map((t) => t.id);
  for (const tid of ownerTeamIds) {
    const teamDocs = await ctx.db.collection(SHARE_LINKS_COLLECTION).find(
      { teamId: ctx.db.safe(tid) },
      { sort: { createdAt: -1 }, limit: 50 }
    );
    for (const doc of teamDocs) {
      byShareId.set(String(doc.shareId || ""), doc);
    }
  }

  const docs = [...byShareId.values()].sort((a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0)).slice(0, 50);
  const items = docs.map((doc) => ({
    shareId: String(doc.shareId || ""),
    resourceType: String(doc.resourceType || "entry"),
    resourceId: String(doc.resourceId || ""),
    resourceLabel: String(doc.resourceLabel || ""),
    templatePurpose: String(doc.templatePurpose || SHARE_TEMPLATE_CUSTOM),
    recipientEmail: String(doc.recipientEmail || ""),
    keyFingerprint: String(doc.keyFingerprint || ""),
    teamId: String(doc.teamId || ""),
    maxUses: Number(doc.maxUses || 1),
    usesCount: Number(doc.usesCount || 0),
    emailSent: Boolean(doc.emailSent),
    status: computeShareStatus(
      {
        revokedAt: doc.revokedAt ? Number(doc.revokedAt) : null,
        expiresAt: Number(doc.expiresAt || 0),
        usesCount: Number(doc.usesCount || 0),
        maxUses: Number(doc.maxUses || 1),
      },
      now
    ),
    createdAt: new Date(Number(doc.createdAt || now)).toISOString(),
    expiresAt: new Date(Number(doc.expiresAt || now)).toISOString(),
    lastClaimedAt: doc.lastClaimedAt ? new Date(Number(doc.lastClaimedAt)).toISOString() : null,
    revokedAt: doc.revokedAt ? new Date(Number(doc.revokedAt)).toISOString() : null,
  }));

  return { items };
}

async function handleRevokeShare(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  let shareId = "";
  try {
    shareId = validateResourceId(input.shareId, "share ID");
  } catch (err) {
    ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid share ID.");
  }

  const safeShareId = ctx.db.safe(shareId);
  const linksCol = ctx.db.collection(SHARE_LINKS_COLLECTION);
  const rec = await linksCol.findOne(
    { shareId: safeShareId },
    { projection: { shareId: 1, ownerUserId: 1, teamId: 1, gatewayItemId: 1, revokedAt: 1 } }
  );
  if (!rec) {
    ctx.throwError(404, "VAULT_NOT_FOUND", "Share link not found.");
  }
  const ownerId = String(rec.ownerUserId || "");
  const tid = String(rec.teamId || "");
  if (ownerId !== user.userId) {
    const teamMap = tid ? await listUserActiveTeamMap(ctx, user) : new Map();
    const team = tid ? teamMap.get(tid) : undefined;
    if (!team || team.myRole !== "owner") {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Share link not found.");
    }
  }

  const now = Date.now();
  await linksCol.updateOne({ shareId: safeShareId }, { $set: { revokedAt: now } });
  await ctx.db.collection(SHARE_CHUNKS_COLLECTION).deleteMany({ shareId: safeShareId });

  if (typeof rec.gatewayItemId === "string" && rec.gatewayItemId) {
    try {
      await ctx.blocks.data.collection<Record<string, unknown>>("VaultShareLink").update(rec.gatewayItemId, {
        status: "revoked",
      });
    } catch {
      // Non-fatal metadata sync.
    }
  }

  await writeAuditEvent(ctx, {
    action: "share_revoke",
    outcome: "success",
    resourceType: "share",
    resourceId: shareId,
    mfaVerified: false,
    actorUserId: user.userId,
  });

  return { ok: true, shareId, status: "revoked" };
}

async function verifyShareAccessAndLoadDoc(
  ctx: FnContext,
  user: AuthenticatedUser,
  magicTokenInput: unknown,
  auditAction: "share_inspect" | "share_claim"
): Promise<{
  tokenPayload: MagicShareTokenPayload;
  tokenHash: string;
  safeShareId: string;
  shareDoc: Record<string, unknown>;
  status: "active" | "revoked" | "expired" | "exhausted";
}> {
  let magicToken = "";
  try {
    magicToken = extractMagicTokenInput(magicTokenInput);
  } catch (err) {
    ctx.throwError(400, "VAULT_SHARE_TOKEN_INVALID", err instanceof Error ? err.message : "Invalid magic link.");
  }

  const grantSecretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);
  let tokenPayload: MagicShareTokenPayload | null = null;
  try {
    tokenPayload = await verifyMagicShareToken(magicToken, grantSecretBytes, Date.now());
  } finally {
    zeroize(grantSecretBytes);
  }

  if (!tokenPayload) {
    await writeAuditEvent(ctx, {
      action: auditAction,
      outcome: "denied",
      resourceType: "share",
      mfaVerified: false,
      reason: "magic_token_invalid_or_expired",
      actorUserId: user.userId,
    });
    ctx.throwError(403, "VAULT_SHARE_INVALID", "This magic link is invalid or has expired.");
  }

  const callerEmail = await resolveCallerEmail(ctx, user);
  if (!callerEmail || callerEmail !== tokenPayload.rem) {
    await writeAuditEvent(ctx, {
      action: auditAction,
      outcome: "denied",
      resourceType: "share",
      resourceId: tokenPayload.sid,
      mfaVerified: false,
      reason: "recipient_email_mismatch",
      actorUserId: user.userId,
    });
    ctx.throwError(
      403,
      "VAULT_SHARE_RECIPIENT_MISMATCH",
      `Sign in with ${tokenPayload.rem} to access this magic link.`,
      "This magic link is bound exclusively to the intended recipient email address."
    );
  }

  const safeShareId = ctx.db.safe(tokenPayload.sid);
  const tokenHash = await sha256Hex(encoder.encode(magicToken));
  const shareDoc = await ctx.db.collection(SHARE_LINKS_COLLECTION).findOne({
    shareId: safeShareId,
    tokenHash,
    recipientEmail: tokenPayload.rem,
  });

  if (!shareDoc) {
    ctx.throwError(404, "VAULT_NOT_FOUND", "Share link not found or revoked.");
  }

  const shareTid = String(shareDoc.teamId || "").trim();
  if (shareTid) {
    const teamDoc = await ctx.db.collection(TEAMS_DB_COLLECTION).findOne({ teamId: ctx.db.safe(shareTid) });
    if (teamDoc && String(teamDoc.status || "active") !== "active") {
      ctx.throwError(403, "VAULT_SHARE_REVOKED", "The workspace team for this magic link was archived.");
    }
  }

  const status = computeShareStatus(
    {
      revokedAt: shareDoc.revokedAt ? Number(shareDoc.revokedAt) : null,
      expiresAt: Number(shareDoc.expiresAt || 0),
      usesCount: Number(shareDoc.usesCount || 0),
      maxUses: Number(shareDoc.maxUses || 1),
    },
    Date.now()
  );

  return { tokenPayload, tokenHash, safeShareId, shareDoc, status };
}

async function handleInspectOrClaimShare(
  ctx: FnContext,
  user: AuthenticatedUser,
  input: Record<string, unknown>,
  mode: "inspect" | "claim"
) {
  const auditAction = mode === "inspect" ? "share_inspect" : "share_claim";
  const shareRate = await ctx.cache.increment(`share:${mode}:${user.userId}`, 1, 60);
  if (shareRate > 40) {
    ctx.throwError(429, "VAULT_SHARE_RATE_LIMITED", "Too many magic-link requests. Wait a minute.");
  }
  const { tokenPayload, tokenHash, safeShareId, shareDoc, status } = await verifyShareAccessAndLoadDoc(
    ctx,
    user,
    input.magicToken,
    auditAction
  );
  const now = Date.now();
  const maxUses = Number(shareDoc.maxUses || 1);
  const usesCount = Number(shareDoc.usesCount || 0);

  if (mode === "inspect") {
    return {
      share: {
        shareId: tokenPayload.sid,
        resourceType: String(shareDoc.resourceType || "entry"),
        resourceLabel: String(shareDoc.resourceLabel || ""),
        fileName: String(shareDoc.fileName || ""),
        mimeType: String(shareDoc.mimeType || "application/octet-stream"),
        sizeBytes: Number(shareDoc.sizeBytes || 0),
        keyFingerprint: String(shareDoc.keyFingerprint || ""),
        senderDisplayName: String(shareDoc.senderDisplayName || "Vault user"),
        recipientEmail: String(shareDoc.recipientEmail || ""),
        expiresAt: new Date(Number(shareDoc.expiresAt || now)).toISOString(),
        maxUses,
        usesCount,
        remainingUses: Math.max(0, maxUses - usesCount),
        status,
      },
    };
  }

  if (status !== "active") {
    await writeAuditEvent(ctx, {
      action: "share_claim",
      outcome: "denied",
      resourceType: "share",
      resourceId: tokenPayload.sid,
      mfaVerified: false,
      reason: `share_${status}`,
      actorUserId: user.userId,
    });
    ctx.throwError(403, `VAULT_SHARE_${status.toUpperCase()}`, `This magic link is ${status} and can no longer be claimed.`);
  }

  await requireMfaStepUp(ctx, {
    userId: user.userId,
    purpose: "share_claim",
    resourceId: tokenPayload.sid,
    stepUpToken: input.stepUpToken,
    auditAction: "share_claim",
    resourceType: "share",
  });

  const chunkCount = Number(shareDoc.chunkCount || 0);
  const chunksCol = ctx.db.collection(SHARE_CHUNKS_COLLECTION);
  const chunks: SealedShareChunk[] = [];
  for (let i = 0; i < chunkCount; i++) {
    const chunkDoc = await chunksCol.findOne({ shareId: safeShareId, chunkIndex: i });
    if (!chunkDoc) {
      ctx.throwError(404, "VAULT_SHARE_MISSING", "Shared encrypted payload chunks are no longer available.");
    }
    chunks.push({
      chunkIndex: Number(chunkDoc.chunkIndex),
      iv: String(chunkDoc.iv || ""),
      ciphertext: String(chunkDoc.ciphertext || ""),
    });
  }

  let kekBytes: Uint8Array<ArrayBuffer> | null = null;
  let payloadBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    const kekId = typeof shareDoc.kekId === "string" ? shareDoc.kekId : undefined;
    kekBytes = await getMasterKekForVersion(ctx, kekId);
    const openParams = {
      shareId: tokenPayload.sid,
      ownerUserId: String(shareDoc.ownerUserId || ""),
      recipientEmail: tokenPayload.rem,
      wrappedDek: String(shareDoc.wrappedDek || ""),
      dekIv: String(shareDoc.dekIv || ""),
      kekId: String(shareDoc.kekId || "v1"),
      payloadSha256: String(shareDoc.payloadSha256 || ""),
      chunkCount,
      masterKekBase64: toBase64(kekBytes),
    };
    payloadBytes =
      shareDoc.resourceType === "keypair"
        ? await openKeypairShareChunks(openParams, chunks)
        : await openShareChunks(openParams, chunks);

    const claimUpdate = await ctx.db.collection(SHARE_LINKS_COLLECTION).updateOne(
      {
        shareId: safeShareId,
        tokenHash,
        recipientEmail: tokenPayload.rem,
        revokedAt: null,
        expiresAt: { $gt: now },
        usesCount: { $lt: maxUses },
      },
      { $inc: { usesCount: 1 }, $set: { lastClaimedAt: now } }
    );

    if (claimUpdate.modifiedCount !== 1) {
      await writeAuditEvent(ctx, {
        action: "share_claim",
        outcome: "denied",
        resourceType: "share",
        resourceId: tokenPayload.sid,
        mfaVerified: isMfaStepUpEnabled(ctx),
        reason: "claim_limit_or_revoked",
        actorUserId: user.userId,
      });
      ctx.throwError(403, "VAULT_SHARE_EXHAUSTED", "This magic link has already reached its claim limit or expired.");
    }

    const remainingUses = Math.max(0, maxUses - (usesCount + 1));
    const expiresAtIso = new Date(Number(shareDoc.expiresAt || now)).toISOString();

    await writeAuditEvent(ctx, {
      action: "share_claim",
      outcome: "success",
      resourceType: "share",
      resourceId: tokenPayload.sid,
      mfaVerified: isMfaStepUpEnabled(ctx),
      reason: `type=${String(shareDoc.resourceType || "entry")}`,
      actorUserId: user.userId,
    });

    if (shareDoc.resourceType === "keypair") {
      return {
        mode: "keypair",
        shareId: tokenPayload.sid,
        resourceLabel: String(shareDoc.resourceLabel || ""),
        fileName: String(shareDoc.fileName || `${String(shareDoc.resourceLabel || "vault-pqc")}-keypair.zip`),
        mimeType: "application/zip",
        sha256: String(shareDoc.payloadSha256 || ""),
        keyFingerprint: String(shareDoc.keyFingerprint || ""),
        zipBase64: toBase64(payloadBytes),
        remainingUses,
        expiresAt: expiresAtIso,
      };
    }

    if (shareDoc.resourceType === "file") {
      return {
        mode: "file",
        shareId: tokenPayload.sid,
        resourceLabel: String(shareDoc.resourceLabel || ""),
        fileName: String(shareDoc.fileName || `${String(shareDoc.resourceLabel || "shared")}.vault`),
        mimeType: String(shareDoc.mimeType || "application/octet-stream"),
        sha256: String(shareDoc.payloadSha256 || ""),
        keyFingerprint: String(shareDoc.keyFingerprint || ""),
        encryptedBase64: toBase64(payloadBytes),
        remainingUses,
        expiresAt: expiresAtIso,
      };
    }

    return {
      mode: "entry",
      shareId: tokenPayload.sid,
      resourceLabel: String(shareDoc.resourceLabel || ""),
      keyFingerprint: String(shareDoc.keyFingerprint || ""),
      ciphertextBase64: toBase64(payloadBytes),
      remainingUses,
      expiresAt: expiresAtIso,
    };
  } finally {
    zeroize(kekBytes);
    zeroize(payloadBytes);
  }
}

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = await requireActiveUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");

  if (action === "create") return handleCreateShare(ctx, user, input);
  if (action === "list") return handleListShares(ctx, user);
  if (action === "revoke") return handleRevokeShare(ctx, user, input);
  if (action === "inspect" || action === "claim") return handleInspectOrClaimShare(ctx, user, input, action);

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: create, list, inspect, claim, or revoke.");
}
