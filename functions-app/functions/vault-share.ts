import { writeAuditEvent } from "@lib/audit";
import {
  SECRET_MASTER_KEK,
  SECRET_MFA_GRANT,
  asInputObject,
  assertOwner,
  getRequiredSecretBytes,
  requireUser,
  resolveAction,
  resolveCallerEmail,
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
  SHARE_CHUNKS_COLLECTION,
  SHARE_CREATE_RATE_LIMIT,
  SHARE_LINKS_COLLECTION,
  type SealedShareChunk,
  buildMagicShareUrl,
  computeShareStatus,
  extractMagicTokenInput,
  openShareChunks,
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
import { resolveSafeAppOrigin, validateResourceId } from "@lib/validation";

const encoder = new TextEncoder();
const MAIL_TEMPLATE_PURPOSE = "VaultMagicShareLink";
const MAIL_TEMPLATE_LANGUAGE = "en-US";

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");

  if (action === "create") {
    const resourceType = input.resourceType === "file" ? "file" : input.resourceType === "entry" ? "entry" : "";
    if (!resourceType) {
      ctx.throwError(400, "VAULT_SHARE_TYPE_INVALID", "Specify resourceType as 'entry' or 'file'.");
    }

    let resourceId = "";
    let recipientEmail = "";
    let ttlHours = 24;
    let maxUses = 1;
    try {
      resourceId = validateResourceId(input.resourceId, "resource ID");
      recipientEmail = validateRecipientEmail(input.recipientEmail);
      ttlHours = validateShareTtlHours(input.expiresInHours);
      maxUses = validateShareMaxUses(input.maxUses);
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
      let resourceLabel = "";
      let fileName = "";
      let mimeType = "text/plain; charset=utf-8";
      let sizeBytes = 0;
      let keyFingerprint = "";

      if (resourceType === "entry") {
        const entriesCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultEntry");
        const rec = extractSingleItem(
          await entriesCol.get(resourceId, {
            fields: ["label", "encryption", "keyFingerprint", "ownerUserId"],
          }),
          "VaultEntry"
        );
        if (!rec) {
          ctx.throwError(404, "VAULT_NOT_FOUND", "Saved entry not found.");
        }
        assertOwner(ctx, rec.ownerUserId, user.userId, "Entry");
        resourceLabel = String(rec.label || "Encrypted Text");
        keyFingerprint = String(rec.keyFingerprint || "");
        payloadBytes = fromBase64(String(rec.encryption || ""));
        sizeBytes = payloadBytes.byteLength;
      } else {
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
            ],
          }),
          "VaultFile"
        );
        if (!rec) {
          ctx.throwError(404, "VAULT_NOT_FOUND", "Encrypted file not found.");
        }
        assertOwner(ctx, rec.ownerUserId, user.userId, "File");
        resourceLabel = String(rec.originalFileName || "Encrypted File");
        fileName = String(rec.storedFileName || `${resourceLabel}.vault`);
        mimeType = String(rec.mimeType || "application/octet-stream");
        sizeBytes = Number(rec.sizeBytes || 0);
        keyFingerprint = String(rec.keyFingerprint || "");

        payloadBytes = await downloadPrivateVaultFileBytes(
          ctx,
          String(rec.fileId),
          String(rec.configurationName || "Default")
        );
        const actualSha = await sha256Hex(payloadBytes);
        if (rec.sha256 && String(rec.sha256) !== actualSha) {
          ctx.throwError(500, "VAULT_INTEGRITY_ERROR", "Stored file failed SHA-256 integrity verification.");
        }
      }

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

      kekBytes = await getRequiredSecretBytes(ctx, SECRET_MASTER_KEK, 32);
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
      const appOrigin = resolveSafeAppOrigin(ctx.request.headers["origin"]);
      const magicLink = buildMagicShareUrl(appOrigin, magicToken);

      const senderDisplayName = user.displayName || user.email || "Vault user";
      let emailSent = false;
      let emailWarning = "";

      if (input.sendEmail !== false) {
        const resourceKindLabel = resourceType === "file" ? "Encrypted File" : "Encrypted Text";
        try {
          await ctx.blocks.mail.send({
            to: [recipientEmail],
            purpose: MAIL_TEMPLATE_PURPOSE,
            language: MAIL_TEMPLATE_LANGUAGE,
            subjectDataContext: {
              SenderName: senderDisplayName,
              ResourceLabel: resourceLabel,
              ResourceType: resourceKindLabel,
              ExpiresAt: expiresAtIso,
            },
            bodyDataContext: {
              SenderName: senderDisplayName,
              RecipientEmail: recipientEmail,
              ResourceLabel: resourceLabel,
              ResourceType: resourceKindLabel,
              MagicLink: magicLink,
              ExpiresAt: expiresAtIso,
              MaxUses: String(maxUses),
            },
          });
          emailSent = true;
        } catch (err) {
          emailWarning = err instanceof Error ? err.message : "Blocks Mail could not deliver the email.";
          await writeAuditEvent(ctx, {
            action: "share_email_failed",
            outcome: "error",
            resourceType: "share",
            resourceId: shareId,
            mfaVerified: isMfaStepUpEnabled(ctx),
            reason: emailWarning,
            actorUserId: user.userId,
          });
        }
      }

      let gatewayItemId = "";
      try {
        const gwCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultShareLink");
        const createdGw = await gwCol.create({
          shareId,
          resourceType,
          resourceId,
          resourceLabel,
          recipientEmail,
          keyFingerprint,
          expiresAt: expiresAtIso,
          maxUses,
          status: "active",
          ownerUserId: user.userId,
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
        senderDisplayName,
        recipientEmail,
        resourceType,
        resourceId,
        resourceLabel,
        fileName,
        mimeType,
        sizeBytes,
        keyFingerprint,
        wrappedDek: sealed.wrappedDek,
        dekIv: sealed.dekIv,
        kekId: sealed.kekId,
        chunkCount: sealed.chunkCount,
        payloadByteLength: sealed.payloadByteLength,
        payloadSha256: sealed.payloadSha256,
        maxUses,
        usesCount: 0,
        emailSent,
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
        reason: `type=${resourceType};emailSent=${String(emailSent)}`,
        actorUserId: user.userId,
      });

      return {
        share: {
          shareId,
          resourceType,
          resourceId,
          resourceLabel,
          recipientEmail,
          keyFingerprint,
          maxUses,
          usesCount: 0,
          status: "active",
          emailSent,
          createdAt: nowIso,
          expiresAt: expiresAtIso,
        },
        magicLink,
        emailSent,
        emailWarning: emailWarning || undefined,
      };
    } finally {
      zeroize(payloadBytes);
      zeroize(kekBytes);
      zeroize(grantSecretBytes);
    }
  }

  if (action === "list") {
    const docs = await ctx.db.collection(SHARE_LINKS_COLLECTION).find(
      { ownerUserId: user.userId },
      {
        sort: { createdAt: -1 },
        limit: 50,
        projection: {
          shareId: 1,
          resourceType: 1,
          resourceId: 1,
          resourceLabel: 1,
          recipientEmail: 1,
          keyFingerprint: 1,
          maxUses: 1,
          usesCount: 1,
          emailSent: 1,
          createdAt: 1,
          expiresAt: 1,
          lastClaimedAt: 1,
          revokedAt: 1,
        },
      }
    );

    const now = Date.now();
    const items = docs.map((doc) => ({
      shareId: String(doc.shareId || ""),
      resourceType: String(doc.resourceType || "entry"),
      resourceId: String(doc.resourceId || ""),
      resourceLabel: String(doc.resourceLabel || ""),
      recipientEmail: String(doc.recipientEmail || ""),
      keyFingerprint: String(doc.keyFingerprint || ""),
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

  if (action === "revoke") {
    let shareId = "";
    try {
      shareId = validateResourceId(input.shareId, "share ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid share ID.");
    }

    const safeShareId = ctx.db.safe(shareId);
    const linksCol = ctx.db.collection(SHARE_LINKS_COLLECTION);
    const rec = await linksCol.findOne(
      { shareId: safeShareId, ownerUserId: user.userId },
      { projection: { shareId: 1, gatewayItemId: 1, revokedAt: 1 } }
    );
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Share link not found.");
    }

    const now = Date.now();
    await linksCol.updateOne(
      { shareId: safeShareId, ownerUserId: user.userId },
      { $set: { revokedAt: now } }
    );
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

  if (action === "inspect" || action === "claim") {
    let magicToken = "";
    try {
      magicToken = extractMagicTokenInput(input.magicToken);
    } catch (err) {
      ctx.throwError(400, "VAULT_SHARE_TOKEN_INVALID", err instanceof Error ? err.message : "Invalid magic link.");
    }

    let grantSecretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);
    let tokenPayload;
    try {
      tokenPayload = await verifyMagicShareToken(magicToken, grantSecretBytes, Date.now());
    } finally {
      zeroize(grantSecretBytes);
    }

    if (!tokenPayload) {
      await writeAuditEvent(ctx, {
        action: action === "inspect" ? "share_inspect" : "share_claim",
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
        action: action === "inspect" ? "share_inspect" : "share_claim",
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
    const linksCol = ctx.db.collection(SHARE_LINKS_COLLECTION);
    const shareDoc = await linksCol.findOne({
      shareId: safeShareId,
      tokenHash,
      recipientEmail: tokenPayload.rem,
    });

    if (!shareDoc) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Share link not found or revoked.");
    }

    const now = Date.now();
    const status = computeShareStatus(
      {
        revokedAt: shareDoc.revokedAt ? Number(shareDoc.revokedAt) : null,
        expiresAt: Number(shareDoc.expiresAt || 0),
        usesCount: Number(shareDoc.usesCount || 0),
        maxUses: Number(shareDoc.maxUses || 1),
      },
      now
    );

    if (action === "inspect") {
      const maxUses = Number(shareDoc.maxUses || 1);
      const usesCount = Number(shareDoc.usesCount || 0);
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

    // action === "claim"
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
      kekBytes = await getRequiredSecretBytes(ctx, SECRET_MASTER_KEK, 32);
      payloadBytes = await openShareChunks(
        {
          shareId: tokenPayload.sid,
          ownerUserId: String(shareDoc.ownerUserId || ""),
          recipientEmail: tokenPayload.rem,
          wrappedDek: String(shareDoc.wrappedDek || ""),
          dekIv: String(shareDoc.dekIv || ""),
          kekId: String(shareDoc.kekId || "v1"),
          payloadSha256: String(shareDoc.payloadSha256 || ""),
          chunkCount,
          masterKekBase64: toBase64(kekBytes),
        },
        chunks
      );

      const maxUses = Number(shareDoc.maxUses || 1);
      const claimUpdate = await linksCol.updateOne(
        {
          shareId: safeShareId,
          tokenHash,
          recipientEmail: tokenPayload.rem,
          revokedAt: null,
          expiresAt: { $gt: now },
          usesCount: { $lt: maxUses },
        },
        {
          $inc: { usesCount: 1 },
          $set: { lastClaimedAt: now },
        }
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

      const newUsesCount = Number(shareDoc.usesCount || 0) + 1;
      const remainingUses = Math.max(0, maxUses - newUsesCount);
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

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: create, list, inspect, claim, or revoke.");
}
