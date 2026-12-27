import { writeAuditEvent } from "@lib/audit";
import {
  type AuthenticatedUser,
  SECRET_MASTER_KEK,
  SECRET_MFA_GRANT,
  asInputObject,
  getMasterKekForVersion,
  getRequiredSecretBytes,
  requireActiveUser,
  resolveAction,
  sendTemplateMail,
} from "@lib/auth";
import { randomIdHex, sha256Hex, toBase64, zeroize } from "@lib/crypto";
import {
  CURRENT_KEK_ID,
  openPrivateKey,
  sealPrivateKey,
  type PrivateKeyEnvelope,
} from "@lib/envelope";
import {
  KEY_SHARE_MAIL_PURPOSE,
  createAndSendKeyVerificationCode,
  isValidKeyOperation,
  verifyAndConsumeKeyVerificationCode,
} from "@lib/key-codes";
import { isMfaStepUpEnabled, requireMfaStepUp } from "@lib/mfa-guard";
import {
  VLTQ_SUITE_NAME,
  VLTQ_VERSION,
  computeKeyFingerprint,
  generatePqcKeyPair,
  parsePublicKeyJson,
  parseSecretKeyJson,
  serializePublicKey,
  serializeSecretKey,
  verifyKeyPairMatch,
} from "@lib/pqc";
import {
  SHARE_CHUNKS_COLLECTION,
  SHARE_CREATE_RATE_LIMIT,
  SHARE_LINKS_COLLECTION,
  buildMagicShareUrl,
  sealKeypairZipPayload,
  signMagicShareToken,
  validateRecipientEmail,
  validateShareMaxUses,
  validateShareTtlHours,
} from "@lib/share";
import {
  KEY_ENVELOPES_COLLECTION,
  extractCreatedId,
  extractItemId,
  extractSingleItem,
  listAllCollectionItems,
} from "@lib/storage";
import {
  authorizeVaultResource,
  listUserActiveTeamMap,
  normalizeOrgId,
  requireTeamMembership,
  type TeamRole,
} from "@lib/teams";
import { resolveSafeAppOrigin, validateLabel, validateResourceId } from "@lib/validation";
import { createZip } from "@lib/zip";

const encoder = new TextEncoder();

function toPublicKeySummary(rec: Record<string, unknown>, teamInfo?: { name: string; myRole: TeamRole }) {
  const teamId = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
  return {
    id: extractItemId(rec),
    label: String(rec.label || ""),
    suite: String(rec.suite || VLTQ_SUITE_NAME),
    version: Number(rec.version || VLTQ_VERSION),
    keyFingerprint: String(rec.keyFingerprint || ""),
    publicKeyJson: String(rec.publicKeyJson || ""),
    hasPassphraseLayer: Boolean(rec.hasPassphraseLayer),
    kekId: String(rec.kekId || CURRENT_KEK_ID),
    status: String(rec.status || "active"),
    teamId,
    teamName: teamInfo?.name || "",
    myRole: teamInfo?.myRole || "owner",
    ownerUserId: String(rec.ownerUserId || ""),
    createdAt: String(rec.createdAt || rec.CreatedDate || ""),
  };
}

function validateKeyPairIdInput(ctx: FnContext, rawId: unknown): string {
  try {
    return validateResourceId(rawId, "keyPair ID");
  } catch (err) {
    ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid keyPair ID.");
  }
}

async function loadOwnerAuthorizedKeyRec(ctx: FnContext, user: AuthenticatedUser, keyPairId: string) {
  const keysCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair");
  const existingRaw = await keysCol.get(keyPairId, {
    fields: [
      "label",
      "publicKeyJson",
      "envelopeRef",
      "ownerUserId",
      "keyFingerprint",
      "hasPassphraseLayer",
      "status",
      "teamId",
      "orgId",
      "OrganizationId",
    ],
  });
  const rec = extractSingleItem(existingRaw, "VaultKeyPair");
  if (!rec) {
    ctx.throwError(404, "VAULT_NOT_FOUND", "Keypair not found.");
  }
  const authz = await authorizeVaultResource(ctx, rec, user, "Keypair", "owner");
  return { rec, authz };
}

async function buildKeypairZipArchive(
  ctx: FnContext,
  user: AuthenticatedUser,
  keyPairId: string,
  rec: Record<string, unknown>,
  authz: { isTeam: boolean; teamId: string; orgId: string },
  passphrase?: string
): Promise<{ zipBytes: Uint8Array<ArrayBuffer>; fileName: string; keyFingerprint: string; label: string }> {
  const envelopeRef = String(rec.envelopeRef || "");
  const envelopeDoc = await ctx.db.collection(KEY_ENVELOPES_COLLECTION).findOne({
    envelopeRef: ctx.db.safe(envelopeRef),
    keyPairId: ctx.db.safe(keyPairId),
    ...(authz.isTeam ? {} : { ownerUserId: user.userId }),
  });
  if (!envelopeDoc || String(envelopeDoc.teamId || "") !== authz.teamId) {
    ctx.throwError(404, "VAULT_ENVELOPE_MISSING", "Encrypted private key envelope not found.");
  }

  const kekBytes = await getMasterKekForVersion(
    ctx,
    typeof envelopeDoc.kekId === "string" ? envelopeDoc.kekId : undefined
  );
  const sealingOwnerUserId = String(envelopeDoc.ownerUserId || rec.ownerUserId || user.userId);
  let secretKey: Uint8Array<ArrayBuffer> | null = null;
  try {
    secretKey = await openPrivateKey(
      envelopeDoc as unknown as PrivateKeyEnvelope,
      toBase64(kekBytes),
      sealingOwnerUserId,
      passphrase
    );
    const pubJson = String(rec.publicKeyJson || "");
    const keyJson = serializeSecretKey(secretKey);
    const zipBytes = createZip([
      { name: "vault-pqc.pub.json", data: pubJson },
      { name: "vault-pqc.key.json", data: keyJson },
    ]);
    const label = String(rec.label || "vault-pqc");
    const safeName = label.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 60) || "vault-pqc";
    return {
      zipBytes,
      fileName: `${safeName}-keypair.zip`,
      keyFingerprint: String(rec.keyFingerprint || ""),
      label,
    };
  } finally {
    zeroize(secretKey);
    zeroize(kekBytes);
  }
}

async function handleListKeys(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const callerOrg = normalizeOrgId(user.organizationId);
  const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
  const [rows, teamMap] = await Promise.all([
    listAllCollectionItems(ctx, "VaultKeyPair", [
      "label",
      "suite",
      "version",
      "keyFingerprint",
      "publicKeyJson",
      "hasPassphraseLayer",
      "kekId",
      "status",
      "ownerUserId",
      "teamId",
      "orgId",
      "OrganizationId",
      "createdAt",
    ]),
    listUserActiveTeamMap(ctx, user),
  ]);

  const items = rows
    .filter((rec) => normalizeOrgId(rec.orgId ?? rec.OrganizationId) === callerOrg)
    .filter((rec) => {
      const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
      if (filterTeamId === "__personal__") return !tid && rec.ownerUserId === user.userId;
      if (filterTeamId) return tid === filterTeamId && teamMap.has(tid);
      return tid ? teamMap.has(tid) : rec.ownerUserId === user.userId;
    })
    .map((rec) => {
      const tid = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
      const team = tid ? teamMap.get(tid) : undefined;
      return toPublicKeySummary(rec, team ? { name: team.name, myRole: team.myRole } : undefined);
    });
  return { items };
}

async function handleCreateKey(
  ctx: FnContext,
  user: AuthenticatedUser,
  input: Record<string, unknown>,
  action: "generate" | "import"
) {
  const keysCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair");
  const callerOrg = normalizeOrgId(user.organizationId);
  const requestedTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
  const targetTeam = requestedTeamId ? await requireTeamMembership(ctx, user, requestedTeamId, "editor") : null;

  let label = "";
  try {
    label = validateLabel(input.label);
  } catch (err) {
    ctx.throwError(400, "VAULT_LABEL_INVALID", err instanceof Error ? err.message : "Invalid keypair label.");
  }
  const passphrase = typeof input.passphrase === "string" ? input.passphrase : "";
  if (passphrase && passphrase.length < 12) {
    ctx.throwError(400, "VAULT_PASSPHRASE_WEAK", "Key-protection passphrase must be at least 12 characters.");
  }

  let publicKey: Uint8Array<ArrayBuffer>;
  let secretKey: Uint8Array<ArrayBuffer>;
  if (action === "generate") {
    const kp = generatePqcKeyPair();
    publicKey = kp.publicKey;
    secretKey = kp.secretKey;
  } else {
    try {
      publicKey = parsePublicKeyJson(String(input.publicKeyJson || ""));
      secretKey = parseSecretKeyJson(String(input.secretKeyJson || ""));
    } catch (err) {
      ctx.throwError(400, "VAULT_KEY_INVALID", err instanceof Error ? err.message : "Invalid keypair JSON.");
    }
    if (!verifyKeyPairMatch(publicKey, secretKey)) {
      zeroize(secretKey);
      ctx.throwError(400, "VAULT_KEY_MISMATCH", "Public and private keys do not form a matching X-Wing keypair.");
    }
  }

  const kekBytes = await getRequiredSecretBytes(ctx, SECRET_MASTER_KEK, 32);
  const keyFingerprint = await computeKeyFingerprint(publicKey);
  const publicKeyJson = serializePublicKey(publicKey);
  const envelopeRef = `env-${randomIdHex(16)}`;
  const nowIso = new Date().toISOString();

  let createdId = "";
  try {
    const createRes = await keysCol.create({
      label,
      suite: VLTQ_SUITE_NAME,
      version: VLTQ_VERSION,
      keyFingerprint,
      publicKeyJson,
      envelopeRef,
      hasPassphraseLayer: Boolean(passphrase),
      kekId: CURRENT_KEK_ID,
      status: "active",
      ownerUserId: user.userId,
      teamId: targetTeam?.id || "",
      orgId: callerOrg,
      createdAt: nowIso,
    });
    createdId = extractCreatedId(createRes);
    if (!createdId) {
      ctx.throwError(500, "VAULT_KEY_SAVE_FAILED", "Could not persist VaultKeyPair metadata.");
    }

    const envelope = await sealPrivateKey(secretKey, {
      keyPairId: createdId,
      ownerUserId: user.userId,
      keyFingerprint,
      envelopeRef,
      masterKekBase64: toBase64(kekBytes),
      passphrase: passphrase || undefined,
    });

    await ctx.db.collection(KEY_ENVELOPES_COLLECTION).insertOne({
      ...envelope,
      teamId: targetTeam?.id || "",
      orgId: callerOrg,
    });
  } catch (err) {
    if (createdId) {
      try {
        await keysCol.delete(createdId);
      } catch {
        // Best-effort compensation cleanup.
      }
    }
    await writeAuditEvent(ctx, {
      action: action === "generate" ? "key_generate" : "key_import",
      outcome: "error",
      resourceType: "key",
      resourceId: createdId || undefined,
      mfaVerified: false,
      reason: err instanceof Error ? err.message : "Failed to save private key envelope.",
      actorUserId: user.userId,
      teamId: targetTeam?.id || "",
      orgId: callerOrg,
    });
    throw err;
  } finally {
    zeroize(secretKey);
    zeroize(kekBytes);
  }

  await writeAuditEvent(ctx, {
    action: action === "generate" ? "key_generate" : "key_import",
    outcome: "success",
    resourceType: "key",
    resourceId: createdId,
    mfaVerified: false,
    reason: `fp=${keyFingerprint.slice(0, 16)}`,
    actorUserId: user.userId,
    teamId: targetTeam?.id || "",
    orgId: callerOrg,
  });

  return {
    item: {
      id: createdId,
      label,
      suite: VLTQ_SUITE_NAME,
      version: VLTQ_VERSION,
      keyFingerprint,
      publicKeyJson,
      hasPassphraseLayer: Boolean(passphrase),
      kekId: CURRENT_KEK_ID,
      status: "active",
      teamId: targetTeam?.id || "",
      teamName: targetTeam?.name || "",
      myRole: targetTeam?.myRole || "owner",
      ownerUserId: user.userId,
      createdAt: nowIso,
    },
  };
}

async function handleRevokeKey(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const keyPairId = validateKeyPairIdInput(ctx, input.keyPairId);
  const { authz } = await loadOwnerAuthorizedKeyRec(ctx, user, keyPairId);
  await ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair").update(keyPairId, { status: "revoked" });
  await writeAuditEvent(ctx, {
    action: "key_revoke",
    outcome: "success",
    resourceType: "key",
    resourceId: keyPairId,
    mfaVerified: false,
    actorUserId: user.userId,
    teamId: authz.teamId,
    orgId: authz.orgId,
  });
  return { ok: true, id: keyPairId, status: "revoked" };
}

async function handleRequestKeyCode(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const keyPairId = validateKeyPairIdInput(ctx, input.keyPairId);
  if (!isValidKeyOperation(input.operation)) {
    ctx.throwError(400, "VAULT_KEY_OP_INVALID", "Specify operation as 'download_zip' or 'send_zip_email'.");
  }
  const { rec, authz } = await loadOwnerAuthorizedKeyRec(ctx, user, keyPairId);
  return createAndSendKeyVerificationCode(ctx, user, {
    keyPairId,
    keyLabel: String(rec.label || "Vault Keypair"),
    keyFingerprint: String(rec.keyFingerprint || ""),
    operation: input.operation,
    recipientEmail: typeof input.recipientEmail === "string" ? input.recipientEmail : undefined,
    teamId: authz.teamId,
    orgId: authz.orgId,
  });
}

async function handleExportKeyZip(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const keyPairId = validateKeyPairIdInput(ctx, input.keyPairId);
  const { rec, authz } = await loadOwnerAuthorizedKeyRec(ctx, user, keyPairId);
  await requireMfaStepUp(ctx, {
    userId: user.userId,
    purpose: "key_export",
    resourceId: keyPairId,
    stepUpToken: input.stepUpToken,
    auditAction: "key_export",
    resourceType: "key",
  });
  await verifyAndConsumeKeyVerificationCode(ctx, user, {
    codeIdRaw: input.codeId,
    verificationCodeRaw: input.verificationCode,
    keyPairId,
    operation: "download_zip",
    teamId: authz.teamId,
    orgId: authz.orgId,
  });

  const passphrase = typeof input.passphrase === "string" ? input.passphrase : undefined;
  let zipBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const built = await buildKeypairZipArchive(ctx, user, keyPairId, rec, authz, passphrase);
    zipBytes = built.zipBytes;
    await writeAuditEvent(ctx, {
      action: "key_export",
      outcome: "success",
      resourceType: "key",
      resourceId: keyPairId,
      mfaVerified: true,
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
    });
    return {
      fileName: built.fileName,
      contentType: "application/zip",
      zipBase64: toBase64(zipBytes),
      keyFingerprint: built.keyFingerprint,
    };
  } catch (err) {
    await writeAuditEvent(ctx, {
      action: "key_export",
      outcome: "denied",
      resourceType: "key",
      resourceId: keyPairId,
      mfaVerified: true,
      reason: err instanceof Error ? err.message : "export_failed",
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
    });
    ctx.throwError(400, "VAULT_KEY_EXPORT_FAILED", err instanceof Error ? err.message : "Could not export keypair.");
  } finally {
    zeroize(zipBytes);
  }
}

async function handleSendKeyZipEmail(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const keyPairId = validateKeyPairIdInput(ctx, input.keyPairId);
  let recipientEmail = "";
  let ttlHours = 24;
  let maxUses = 1;
  try {
    recipientEmail = validateRecipientEmail(input.recipientEmail);
    ttlHours = validateShareTtlHours(input.expiresInHours);
    maxUses = validateShareMaxUses(input.maxUses);
  } catch (err) {
    ctx.throwError(400, "VAULT_SHARE_INPUT_INVALID", err instanceof Error ? err.message : "Invalid delivery options.");
  }

  const rateCount = await ctx.cache.increment(`share:create:${user.userId}`, 1, 300);
  if (rateCount > SHARE_CREATE_RATE_LIMIT) {
    ctx.throwError(429, "VAULT_SHARE_RATE_LIMITED", "Too many share links created recently. Wait a few minutes.");
  }

  const { rec, authz } = await loadOwnerAuthorizedKeyRec(ctx, user, keyPairId);
  await requireMfaStepUp(ctx, {
    userId: user.userId,
    purpose: "key_export",
    resourceId: keyPairId,
    stepUpToken: input.stepUpToken,
    auditAction: "key_share_email",
    resourceType: "key",
  });
  await verifyAndConsumeKeyVerificationCode(ctx, user, {
    codeIdRaw: input.codeId,
    verificationCodeRaw: input.verificationCode,
    keyPairId,
    operation: "send_zip_email",
    recipientEmail,
    teamId: authz.teamId,
    orgId: authz.orgId,
  });

  const passphrase = typeof input.passphrase === "string" ? input.passphrase : undefined;
  let zipBytes: Uint8Array<ArrayBuffer> | null = null;
  let kekBytes: Uint8Array<ArrayBuffer> | null = null;
  let grantSecretBytes: Uint8Array<ArrayBuffer> | null = null;

  try {
    const built = await buildKeypairZipArchive(ctx, user, keyPairId, rec, authz, passphrase);
    zipBytes = built.zipBytes;
    const shareId = randomIdHex(16);
    const jti = randomIdHex(16);
    const now = Date.now();
    const expiresAt = now + ttlHours * 3600_000;
    const nowIso = new Date(now).toISOString();
    const expiresAtIso = new Date(expiresAt).toISOString();

    kekBytes = await getMasterKekForVersion(ctx, "v1");
    grantSecretBytes = await getRequiredSecretBytes(ctx, SECRET_MFA_GRANT, 32);
    const sealed = await sealKeypairZipPayload(zipBytes, {
      shareId,
      ownerUserId: user.userId,
      recipientEmail,
      masterKekBase64: toBase64(kekBytes),
    });

    for (const chunk of sealed.chunks) {
      await ctx.db.collection(SHARE_CHUNKS_COLLECTION).insertOne({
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
    const workspaceScope = authz.teamId ? `Team (${authz.teamId.slice(0, 8)})` : "Personal Vault";

    let emailSent = false;
    let emailWarning = "";
    try {
      await sendTemplateMail(ctx, {
        to: [recipientEmail],
        purpose: KEY_SHARE_MAIL_PURPOSE,
        language: "en-US",
        subjectDataContext: {
          SenderName: senderDisplayName,
          KeyLabel: built.label,
        },
        bodyDataContext: {
          SenderName: senderDisplayName,
          RecipientEmail: recipientEmail,
          KeyLabel: built.label,
          KeyFingerprint: built.keyFingerprint,
          WorkspaceScope: workspaceScope,
          ExpiresAt: expiresAtIso,
          MaxUses: String(maxUses),
          MagicLink: magicLink,
        },
      });
      emailSent = true;
    } catch (err) {
      emailWarning = err instanceof Error ? err.message : "Blocks Mail could not send the keypair delivery email.";
    }

    let gatewayItemId = "";
    try {
      const createdGw = await ctx.blocks.data.collection<Record<string, unknown>>("VaultShareLink").create({
        shareId,
        resourceType: "keypair",
        resourceId: keyPairId,
        resourceLabel: built.label,
        recipientEmail,
        keyFingerprint: built.keyFingerprint,
        expiresAt: expiresAtIso,
        maxUses,
        status: "active",
        ownerUserId: user.userId,
        teamId: authz.teamId,
        orgId: authz.orgId,
        createdAt: nowIso,
      });
      gatewayItemId = extractCreatedId(createdGw);
    } catch {
      // Primary record lives in mr_vault_share_links.
    }

    await ctx.db.collection(SHARE_LINKS_COLLECTION).insertOne({
      shareId,
      gatewayItemId,
      tokenHash,
      ownerUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
      senderDisplayName,
      recipientEmail,
      resourceType: "keypair",
      resourceId: keyPairId,
      resourceLabel: built.label,
      templatePurpose: KEY_SHARE_MAIL_PURPOSE,
      fileName: built.fileName,
      mimeType: "application/zip",
      sizeBytes: zipBytes.byteLength,
      keyFingerprint: built.keyFingerprint,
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
      action: "key_share_email",
      outcome: "success",
      resourceType: "key",
      resourceId: keyPairId,
      mfaVerified: isMfaStepUpEnabled(ctx),
      reason: `shareId=${shareId};emailSent=${String(emailSent)}`,
      actorUserId: user.userId,
      teamId: authz.teamId,
      orgId: authz.orgId,
    });

    return {
      share: {
        shareId,
        resourceType: "keypair",
        resourceId: keyPairId,
        resourceLabel: built.label,
        templatePurpose: KEY_SHARE_MAIL_PURPOSE,
        recipientEmail,
        keyFingerprint: built.keyFingerprint,
        maxUses,
        usesCount: 0,
        status: "active",
        emailSent,
        createdAt: nowIso,
        expiresAt: expiresAtIso,
      },
      fileName: built.fileName,
      magicLink,
      emailSent,
      emailWarning: emailWarning || undefined,
    };
  } catch (err) {
    ctx.throwError(
      400,
      "VAULT_KEY_EMAIL_SHARE_FAILED",
      err instanceof Error ? err.message : "Could not send keypair ZIP email share."
    );
  } finally {
    zeroize(zipBytes);
    zeroize(kekBytes);
    zeroize(grantSecretBytes);
  }
}

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = await requireActiveUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");

  if (action === "list") return handleListKeys(ctx, user, input);
  if (action === "generate" || action === "import") return handleCreateKey(ctx, user, input, action);
  if (action === "revoke") return handleRevokeKey(ctx, user, input);
  if (action === "request-code" || action === "request") return handleRequestKeyCode(ctx, user, input);
  if (action === "export") return handleExportKeyZip(ctx, user, input);
  if (action === "send-email") return handleSendKeyZipEmail(ctx, user, input);

  ctx.throwError(
    400,
    "VAULT_UNKNOWN_ACTION",
    "Use action: list, generate, import, revoke, request-code, export, or send-email."
  );
}
