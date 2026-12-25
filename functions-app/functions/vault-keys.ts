import { writeAuditEvent } from "@lib/audit";
import {
  SECRET_MASTER_KEK,
  asInputObject,
  getRequiredSecretBytes,
  requireUser,
  resolveAction,
} from "@lib/auth";
import { randomIdHex, toBase64, zeroize } from "@lib/crypto";
import {
  CURRENT_KEK_ID,
  openPrivateKey,
  sealPrivateKey,
  type PrivateKeyEnvelope,
} from "@lib/envelope";
import { requireMfaStepUp } from "@lib/mfa-guard";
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
  KEY_ENVELOPES_COLLECTION,
  extractCreatedId,
  extractItemId,
  extractItems,
  extractSingleItem,
} from "@lib/storage";
import {
  authorizeVaultResource,
  listUserActiveTeamMap,
  normalizeOrgId,
  requireTeamMembership,
  type TeamRole,
} from "@lib/teams";
import { validateLabel, validateResourceId } from "@lib/validation";
import { createZip } from "@lib/zip";

function toPublicKeySummary(
  rec: Record<string, unknown>,
  teamInfo?: { name: string; myRole: TeamRole }
) {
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

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");
  const keysCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair");
  const callerOrg = normalizeOrgId(user.organizationId);

  if (action === "list") {
    const filterTeamId = typeof input.teamId === "string" ? input.teamId.trim() : "";
    const [res, teamMap] = await Promise.all([
      keysCol.list({
        pageNo: 1,
        pageSize: 100,
        fields: [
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
        ],
      }),
      listUserActiveTeamMap(ctx, user),
    ]);

    const items = extractItems(res, "VaultKeyPair")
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

  if (action === "generate" || action === "import") {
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
        throw new Error("Could not create VaultKeyPair record.");
      }

      const envelope = await sealPrivateKey(secretKey, {
        envelopeRef,
        keyPairId: createdId,
        ownerUserId: user.userId,
        keyFingerprint,
        masterKekBase64: toBase64(kekBytes),
        passphrase: passphrase || undefined,
        kekId: CURRENT_KEK_ID,
      });

      await ctx.db.collection(KEY_ENVELOPES_COLLECTION).insertOne({
        ...envelope,
        teamId: targetTeam?.id || "",
        orgId: callerOrg,
        createdAt: nowIso,
      });

      await writeAuditEvent(ctx, {
        action: action === "generate" ? "key_generate" : "key_import",
        outcome: "success",
        resourceType: "key",
        resourceId: createdId,
        mfaVerified: false,
        reason: `fp=${keyFingerprint.slice(0, 12)}`,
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
    } catch (err) {
      if (createdId) {
        try {
          await keysCol.delete(createdId, { hardDelete: true });
        } catch {
          // Best-effort rollback of orphan metadata row.
        }
      }
      await writeAuditEvent(ctx, {
        action: action === "generate" ? "key_generate" : "key_import",
        outcome: "error",
        resourceType: "key",
        resourceId: createdId,
        mfaVerified: false,
        reason: err instanceof Error ? err.message : "keystore_write_failed",
        actorUserId: user.userId,
        teamId: targetTeam?.id || "",
        orgId: callerOrg,
      });
      ctx.throwError(500, "VAULT_KEYSTORE_ERROR", err instanceof Error ? err.message : "Could not store keypair.");
    } finally {
      zeroize(secretKey);
      zeroize(kekBytes);
    }
  }

  if (action === "revoke") {
    let keyPairId = "";
    try {
      keyPairId = validateResourceId(input.keyPairId, "keyPair ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid keyPair ID.");
    }
    const existingRaw = await keysCol.get(keyPairId, {
      fields: ["ownerUserId", "status", "label", "keyFingerprint", "teamId", "orgId", "OrganizationId"],
    });
    const rec = extractSingleItem(existingRaw, "VaultKeyPair");
    if (!rec) {
      ctx.throwError(404, "VAULT_NOT_FOUND", "Keypair not found.");
    }
    const authz = await authorizeVaultResource(ctx, rec, user, "Keypair", "owner");
    await keysCol.update(keyPairId, { status: "revoked" });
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

  if (action === "export") {
    let keyPairId = "";
    try {
      keyPairId = validateResourceId(input.keyPairId, "keyPair ID");
    } catch (err) {
      ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid keyPair ID.");
    }

    await requireMfaStepUp(ctx, {
      userId: user.userId,
      purpose: "key_export",
      resourceId: keyPairId,
      stepUpToken: input.stepUpToken,
      auditAction: "key_export",
      resourceType: "key",
    });

    const existingRaw = await keysCol.get(keyPairId, {
      fields: [
        "label",
        "publicKeyJson",
        "envelopeRef",
        "ownerUserId",
        "keyFingerprint",
        "hasPassphraseLayer",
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

    const envelopeRef = String(rec.envelopeRef || "");
    const envelopeDoc = await ctx.db
      .collection(KEY_ENVELOPES_COLLECTION)
      .findOne({
        envelopeRef: ctx.db.safe(envelopeRef),
        keyPairId: ctx.db.safe(keyPairId),
        ...(authz.isTeam ? {} : { ownerUserId: user.userId }),
      });
    if (!envelopeDoc || String(envelopeDoc.teamId || "") !== authz.teamId) {
      ctx.throwError(404, "VAULT_ENVELOPE_MISSING", "Encrypted private key envelope not found.");
    }

    const kekBytes = await getRequiredSecretBytes(ctx, SECRET_MASTER_KEK, 32);
    const passphrase = typeof input.passphrase === "string" ? input.passphrase : undefined;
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
      const safeName = String(rec.label || "vault-pqc").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 60) || "vault-pqc";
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
        fileName: `${safeName}-keypair.zip`,
        contentType: "application/zip",
        zipBase64: toBase64(zipBytes),
        keyFingerprint: String(rec.keyFingerprint || ""),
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
      zeroize(secretKey);
      zeroize(kekBytes);
    }
  }

  ctx.throwError(400, "VAULT_UNKNOWN_ACTION", "Use action: list, generate, import, revoke, or export.");
}
