import { writeAuditEvent } from "@lib/audit";
import {
  type AuthenticatedUser,
  USER_BLOCKS_COLLECTION,
  USER_PROFILES_COLLECTION,
  asInputObject,
  isCallerSuperAdmin,
  requireActiveUser,
  resolveAction,
} from "@lib/auth";
import { isMfaStepUpEnabled, requireMfaStepUp } from "@lib/mfa-guard";
import { SHARE_CHUNKS_COLLECTION, SHARE_LINKS_COLLECTION } from "@lib/share";
import {
  KEY_ENVELOPES_COLLECTION,
  extractItemId,
  listAllCollectionItems,
  revokeTeamDirectoryMemberAccess,
} from "@lib/storage";
import { TEAMS_DB_COLLECTION, parseMemberIds } from "@lib/teams";
import { validateResourceId } from "@lib/validation";

const TEAM_MEMBERS_DB_COLLECTION = "mr_vault_team_members";

function pickUserDisplayName(rec: Record<string, unknown>, fallbackEmail: string): string {
  const full = [rec.firstName, rec.lastName]
    .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
    .map((v) => v.trim())
    .join(" ");
  return String(
    (typeof rec.displayName === "string" && rec.displayName.trim()) ||
      full ||
      (typeof rec.userName === "string" && rec.userName.trim()) ||
      fallbackEmail ||
      "Vault user"
  );
}

function extractUserRoles(userRec: Record<string, unknown>): string[] {
  const raw = userRec.roles;
  if (Array.isArray(raw)) {
    return [...new Set(raw.map(String).filter(Boolean))];
  }
  if (raw && typeof raw === "object") {
    const out: string[] = [];
    for (const val of Object.values(raw as Record<string, unknown>)) {
      if (Array.isArray(val)) {
        for (const item of val) {
          if (typeof item === "string" && item.trim()) out.push(item.trim());
        }
      }
    }
    return [...new Set(out)];
  }
  return [];
}

function extractUserOrgIds(userRec: Record<string, unknown>): string[] {
  const ids = new Set<string>();
  if (typeof userRec.organizationId === "string" && userRec.organizationId.trim()) {
    ids.add(userRec.organizationId.trim());
  }
  if (userRec.roles && typeof userRec.roles === "object" && !Array.isArray(userRec.roles)) {
    for (const orgKey of Object.keys(userRec.roles as Record<string, unknown>)) {
      if (orgKey.trim()) ids.add(orgKey.trim());
    }
  }
  if (Array.isArray(userRec.organizations)) {
    for (const org of userRec.organizations) {
      if (typeof org === "string" && org.trim()) {
        ids.add(org.trim());
      } else if (org && typeof org === "object") {
        const rec = org as Record<string, unknown>;
        const cid = rec.itemId ?? rec.organizationId ?? rec.id;
        if (typeof cid === "string" && cid.trim()) ids.add(cid.trim());
      }
    }
  }
  return [...ids];
}

function sanitizeReason(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const cleaned = raw.replace(/[\r\n]+/g, " ").trim().slice(0, 240);
  return cleaned || fallback;
}

function assertDefaultOrgForGlobalAction(ctx: FnContext, caller: AuthenticatedUser): void {
  if ((caller.organizationId || "default") !== "default") {
    ctx.throwError(
      400,
      "VAULT_DEFAULT_ORG_REQUIRED",
      "Global account deactivate, activate, and delete actions require switching into the Default Organization first.",
      "Switch the workspace selector to Default Organization and retry."
    );
  }
}

async function assertTargetCanBeRestricted(
  ctx: FnContext,
  caller: AuthenticatedUser,
  targetUserId: string
): Promise<Record<string, unknown> | null> {
  if (targetUserId === caller.userId) {
    ctx.throwError(
      400,
      "VAULT_SELF_ACTION_BLOCKED",
      "You cannot deactivate or delete your own signed-in Super Admin account."
    );
  }

  let targetRec: Record<string, unknown> | null = null;
  try {
    const raw = (await ctx.blocks.iam.users.get(targetUserId)) as Record<string, unknown>;
    targetRec =
      raw.data && typeof raw.data === "object" && !Array.isArray(raw.data)
        ? (raw.data as Record<string, unknown>)
        : raw;
  } catch {
    targetRec = null;
  }

  if (targetRec) {
    const targetRoles = extractUserRoles(targetRec);
    if (targetRoles.includes("vault-super-admin")) {
      const listRaw = (await ctx.blocks.iam.users.list({ pageNo: 1, pageSize: 100 })) as Record<string, unknown>;
      const allUsers = Array.isArray(listRaw.data) ? (listRaw.data as Record<string, unknown>[]) : [];
      const blockDocs = await ctx.db.collection(USER_BLOCKS_COLLECTION).find({});
      const blockedSet = new Set(
        blockDocs
          .filter((d) => d.status === "inactive" || d.status === "deleted")
          .map((d) => String(d.userId || ""))
      );
      const otherActiveSuperAdmins = allUsers.filter((u) => {
        const uid = String(u.itemId || u.userId || "");
        if (!uid || uid === targetUserId) return false;
        if (blockedSet.has(uid) || u.active === false) return false;
        return extractUserRoles(u).includes("vault-super-admin");
      });
      if (otherActiveSuperAdmins.length === 0) {
        ctx.throwError(
          400,
          "VAULT_LAST_SUPER_ADMIN",
          "Cannot deactivate or delete the last active vault-super-admin account."
        );
      }
    }
  }
  return targetRec;
}

async function handleListUsers(ctx: FnContext, input: Record<string, unknown>) {
  const search = typeof input.search === "string" ? input.search.trim() : "";
  const pageNo = typeof input.pageNo === "number" && input.pageNo >= 1 ? Math.floor(input.pageNo) : 1;
  const pageSize =
    typeof input.pageSize === "number" && input.pageSize >= 1 && input.pageSize <= 100
      ? Math.floor(input.pageSize)
      : 50;

  const [listRaw, blockDocs, profileDocs] = await Promise.all([
    ctx.blocks.iam.users.list({
      pageNo,
      pageSize,
      search: search || undefined,
    }) as Promise<Record<string, unknown>>,
    ctx.db.collection(USER_BLOCKS_COLLECTION).find({}),
    ctx.db.collection(USER_PROFILES_COLLECTION).find({}),
  ]);

  const blockMap = new Map<string, Record<string, unknown>>();
  for (const doc of blockDocs) {
    const uid = String(doc.userId || "");
    if (uid) blockMap.set(uid, doc);
  }
  const profileMap = new Map<string, Record<string, unknown>>();
  for (const p of profileDocs) {
    const uid = String(p.userId || "");
    if (uid) profileMap.set(uid, p);
  }

  const rows = Array.isArray(listRaw.data) ? (listRaw.data as Record<string, unknown>[]) : [];
  const seen = new Set<string>();
  const users = rows.map((u) => {
    const uid = String(u.itemId || u.userId || "").trim();
    seen.add(uid);
    const email = String(u.email || "");
    const block = blockMap.get(uid);
    const blockStatus = block && typeof block.status === "string" ? block.status : u.active === false ? "inactive" : "active";
    const iamActive = u.active !== false;
    return {
      userId: uid,
      email,
      displayName: pickUserDisplayName(u, email),
      active: iamActive && blockStatus === "active",
      iamActive,
      accountState: String(u.accountState || (iamActive ? "Active" : "Inactive")),
      blockStatus,
      blockReason: block && typeof block.reason === "string" ? block.reason : "",
      roles: extractUserRoles(u),
      organizations: extractUserOrgIds(u),
      updatedAt: block && typeof block.updatedAt === "string" ? block.updatedAt : String(u.lastUpdatedDate || ""),
    };
  });

  // Include deleted/blocked records even after IAM org access removal if searched/listed.
  for (const doc of blockDocs) {
    const uid = String(doc.userId || "");
    if (!uid || seen.has(uid)) continue;
    const p = profileMap.get(uid);
    const email = p && typeof p.email === "string" ? p.email : "";
    const displayName = p && typeof p.displayName === "string" ? p.displayName : email || uid;
    if (search && !`${uid} ${email} ${displayName}`.toLowerCase().includes(search.toLowerCase())) {
      continue;
    }
    users.push({
      userId: uid,
      email,
      displayName,
      active: false,
      iamActive: false,
      accountState: doc.status === "deleted" ? "Deleted" : "Inactive",
      blockStatus: String(doc.status || "inactive"),
      blockReason: typeof doc.reason === "string" ? doc.reason : "",
      roles: [],
      organizations: p && Array.isArray(p.orgIds) ? p.orgIds.map(String) : [],
      updatedAt: typeof doc.updatedAt === "string" ? doc.updatedAt : "",
    });
  }

  return {
    totalCount: typeof listRaw.totalCount === "number" ? listRaw.totalCount : users.length,
    users,
  };
}

async function handleDeactivateUser(ctx: FnContext, caller: AuthenticatedUser, input: Record<string, unknown>) {
  assertDefaultOrgForGlobalAction(ctx, caller);
  const targetUserId = validateResourceId(input.userId, "target user ID");
  const reason = sanitizeReason(input.reason, "Deactivated by Super Admin");
  await assertTargetCanBeRestricted(ctx, caller, targetUserId);
  await requireMfaStepUp(ctx, {
    userId: caller.userId,
    purpose: "super_user_admin",
    resourceId: targetUserId,
    stepUpToken: input.stepUpToken,
    auditAction: "super_user_deactivate",
    resourceType: "user",
  });
  const mfaVerified = isMfaStepUpEnabled(ctx);

  await ctx.blocks.iam.users.deactivate({ userId: targetUserId });
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  await ctx.db.collection(USER_BLOCKS_COLLECTION).updateOne(
    { userId: ctx.db.safe(targetUserId) },
    {
      $set: {
        userId: targetUserId,
        status: "inactive",
        reason,
        updatedByUserId: caller.userId,
        updatedAt: nowIso,
      },
    },
    { upsert: true }
  );

  // Immediately revoke active Magic Shares created by the suspended user.
  let revokedShares = 0;
  const userShares = await ctx.db.collection(SHARE_LINKS_COLLECTION).find({
    ownerUserId: ctx.db.safe(targetUserId),
    revokedAt: null,
  });
  for (const sDoc of userShares) {
    const sid = typeof sDoc.shareId === "string" ? sDoc.shareId : "";
    if (!sid) continue;
    revokedShares += 1;
    await ctx.db.collection(SHARE_LINKS_COLLECTION).updateOne(
      { shareId: ctx.db.safe(sid) },
      { $set: { revokedAt: now } }
    );
    await ctx.db.collection(SHARE_CHUNKS_COLLECTION).deleteMany({ shareId: ctx.db.safe(sid) });
  }

  await writeAuditEvent(ctx, {
    action: "super_user_deactivate",
    outcome: "success",
    resourceType: "user",
    resourceId: targetUserId,
    mfaVerified,
    reason,
    actorUserId: caller.userId,
    orgId: caller.organizationId,
  });

  return { ok: true, userId: targetUserId, status: "inactive", iamDeactivated: true, revokedShares };
}

async function handleActivateUser(ctx: FnContext, caller: AuthenticatedUser, input: Record<string, unknown>) {
  assertDefaultOrgForGlobalAction(ctx, caller);
  const targetUserId = validateResourceId(input.userId, "target user ID");
  const reason = sanitizeReason(input.reason, "Reactivated by Super Admin");
  const existingBlock = await ctx.db
    .collection(USER_BLOCKS_COLLECTION)
    .findOne({ userId: ctx.db.safe(targetUserId) });
  if (existingBlock && existingBlock.status === "deleted") {
    ctx.throwError(
      400,
      "VAULT_USER_DELETED",
      "A permanently deleted/offboarded account cannot be restored in-place.",
      "Invite or register a fresh account if access is needed."
    );
  }
  await requireMfaStepUp(ctx, {
    userId: caller.userId,
    purpose: "super_user_admin",
    resourceId: targetUserId,
    stepUpToken: input.stepUpToken,
    auditAction: "super_user_activate",
    resourceType: "user",
  });
  const mfaVerified = isMfaStepUpEnabled(ctx);

  await ctx.blocks.iam.users.activate({ userId: targetUserId, reason });
  const nowIso = new Date().toISOString();
  await ctx.db.collection(USER_BLOCKS_COLLECTION).updateOne(
    { userId: ctx.db.safe(targetUserId) },
    {
      $set: {
        userId: targetUserId,
        status: "active",
        reason,
        updatedByUserId: caller.userId,
        updatedAt: nowIso,
      },
    },
    { upsert: true }
  );

  await writeAuditEvent(ctx, {
    action: "super_user_activate",
    outcome: "success",
    resourceType: "user",
    resourceId: targetUserId,
    mfaVerified,
    reason,
    actorUserId: caller.userId,
    orgId: caller.organizationId,
  });

  return { ok: true, userId: targetUserId, status: "active", iamActivated: true };
}

async function handleDeleteUser(ctx: FnContext, caller: AuthenticatedUser, input: Record<string, unknown>) {
  assertDefaultOrgForGlobalAction(ctx, caller);
  const targetUserId = validateResourceId(input.userId, "target user ID");
  const reason = sanitizeReason(input.reason, "Removed and offboarded by Super Admin");
  const targetRec = await assertTargetCanBeRestricted(ctx, caller, targetUserId);
  await requireMfaStepUp(ctx, {
    userId: caller.userId,
    purpose: "super_user_admin",
    resourceId: targetUserId,
    stepUpToken: input.stepUpToken,
    auditAction: "super_user_delete",
    resourceType: "user",
  });
  const mfaVerified = isMfaStepUpEnabled(ctx);

  // 1. Deactivate globally in IAM & revoke organization memberships.
  try {
    await ctx.blocks.iam.users.deactivate({ userId: targetUserId });
  } catch {
    // Continue offboarding cleanup if user is already inactive.
  }

  const orgIds = new Set<string>(targetRec ? extractUserOrgIds(targetRec) : []);
  orgIds.add("default");
  for (const oid of orgIds) {
    try {
      await ctx.blocks.iam.users.revokeAccess({ userId: targetUserId, organizationId: oid });
    } catch {
      // Ignore already-revoked org memberships.
    }
  }

  // 2. Persist immediate backend kill-switch marker before cleanup completes.
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  await ctx.db.collection(USER_BLOCKS_COLLECTION).updateOne(
    { userId: ctx.db.safe(targetUserId) },
    {
      $set: {
        userId: targetUserId,
        status: "deleted",
        reason,
        updatedByUserId: caller.userId,
        updatedAt: nowIso,
        deletedAt: nowIso,
      },
    },
    { upsert: true }
  );

  // 3. Remove user from Team Vault rosters and private directory ACLs.
  let cleanedTeams = 0;
  const memberships = await ctx.db
    .collection(TEAM_MEMBERS_DB_COLLECTION)
    .find({ userId: ctx.db.safe(targetUserId), status: "active" });
  for (const mDoc of memberships) {
    const tid = typeof mDoc.teamId === "string" ? mDoc.teamId : "";
    if (!tid) continue;
    cleanedTeams += 1;
    await ctx.db.collection(TEAM_MEMBERS_DB_COLLECTION).updateOne(
      { teamId: ctx.db.safe(tid), userId: ctx.db.safe(targetUserId) },
      { $set: { status: "removed" } }
    );
    const gwMemberId = typeof mDoc.gwMemberId === "string" ? mDoc.gwMemberId : "";
    if (gwMemberId) {
      try {
        await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeamMember").update(gwMemberId, {
          status: "removed",
        });
      } catch {
        // Ignore stale gateway record.
      }
    }
    const teamDoc = await ctx.db.collection(TEAMS_DB_COLLECTION).findOne({ teamId: ctx.db.safe(tid) });
    if (teamDoc) {
      const nextMemberIds = parseMemberIds(teamDoc.memberUserIds).filter((id) => id !== targetUserId);
      const nextStatus = nextMemberIds.length === 0 ? "archived" : String(teamDoc.status || "active");
      await ctx.db.collection(TEAMS_DB_COLLECTION).updateOne(
        { teamId: ctx.db.safe(tid) },
        { $set: { memberUserIds: nextMemberIds, status: nextStatus } }
      );
      try {
        await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").update(tid, {
          memberUserIds: nextMemberIds,
          status: nextStatus,
        });
      } catch {
        // Ignore gateway failure during offboard cleanup.
      }
    }
    await revokeTeamDirectoryMemberAccess(ctx, tid, [targetUserId]);
  }

  // 4. Revoke all active Magic Share links owned by the deleted user.
  let revokedShares = 0;
  const userShares = await ctx.db.collection(SHARE_LINKS_COLLECTION).find({
    ownerUserId: ctx.db.safe(targetUserId),
    revokedAt: null,
  });
  for (const sDoc of userShares) {
    const sid = typeof sDoc.shareId === "string" ? sDoc.shareId : "";
    if (!sid) continue;
    revokedShares += 1;
    await ctx.db.collection(SHARE_LINKS_COLLECTION).updateOne(
      { shareId: ctx.db.safe(sid) },
      { $set: { revokedAt: now } }
    );
    await ctx.db.collection(SHARE_CHUNKS_COLLECTION).deleteMany({ shareId: ctx.db.safe(sid) });
  }

  // 5. Purge personal envelope-encrypted private keys (team keys belong to the team).
  const keyPurgeRes = (await ctx.db.collection(KEY_ENVELOPES_COLLECTION).deleteMany({
    ownerUserId: ctx.db.safe(targetUserId),
    teamId: "",
  })) as { deletedCount?: number };
  try {
    const keyRows = await listAllCollectionItems(ctx, "VaultKeyPair", ["ownerUserId", "teamId", "status"]);
    for (const kRow of keyRows) {
      const kId = extractItemId(kRow);
      const isPersonal = !kRow.teamId || kRow.teamId === "" || kRow.teamId === "personal";
      if (kId && String(kRow.ownerUserId || "") === targetUserId && isPersonal && kRow.status === "active") {
        await ctx.blocks.data.collection<Record<string, unknown>>("VaultKeyPair").update(kId, { status: "revoked" });
      }
    }
  } catch {
    // Personal envelopes are already deleted above.
  }

  await writeAuditEvent(ctx, {
    action: "super_user_delete",
    outcome: "success",
    resourceType: "user",
    resourceId: targetUserId,
    mfaVerified,
    reason,
    actorUserId: caller.userId,
    orgId: caller.organizationId,
  });

  return {
    ok: true,
    userId: targetUserId,
    status: "deleted",
    cleanedTeams,
    revokedShares,
    purgedKeyEnvelopes: typeof keyPurgeRes?.deletedCount === "number" ? keyPurgeRes.deletedCount : 0,
  };
}

export default async function (rawInput: unknown, ctx: FnContext) {
  const caller = await requireActiveUser(ctx);
  if (!isCallerSuperAdmin(ctx, caller)) {
    await writeAuditEvent(ctx, {
      action: "super_admin_denied",
      outcome: "denied",
      resourceType: "user",
      mfaVerified: false,
      reason: "missing_vault_super_admin_role",
      actorUserId: caller.userId,
      orgId: caller.organizationId,
    });
    ctx.throwError(
      403,
      "VAULT_SUPER_ADMIN_REQUIRED",
      "Super Admin governance requires the vault-super-admin role.",
      "Assign vault-super-admin to an authorized operator account."
    );
  }

  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "users/list");

  if (action === "users/list" || action === "list") {
    return handleListUsers(ctx, input);
  }
  if (action === "users/deactivate" || action === "deactivate") {
    return handleDeactivateUser(ctx, caller, input);
  }
  if (action === "users/activate" || action === "activate") {
    return handleActivateUser(ctx, caller, input);
  }
  if (action === "users/delete" || action === "delete") {
    return handleDeleteUser(ctx, caller, input);
  }

  ctx.throwError(
    400,
    "VAULT_UNKNOWN_ACTION",
    "Use action: users/list, users/deactivate, users/activate, or users/delete."
  );
}
