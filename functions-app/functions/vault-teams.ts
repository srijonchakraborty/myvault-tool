import { writeAuditEvent } from "@lib/audit";
import { type AuthenticatedUser, asInputObject, requireUser, resolveAction } from "@lib/auth";
import { validateRecipientEmail } from "@lib/share";
import { extractCreatedId, extractItemId, extractItems, extractSingleItem, syncTeamDirectoryAccess } from "@lib/storage";
import {
  type TeamRole,
  type VaultTeamMemberSummary,
  createTeamWithOwner,
  listUserActiveTeamMap,
  mapTeamMemberRecord,
  normalizeOrgId,
  parseMemberIds,
  requireTeamMembership,
  validateTeamDescription,
  validateTeamRoleInput,
  validateTeamSlug,
} from "@lib/teams";
import { validateLabel, validateResourceId } from "@lib/validation";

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

async function resolveTargetUserByEmailOrId(
  ctx: FnContext,
  input: Record<string, unknown>
): Promise<{ userId: string; email: string; displayName: string }> {
  const rawEmail = typeof input.email === "string" ? input.email.trim().toLowerCase() : "";
  const rawUserId = typeof input.userId === "string" ? input.userId.trim() : "";

  if (!rawEmail && !rawUserId) {
    ctx.throwError(400, "VAULT_MEMBER_INPUT_REQUIRED", "Provide the member's email address or user ID.");
  }

  let targetUserId = rawUserId;
  let resolvedEmail = rawEmail;
  let displayName = rawEmail || "Member";

  if (rawEmail) {
    try {
      resolvedEmail = validateRecipientEmail(rawEmail);
    } catch (err) {
      ctx.throwError(400, "VAULT_EMAIL_INVALID", err instanceof Error ? err.message : "Invalid email address.");
    }
    try {
      const existsRaw = (await ctx.blocks.iam.users.exists(resolvedEmail)) as Record<string, unknown>;
      const existsData =
        existsRaw.data && typeof existsRaw.data === "object" ? (existsRaw.data as Record<string, unknown>) : existsRaw;
      const foundId = existsData.userId ?? existsData.itemId;
      if (typeof foundId === "string" && foundId.trim()) {
        targetUserId = foundId.trim();
      }
    } catch {
      // Fall back to IAM users list lookup below.
    }
  }

  try {
    if (targetUserId) {
      const userRaw = (await ctx.blocks.iam.users.get(targetUserId)) as Record<string, unknown>;
      const userRec =
        userRaw.data && typeof userRaw.data === "object" ? (userRaw.data as Record<string, unknown>) : userRaw;
      if (typeof userRec.itemId === "string" && userRec.itemId) {
        targetUserId = userRec.itemId;
      }
      if (!resolvedEmail && typeof userRec.email === "string") {
        resolvedEmail = userRec.email.trim().toLowerCase();
      }
      displayName = pickUserDisplayName(userRec, resolvedEmail);
    } else if (resolvedEmail) {
      const listRaw = (await ctx.blocks.iam.users.list({
        pageNo: 1,
        pageSize: 10,
        search: resolvedEmail,
      })) as Record<string, unknown>;
      const rows = Array.isArray(listRaw.data) ? (listRaw.data as Record<string, unknown>[]) : [];
      const exact = rows.find((r) => String(r.email || "").trim().toLowerCase() === resolvedEmail);
      if (exact) {
        targetUserId = String(exact.itemId || exact.userId || "").trim();
        displayName = pickUserDisplayName(exact, resolvedEmail);
      }
    }
  } catch (err) {
    if (!targetUserId) {
      ctx.throwError(
        403,
        "VAULT_DIRECTORY_UNAVAILABLE",
        err instanceof Error ? err.message : "Could not look up user in Blocks IAM.",
        "Ensure your role includes blocks-iam::iam::users or supply the target userId directly."
      );
    }
  }

  if (!targetUserId) {
    ctx.throwError(
      404,
      "VAULT_MEMBER_NOT_FOUND",
      `No Blocks IAM account found for ${resolvedEmail || rawUserId}.`,
      "Invite or create the user in Organizations & IAM first."
    );
  }

  return {
    userId: targetUserId,
    email: resolvedEmail,
    displayName,
  };
}

async function listRosterForTeam(
  ctx: FnContext,
  teamId: string,
  orgId: string
): Promise<VaultTeamMemberSummary[]> {
  const [gwRes, dbRows] = await Promise.all([
    ctx.blocks.data.collection<Record<string, unknown>>("VaultTeamMember").list({
      pageNo: 1,
      pageSize: 100,
      fields: ["teamId", "teamName", "orgId", "userId", "email", "displayName", "role", "status", "addedByUserId", "joinedAt"],
    }),
    ctx.db
      .collection(TEAM_MEMBERS_DB_COLLECTION)
      .find({ teamId: ctx.db.safe(teamId), orgId: ctx.db.safe(orgId), status: "active" }),
  ]);

  const byUserId = new Map<string, VaultTeamMemberSummary>();
  for (const row of extractItems(gwRes, "VaultTeamMember")) {
    if (String(row.teamId || "") !== teamId) continue;
    if (String(row.status || "active") !== "active") continue;
    const mapped = mapTeamMemberRecord(row);
    if (mapped.userId) byUserId.set(mapped.userId, mapped);
  }
  for (const doc of dbRows) {
    const uid = String(doc.userId || "");
    if (!uid || byUserId.has(uid)) continue;
    byUserId.set(uid, {
      id: String(doc.gwMemberId || ""),
      teamId: String(doc.teamId || teamId),
      teamName: String(doc.teamName || ""),
      orgId: normalizeOrgId(doc.orgId),
      userId: uid,
      email: String(doc.email || ""),
      displayName: String(doc.displayName || doc.email || "Member"),
      role: (doc.role === "owner" || doc.role === "editor" ? doc.role : "viewer") as TeamRole,
      status: String(doc.status || "active"),
      addedByUserId: String(doc.addedByUserId || ""),
      joinedAt: String(doc.joinedAt || ""),
    });
  }

  return [...byUserId.values()].sort((a, b) => a.joinedAt.localeCompare(b.joinedAt));
}

async function upsertMemberMirror(
  ctx: FnContext,
  member: {
    gwMemberId: string;
    teamId: string;
    teamName: string;
    orgId: string;
    userId: string;
    email: string;
    displayName: string;
    role: TeamRole;
    status: "active" | "removed";
    addedByUserId: string;
    joinedAt: string;
  }
): Promise<void> {
  await ctx.db.collection(TEAM_MEMBERS_DB_COLLECTION).updateOne(
    { teamId: ctx.db.safe(member.teamId), userId: ctx.db.safe(member.userId) },
    { $set: member },
    { upsert: true }
  );
}

async function handleGetTeam(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const teamId = validateResourceId(input.teamId, "team ID");
  const team = await requireTeamMembership(ctx, user, teamId, "viewer");
  const members = await listRosterForTeam(ctx, team.id, team.orgId);
  return { team, members };
}

async function handleAddMember(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const teamId = validateResourceId(input.teamId, "team ID");
  const team = await requireTeamMembership(ctx, user, teamId, "owner");

  let role: TeamRole = "member" === input.role ? "editor" : "viewer";
  try {
    role = input.role ? validateTeamRoleInput(input.role) : "editor";
  } catch (err) {
    ctx.throwError(400, "VAULT_TEAM_ROLE_INVALID", err instanceof Error ? err.message : "Invalid team role.");
  }

  const target = await resolveTargetUserByEmailOrId(ctx, input);
  const nowIso = new Date().toISOString();
  const membersCol = ctx.blocks.data.collection<Record<string, unknown>>("VaultTeamMember");
  const existingRes = await membersCol.list({
    pageNo: 1,
    pageSize: 100,
    fields: ["teamId", "userId", "status"],
  });
  const existing = extractItems(existingRes, "VaultTeamMember").find(
    (m) => String(m.teamId || "") === team.id && String(m.userId || "") === target.userId
  );

  let memberId = existing ? extractItemId(existing) : "";
  if (existing && memberId) {
    await membersCol.update(memberId, {
      role,
      status: "active",
      email: target.email || String(existing.email || ""),
      displayName: target.displayName,
      addedByUserId: user.userId,
    });
  } else {
    const created = await membersCol.create({
      teamId: team.id,
      teamName: team.name,
      orgId: team.orgId,
      userId: target.userId,
      email: target.email,
      displayName: target.displayName,
      role,
      status: "active",
      addedByUserId: user.userId,
      joinedAt: nowIso,
    });
    memberId = extractCreatedId(created);
  }

  const updatedMemberIds = [...new Set([...team.memberUserIds, target.userId])];
  await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").update(team.id, {
    memberUserIds: updatedMemberIds,
  });

  await upsertMemberMirror(ctx, {
    gwMemberId: memberId,
    teamId: team.id,
    teamName: team.name,
    orgId: team.orgId,
    userId: target.userId,
    email: target.email,
    displayName: target.displayName,
    role,
    status: "active",
    addedByUserId: user.userId,
    joinedAt: nowIso,
  });

  const roster = await listRosterForTeam(ctx, team.id, team.orgId);
  const ownerIds = roster.filter((m) => m.role === "owner").map((m) => m.userId);
  await syncTeamDirectoryAccess(ctx, team.id, updatedMemberIds, ownerIds);

  await writeAuditEvent(ctx, {
    action: "team_member_add",
    outcome: "success",
    resourceType: "team",
    resourceId: team.id,
    mfaVerified: false,
    reason: `target=${target.userId};role=${role}`,
    actorUserId: user.userId,
    teamId: team.id,
    orgId: team.orgId,
  });

  return {
    team: { ...team, memberUserIds: updatedMemberIds, memberCount: updatedMemberIds.length },
    members: roster,
  };
}

async function handleUpdateMemberRole(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const teamId = validateResourceId(input.teamId, "team ID");
  const targetUserId = validateResourceId(input.userId, "member user ID");
  const role = validateTeamRoleInput(input.role);
  const team = await requireTeamMembership(ctx, user, teamId, "owner");

  const roster = await listRosterForTeam(ctx, team.id, team.orgId);
  const target = roster.find((m) => m.userId === targetUserId);
  if (!target) {
    ctx.throwError(404, "VAULT_MEMBER_NOT_FOUND", "Target member not found on this team.");
  }
  const activeOwners = roster.filter((m) => m.role === "owner");
  if (target.role === "owner" && role !== "owner" && activeOwners.length <= 1) {
    ctx.throwError(400, "VAULT_LAST_OWNER", "A team must keep at least one active owner.");
  }

  if (target.id) {
    await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeamMember").update(target.id, { role });
  }
  await upsertMemberMirror(ctx, {
    gwMemberId: target.id,
    teamId: team.id,
    teamName: team.name,
    orgId: team.orgId,
    userId: target.userId,
    email: target.email,
    displayName: target.displayName,
    role,
    status: "active",
    addedByUserId: target.addedByUserId || user.userId,
    joinedAt: target.joinedAt,
  });

  const nextRoster = await listRosterForTeam(ctx, team.id, team.orgId);
  const ownerIds = nextRoster.filter((m) => m.role === "owner").map((m) => m.userId);
  await syncTeamDirectoryAccess(ctx, team.id, team.memberUserIds, ownerIds);

  await writeAuditEvent(ctx, {
    action: "team_member_role",
    outcome: "success",
    resourceType: "team",
    resourceId: team.id,
    mfaVerified: false,
    reason: `target=${targetUserId};role=${role}`,
    actorUserId: user.userId,
    teamId: team.id,
    orgId: team.orgId,
  });

  return { team, members: nextRoster };
}

async function handleRemoveMember(ctx: FnContext, user: AuthenticatedUser, input: Record<string, unknown>) {
  const teamId = validateResourceId(input.teamId, "team ID");
  const targetUserId = validateResourceId(input.userId || user.userId, "member user ID");
  const requiredRole: TeamRole = targetUserId === user.userId ? "viewer" : "owner";
  const team = await requireTeamMembership(ctx, user, teamId, requiredRole);

  const roster = await listRosterForTeam(ctx, team.id, team.orgId);
  const target = roster.find((m) => m.userId === targetUserId);
  if (!target) {
    ctx.throwError(404, "VAULT_MEMBER_NOT_FOUND", "Target member not found on this team.");
  }
  const activeOwners = roster.filter((m) => m.role === "owner");
  if (target.role === "owner" && activeOwners.length <= 1) {
    ctx.throwError(400, "VAULT_LAST_OWNER", "Cannot remove the only remaining owner from this team.");
  }

  if (target.id) {
    await ctx.blocks.data
      .collection<Record<string, unknown>>("VaultTeamMember")
      .update(target.id, { status: "removed" });
  }
  await upsertMemberMirror(ctx, {
    gwMemberId: target.id,
    teamId: team.id,
    teamName: team.name,
    orgId: team.orgId,
    userId: target.userId,
    email: target.email,
    displayName: target.displayName,
    role: target.role,
    status: "removed",
    addedByUserId: target.addedByUserId || user.userId,
    joinedAt: target.joinedAt,
  });

  const nextMemberIds = parseMemberIds(team.memberUserIds).filter((id) => id !== targetUserId);
  await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").update(team.id, {
    memberUserIds: nextMemberIds,
  });

  await writeAuditEvent(ctx, {
    action: "team_member_remove",
    outcome: "success",
    resourceType: "team",
    resourceId: team.id,
    mfaVerified: false,
    reason: `target=${targetUserId}`,
    actorUserId: user.userId,
    teamId: team.id,
    orgId: team.orgId,
  });

  const nextRoster = await listRosterForTeam(ctx, team.id, team.orgId);
  return {
    ok: true,
    team: { ...team, memberUserIds: nextMemberIds, memberCount: nextMemberIds.length },
    members: nextRoster,
  };
}

export default async function (rawInput: unknown, ctx: FnContext) {
  const user = requireUser(ctx);
  const input = asInputObject(rawInput);
  const action = resolveAction(ctx, input, "list");
  const orgId = normalizeOrgId(user.organizationId);

  if (action === "list") {
    const teamMap = await listUserActiveTeamMap(ctx, user);
    const teams = [...teamMap.values()].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return { orgId, teams };
  }

  if (action === "get") {
    return handleGetTeam(ctx, user, input);
  }

  if (action === "create") {
    const { team, ownerMember } = await createTeamWithOwner(ctx, user, input);
    await upsertMemberMirror(ctx, {
      gwMemberId: ownerMember.id,
      teamId: team.id,
      teamName: team.name,
      orgId: team.orgId,
      userId: ownerMember.userId,
      email: ownerMember.email,
      displayName: ownerMember.displayName,
      role: "owner",
      status: "active",
      addedByUserId: user.userId,
      joinedAt: ownerMember.joinedAt,
    });
    await syncTeamDirectoryAccess(ctx, team.id, [user.userId], [user.userId]);
    await writeAuditEvent(ctx, {
      action: "team_create",
      outcome: "success",
      resourceType: "team",
      resourceId: team.id,
      mfaVerified: false,
      reason: `slug=${team.slug};visibility=${team.visibility}`,
      actorUserId: user.userId,
      teamId: team.id,
      orgId: team.orgId,
    });
    return { team, members: [ownerMember] };
  }

  if (action === "update") {
    const teamId = validateResourceId(input.teamId, "team ID");
    const team = await requireTeamMembership(ctx, user, teamId, "owner");
    const patch: Record<string, unknown> = {};
    if (typeof input.name === "string" && input.name.trim()) {
      const name = validateLabel(input.name);
      patch.name = name;
      patch.slug = validateTeamSlug(name, input.slug);
    }
    if (typeof input.description === "string") {
      patch.description = validateTeamDescription(input.description);
    }
    if (input.visibility === "org" || input.visibility === "private") {
      patch.visibility = input.visibility;
    }
    if (Object.keys(patch).length === 0) {
      return { team };
    }
    await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").update(team.id, patch);
    await writeAuditEvent(ctx, {
      action: "team_update",
      outcome: "success",
      resourceType: "team",
      resourceId: team.id,
      mfaVerified: false,
      actorUserId: user.userId,
      teamId: team.id,
      orgId: team.orgId,
    });
    return { team: { ...team, ...patch } };
  }

  if (action === "archive") {
    const teamId = validateResourceId(input.teamId, "team ID");
    const team = await requireTeamMembership(ctx, user, teamId, "owner");
    await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").update(team.id, { status: "archived" });
    await writeAuditEvent(ctx, {
      action: "team_archive",
      outcome: "success",
      resourceType: "team",
      resourceId: team.id,
      mfaVerified: false,
      actorUserId: user.userId,
      teamId: team.id,
      orgId: team.orgId,
    });
    return { ok: true, id: team.id, status: "archived" };
  }

  if (action === "members/add" || action === "add-member") {
    return handleAddMember(ctx, user, input);
  }

  if (action === "members/role" || action === "update-member-role") {
    return handleUpdateMemberRole(ctx, user, input);
  }

  if (action === "members/remove" || action === "remove-member") {
    return handleRemoveMember(ctx, user, input);
  }

  if (action === "directory") {
    const search = typeof input.search === "string" ? input.search.trim() : "";
    try {
      const listRaw = (await ctx.blocks.iam.users.list({
        pageNo: 1,
        pageSize: 50,
        search: search || undefined,
      })) as Record<string, unknown>;
      const rows = Array.isArray(listRaw.data) ? (listRaw.data as Record<string, unknown>[]) : [];
      const users = rows.map((u) => {
        const email = String(u.email || "");
        const rolesObj = u.roles && typeof u.roles === "object" && !Array.isArray(u.roles)
          ? (u.roles as Record<string, unknown>)
          : undefined;
        const orgRoles = rolesObj
          ? Array.isArray(rolesObj[orgId])
            ? (rolesObj[orgId] as string[])
            : []
          : Array.isArray(u.roles)
            ? (u.roles as string[])
            : [];
        return {
          userId: String(u.itemId || u.userId || ""),
          email,
          displayName: pickUserDisplayName(u, email),
          active: Boolean(u.active),
          accountState: String(u.accountState || ""),
          roles: orgRoles,
        };
      });
      return { orgId, users, available: true };
    } catch {
      return { orgId, users: [], available: false };
    }
  }

  ctx.throwError(
    400,
    "VAULT_UNKNOWN_ACTION",
    "Use action: list, get, create, update, archive, members/add, members/role, members/remove, or directory."
  );
}
