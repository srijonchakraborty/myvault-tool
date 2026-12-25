// Organization-scoping and Team Vault membership/role enforcement helpers.
import { asInputObject, assertOwner, type AuthenticatedUser } from "./auth.js";
import { extractCreatedId, extractItemId, extractSingleItem, listAllCollectionItems } from "./storage.js";
import { validateLabel, validateResourceId } from "./validation.js";

export const TEAMS_DB_COLLECTION = "mr_vault_teams";
export const TEAM_MEMBERS_DB_COLLECTION = "mr_vault_team_members";

export const TEAM_ROLES = ["owner", "editor", "viewer"] as const;
export type TeamRole = (typeof TEAM_ROLES)[number];

const ROLE_WEIGHT: Record<TeamRole, number> = {
  viewer: 1,
  editor: 2,
  owner: 3,
};

export interface VaultTeamSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  orgId: string;
  visibility: "private" | "org";
  status: string;
  ownerUserId: string;
  memberUserIds: string[];
  memberCount: number;
  myRole: TeamRole;
  createdAt: string;
}

export interface VaultTeamMemberSummary {
  id: string;
  teamId: string;
  teamName: string;
  orgId: string;
  userId: string;
  email: string;
  displayName: string;
  role: TeamRole;
  status: string;
  addedByUserId: string;
  joinedAt: string;
}

export function normalizeOrgId(raw: unknown): string {
  if (typeof raw === "string" && raw.trim()) {
    return raw.trim();
  }
  return "default";
}

export function normalizeTeamRole(raw: unknown, fallback: TeamRole = "viewer"): TeamRole {
  const val = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (val === "owner" || val === "editor" || val === "viewer") {
    return val;
  }
  return fallback;
}

export function validateTeamRoleInput(raw: unknown): TeamRole {
  const val = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  if (val === "owner" || val === "editor" || val === "viewer") {
    return val;
  }
  throw new Error("Team role must be owner, editor, or viewer.");
}

export function validateTeamDescription(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw.trim().slice(0, 400);
  for (let i = 0; i < cleaned.length; i++) {
    const code = cleaned.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      throw new Error("Team description must not contain control characters.");
    }
  }
  return cleaned;
}

export function validateTeamSlug(rawName: string, requestedSlug?: unknown): string {
  const source = typeof requestedSlug === "string" && requestedSlug.trim() ? requestedSlug.trim() : rawName;
  const slug = source
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  if (!slug) {
    throw new Error("Team slug must contain alphanumeric characters.");
  }
  return slug;
}

export function hasMinTeamRole(actual: TeamRole, required: TeamRole): boolean {
  return ROLE_WEIGHT[actual] >= ROLE_WEIGHT[required];
}

export function assertSameOrganization(
  ctx: FnContext,
  recordOrgId: unknown,
  callerOrgId: string,
  resourceName: string
): void {
  const normalizedRecordOrg = normalizeOrgId(recordOrgId);
  const normalizedCallerOrg = normalizeOrgId(callerOrgId);
  if (normalizedRecordOrg !== normalizedCallerOrg) {
    ctx.throwError(
      404,
      "VAULT_NOT_FOUND",
      `${resourceName} not found in the active organization.`,
      "Switch to the workspace organization that owns this resource."
    );
  }
}

export function parseMemberIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) {
      seen.add(item.trim());
    }
  }
  return [...seen];
}

export function mapTeamRecord(rec: Record<string, unknown>, myRole: TeamRole): VaultTeamSummary {
  const memberUserIds = parseMemberIds(rec.memberUserIds);
  return {
    id: extractItemId(rec),
    name: String(rec.name || ""),
    slug: String(rec.slug || ""),
    description: String(rec.description || ""),
    orgId: normalizeOrgId(rec.orgId ?? rec.OrganizationId),
    visibility: rec.visibility === "org" ? "org" : "private",
    status: String(rec.status || "active"),
    ownerUserId: String(rec.ownerUserId || rec.CreatedBy || ""),
    memberUserIds,
    memberCount: memberUserIds.length,
    myRole,
    createdAt: String(rec.createdAt || rec.CreatedDate || ""),
  };
}

export function mapTeamMemberRecord(rec: Record<string, unknown>): VaultTeamMemberSummary {
  return {
    id: extractItemId(rec),
    teamId: String(rec.teamId || ""),
    teamName: String(rec.teamName || ""),
    orgId: normalizeOrgId(rec.orgId ?? rec.OrganizationId),
    userId: String(rec.userId || ""),
    email: String(rec.email || ""),
    displayName: String(rec.displayName || rec.email || "Member"),
    role: normalizeTeamRole(rec.role, "viewer"),
    status: String(rec.status || "active"),
    addedByUserId: String(rec.addedByUserId || ""),
    joinedAt: String(rec.joinedAt || rec.CreatedDate || ""),
  };
}

export async function upsertTeamMirror(
  ctx: FnContext,
  team: {
    id: string;
    name: string;
    slug: string;
    description: string;
    orgId: string;
    visibility: "private" | "org";
    status: string;
    ownerUserId: string;
    memberUserIds: string[];
    createdAt: string;
  }
): Promise<void> {
  await ctx.db.collection(TEAMS_DB_COLLECTION).updateOne(
    { teamId: ctx.db.safe(team.id) },
    {
      $set: {
        teamId: team.id,
        name: team.name,
        slug: team.slug,
        description: team.description,
        orgId: normalizeOrgId(team.orgId),
        visibility: team.visibility,
        status: team.status,
        ownerUserId: team.ownerUserId,
        memberUserIds: parseMemberIds(team.memberUserIds),
        createdAt: team.createdAt,
      },
    },
    { upsert: true }
  );
}

export async function upsertTeamMemberMirror(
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
    { $set: { ...member, orgId: normalizeOrgId(member.orgId) } },
    { upsert: true }
  );
}

function mapMirrorTeamDoc(doc: Record<string, unknown>, myRole: TeamRole): VaultTeamSummary {
  const memberUserIds = parseMemberIds(doc.memberUserIds);
  return {
    id: String(doc.teamId || ""),
    name: String(doc.name || ""),
    slug: String(doc.slug || ""),
    description: String(doc.description || ""),
    orgId: normalizeOrgId(doc.orgId),
    visibility: doc.visibility === "org" ? "org" : "private",
    status: String(doc.status || "active"),
    ownerUserId: String(doc.ownerUserId || ""),
    memberUserIds,
    memberCount: memberUserIds.length,
    myRole,
    createdAt: String(doc.createdAt || ""),
  };
}

export async function getUserTeamJoinedAtMap(
  ctx: FnContext,
  user: AuthenticatedUser
): Promise<Map<string, string>> {
  const callerOrg = normalizeOrgId(user.organizationId);
  const memberDocs = await ctx.db
    .collection(TEAM_MEMBERS_DB_COLLECTION)
    .find({ userId: ctx.db.safe(user.userId), orgId: ctx.db.safe(callerOrg), status: "active" });
  const joinedMap = new Map<string, string>();
  for (const m of memberDocs) {
    const tid = String(m.teamId || "").trim();
    if (tid) joinedMap.set(tid, String(m.joinedAt || ""));
  }
  return joinedMap;
}

export async function listUserActiveTeamMap(
  ctx: FnContext,
  user: AuthenticatedUser
): Promise<Map<string, VaultTeamSummary>> {
  const callerOrg = normalizeOrgId(user.organizationId);
  const [mirrorTeams, mirrorMembers] = await Promise.all([
    ctx.db.collection(TEAMS_DB_COLLECTION).find({ orgId: ctx.db.safe(callerOrg), status: "active" }),
    ctx.db
      .collection(TEAM_MEMBERS_DB_COLLECTION)
      .find({ userId: ctx.db.safe(user.userId), orgId: ctx.db.safe(callerOrg), status: "active" }),
  ]);

  const roleByTeamId = new Map<string, TeamRole>();
  for (const m of mirrorMembers) {
    const tid = String(m.teamId || "").trim();
    if (tid) {
      roleByTeamId.set(tid, normalizeTeamRole(m.role, "viewer"));
    }
  }

  const out = new Map<string, VaultTeamSummary>();
  for (const t of mirrorTeams) {
    const id = String(t.teamId || "").trim();
    if (!id) continue;
    const memberRole = roleByTeamId.get(id);
    if (!memberRole) continue;
    out.set(id, mapMirrorTeamDoc(t, memberRole));
  }

  // Legacy owner-only fallback ONLY for pre-existing teams not yet mirrored in ctx.db (never trusts VaultTeamMember from Data Gateway).
  if (out.size === 0) {
    const gwTeams = await listAllCollectionItems(ctx, "VaultTeam", [
      "name",
      "slug",
      "description",
      "orgId",
      "OrganizationId",
      "visibility",
      "status",
      "ownerUserId",
      "memberUserIds",
      "createdAt",
      "CreatedBy",
    ]);
    for (const t of gwTeams) {
      if (String(t.status || "active") !== "active") continue;
      if (normalizeOrgId(t.orgId ?? t.OrganizationId) !== callerOrg) continue;
      const id = extractItemId(t);
      if (!id || out.has(id)) continue;
      if (String(t.CreatedBy || "") !== user.userId || String(t.ownerUserId || "") !== user.userId) continue;
      out.set(id, mapTeamRecord(t, "owner"));
    }
  }
  return out;
}

export async function requireTeamMembership(
  ctx: FnContext,
  user: AuthenticatedUser,
  teamIdRaw: string,
  minRole: TeamRole = "viewer"
): Promise<VaultTeamSummary> {
  let teamId = "";
  try {
    teamId = validateResourceId(teamIdRaw, "team ID");
  } catch (err) {
    ctx.throwError(400, "VAULT_ID_INVALID", err instanceof Error ? err.message : "Invalid team ID.");
  }

  const safeTeamId = ctx.db.safe(teamId);
  const callerOrg = normalizeOrgId(user.organizationId);
  const [mirrorTeam, mirrorMember] = await Promise.all([
    ctx.db.collection(TEAMS_DB_COLLECTION).findOne({ teamId: safeTeamId }),
    ctx.db
      .collection(TEAM_MEMBERS_DB_COLLECTION)
      .findOne({ teamId: safeTeamId, userId: ctx.db.safe(user.userId), status: "active" }),
  ]);

  let teamSummary: VaultTeamSummary | null = null;
  let resolvedRole: TeamRole | null = null;

  if (mirrorTeam) {
    if (String(mirrorTeam.status || "active") !== "active") {
      ctx.throwError(404, "VAULT_TEAM_NOT_FOUND", "Team not found.");
    }
    assertSameOrganization(ctx, mirrorTeam.orgId, callerOrg, "Team");
    if (mirrorMember && normalizeOrgId(mirrorMember.orgId) === callerOrg) {
      resolvedRole = normalizeTeamRole(mirrorMember.role, "viewer");
      teamSummary = mapMirrorTeamDoc(mirrorTeam, resolvedRole);
    }
  } else {
    // Unmirrored legacy fallback strictly verifies creator ownership; never accepts forged VaultTeamMember rows.
    const teamRec = extractSingleItem(
      await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").get(teamId, {
        fields: [
          "name",
          "slug",
          "description",
          "orgId",
          "OrganizationId",
          "visibility",
          "status",
          "ownerUserId",
          "memberUserIds",
          "createdAt",
          "CreatedBy",
        ],
      }),
      "VaultTeam"
    );
    if (!teamRec || String(teamRec.status || "active") !== "active") {
      ctx.throwError(404, "VAULT_TEAM_NOT_FOUND", "Team not found.");
    }
    assertSameOrganization(ctx, teamRec.orgId ?? teamRec.OrganizationId, callerOrg, "Team");
    if (String(teamRec.CreatedBy || "") === user.userId && String(teamRec.ownerUserId || "") === user.userId) {
      resolvedRole = "owner";
      teamSummary = mapTeamRecord(teamRec, "owner");
    }
  }

  if (!resolvedRole || !teamSummary) {
    ctx.throwError(404, "VAULT_TEAM_NOT_FOUND", "Team not found or you are not an active member.");
  }
  if (!hasMinTeamRole(resolvedRole, minRole)) {
    ctx.throwError(
      403,
      "VAULT_TEAM_ROLE_DENIED",
      `This team action requires ${minRole} permission (your role is ${resolvedRole}).`,
      "Ask a team owner to upgrade your team role if you need write or admin access."
    );
  }
  return teamSummary;
}

export async function authorizeVaultResource(
  ctx: FnContext,
  rec: Record<string, unknown>,
  user: AuthenticatedUser,
  resourceName: string,
  minTeamRole: TeamRole = "viewer"
): Promise<{ isTeam: boolean; teamId: string; orgId: string; teamRole: TeamRole | null }> {
  const orgId = normalizeOrgId(rec.orgId ?? rec.OrganizationId);
  assertSameOrganization(ctx, orgId, user.organizationId, resourceName);
  const teamId = typeof rec.teamId === "string" ? rec.teamId.trim() : "";
  if (teamId) {
    const membership = await requireTeamMembership(ctx, user, teamId, minTeamRole);
    return {
      isTeam: true,
      teamId,
      orgId,
      teamRole: membership.myRole,
    };
  }
  assertOwner(ctx, rec.ownerUserId, user.userId, resourceName);
  return {
    isTeam: false,
    teamId: "",
    orgId,
    teamRole: null,
  };
}

export async function createTeamWithOwner(
  ctx: FnContext,
  user: AuthenticatedUser,
  input: Record<string, unknown>
): Promise<{ team: VaultTeamSummary; ownerMember: VaultTeamMemberSummary }> {
  let name = "";
  let slug = "";
  let description = "";
  try {
    name = validateLabel(input.name);
    slug = validateTeamSlug(name, input.slug);
    description = validateTeamDescription(input.description);
  } catch (err) {
    ctx.throwError(400, "VAULT_TEAM_INVALID", err instanceof Error ? err.message : "Invalid team input.");
  }

  const visibility = input.visibility === "org" ? "org" : "private";
  const orgId = normalizeOrgId(user.organizationId);
  const nowIso = new Date().toISOString();

  const teamCreateRes = await ctx.blocks.data.collection<Record<string, unknown>>("VaultTeam").create({
    name,
    slug,
    description,
    orgId,
    visibility,
    status: "active",
    ownerUserId: user.userId,
    memberUserIds: [user.userId],
    createdAt: nowIso,
  });
  const teamId = extractCreatedId(teamCreateRes);
  if (!teamId) {
    ctx.throwError(500, "VAULT_TEAM_CREATE_FAILED", "Could not persist VaultTeam record.");
  }

  const memberPayload = {
    teamId,
    teamName: name,
    orgId,
    userId: user.userId,
    email: user.email || user.userName || "",
    displayName: user.displayName || user.email || "Team Owner",
    role: "owner" as const,
    status: "active",
    addedByUserId: user.userId,
    joinedAt: nowIso,
  };
  const memberCreateRes = await ctx.blocks.data
    .collection<Record<string, unknown>>("VaultTeamMember")
    .create(memberPayload);
  const memberId = extractCreatedId(memberCreateRes);

  const teamSummary: VaultTeamSummary = {
    id: teamId,
    name,
    slug,
    description,
    orgId,
    visibility,
    status: "active",
    ownerUserId: user.userId,
    memberUserIds: [user.userId],
    memberCount: 1,
    myRole: "owner",
    createdAt: nowIso,
  };
  await upsertTeamMirror(ctx, teamSummary);
  await upsertTeamMemberMirror(ctx, {
    gwMemberId: memberId,
    ...memberPayload,
    role: "owner",
    status: "active",
  });

  const rawBody = asInputObject(input);
  void rawBody;

  return {
    team: teamSummary,
    ownerMember: {
      id: memberId,
      ...memberPayload,
    },
  };
}
