// Helpers for Blocks Data Gateway collections and private Blocks Data Storage files.
import { createBlocksClient } from "@seliseblocks/client";
import { toBytes, type Bytes } from "./crypto.js";
import { MAX_FILE_BYTES, STORAGE_CONFIG_NAME } from "./validation.js";

export const KEY_ENVELOPES_COLLECTION = "mr_vault_key_envelopes";
const VAULT_DIRECTORY_NAME = "mr-vault-encrypted";

function teamDirectoryName(teamId: string): string {
  return `mr-vault-team-${teamId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80)}`;
}

export function extractItemId(record: Record<string, unknown>): string {
  const id = record.ItemId ?? record.itemId ?? record.id ?? "";
  return typeof id === "string" ? id : String(id || "");
}

export function extractItems(response: unknown, schemaName: string): Record<string, unknown>[] {
  if (!response || typeof response !== "object") return [];
  const obj = response as Record<string, unknown>;
  if (Array.isArray(obj.errors) && obj.errors.length > 0) {
    throw new Error("Data Gateway returned an error.");
  }
  const data = obj.data as Record<string, unknown> | undefined;
  if (data) {
    const queryKey = Object.keys(data).find((k) => k.toLowerCase() === `get${schemaName.toLowerCase()}s`);
    const conn = (queryKey ? data[queryKey] : undefined) as Record<string, unknown> | undefined;
    if (conn && Array.isArray(conn.items)) return conn.items as Record<string, unknown>[];
    if (Array.isArray(data.items)) return data.items as Record<string, unknown>[];
  }
  if (Array.isArray(obj.items)) return obj.items as Record<string, unknown>[];
  return [];
}

export async function listAllCollectionItems(
  ctx: FnContext,
  schemaName: string,
  fields: string[],
  pageSize = 100,
  maxPages = 50
): Promise<Record<string, unknown>[]> {
  const col = ctx.blocks.data.collection<Record<string, unknown>>(schemaName);
  const all: Record<string, unknown>[] = [];
  for (let pageNo = 1; pageNo <= maxPages; pageNo++) {
    const res = await col.list({ pageNo, pageSize, fields });
    const batch = extractItems(res, schemaName);
    if (batch.length === 0) break;
    all.push(...batch);
    if (batch.length < pageSize) break;
  }
  return all;
}

export function extractSingleItem(response: unknown, schemaName: string): Record<string, unknown> | null {
  const items = extractItems(response, schemaName);
  if (items.length > 0) return items[0];
  if (!response || typeof response !== "object") return null;
  const obj = response as Record<string, unknown>;
  const data = obj.data as Record<string, unknown> | undefined;
  if (data) {
    for (const value of Object.values(data)) {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        const rec = value as Record<string, unknown>;
        if (rec.ItemId || rec.itemId) return rec;
        if (Array.isArray(rec.items) && rec.items.length > 0) {
          return rec.items[0] as Record<string, unknown>;
        }
      }
    }
  }
  if (obj.ItemId || obj.itemId) return obj;
  return null;
}

export function extractCreatedId(response: unknown): string {
  if (!response || typeof response !== "object") return "";
  const obj = response as Record<string, unknown>;
  if (typeof obj.itemId === "string" && obj.itemId) return obj.itemId;
  if (typeof obj.ItemId === "string" && obj.ItemId) return obj.ItemId;
  const data = obj.data as Record<string, unknown> | undefined;
  if (data) {
    for (const value of Object.values(data)) {
      if (value && typeof value === "object" && !Array.isArray(value)) {
        const rec = value as Record<string, unknown>;
        if (typeof rec.itemId === "string" && rec.itemId) return rec.itemId;
        if (typeof rec.ItemId === "string" && rec.ItemId) return rec.ItemId;
      }
    }
  }
  return "";
}

export async function ensureVaultDirectory(
  ctx: FnContext,
  directoryName = VAULT_DIRECTORY_NAME
): Promise<string | undefined> {
  try {
    const listed = await ctx.blocks.data.objects.list({
      search: directoryName,
      type: "directory",
      limit: 20,
    });
    const match = listed.items.find((item) => item.type === "directory" && item.name === directoryName);
    if (match) return match.itemId;
  } catch {
    // Attempt creation below if listing is empty or unsupported.
  }

  try {
    const created = (await ctx.blocks.data.directories.create({
      name: directoryName,
      description:
        directoryName === VAULT_DIRECTORY_NAME
          ? "Mr. Vault private encrypted VLTQ files"
          : "Mr. Vault team encrypted VLTQ files",
      allowedFileExtensions: ["vault"],
      configurationName: STORAGE_CONFIG_NAME,
    })) as Record<string, unknown>;
    const id = created.itemId ?? created.directoryId ?? (created.data as Record<string, unknown> | undefined)?.itemId;
    return typeof id === "string" && id ? id : undefined;
  } catch {
    return undefined;
  }
}

function extractAccessPolicyList(raw: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(raw)) return raw as Array<Record<string, unknown>>;
  if (!raw || typeof raw !== "object") return [];
  const obj = raw as Record<string, unknown>;
  if (Array.isArray(obj.items)) return obj.items as Array<Record<string, unknown>>;
  if (Array.isArray(obj.policies)) return obj.policies as Array<Record<string, unknown>>;
  if (Array.isArray(obj.data)) return obj.data as Array<Record<string, unknown>>;
  const data = obj.data as Record<string, unknown> | undefined;
  if (data && Array.isArray(data.items)) return data.items as Array<Record<string, unknown>>;
  if (data && Array.isArray(data.policies)) return data.policies as Array<Record<string, unknown>>;
  return [];
}

async function revokeDirectoryPolicies(
  ctx: FnContext,
  dirId: string,
  shouldRevokePrincipal: (principalId: string) => boolean
): Promise<void> {
  const objApi = ctx.blocks.data.objects as unknown as {
    accessPolicies?: (resourceId: string) => Promise<unknown>;
    revokeAccess?: (req: { policyItemId: string; resourceId: string }) => Promise<unknown>;
  };
  if (typeof objApi.accessPolicies !== "function" || typeof objApi.revokeAccess !== "function") {
    return;
  }
  try {
    const rawPolicies = await objApi.accessPolicies(dirId);
    for (const policy of extractAccessPolicyList(rawPolicies)) {
      const principalType = String(policy.principalType || "");
      const principalId = String(policy.principalId || "").trim();
      const policyItemId = String(policy.policyItemId || policy.itemId || policy.id || "").trim();
      if (principalType === "User" && policyItemId && shouldRevokePrincipal(principalId)) {
        try {
          await objApi.revokeAccess({ policyItemId, resourceId: dirId });
        } catch {
          // Best-effort per-policy revocation.
        }
      }
    }
  } catch {
    // Non-fatal if directory policy listing is unsupported for the caller role.
  }
}

export async function revokeTeamDirectoryMemberAccess(
  ctx: FnContext,
  teamId: string,
  targetUserIds?: string[]
): Promise<void> {
  if (!teamId.trim()) return;
  const dirId = await ensureVaultDirectory(ctx, teamDirectoryName(teamId));
  if (!dirId) return;
  if (!targetUserIds) {
    await revokeDirectoryPolicies(ctx, dirId, () => true);
    return;
  }
  const targetSet = new Set(targetUserIds.map((id) => id.trim()).filter(Boolean));
  if (targetSet.size === 0) return;
  await revokeDirectoryPolicies(ctx, dirId, (pid) => targetSet.has(pid));
}

export async function syncTeamDirectoryAccess(
  ctx: FnContext,
  teamId: string,
  memberUserIds: string[],
  ownerUserIds: string[] = []
): Promise<void> {
  if (!teamId.trim()) return;
  const dirId = await ensureVaultDirectory(ctx, teamDirectoryName(teamId));
  if (!dirId) return;
  const activeSet = new Set(memberUserIds.map((id) => id.trim()).filter(Boolean));
  const ownerSet = new Set(ownerUserIds);
  for (const uid of activeSet) {
    try {
      await ctx.blocks.data.objects.grantAccess({
        resourceId: dirId,
        resourceType: "Directory",
        principalType: "User",
        principalId: uid,
        permission: ownerSet.has(uid) ? "Owner" : "Download",
        effect: "Allow",
      });
    } catch {
      // Best-effort ACL sync; caller may lack object-sharing ACL or policy already exists.
    }
  }
  await revokeDirectoryPolicies(ctx, dirId, (pid) => Boolean(pid) && !activeSet.has(pid));
}

export interface UploadedVaultObject {
  fileId: string;
  fileVersionId: string;
  configurationName: string;
}

export async function uploadPrivateVaultFile(
  ctx: FnContext,
  params: {
    storedFileName: string;
    encryptedBytes: Bytes;
    teamId?: string;
    memberUserIds?: string[];
    ownerUserIds?: string[];
  }
): Promise<UploadedVaultObject> {
  const isTeam = Boolean(params.teamId && params.teamId.trim());
  const dirName = isTeam ? teamDirectoryName(String(params.teamId)) : VAULT_DIRECTORY_NAME;
  const parentDirectoryId = await ensureVaultDirectory(ctx, dirName);
  if (isTeam && params.memberUserIds && params.memberUserIds.length > 0) {
    await syncTeamDirectoryAccess(ctx, String(params.teamId), params.memberUserIds, params.ownerUserIds);
  }
  const presignRaw = await ctx.blocks.data.files.presignedUploadUrl({
    name: params.storedFileName,
    parentDirectoryId,
    configurationName: STORAGE_CONFIG_NAME,
    accessModifier: "Private",
    objectAccessLevel: "Creator",
    inheritsParentAccess: isTeam,
    contentType: "application/octet-stream",
    sizeInBytes: params.encryptedBytes.byteLength,
    tags: isTeam ? `mr-vault,vltq,team-${String(params.teamId)}` : "mr-vault,vltq",
  });

  if (!presignRaw || typeof presignRaw !== "object") {
    throw new Error("Storage did not return a presigned upload response.");
  }
  const presign = presignRaw as {
    uploadUrl?: string;
    fileId?: string;
    fileVersionId?: string;
    requiredHeaders?: Record<string, string>;
    uploadCompletionRequired?: boolean;
    isSuccess?: boolean;
    errors?: Record<string, unknown>;
  };

  if (presign.isSuccess === false || !presign.uploadUrl || !presign.fileId) {
    throw new Error("Storage refused presigned upload initialization.");
  }

  await ctx.blocks.data.files.uploadToUrl({
    url: presign.uploadUrl,
    body: params.encryptedBytes,
    contentType: "application/octet-stream",
    headers: presign.requiredHeaders,
  });

  const fileVersionId = presign.fileVersionId || "";
  if (presign.uploadCompletionRequired && fileVersionId) {
    if (!ctx.blocks.baseUrl || !ctx.token) {
      throw new Error("Cannot complete quarantined upload without Blocks API context.");
    }
    const client = createBlocksClient({
      apiUrl: ctx.blocks.baseUrl,
      xBlocksKey: ctx.tenantId,
      accessToken: ctx.token,
    });
    const filesApi = client.data.files as unknown as {
      completeUpload?: (req: { fileId: string; fileVersionId: string }) => Promise<{
        verificationStatus?: string;
        rejectionReason?: string | null;
      }>;
    };
    if (typeof filesApi.completeUpload !== "function") {
      throw new Error("Blocks SDK runtime does not expose completeUpload.");
    }
    const completed = await filesApi.completeUpload({
      fileId: presign.fileId,
      fileVersionId,
    });
    if (completed.verificationStatus !== "Verified") {
      throw new Error(completed.rejectionReason || `Upload verification failed (${String(completed.verificationStatus)}).`);
    }
  }

  return {
    fileId: presign.fileId,
    fileVersionId,
    configurationName: STORAGE_CONFIG_NAME,
  };
}

function extractDownloadUrl(raw: unknown): string {
  if (!raw || typeof raw !== "object") return "";
  const obj = raw as Record<string, unknown>;
  const candidates = [
    obj.url,
    obj.downloadUrl,
    obj.presignedUrl,
    (obj.data as Record<string, unknown> | undefined)?.url,
    (obj.data as Record<string, unknown> | undefined)?.downloadUrl,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && /^https:\/\//i.test(c)) return c;
  }
  return "";
}

export async function downloadPrivateVaultFileBytes(
  ctx: FnContext,
  fileId: string,
  configurationName = STORAGE_CONFIG_NAME
): Promise<Bytes> {
  const fileMeta = await ctx.blocks.data.files.get(fileId, { configurationName });
  const downloadUrl = extractDownloadUrl(fileMeta);
  if (!downloadUrl) {
    throw new Error("Storage did not return a download URL for this file.");
  }

  const res = await fetch(downloadUrl, { method: "GET" });
  if (!res.ok) {
    throw new Error(`Could not fetch encrypted file bytes (${res.status}).`);
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  const maxEncryptedBytes = MAX_FILE_BYTES + 16_384;
  if (buf.byteLength > maxEncryptedBytes) {
    throw new Error("Stored encrypted file exceeds maximum allowed size.");
  }
  return toBytes(buf);
}

export async function deletePrivateVaultFile(
  ctx: FnContext,
  fileId: string,
  configurationName = STORAGE_CONFIG_NAME,
  permanent = false
): Promise<void> {
  await ctx.blocks.data.files.delete({
    fileId,
    configurationName,
    permanent,
  });
}
