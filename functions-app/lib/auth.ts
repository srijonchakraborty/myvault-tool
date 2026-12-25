// Caller identity, secret loading, and safe error helpers for Mr. Vault Functions.
import { fromBase64, zeroize } from "./crypto.js";

export const SECRET_MASTER_KEK = "VAULT_KEY_ENCRYPTION_MASTER_KEY";
export const SECRET_MASTER_KEK_V2 = "VAULT_KEY_ENCRYPTION_MASTER_KEY_V2";
export const SECRET_MFA_GRANT = "VAULT_MFA_GRANT_SECRET";

export interface AuthenticatedUser {
  userId: string;
  email: string;
  userName: string;
  displayName: string;
  tenantId: string;
  organizationId: string;
  roles: readonly string[];
  impersonated: boolean;
}

export function requireUser(ctx: FnContext): AuthenticatedUser {
  const user = ctx.user;
  if (!user || !user.isAuthenticated || !user.userId) {
    ctx.throwError(
      401,
      "FN_NO_TOKEN",
      "Sign in to access Mr. Vault.",
      "Authenticate through hosted SSO/OIDC before calling this endpoint."
    );
  }
  return {
    userId: user.userId,
    email: user.email || "",
    userName: user.userName || "",
    displayName: user.displayName || user.email || user.userName || "Vault user",
    tenantId: user.tenantId || ctx.tenantId,
    organizationId: user.organizationId || "default",
    roles: user.roles || [],
    impersonated: Boolean(user.impersonated),
  };
}

export function assertOwner(ctx: FnContext, recordOwnerId: unknown, callerUserId: string, resourceName: string): void {
  if (typeof recordOwnerId !== "string" || recordOwnerId !== callerUserId) {
    ctx.throwError(
      404,
      "VAULT_NOT_FOUND",
      `${resourceName} not found.`,
      "Verify the resource ID belongs to the signed-in user."
    );
  }
}

export async function getRequiredSecretBytes(ctx: FnContext, name: string, expectedLen = 32): Promise<Uint8Array<ArrayBuffer>> {
  let raw = "";
  try {
    raw = await ctx.secrets.get(name);
  } catch {
    ctx.throwError(
      503,
      "VAULT_SECRET_MISSING",
      `Required backend secret "${name}" is not configured.`,
      "Provision the secret via `blocks secrets set` and allow it with `blocks logic function secrets allow`."
    );
  }
  const bytes = fromBase64(raw.trim());
  if (bytes.length !== expectedLen) {
    zeroize(bytes);
    ctx.throwError(
      503,
      "VAULT_SECRET_INVALID",
      `Backend secret "${name}" has an invalid length.`,
      `Store a base64-encoded ${expectedLen}-byte random value.`
    );
  }
  return bytes;
}

export async function getMasterKekForVersion(ctx: FnContext, kekId = "v1"): Promise<Uint8Array<ArrayBuffer>> {
  const normalized = typeof kekId === "string" && kekId.trim() ? kekId.trim().toLowerCase() : "v1";
  if (normalized === "v2") {
    return getRequiredSecretBytes(ctx, SECRET_MASTER_KEK_V2, 32);
  }
  return getRequiredSecretBytes(ctx, SECRET_MASTER_KEK, 32);
}

export async function sendTemplateMail(
  ctx: FnContext,
  request: {
    to: string[];
    purpose: string;
    language: string;
    subjectDataContext?: Record<string, string>;
    bodyDataContext?: Record<string, string>;
  }
): Promise<unknown> {
  try {
    return await ctx.blocks.mail.send(request);
  } catch (err) {
    const mailApi = ctx.blocks.mail as unknown as {
      sendToAny?: (req: typeof request & { isTestMail?: boolean }) => Promise<unknown>;
    };
    if (typeof mailApi.sendToAny === "function") {
      return mailApi.sendToAny(request);
    }
    throw err;
  }
}

export function asInputObject(input: unknown): Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return {};
  }
  return input as Record<string, unknown>;
}

export function resolveAction(ctx: FnContext, input: Record<string, unknown>, defaultAction = ""): string {
  const path = ctx.request.path.replace(/\/+$/, "");
  const parts = path.split("/").filter(Boolean);
  const last = parts[parts.length - 1] || "";
  if (typeof input.action === "string" && input.action.trim()) {
    return input.action.trim().toLowerCase();
  }
  if (parts.length >= 2 && parts[parts.length - 2]?.toLowerCase() === "members") {
    return `members/${last.toLowerCase()}`;
  }
  if (
    last &&
    ![
      "vault-mfa",
      "vault-keys",
      "vault-entries",
      "vault-files",
      "vault-audit",
      "vault-salt",
      "vault-share",
      "vault-teams",
      "mfa",
      "keys",
      "entries",
      "files",
      "audit",
      "salt",
      "share",
      "teams",
    ].includes(last)
  ) {
    return last.toLowerCase();
  }
  return defaultAction;
}

export async function resolveCallerEmail(ctx: FnContext, user: AuthenticatedUser): Promise<string> {
  const candidates = [user.email, user.userName];
  for (const c of candidates) {
    const trimmed = c.trim().toLowerCase();
    if (trimmed && trimmed.includes("@")) return trimmed;
  }
  try {
    const meRaw = (await ctx.blocks.iam.me()) as Record<string, unknown>;
    const me =
      meRaw.data && typeof meRaw.data === "object" && !Array.isArray(meRaw.data)
        ? (meRaw.data as Record<string, unknown>)
        : meRaw;
    const email = typeof me.email === "string" ? me.email : typeof me.userName === "string" ? me.userName : "";
    const trimmed = email.trim().toLowerCase();
    if (trimmed && trimmed.includes("@")) return trimmed;
  } catch {
    // Fail closed when email cannot be verified.
  }
  return "";
}
