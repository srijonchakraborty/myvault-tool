// Hosted SSO/OIDC authentication & SELISE Blocks IAM Organization/User helpers via @seliseblocks/client.
import type { BlocksAuthResponse, BlocksOrganization } from "@seliseblocks/client";
import {
  blocksClient,
  captureTokensFromAuthResponse,
  clearInMemoryTokens,
  getInMemoryAccessToken,
  getInMemoryRefreshToken,
  getValidAccessToken,
} from "./client.js";
import { blocksConfig, getRedirectUri } from "./config.js";

export interface SessionUser {
  userId: string;
  displayName: string;
  email: string;
  organizationId: string;
  roles: string[];
}

export interface OrganizationSummary {
  id: string;
  name: string;
  description: string;
  isDefault: boolean;
  isEnabled: boolean;
}

export interface OrganizationPolicySummary {
  isMultiOrgEnabled: boolean;
  allowOrgCreationFromPortal: boolean;
  allowOrgCreationFromCloud: boolean;
  allowOrgCreationFromSignup: boolean;
  isOrgNameUniquenessEnabled: boolean;
}

export interface CaptchaUiConfig {
  provider: string;
  key: string;
  generator: string;
}

export function isOidcCallbackUrl(): boolean {
  const params = new URLSearchParams(window.location.search);
  const onCallbackPath = window.location.pathname.endsWith(blocksConfig.redirectPath);
  return onCallbackPath || (params.has("code") && params.has("state"));
}

export function isOidcConfigured(): boolean {
  return Boolean(blocksConfig.oidcClientId.trim());
}

export async function startHostedLogin(): Promise<void> {
  if (!isOidcConfigured()) {
    throw new Error("OIDC client ID is not configured.");
  }
  await blocksClient.auth.idp.redirectToProvider({
    clientId: blocksConfig.oidcClientId,
    redirectUri: getRedirectUri(),
  });
}

export async function completeHostedLoginCallback(): Promise<{ gotBearerToken: boolean }> {
  const params = new URLSearchParams(window.location.search);
  const urlErr = params.get("error_description") || params.get("error");
  if (urlErr) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO login failed: ${urlErr}`);
  }

  const res = await blocksClient.auth.idp.callback(window.location.href);
  const raw: unknown = res;
  if (typeof raw === "string" && raw.trim()) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO callback returned an unexpected response: ${raw.slice(0, 200)}`);
  }
  const errObj = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const nestedData = errObj.data && typeof errObj.data === "object"
    ? (errObj.data as Record<string, unknown>)
    : undefined;
  const errMsg =
    (typeof errObj.error_description === "string" && errObj.error_description) ||
    (typeof errObj.error === "string" && errObj.error) ||
    (typeof nestedData?.error_description === "string" && nestedData.error_description) ||
    (typeof nestedData?.error === "string" && nestedData.error) ||
    (errObj.isSuccess === false && typeof errObj.message === "string" && errObj.message) ||
    "";
  if (errMsg) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO callback rejected: ${errMsg}`);
  }

  const gotBearerToken = captureTokensFromAuthResponse(res);
  window.history.replaceState({}, document.title, "/");
  return { gotBearerToken };
}

function decodeJwtPayload(token: string | undefined): Record<string, unknown> | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    return JSON.parse(atob(padded)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function extractRoles(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String);
  if (value && typeof value === "object") {
    return Object.values(value as Record<string, unknown>)
      .flatMap((v) => (Array.isArray(v) ? v.map(String) : []));
  }
  return [];
}

function extractOrgFromTokenOrRecord(rec: Record<string, unknown>): string {
  const jwt = decodeJwtPayload(getInMemoryAccessToken());
  const candidates = [
    rec.organizationId,
    rec.OrganizationId,
    jwt?.organization_id,
    jwt?.organizationId,
    jwt?.org_id,
    jwt?.org,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) {
      return c.trim();
    }
  }
  return "default";
}

function userFromIamRecord(me: unknown): SessionUser | null {
  if (!me || typeof me !== "object") return null;
  const envelope = me as Record<string, unknown>;
  const rec = envelope.data && typeof envelope.data === "object"
    ? (envelope.data as Record<string, unknown>)
    : envelope;
  const userId = String(rec.itemId ?? rec.userId ?? rec.id ?? "").trim();
  const email = String(rec.email ?? "").trim();
  const fullName = [rec.firstName, rec.lastName]
    .filter((part): part is string => typeof part === "string" && part.trim().length > 0)
    .map((part) => part.trim())
    .join(" ");
  const displayName = String(
    (typeof rec.displayName === "string" && rec.displayName.trim()) ||
    fullName ||
    (typeof rec.userName === "string" && rec.userName.trim()) ||
    (typeof rec.name === "string" && rec.name.trim()) ||
    email ||
    "Vault user"
  );
  const organizationId = extractOrgFromTokenOrRecord(rec);
  const roles = extractRoles(rec.roles);
  if (!userId && !email) return null;
  return { userId, displayName, email, organizationId, roles };
}

export async function resolveCurrentSession(): Promise<SessionUser | null> {
  await getValidAccessToken();
  const hasToken = Boolean(getInMemoryAccessToken());
  const authenticated = hasToken ? true : await blocksClient.auth.isAuthenticated();
  if (!authenticated) {
    clearInMemoryTokens();
    return null;
  }

  try {
    const me = await blocksClient.iam.me();
    const parsed = userFromIamRecord(me);
    if (parsed) return parsed;
  } catch {
    // Fall back to OIDC /iam/v4/auth/me userInfo below.
  }

  try {
    const info = await blocksClient.auth.userInfo();
    const userId = String(info.sub ?? "").trim();
    const email = String(info.email ?? "").trim();
    if (!userId && !email) {
      clearInMemoryTokens();
      return null;
    }
    return {
      userId,
      displayName: String(
        (typeof info.name === "string" && info.name.trim()) || email || "Vault user"
      ),
      email,
      organizationId: extractOrgFromTokenOrRecord(info as Record<string, unknown>),
      roles: [],
    };
  } catch {
    clearInMemoryTokens();
    return null;
  }
}

function mapOrganization(raw: BlocksOrganization): OrganizationSummary {
  const rec = raw as Record<string, unknown>;
  const id = String(rec.itemId ?? rec.organizationId ?? rec.id ?? "default").trim() || "default";
  return {
    id,
    name: String(rec.name ?? rec.displayName ?? (id === "default" ? "Default Organization" : id)),
    description: String(rec.description ?? ""),
    isDefault: id === "default" || Boolean(rec.isDefault),
    isEnabled: rec.isEnabled !== false,
  };
}

export async function fetchMyOrganizations(): Promise<OrganizationSummary[]> {
  try {
    const res = await blocksClient.iam.organizations.my();
    const rawList = Array.isArray(res?.organizations) ? res.organizations : [];
    const mapped = rawList.map(mapOrganization);
    if (!mapped.some((o) => o.id === "default")) {
      return [
        { id: "default", name: "Default Organization", description: "Primary workspace", isDefault: true, isEnabled: true },
        ...mapped,
      ];
    }
    return mapped;
  } catch {
    return [
      { id: "default", name: "Default Organization", description: "Primary workspace", isDefault: true, isEnabled: true },
    ];
  }
}

export async function switchActiveOrganization(organizationId: string): Promise<SessionUser | null> {
  const res = (await blocksClient.auth.switchOrganization({ organizationId })) as BlocksAuthResponse;
  captureTokensFromAuthResponse(res);
  return resolveCurrentSession();
}

export async function listTenantOrganizations(search = ""): Promise<{
  items: OrganizationSummary[];
  available: boolean;
  error?: string;
}> {
  try {
    const query: Record<string, string | number | boolean | readonly string[] | undefined> = { Page: 0, PageSize: 50 };
    if (search.trim()) {
      query["Filter.Search"] = search.trim();
    }
    const res = await blocksClient.iam.organizations.list(query);
    const rec = res as Record<string, unknown>;
    const rawList = (Array.isArray(rec.organizations) ? rec.organizations : Array.isArray(rec.data) ? rec.data : []) as BlocksOrganization[];
    return {
      items: rawList.map(mapOrganization),
      available: true,
    };
  } catch (err) {
    return {
      items: [],
      available: false,
      error: err instanceof Error ? err.message : "Could not list tenant organizations.",
    };
  }
}

export async function fetchOrganizationPolicy(): Promise<OrganizationPolicySummary | null> {
  try {
    const cfg = (await blocksClient.iam.organizations.getConfig()) as Record<string, unknown>;
    return {
      isMultiOrgEnabled: Boolean(cfg.isMultiOrgEnabled),
      allowOrgCreationFromPortal: Boolean(cfg.allowOrgCreationFromPortal),
      allowOrgCreationFromCloud: Boolean(cfg.allowOrgCreationFromCloud),
      allowOrgCreationFromSignup: Boolean(cfg.allowOrgCreationFromSignup),
      isOrgNameUniquenessEnabled: Boolean(cfg.isOrgNameUniquenessEnabled),
    };
  } catch {
    return null;
  }
}

export async function createTenantOrganization(params: {
  name: string;
  description?: string;
  email?: string;
}): Promise<Record<string, unknown>> {
  return (await blocksClient.iam.organizations.create({
    name: params.name,
    description: params.description || "",
    email: params.email || undefined,
  })) as Record<string, unknown>;
}

export async function listAssignableOrgRoles(): Promise<Array<{ name: string; slug: string }>> {
  try {
    const res = await blocksClient.iam.roles.assignable();
    const rec = res as Record<string, unknown>;
    const rows = Array.isArray(rec.data) ? (rec.data as Record<string, unknown>[]) : [];
    return rows
      .map((r) => ({
        name: String(r.name || r.slug || ""),
        slug: String(r.slug || ""),
      }))
      .filter((r) => Boolean(r.slug));
  } catch {
    return [];
  }
}

const ALLOWED_ORG_ROLE_SLUGS = new Set(["vault-org-admin", "vault-member", "vault-viewer"]);

function sanitizeOrgRolesInput(roles: string[]): string[] {
  const clean = roles.map((r) => r.trim()).filter((r) => ALLOWED_ORG_ROLE_SLUGS.has(r));
  if (clean.length === 0) {
    throw new Error("Role must be one of vault-org-admin, vault-member, or vault-viewer.");
  }
  return clean;
}

export async function inviteOrgUser(params: {
  email: string;
  firstName?: string;
  lastName?: string;
  organizationId?: string;
  roles: string[];
}): Promise<Record<string, unknown>> {
  const roles = sanitizeOrgRolesInput(params.roles);
  return (await blocksClient.iam.users.create({
    email: params.email,
    userName: params.email,
    firstName: params.firstName || undefined,
    lastName: params.lastName || undefined,
    organizationId: params.organizationId || undefined,
    roles,
  })) as Record<string, unknown>;
}

export async function updateOrgUserRoles(params: {
  userId: string;
  organizationId?: string;
  roles: string[];
}): Promise<Record<string, unknown>> {
  const roles = sanitizeOrgRolesInput(params.roles);
  return (await blocksClient.iam.users.updateAccess({
    userId: params.userId,
    organizationId: params.organizationId || undefined,
    roles,
  })) as Record<string, unknown>;
}

export async function revokeOrgUserMembership(params: {
  userId: string;
  organizationId?: string;
}): Promise<Record<string, unknown>> {
  return (await blocksClient.iam.users.revokeAccess({
    userId: params.userId,
    organizationId: params.organizationId || undefined,
  })) as Record<string, unknown>;
}

export function isSuperAdmin(session: SessionUser | null): boolean {
  return Boolean(session?.roles.includes("vault-super-admin"));
}

export function parseAuthUrlAction(): { mode: "activate" | "reset-password" | null; code: string } {
  const path = window.location.pathname.toLowerCase();
  const params = new URLSearchParams(window.location.search);
  const code = (params.get("code") || params.get("token") || "").trim();
  if (path.endsWith("/oidc/activate") || path.endsWith("/activate")) {
    return { mode: "activate", code };
  }
  if (path.endsWith("/resetpassword") || path.endsWith("/reset-password")) {
    return { mode: "reset-password", code };
  }
  return { mode: null, code };
}

export async function fetchCaptchaConfig(): Promise<CaptchaUiConfig | null> {
  try {
    const res = (await blocksClient.auth.idp.uiConfig()) as Record<string, unknown>;
    const raw = res?.captcha;
    if (!raw || typeof raw !== "object") return null;
    const rec = raw as Record<string, unknown>;
    const provider = String(rec.provider ?? "").trim().toLowerCase();
    const key = String(rec.key ?? "").trim();
    const generator = String(rec.generator ?? "").trim();
    if (!provider) return null;
    return { provider, key, generator };
  } catch {
    return null;
  }
}

export async function fetchLoginOptions(): Promise<Array<Record<string, unknown>>> {
  try {
    const res: unknown = await blocksClient.auth.loginOptions();
    if (Array.isArray(res)) return res as Array<Record<string, unknown>>;
    if (res && typeof res === "object") {
      const rec = res as Record<string, unknown>;
      const signIn = rec.signIn && typeof rec.signIn === "object"
        ? (rec.signIn as Record<string, unknown>)
        : {};
      const oidc = signIn.oidc && typeof signIn.oidc === "object"
        ? (signIn.oidc as Record<string, unknown>)
        : {};
      const embedded = signIn.embedded && typeof signIn.embedded === "object"
        ? (signIn.embedded as Record<string, unknown>)
        : {};
      const items: Array<Record<string, unknown>> = [];
      if (oidc.password) items.push({ name: "Blocks SSO", provider: "oidc" });
      if (oidc.social || embedded.social) items.push({ name: "Social SSO", provider: "social" });
      if (embedded.password) items.push({ name: "Email & Password", provider: "password" });
      return items;
    }
    return [];
  } catch {
    return [];
  }
}

export function extractAuthErrorText(res: unknown): string {
  if (typeof res === "string" && res.trim()) return res.trim();
  if (!res || typeof res !== "object") return "";
  const obj = res as Record<string, unknown>;
  const nestedData = obj.data && typeof obj.data === "object"
    ? (obj.data as Record<string, unknown>)
    : undefined;
  const errDesc =
    (typeof obj.error_description === "string" && obj.error_description) ||
    (typeof nestedData?.error_description === "string" && nestedData.error_description) ||
    "";
  const errCode =
    (typeof obj.error === "string" && obj.error) ||
    (typeof nestedData?.error === "string" && nestedData.error) ||
    "";
  if (errDesc || errCode) {
    return errDesc && errCode ? `${errDesc} (${errCode})` : errDesc || errCode;
  }
  const errorsObj = obj.errors ?? nestedData?.errors;
  if (Array.isArray(errorsObj) && errorsObj.length > 0) {
    return errorsObj.map(String).filter(Boolean).join(" ");
  }
  if (errorsObj && typeof errorsObj === "object") {
    const msgs = Object.values(errorsObj as Record<string, unknown>)
      .flatMap((v) => (Array.isArray(v) ? v.map(String) : [String(v || "")]))
      .map((s) => s.trim())
      .filter(Boolean);
    if (msgs.length > 0) return msgs.join(" ");
  }
  if (obj.isSuccess === false) {
    return typeof obj.message === "string" && obj.message.trim()
      ? obj.message.trim()
      : "Request was rejected by SELISE Blocks IAM.";
  }
  return "";
}

export async function signInWithPassword(params: {
  email: string;
  password: string;
  captchaCode?: string;
}): Promise<Record<string, unknown>> {
  const code = params.captchaCode?.trim() || undefined;
  const res = (await blocksClient.auth.login({
    username: params.email,
    password: params.password,
    // AuthController /iam/v4/auth/login validates `captcha_code` (snake_case), while SDK types declare `captchaCode`.
    ...(code ? { captcha_code: code, captchaCode: code } : {}),
  })) as Record<string, unknown>;
  const errMsg = extractAuthErrorText(res);
  if (errMsg || res?.captcha_required === true) {
    throw new Error(errMsg || "Sign-in was rejected by SELISE Blocks IAM.");
  }
  if (res?.mfaRequired === true || res?.requiresMfa === true || typeof res?.mfaId === "string") {
    throw new Error("MFA verification is required for this account. Use 'Sign in with SELISE Blocks SSO' to complete sign-in.");
  }
  captureTokensFromAuthResponse(res);
  return res;
}

export async function signUpAccount(params: {
  email: string;
  password: string;
  firstName: string;
  lastName: string;
  phoneNumber?: string;
  captchaCode?: string;
}): Promise<Record<string, unknown>> {
  const captchaCode = params.captchaCode?.trim() || undefined;
  return (await blocksClient.auth.signup({
    email: params.email,
    userName: params.email,
    firstName: params.firstName,
    lastName: params.lastName,
    password: params.password,
    phoneNumber: params.phoneNumber || undefined,
    captchaCode,
  })) as Record<string, unknown>;
}

export async function validateActivationCode(code: string): Promise<Record<string, unknown>> {
  return (await blocksClient.auth.validateActivation({ code })) as Record<string, unknown>;
}

export async function activateAccount(params: {
  code: string;
  password: string;
  firstName?: string;
  lastName?: string;
}): Promise<Record<string, unknown>> {
  return (await blocksClient.auth.activate({
    code: params.code,
    password: params.password,
    firstName: params.firstName || undefined,
    lastName: params.lastName || undefined,
  })) as Record<string, unknown>;
}

export async function resendActivationEmail(email: string): Promise<Record<string, unknown>> {
  return (await blocksClient.auth.resendActivation({ email })) as Record<string, unknown>;
}

export async function recoverAccount(email: string): Promise<Record<string, unknown>> {
  return (await blocksClient.auth.recover({ email })) as Record<string, unknown>;
}

export async function resetAccountPassword(params: {
  code: string;
  password: string;
}): Promise<Record<string, unknown>> {
  return (await blocksClient.auth.resetPassword({
    code: params.code,
    password: params.password,
  })) as Record<string, unknown>;
}

export async function signOut(): Promise<void> {
  try {
    const refreshToken = getInMemoryRefreshToken();
    await blocksClient.auth.logout(refreshToken ? { refreshToken } : {});
  } catch {
    // Clear local in-memory state even if network logout fails.
  } finally {
    clearInMemoryTokens();
  }
}
