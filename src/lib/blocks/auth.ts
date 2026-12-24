// Hosted SSO/OIDC authentication helpers backed solely by @seliseblocks/client.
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
  roles: string[];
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

function extractRoles(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String);
  if (value && typeof value === "object") {
    return Object.values(value as Record<string, unknown>)
      .flatMap((v) => (Array.isArray(v) ? v.map(String) : []));
  }
  return [];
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
  const roles = extractRoles(rec.roles);
  if (!userId && !email) return null;
  return { userId, displayName, email, roles };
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
      roles: [],
    };
  } catch {
    clearInMemoryTokens();
    return null;
  }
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
