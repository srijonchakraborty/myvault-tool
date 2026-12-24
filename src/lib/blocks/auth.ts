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
  const errObj = res as Record<string, unknown>;
  const nestedData = errObj.data && typeof errObj.data === "object"
    ? (errObj.data as Record<string, unknown>)
    : undefined;
  const errMsg =
    (typeof res.error_description === "string" && res.error_description) ||
    (typeof res.error === "string" && res.error) ||
    (typeof nestedData?.error_description === "string" && nestedData.error_description) ||
    (typeof nestedData?.error === "string" && nestedData.error) ||
    "";
  if (errMsg) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO callback rejected: ${errMsg}`);
  }

  const gotBearerToken = captureTokensFromAuthResponse(res);
  window.history.replaceState({}, document.title, "/");
  return { gotBearerToken };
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
    const me = (await blocksClient.iam.me()) as Record<string, unknown>;
    const userId = String(me.itemId ?? me.userId ?? me.id ?? "");
    const email = String(me.email ?? "");
    const displayName = String(me.displayName ?? me.userName ?? me.name ?? email ?? "Vault user");
    const roles = Array.isArray(me.roles) ? me.roles.map(String) : [];
    if (!userId && !email) {
      return null;
    }
    return { userId, displayName, email, roles };
  } catch {
    try {
      const info = await blocksClient.auth.userInfo();
      const userId = String(info.sub ?? "");
      if (!userId && !info.email) return null;
      return {
        userId,
        displayName: String(info.name ?? info.email ?? "Vault user"),
        email: String(info.email ?? ""),
        roles: [],
      };
    } catch {
      clearInMemoryTokens();
      return null;
    }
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
