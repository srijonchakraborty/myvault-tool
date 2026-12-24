// Hosted SSO/OIDC authentication helpers backed solely by @seliseblocks/client.
import { blocksClient, setInMemoryAccessToken } from "./client.js";
import { blocksConfig, getRedirectUri } from "./config.js";

export interface SessionUser {
  userId: string;
  displayName: string;
  email: string;
  roles: string[];
}

export function isOidcCallbackUrl(): boolean {
  const params = new URLSearchParams(window.location.search);
  return (
    window.location.pathname.endsWith(blocksConfig.redirectPath) ||
    (params.has("code") && params.has("state")) ||
    params.has("error")
  );
}

export function isOidcConfigured(): boolean {
  return Boolean(blocksConfig.oidcClientId.trim());
}

export async function startHostedLogin(): Promise<void> {
  if (!isOidcConfigured()) {
    throw new Error(
      "OIDC client ID is not configured yet. Register the public PKCE client with MFA required (see docs/DEPLOYMENT.md) and set oidcClientId."
    );
  }
  await blocksClient.auth.idp.redirectToProvider({
    clientId: blocksConfig.oidcClientId,
    redirectUri: getRedirectUri(),
  });
}

export async function completeHostedLoginCallback(): Promise<void> {
  const res = await blocksClient.auth.idp.callback(window.location.href);
  if (res.error) {
    throw new Error(res.error_description || res.error);
  }
  const token = res.access_token || res.accessToken;
  if (token) {
    setInMemoryAccessToken(token);
  }
  window.history.replaceState({}, document.title, "/");
}

export async function resolveCurrentSession(): Promise<SessionUser | null> {
  const authenticated = await blocksClient.auth.isAuthenticated();
  if (!authenticated) {
    setInMemoryAccessToken(undefined);
    return null;
  }

  try {
    const me = (await blocksClient.iam.me()) as Record<string, unknown>;
    const userId = String(me.itemId ?? me.userId ?? me.id ?? "");
    const email = String(me.email ?? "");
    const displayName = String(me.displayName ?? me.userName ?? me.name ?? email ?? "Vault user");
    const roles = Array.isArray(me.roles) ? me.roles.map(String) : [];
    return { userId, displayName, email, roles };
  } catch {
    const info = await blocksClient.auth.userInfo();
    return {
      userId: String(info.sub ?? ""),
      displayName: String(info.name ?? info.email ?? "Vault user"),
      email: String(info.email ?? ""),
      roles: [],
    };
  }
}

export async function signOut(): Promise<void> {
  try {
    await blocksClient.auth.logout({});
  } finally {
    setInMemoryAccessToken(undefined);
  }
}
