// Shared @seliseblocks/client instances for Mr. Vault.
// - blocksClient targets the tenant's registrable-domain API host (blocksapi.slsblx.com) for IAM/OIDC/MFA/Data.
// - functionsClient targets the Blocks OS Functions host (os.seliseblocks.com/api/fn/*) using the in-memory Bearer token.
import { createBlocksClient } from "@seliseblocks/client";
import { blocksConfig, getRedirectUri } from "./config.js";

let inMemoryAccessToken: string | undefined;
let inMemoryRefreshToken: string | undefined;
let accessTokenExpiresAtMs = 0;
let refreshInFlight: Promise<string | undefined> | null = null;

function parseJwtExpMs(token: string): number {
  const parts = token.split(".");
  if (parts.length !== 3) return 0;
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded)) as { exp?: number };
    return typeof payload.exp === "number" ? payload.exp * 1000 : 0;
  } catch {
    return 0;
  }
}

export function setInMemoryTokens(params: {
  accessToken?: string;
  refreshToken?: string;
  expiresInSeconds?: number;
}): void {
  inMemoryAccessToken = params.accessToken || undefined;
  if (params.refreshToken !== undefined) {
    inMemoryRefreshToken = params.refreshToken || undefined;
  }
  if (inMemoryAccessToken) {
    const jwtExp = parseJwtExpMs(inMemoryAccessToken);
    if (jwtExp > 0) {
      accessTokenExpiresAtMs = jwtExp;
    } else if (typeof params.expiresInSeconds === "number" && params.expiresInSeconds > 0) {
      accessTokenExpiresAtMs = Date.now() + params.expiresInSeconds * 1000;
    } else {
      accessTokenExpiresAtMs = Date.now() + 14 * 60 * 1000;
    }
  } else {
    accessTokenExpiresAtMs = 0;
  }
}

export function clearInMemoryTokens(): void {
  inMemoryAccessToken = undefined;
  inMemoryRefreshToken = undefined;
  accessTokenExpiresAtMs = 0;
}

export function getInMemoryAccessToken(): string | undefined {
  return inMemoryAccessToken;
}

export function getInMemoryRefreshToken(): string | undefined {
  return inMemoryRefreshToken;
}

function readTokenField(obj: unknown, snake: string, camel: string): string | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const rec = obj as Record<string, unknown>;
  const direct = rec[snake] ?? rec[camel];
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  if (rec.data && typeof rec.data === "object") {
    const nested = (rec.data as Record<string, unknown>)[snake] ?? (rec.data as Record<string, unknown>)[camel];
    if (typeof nested === "string" && nested.trim()) return nested.trim();
  }
  return undefined;
}

function readNumberField(obj: unknown, snake: string, camel: string): number | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const rec = obj as Record<string, unknown>;
  const direct = rec[snake] ?? rec[camel];
  if (typeof direct === "number" && Number.isFinite(direct)) return direct;
  if (rec.data && typeof rec.data === "object") {
    const nested = (rec.data as Record<string, unknown>)[snake] ?? (rec.data as Record<string, unknown>)[camel];
    if (typeof nested === "number" && Number.isFinite(nested)) return nested;
  }
  return undefined;
}

export function captureTokensFromAuthResponse(res: unknown): boolean {
  const accessToken = readTokenField(res, "access_token", "accessToken");
  const refreshToken = readTokenField(res, "refresh_token", "refreshToken");
  const expiresInSeconds = readNumberField(res, "expires_in", "expiresIn");
  if (accessToken || refreshToken) {
    setInMemoryTokens({
      accessToken: accessToken ?? inMemoryAccessToken,
      refreshToken: refreshToken ?? inMemoryRefreshToken,
      expiresInSeconds,
    });
    return Boolean(accessToken);
  }
  return false;
}

export const blocksClient = createBlocksClient({
  accessToken: () => getValidAccessToken(),
  apiUrl: blocksConfig.apiUrl,
  appDomain: blocksConfig.appDomain,
  oidc: {
    clientId: blocksConfig.oidcClientId,
    redirectUri: getRedirectUri(),
    scope: blocksConfig.oidcScope,
    url: blocksConfig.oidcUrl,
  },
  xBlocksKey: blocksConfig.xBlocksKey,
});

export const functionsClient = createBlocksClient({
  accessToken: () => getValidAccessToken(),
  apiUrl: blocksConfig.functionsApiUrl,
  appDomain: blocksConfig.appDomain,
  xBlocksKey: blocksConfig.xBlocksKey,
});

export async function getValidAccessToken(): Promise<string | undefined> {
  if (inMemoryAccessToken && (accessTokenExpiresAtMs === 0 || Date.now() < accessTokenExpiresAtMs - 30_000)) {
    return inMemoryAccessToken;
  }
  if (refreshInFlight) {
    return refreshInFlight;
  }
  refreshInFlight = (async () => {
    try {
      if (inMemoryRefreshToken) {
        const res = await blocksClient.auth.oidc.refreshToken({
          refreshToken: inMemoryRefreshToken,
        });
        if (captureTokensFromAuthResponse(res)) {
          return inMemoryAccessToken;
        }
      }
      // Fallback: cookie-backed refresh on blocksapi.slsblx.com (if tenant returns tokens on refresh).
      if (inMemoryAccessToken === undefined) {
        const res = await blocksClient.auth.refresh({});
        if (captureTokensFromAuthResponse(res)) {
          return inMemoryAccessToken;
        }
      }
    } catch {
      // Caller handles missing/expired session cleanly.
    } finally {
      refreshInFlight = null;
    }
    return inMemoryAccessToken;
  })();
  return refreshInFlight;
}
