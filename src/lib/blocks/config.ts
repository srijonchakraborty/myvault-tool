// Public SELISE Blocks project configuration for Mr. Vault (branch mr-vault).
// Values come from `blocks projects get --json` on D3624fe80c197453893d2dbc478e8e76d.
// Never place client secrets, master keys, or tokens in this file.

export interface BlocksAppConfig {
  readonly apiUrl: string;
  readonly functionsApiUrl: string;
  readonly xBlocksKey: string;
  readonly appDomain: string;
  readonly oidcUrl: string;
  readonly oidcClientId: string;
  readonly oidcScope: string;
  readonly redirectPath: string;
}

declare global {
  interface Window {
    __MR_VAULT_BLOCKS_CONFIG__?: Partial<BlocksAppConfig>;
  }
}

const runtimeOverride = typeof window !== "undefined" ? window.__MR_VAULT_BLOCKS_CONFIG__ ?? {} : {};

function validateAllowedOrigin(raw: unknown): string {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    const host = parsed.hostname.toLowerCase();
    const isTrustedHost =
      host.endsWith(".slsblx.com") ||
      host.endsWith(".seliseblocks.com") ||
      host === "localhost" ||
      host === "127.0.0.1";
    if (!isTrustedHost) return "";
    if (parsed.protocol === "https:") return parsed.origin;
    if (parsed.protocol === "http:" && (host === "localhost" || host === "127.0.0.1")) {
      return parsed.origin;
    }
    return "";
  } catch {
    return "";
  }
}

function validateRedirectPath(raw: unknown): string {
  if (typeof raw !== "string") return "/login/callback";
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("@")) {
    return "/login/callback";
  }
  return trimmed;
}

function resolveApiUrl(): string {
  const overrideApi = validateAllowedOrigin(runtimeOverride.apiUrl);
  if (overrideApi) return overrideApi;
  if (typeof window !== "undefined") {
    const host = window.location.hostname.toLowerCase();
    // Custom app domains must use blocksapi.<registrable-domain> so session cookies share the site.
    if (host.endsWith(".slsblx.com")) {
      return "https://blocksapi.slsblx.com";
    }
  }
  return "https://blocksapi.slsblx.com";
}

export const blocksConfig: BlocksAppConfig = {
  apiUrl: resolveApiUrl(),
  functionsApiUrl: validateAllowedOrigin(runtimeOverride.functionsApiUrl) || "https://os.seliseblocks.com",
  xBlocksKey: runtimeOverride.xBlocksKey || "D3624fe80c197453893d2dbc478e8e76d",
  appDomain:
    validateAllowedOrigin(runtimeOverride.appDomain) ||
    (typeof window !== "undefined" ? window.location.origin : "https://dxtabn-exboa.slsblx.com"),
  oidcUrl: validateAllowedOrigin(runtimeOverride.oidcUrl) || "https://iam.seliseblocks.com",
  oidcClientId: runtimeOverride.oidcClientId || "8db01e2d-14dc-4061-bd80-fbd844ed7d14",
  oidcScope: runtimeOverride.oidcScope || "openid profile offline_access",
  redirectPath: validateRedirectPath(runtimeOverride.redirectPath),
};

export function getRedirectUri(): string {
  return `${blocksConfig.appDomain.replace(/\/+$/, "")}${blocksConfig.redirectPath}`;
}
