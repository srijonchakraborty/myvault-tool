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

function resolveApiUrl(): string {
  if (runtimeOverride.apiUrl) return runtimeOverride.apiUrl;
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
  functionsApiUrl: runtimeOverride.functionsApiUrl || "https://os.seliseblocks.com",
  xBlocksKey: runtimeOverride.xBlocksKey || "D3624fe80c197453893d2dbc478e8e76d",
  appDomain:
    runtimeOverride.appDomain ||
    (typeof window !== "undefined" ? window.location.origin : "https://dxtabn-exboa.slsblx.com"),
  oidcUrl: runtimeOverride.oidcUrl || "https://iam.seliseblocks.com",
  oidcClientId: runtimeOverride.oidcClientId || "8db01e2d-14dc-4061-bd80-fbd844ed7d14",
  oidcScope: runtimeOverride.oidcScope || "openid profile offline_access",
  redirectPath: runtimeOverride.redirectPath || "/login/callback",
};

export function getRedirectUri(): string {
  return `${blocksConfig.appDomain.replace(/\/+$/, "")}${blocksConfig.redirectPath}`;
}
