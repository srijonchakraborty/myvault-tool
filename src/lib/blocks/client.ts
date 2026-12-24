// Single shared @seliseblocks/client instance for the Mr. Vault frontend.
import { createBlocksClient } from "@seliseblocks/client";
import { blocksConfig } from "./config.js";

let inMemoryAccessToken: string | undefined;

export function setInMemoryAccessToken(token: string | undefined): void {
  inMemoryAccessToken = token;
}

export function getInMemoryAccessToken(): string | undefined {
  return inMemoryAccessToken;
}

export const blocksClient = createBlocksClient({
  accessToken: () => inMemoryAccessToken,
  apiUrl: blocksConfig.apiUrl,
  appDomain: blocksConfig.appDomain,
  oidc: {
    clientId: blocksConfig.oidcClientId,
    scope: blocksConfig.oidcScope,
    url: blocksConfig.oidcUrl,
  },
  xBlocksKey: blocksConfig.xBlocksKey,
});
