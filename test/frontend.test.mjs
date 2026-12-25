import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { after, before, describe, it } from "node:test";
import { build } from "esbuild";

let tmpDir;
let blocksBundle;
let mockFetchHandler = null;
const realFetch = globalThis.fetch;

before(async () => {
  globalThis.window = {
    location: {
      hostname: "dxtabn-exboa.slsblx.com",
      origin: "https://dxtabn-exboa.slsblx.com",
      pathname: "/",
      search: "",
      hash: "",
      href: "https://dxtabn-exboa.slsblx.com/",
    },
    history: {
      replaceState() {},
    },
  };

  // Install fetch proxy BEFORE importing @seliseblocks/client so BlocksHttpClient binds to it.
  globalThis.fetch = async (input, init) => {
    if (mockFetchHandler) return mockFetchHandler(input, init);
    return realFetch(input, init);
  };

  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mr-vault-fe-test-"));
  const entryFile = path.join(tmpDir, "entry.ts");
  const outFile = path.join(tmpDir, "bundle.mjs");
  const blocksDir = path.resolve("src/lib/blocks").replace(/\\/g, "/");
  fs.writeFileSync(
    entryFile,
    `
      export * as config from "${blocksDir}/config.ts";
      export * as client from "${blocksDir}/client.ts";
      export * as auth from "${blocksDir}/auth.ts";
      export * as api from "${blocksDir}/api.ts";
    `,
    "utf8"
  );

  await build({
    entryPoints: [entryFile],
    bundle: true,
    format: "esm",
    platform: "neutral",
    mainFields: ["module", "main"],
    target: "es2022",
    outfile: outFile,
    logLevel: "silent",
  });
  blocksBundle = await import(pathToFileURL(outFile).href);
});

after(() => {
  globalThis.fetch = realFetch;
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe("frontend @seliseblocks/client modules (src/lib/blocks/*)", () => {
  it("resolves blocksConfig and getRedirectUri() safely", () => {
    assert.equal(blocksBundle.config.blocksConfig.apiUrl, "https://blocksapi.slsblx.com");
    assert.equal(blocksBundle.config.blocksConfig.functionsApiUrl, "https://os.seliseblocks.com");
    assert.equal(blocksBundle.config.blocksConfig.xBlocksKey, "D3624fe80c197453893d2dbc478e8e76d");
    assert.equal(blocksBundle.config.getRedirectUri(), "https://dxtabn-exboa.slsblx.com/login/callback");
  });

  it("manages in-memory tokens and captures snake_case / camelCase / nested auth responses", async () => {
    const { client } = blocksBundle;
    client.clearInMemoryTokens();
    assert.equal(client.getInMemoryAccessToken(), undefined);

    assert.equal(
      client.captureTokensFromAuthResponse({
        data: { accessToken: "acc-1", refreshToken: "ref-1", expiresIn: 600 },
      }),
      true
    );
    assert.equal(client.getInMemoryAccessToken(), "acc-1");
    assert.equal(client.getInMemoryRefreshToken(), "ref-1");
    assert.equal(await client.getValidAccessToken(), "acc-1");

    client.setInMemoryTokens({ accessToken: "acc-2", refreshToken: "ref-2", expiresInSeconds: 300 });
    assert.equal(client.getInMemoryAccessToken(), "acc-2");
    client.clearInMemoryTokens();
    assert.equal(client.getInMemoryAccessToken(), undefined);
    assert.equal(client.getInMemoryRefreshToken(), undefined);
  });

  it("detects OIDC callback URLs and unwraps iam.me() envelopes in resolveCurrentSession()", async () => {
    const { auth, client } = blocksBundle;
    globalThis.window.location.pathname = "/login/callback";
    globalThis.window.location.search = "?code=abc&state=xyz";
    assert.equal(auth.isOidcCallbackUrl(), true);

    globalThis.window.location.pathname = "/";
    globalThis.window.location.search = "";
    assert.equal(auth.isOidcCallbackUrl(), false);
    assert.equal(auth.isOidcConfigured(), true);

    client.setInMemoryTokens({ accessToken: "acc-valid", expiresInSeconds: 300 });
    mockFetchHandler = async (input) => {
      const s = typeof input === "string" ? input : input?.url || String(input);
      if (s.includes("/iam/")) {
        return new Response(
          JSON.stringify({
            data: {
              itemId: "u-99",
              firstName: "Srijon",
              lastName: "Vault",
              email: "srijon@example.com",
              roles: { default: ["clouduser"] },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    };

    try {
      const session = await auth.resolveCurrentSession();
      assert.ok(session);
      assert.equal(session.userId, "u-99");
      assert.equal(session.displayName, "Srijon Vault");
      assert.equal(session.email, "srijon@example.com");
      assert.deepEqual(session.roles, ["clouduser"]);
    } finally {
      mockFetchHandler = null;
      client.clearInMemoryTokens();
    }
  });

  it("retries transient wake-up drops on read-only calls and maps MFA_STEP_UP_REQUIRED to MfaRequiredError", async () => {
    const { api: apiMod, client } = blocksBundle;
    const wakingNotices = [];
    const api = apiMod.createVaultFunctionsApi((msg) => wakingNotices.push(msg));
    client.setInMemoryTokens({ accessToken: "acc-valid", expiresInSeconds: 300 });
    let calls = 0;

    mockFetchHandler = async (input) => {
      calls++;
      const s = typeof input === "string" ? input : input?.url || String(input);
      if (s.includes("vault/mfa/status") && calls === 1) {
        throw new TypeError("NetworkError when attempting to fetch resource.");
      }
      if (s.includes("vault/mfa/status")) {
        return new Response(JSON.stringify({ userId: "u-1", stepUpEnabled: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (s.includes("vault/entries/get")) {
        return new Response(
          JSON.stringify({
            code: "MFA_STEP_UP_REQUIRED",
            message: "MFA verification is required.",
            fix: "Verify MFA step-up.",
            requestId: "req-mfa-test-1",
          }),
          { status: 403, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ items: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    try {
      const status = await api.mfaStatus();
      assert.equal(status.userId, "u-1");
      assert.ok(wakingNotices.length >= 1);

      await assert.rejects(() => api.getEntry("entry-1", ""), (err) => err instanceof apiMod.MfaRequiredError);
      assert.deepEqual(await api.listShares(), { items: [] });
    } finally {
      mockFetchHandler = null;
      client.clearInMemoryTokens();
    }
  });
});
