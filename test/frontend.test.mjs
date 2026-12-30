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

      // Non-idempotent write call must NOT retry on TypeError and must report an accurate non-retry error.
      let writeAttempts = 0;
      const prevHandler = mockFetchHandler;
      mockFetchHandler = async () => {
        writeAttempts++;
        throw new TypeError("Failed to fetch");
      };
      try {
        await assert.rejects(
          () => api.deleteEntry("entry-1"),
          /not automatically retried to avoid duplicate changes/
        );
        assert.equal(writeAttempts, 1);

        writeAttempts = 0;
        await assert.rejects(
          () =>
            api.encrypt({
              plaintext: "secret",
              password: "pw",
              salt: "123456789012",
              saveToStorage: true,
              saveLabel: "My Entry",
            }),
          /not automatically retried to avoid duplicate changes/
        );
        assert.equal(writeAttempts, 1);
      } finally {
        mockFetchHandler = prevHandler;
      }

      // Single-use guarded export/read/compute calls must recover automatically from transient network drops & 502/503 gateway errors.
      const realSetTimeout = globalThis.setTimeout;
      globalThis.setTimeout = (fn) => realSetTimeout(fn, 0);
      try {
        let exportAttempts = 0;
        mockFetchHandler = async (input) => {
          const s = typeof input === "string" ? input : input?.url || String(input);
          if (s.includes("vault/keys/export")) {
            exportAttempts++;
            if (exportAttempts === 1) throw new TypeError("Failed to fetch");
            if (exportAttempts === 2) {
              return new Response("<html>503 Service Unavailable</html>", {
                status: 503,
                headers: { "content-type": "text/html" },
              });
            }
            return new Response(
              JSON.stringify({
                fileName: "Srijon-keypair.zip",
                contentType: "application/zip",
                zipBase64: "UEs=",
                keyFingerprint: "3dbf39",
              }),
              { status: 200, headers: { "content-type": "application/json" } }
            );
          }
          return new Response(JSON.stringify({ ok: true }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        };
        const exported = await api.exportKeyPair({
          keyPairId: "kp-1",
          codeId: "code-1",
          verificationCode: "958576",
        });
        assert.equal(exported.fileName, "Srijon-keypair.zip");
        assert.equal(exportAttempts, 3);

        let computeAttempts = 0;
        mockFetchHandler = async () => {
          computeAttempts++;
          if (computeAttempts === 1) throw new TypeError("fetch failed");
          return new Response(JSON.stringify({ ciphertextBase64: "VmxUUQ==" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        };
        const enc = await api.encrypt({
          plaintext: "hello",
          password: "pw",
          salt: "123456789012",
          saveToStorage: false,
        });
        assert.equal(enc.ciphertextBase64, "VmxUUQ==");
        assert.equal(computeAttempts, 2);
      } finally {
        globalThis.setTimeout = realSetTimeout;
        mockFetchHandler = prevHandler;
      }

      // Read-only call must tolerate >5 transient cold-start drops (older 14s/5-attempt budget failed at 5).
      let readAttempts = 0;
      const realSetTimeout2 = globalThis.setTimeout;
      globalThis.setTimeout = (fn) => realSetTimeout2(fn, 0);
      mockFetchHandler = async () => {
        readAttempts++;
        if (readAttempts <= 6) throw new TypeError("Failed to fetch");
        return new Response(JSON.stringify({ userId: "u-woke", stepUpEnabled: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };
      try {
        const woke = await api.mfaStatus();
        assert.equal(woke.userId, "u-woke");
        assert.equal(readAttempts, 7);
      } finally {
        globalThis.setTimeout = realSetTimeout2;
        mockFetchHandler = prevHandler;
      }
    } finally {
      mockFetchHandler = null;
      client.clearInMemoryTokens();
    }
  });

  it("handles multi-org helpers (fetchMyOrganizations, switchActiveOrganization) and vault teams API calls", async () => {
    const { auth, api: apiMod, client } = blocksBundle;
    const api = apiMod.createVaultFunctionsApi();
    client.setInMemoryTokens({ accessToken: "acc-org-default", expiresInSeconds: 300 });
    let activeOrg = "default";

    mockFetchHandler = async (input) => {
      const s = typeof input === "string" ? input : input?.url || String(input);
      if (s.includes("/iam/v4/iam/organizations/my")) {
        return new Response(
          JSON.stringify({ organizations: [{ itemId: "org-1", name: "Acme Security", isEnabled: true }] }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("/iam/v4/auth/switch-org")) {
        activeOrg = "org-1";
        return new Response(
          JSON.stringify({ access_token: "acc-org-1", refresh_token: "ref-org-1", expires_in: 600 }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("/iam/v4/iam/me")) {
        return new Response(
          JSON.stringify({ data: { itemId: "u-99", email: "srijon@example.com", organizationId: activeOrg } }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("vault/teams/list")) {
        return new Response(JSON.stringify({ orgId: activeOrg, teams: [{ id: "t-1", name: "SecOps", myRole: "owner" }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    };

    try {
      const orgs = await auth.fetchMyOrganizations();
      assert.equal(orgs.some((o) => o.id === "default"), true);
      assert.equal(orgs.some((o) => o.id === "org-1" && o.name === "Acme Security"), true);

      const switched = await auth.switchActiveOrganization("org-1");
      assert.ok(switched);
      assert.equal(switched.organizationId, "org-1");
      assert.equal(client.getInMemoryAccessToken(), "acc-org-1");

      const teamsRes = await api.listTeams();
      assert.equal(teamsRes.orgId, "org-1");
      assert.equal(teamsRes.teams[0].name, "SecOps");

      const codeReq = await api.requestKeyVerificationCode({ keyPairId: "kp-1", operation: "download_zip" });
      assert.ok(codeReq);
      await api.sendKeyPairByEmail({
        keyPairId: "kp-1",
        recipientEmail: "bob@example.com",
        codeId: "c-1",
        verificationCode: "123456",
      });
      await assert.rejects(
        () => auth.inviteOrgUser({ email: "x@example.com", roles: ["clouduser"] }),
        /Role must be one of vault-org-admin/
      );
    } finally {
      mockFetchHandler = null;
      client.clearInMemoryTokens();
    }
  });

  it("handles self-signup, activation, password recovery, URL parsing, and super-admin SDK calls", async () => {
    const { auth, api: apiMod, client } = blocksBundle;
    const api = apiMod.createVaultFunctionsApi();
    assert.equal(auth.isSuperAdmin({ userId: "u-1", displayName: "S", email: "s@x.com", organizationId: "default", roles: ["vault-super-admin"] }), true);
    assert.equal(auth.isSuperAdmin({ userId: "u-2", displayName: "M", email: "m@x.com", organizationId: "default", roles: ["vault-member"] }), false);

    globalThis.window.location.pathname = "/oidc/activate";
    globalThis.window.location.search = "?code=act-code-99";
    assert.deepEqual(auth.parseAuthUrlAction(), { mode: "activate", code: "act-code-99" });

    globalThis.window.location.pathname = "/resetpassword";
    globalThis.window.location.search = "?token=rst-code-55";
    assert.deepEqual(auth.parseAuthUrlAction(), { mode: "reset-password", code: "rst-code-55" });

    let capturedSignupBody = null;
    mockFetchHandler = async (input, init) => {
      const s = typeof input === "string" ? input : input?.url || String(input);
      if (s.includes("/iam/v4/idp/oidc-ui-config")) {
        return new Response(
          JSON.stringify({ captcha: { provider: "hcaptcha", key: "test-hcaptcha-site-key", generator: "HardCaptchaGenerator" } }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("/iam/v4/auth/login-options")) {
        return new Response(
          JSON.stringify({
            allowedGrantTypes: ["authorization_code", "refresh_token", "password"],
            signIn: { oidc: { password: true, social: false }, embedded: { password: true, social: false } },
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("/iam/v4/auth/signup")) {
        capturedSignupBody = init?.body ? JSON.parse(String(init.body)) : null;
        return new Response(JSON.stringify({ isSuccess: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (s.includes("/iam/v4/auth/login")) {
        const body = init?.body ? JSON.parse(String(init.body)) : {};
        if (!body.captcha_code) {
          return new Response(
            JSON.stringify({
              error: "captcha_enabled",
              error_description: "Captcha verification is required",
              captcha_required: true,
            }),
            { status: 400, headers: { "content-type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: "acc-pw-login",
            refresh_token: "ref-pw-login",
            expires_in: 900,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (s.includes("/iam/v4/auth/validate-activation")) {
        return new Response(JSON.stringify({ valid: true }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (s.includes("vault/super/users/list")) {
        return new Response(JSON.stringify({ totalCount: 1, users: [{ userId: "bob-2", email: "bob@example.com", active: true }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ isSuccess: true, ok: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };

    try {
      const captchaCfg = await auth.fetchCaptchaConfig();
      assert.deepEqual(captchaCfg, {
        provider: "hcaptcha",
        key: "test-hcaptcha-site-key",
        generator: "HardCaptchaGenerator",
      });
      const opts = await auth.fetchLoginOptions();
      assert.ok(opts.length >= 2);
      assert.equal(opts.some((o) => o.name === "Blocks SSO"), true);
      await assert.rejects(
        () => auth.signInWithPassword({ email: "new@example.com", password: "StrongPassword!123" }),
        /Captcha verification is required/
      );
      await auth.signInWithPassword({
        email: "new@example.com",
        password: "StrongPassword!123",
        captchaCode: "hcap-tok-login",
      });
      assert.equal(client.getInMemoryAccessToken(), "acc-pw-login");
      client.clearInMemoryTokens();

      await auth.signUpAccount({
        email: "new@example.com",
        password: "StrongPassword!123",
        firstName: "New",
        lastName: "User",
        captchaCode: "hcap-tok-e2e",
      });
      assert.equal(capturedSignupBody?.captchaCode, "hcap-tok-e2e");
      const val = await auth.validateActivationCode("act-code-99");
      assert.equal(val.valid, true);
      await auth.activateAccount({ code: "act-code-99", password: "StrongPassword!123" });
      await auth.resendActivationEmail("new@example.com");
      await auth.recoverAccount("new@example.com");
      await auth.resetAccountPassword({ code: "rst-code-55", password: "StrongPassword!123" });

      client.setInMemoryTokens({ accessToken: "acc-super", expiresInSeconds: 300 });
      const listRes = await api.listSuperUsers("bob");
      assert.equal(listRes.users[0].userId, "bob-2");
      await api.deactivateSuperUser({ userId: "bob-2", reason: "Hold", stepUpToken: "tok" });
      await api.activateSuperUser({ userId: "bob-2", reason: "Clear", stepUpToken: "tok" });
      await api.deleteSuperUser({ userId: "bob-2", reason: "Offboard", stepUpToken: "tok" });
    } finally {
      globalThis.window.location.pathname = "/";
      globalThis.window.location.search = "";
      mockFetchHandler = null;
      client.clearInMemoryTokens();
    }
  });
});
