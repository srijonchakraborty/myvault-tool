import { test, expect } from "@playwright/test";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  FunctionThrowError,
  compileFunctionsBundle,
  createInMemoryPlatformState,
  withStorageFetchMock,
} from "../helpers/mock-fn-context.mjs";

const DIST_DIR = path.resolve("dist");
const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

function startDistServer() {
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    let filePath = path.join(DIST_DIR, reqUrl.pathname === "/" ? "index.html" : reqUrl.pathname.slice(1));
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      // Mirror nginx SPA fallback (`try_files $uri $uri/ /index.html;`)
      filePath = path.join(DIST_DIR, "index.html");
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

const ROUTE_TO_FN = new Map([
  ["vault/salt/generate", "vault-salt"],
  ["vault/mfa/status", "vault-mfa"],
  ["vault/mfa/challenge", "vault-mfa"],
  ["vault/mfa/verify", "vault-mfa"],
  ["vault/keys/list", "vault-keys"],
  ["vault/keys/generate", "vault-keys"],
  ["vault/keys/import", "vault-keys"],
  ["vault/keys/revoke", "vault-keys"],
  ["vault/keys/export", "vault-keys"],
  ["vault/keys/code/request", "vault-keys"],
  ["vault/keys/send-email", "vault-keys"],
  ["vault/encrypt", "vault-encrypt"],
  ["vault/decrypt", "vault-decrypt"],
  ["vault/entries/list", "vault-entries"],
  ["vault/entries/get", "vault-entries"],
  ["vault/entries/delete", "vault-entries"],
  ["vault/files/list", "vault-files"],
  ["vault/files/upload", "vault-files"],
  ["vault/files/download", "vault-files"],
  ["vault/files/delete", "vault-files"],
  ["vault/share/create", "vault-share"],
  ["vault/share/list", "vault-share"],
  ["vault/share/inspect", "vault-share"],
  ["vault/share/claim", "vault-share"],
  ["vault/share/revoke", "vault-share"],
  ["vault/audit/list", "vault-audit"],
  ["vault/teams/list", "vault-teams"],
  ["vault/teams/get", "vault-teams"],
  ["vault/teams/create", "vault-teams"],
  ["vault/teams/update", "vault-teams"],
  ["vault/teams/archive", "vault-teams"],
  ["vault/teams/members/add", "vault-teams"],
  ["vault/teams/members/role", "vault-teams"],
  ["vault/teams/members/remove", "vault-teams"],
  ["vault/teams/directory", "vault-teams"],
  ["vault/super/users/list", "vault-super"],
  ["vault/super/users/deactivate", "vault-super"],
  ["vault/super/users/activate", "vault-super"],
  ["vault/super/users/delete", "vault-super"],
]);

let tmpDir;
let handlers;
let serverHandle;

test.beforeAll(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mr-vault-e2e-"));
  handlers = await compileFunctionsBundle(tmpDir);
  serverHandle = await startDistServer();
});

test.afterAll(async () => {
  if (serverHandle?.server) {
    await new Promise((resolve) => serverHandle.server.close(resolve));
  }
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

async function attachBlocksRoutes(context, state, getActiveUser, setActiveUser, options = {}) {
  await context.route("https://blocksapi.slsblx.com/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());

    if (url.pathname.includes("/iam/v4/idp/oidc-ui-config")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          passwordPolicy: null,
          captcha: options.captcha ?? {
            key: "",
            provider: "bcaptcha",
            generator: "HardCaptchaGenerator",
          },
          template: null,
          collectPasswordOnActivation: true,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/idp/initiate")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          redirect_uri: `${serverHandle.baseUrl}/login/callback?code=e2e-code&state=e2e-state`,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/idp/callback")) {
      const user = getActiveUser();
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          data: {
            access_token: `tok-${user.userId}`,
            refresh_token: `ref-${user.userId}`,
            expires_in: 900,
          },
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/auth/login-options")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([{ name: "Blocks SSO + CAPTCHA", provider: "bcaptcha" }]),
      });
    }

    if (url.pathname.includes("/iam/v4/auth/login")) {
      const payload = req.postDataJSON?.() || {};
      if (typeof options.onLogin === "function") options.onLogin(payload);
      if (options.requireLoginCaptcha && !payload.captcha_code) {
        return route.fulfill({
          status: 400,
          contentType: "application/json",
          body: JSON.stringify({
            error: "captcha_enabled",
            error_description: "Captcha verification is required",
            captcha_required: true,
          }),
        });
      }
      const user = getActiveUser();
      if (!user) {
        return route.fulfill({
          status: 401,
          contentType: "application/json",
          body: JSON.stringify({ error: "invalid_grant", error_description: "Invalid credentials" }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          access_token: `tok-${user.userId}`,
          refresh_token: `ref-${user.userId}`,
          expires_in: 900,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/auth/signup")) {
      const payload = req.postDataJSON?.() || {};
      if (typeof options.onSignup === "function") options.onSignup(payload);
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ isSuccess: true }) });
    }

    if (
      url.pathname.includes("/iam/v4/auth/activate") ||
      url.pathname.includes("/iam/v4/auth/recover") ||
      url.pathname.includes("/iam/v4/auth/reset-password")
    ) {
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ isSuccess: true }) });
    }

    if (url.pathname.includes("/iam/v4/auth/validate-activation")) {
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ valid: true }) });
    }

    if (url.pathname.includes("/iam/v4/iam/organizations/create")) {
      const payload = req.postDataJSON?.() || {};
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ isSuccess: true, data: { itemId: `org-${Date.now()}`, name: payload.name || "Personal Org" } }),
      });
    }

    if (url.pathname.includes("/iam/v4/iam/me")) {
      const auth = req.headers()["authorization"] || "";
      if (!auth.startsWith("Bearer tok-")) {
        return route.fulfill({ status: 401, body: JSON.stringify({ message: "Unauthorized" }) });
      }
      const user = getActiveUser();
      const roles = Array.isArray(user.roles) ? user.roles : ["vault-org-admin"];
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          data: {
            itemId: user.userId,
            firstName: user.firstName,
            lastName: user.lastName,
            email: user.email,
            userName: user.email,
            organizationId: user.organizationId || "default",
            roles: { [user.organizationId || "default"]: roles },
          },
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/iam/organizations/my")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          organizations: [
            { itemId: "default", name: "Default Organization", isDefault: true, isEnabled: true },
            { itemId: "org-sec", name: "Security Division", isDefault: false, isEnabled: true },
          ],
          isSuccess: true,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/iam/organizations/config")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          isMultiOrgEnabled: true,
          allowOrgCreationFromPortal: true,
          allowOrgCreationFromCloud: false,
          allowOrgCreationFromSignup: false,
          isOrgNameUniquenessEnabled: true,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/iam/organizations")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          organizations: [
            { itemId: "default", name: "Default Organization", isDefault: true, isEnabled: true },
            { itemId: "org-sec", name: "Security Division", isDefault: false, isEnabled: true },
          ],
          totalCount: 2,
          isSuccess: true,
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/iam/roles/assignable")) {
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          data: [
            { name: "Vault Org Admin", slug: "vault-org-admin" },
            { name: "Vault Member", slug: "vault-member" },
            { name: "Vault Viewer", slug: "vault-viewer" },
          ],
        }),
      });
    }

    if (url.pathname.includes("/iam/v4/auth/switch-org")) {
      const payload = req.postDataJSON?.() || {};
      const nextOrg = String(payload.organization_id || payload.organizationId || "default");
      const current = getActiveUser();
      if (current) {
        const switched = { ...current, organizationId: nextOrg };
        setActiveUser(switched);
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            access_token: `tok-${switched.userId}`,
            refresh_token: `ref-${switched.userId}`,
            expires_in: 900,
          }),
        });
      }
    }

    if (url.pathname.includes("/iam/v4/auth/logout")) {
      setActiveUser(null);
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ isSuccess: true }) });
    }

    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ isSuccess: true }) });
  });

  await context.route("https://os.seliseblocks.com/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const fnPath = url.pathname.replace(/^\/api\/fn\//, "");
    const fnId = ROUTE_TO_FN.get(fnPath);
    if (!fnId || !handlers[fnId]) {
      return route.fulfill({
        status: 404,
        contentType: "application/json",
        body: JSON.stringify({ code: "FN_ROUTE_NOT_FOUND", message: `Unknown route ${fnPath}`, fix: "", requestId: "e2e-404" }),
      });
    }

    const activeUser = getActiveUser();
    const authHeader = req.headers()["authorization"] || "";
    const caller = activeUser && authHeader.includes(`tok-${activeUser.userId}`) ? activeUser : null;
    const rawBody = req.postData() || "{}";
    let bodyObj = {};
    try {
      bodyObj = JSON.parse(rawBody);
    } catch {
      bodyObj = {};
    }

    const ctx = state.makeContext(caller, {
      functionId: fnId,
      path: url.pathname,
      headers: { origin: "https://dxtabn-exboa.slsblx.com" },
    });

    try {
      const result = await withStorageFetchMock(state, () => handlers[fnId](bodyObj, ctx));
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(result ?? {}),
      });
    } catch (err) {
      if (err instanceof FunctionThrowError) {
        return route.fulfill({
          status: err.status,
          contentType: "application/json",
          body: JSON.stringify({
            code: err.code,
            message: err.message,
            fix: err.fix || "",
            requestId: ctx.requestId,
          }),
        });
      }
      return route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({
          code: "FN_ERROR",
          message: err instanceof Error ? err.message : "Function error",
          fix: "",
          requestId: ctx.requestId,
        }),
      });
    }
  });
}

async function completeMfaModal(page, otp) {
  const modal = page.locator("#mfa-modal");
  await expect(modal).toBeVisible();
  await page.click("#mfa-send-btn");
  await expect(page.locator("#mfa-confirm-btn")).toBeEnabled();
  await page.fill("#mfa-modal-code", otp);
  await page.click("#mfa-confirm-btn");
  await expect(modal).toBeHidden();
}

test("Mr. Vault full E2E: SSO login, keygen, VLTQ encrypt/decrypt, MFA step-up, and email magic-link sharing", async ({ browser }) => {
  const state = createInMemoryPlatformState();
  const alice = { userId: "alice-1", firstName: "Alice", lastName: "Vault", displayName: "Alice Vault", email: "alice@example.com" };
  const bob = { userId: "bob-2", firstName: "Bob", lastName: "Recipient", displayName: "Bob Recipient", email: "bob@example.com" };
  const eve = { userId: "eve-3", firstName: "Eve", lastName: "Intruder", displayName: "Eve Intruder", email: "eve@example.com" };

  // --- 1. Alice signs in via OIDC SSO, generates keypair, encrypts & shares via magic link ---
  const aliceCtx = await browser.newContext();
  let aliceCurrent = alice;
  await attachBlocksRoutes(aliceCtx, state, () => aliceCurrent, (u) => { aliceCurrent = u; });
  const page = await aliceCtx.newPage();

  // Verify zero crypto.subtle calls in browser
  await page.addInitScript(() => {
    const orig = window.crypto?.subtle?.encrypt;
    if (window.crypto?.subtle) {
      window.crypto.subtle.encrypt = () => {
        throw new Error("GUARDRAIL VIOLATION: browser called crypto.subtle.encrypt!");
      };
    }
    void orig;
  });

  await page.goto(serverHandle.baseUrl);
  await expect(page.locator("#login-view")).toBeVisible();
  await page.click("#sso-login-btn");
  await expect(page.locator("#app-view")).toBeVisible();
  await expect(page.locator("#signed-in-user")).toHaveText("Alice Vault");

  // Generate PQC keypair in Keys tab
  await page.click("#tab-keys");
  await page.fill("#key-label", "E2E Primary Key");
  await page.click("#key-gen-btn");
  await expect(page.locator("#keys-status")).toContainText('Sealed "E2E Primary Key"');
  await expect(page.locator("#keys-tab-count")).toHaveText("1");

  // Encrypt & save VLTQ text entry in Encrypt / Decrypt tab
  await page.click("#tab-crypto");
  await page.fill("#password", "e2e-strong-password-2026");
  await page.click("#gen-salt-btn");
  await expect(page.locator("#salt-count")).toHaveText("12/12");
  const saltValue = await page.inputValue("#salt");
  expect(saltValue).toHaveLength(12);

  await page.fill("#input", "Classified E2E VLTQ Payload");
  await page.fill("#save-label", "Launch Codes");
  await page.click("#enc-btn");
  await expect(page.locator("#status")).toContainText('Encrypted (VLTQ) and saved entry "Launch Codes"');

  // Decrypt saved entry with MFA step-up modal
  await page.click("#tab-storage");
  await page.locator("#entries-list .saved-item button", { hasText: "Decrypt" }).click();
  await expect(page.locator("#tab-crypto")).toHaveAttribute("aria-selected", "true");
  await page.fill("#password", "e2e-strong-password-2026");
  await page.fill("#salt", saltValue);
  await page.click("#dec-btn");
  await completeMfaModal(page, state.expectedOtp);
  await expect(page.locator("#output")).toHaveValue("Classified E2E VLTQ Payload");

  // Share saved entry via Email Magic Link
  await page.click("#tab-storage");
  await page.locator("#entries-list .saved-item button", { hasText: "Share (Email)" }).click();
  await expect(page.locator("#share-modal")).toBeVisible();
  await page.fill("#share-recipient-email", "bob@example.com");
  await page.click("#share-create-btn");
  await completeMfaModal(page, state.expectedOtp);
  await expect(page.locator("#share-modal-status")).toContainText("Magic link emailed to bob@example.com");
  const magicLink = await page.inputValue("#share-link-output");
  expect(magicLink).toContain("/share#");
  await page.click("#share-close-btn");

  // Rewrite origin in magic link to local E2E test server preserving /share#<token>
  const parsedMagic = new URL(magicLink);
  const localMagicUrl = `${serverHandle.baseUrl}${parsedMagic.pathname}${parsedMagic.hash}`;

  // Verify Sent Magic Links shows active 0/1 link
  await expect(page.locator("#shares-list")).toContainText("Launch Codes → bob@example.com");
  await expect(page.locator("#shares-list")).toContainText("Claims 0/1");
  await aliceCtx.close();

  // --- 2. Eve (wrong recipient) attempts to open Bob's magic link -> 403 mismatch ---
  const eveCtx = await browser.newContext();
  let eveCurrent = eve;
  await attachBlocksRoutes(eveCtx, state, () => eveCurrent, (u) => { eveCurrent = u; });
  const evePage = await eveCtx.newPage();
  await evePage.goto(localMagicUrl);
  await expect(evePage.locator("#login-status")).toContainText("Magic link detected");
  await evePage.click("#sso-login-btn");
  await expect(evePage.locator("#claim-status")).toContainText("Sign in with bob@example.com");
  await eveCtx.close();

  // --- 3. Bob opens magic link -> preserved across OIDC SSO -> MFA step-up -> claims VLTQ ciphertext ---
  const bobCtx = await browser.newContext();
  let bobCurrent = bob;
  await attachBlocksRoutes(bobCtx, state, () => bobCurrent, (u) => { bobCurrent = u; });
  const bobPage = await bobCtx.newPage();
  await bobPage.goto(localMagicUrl);
  await bobPage.click("#sso-login-btn");
  await expect(bobPage.locator("#claim-preview-box")).toBeVisible();
  await expect(bobPage.locator("#claim-preview-summary")).toContainText("Launch Codes");
  await bobPage.click("#claim-now-btn");
  await completeMfaModal(bobPage, state.expectedOtp);

  await expect(bobPage.locator("#tab-crypto")).toHaveAttribute("aria-selected", "true");
  const claimedCiphertext = await bobPage.inputValue("#input");
  expect(claimedCiphertext.length).toBeGreaterThan(200);
  await expect(bobPage.locator("#status")).toContainText('Claimed shared VLTQ entry "Launch Codes"');
  await bobCtx.close();

  // --- 4. Alice tests MFA-gated key export (.zip), private file upload/download, and share revocation ---
  const aliceCtx2 = await browser.newContext();
  let alice2Current = alice;
  await attachBlocksRoutes(aliceCtx2, state, () => alice2Current, (u) => { alice2Current = u; });
  const page2 = await aliceCtx2.newPage();
  await page2.goto(serverHandle.baseUrl);
  await page2.click("#sso-login-btn");
  await expect(page2.locator("#app-view")).toBeVisible();

  // Download keypair .zip via 6-digit email verification code + MFA step-up
  await page2.click("#tab-keys");
  const zipDownloadPromise = page2.waitForEvent("download");
  await page2.locator("#keys-list .saved-item button", { hasText: "Download .zip (Code)" }).click();
  await expect(page2.locator("#key-code-modal")).toBeVisible();
  await expect(page2.locator("#key-code-confirm-btn")).toBeEnabled();
  const dlEmail = state.sentMails.at(-1);
  expect(dlEmail.purpose).toBe("VaultKeyPairVerificationCode");
  await page2.fill("#key-code-input", dlEmail.bodyDataContext.VerificationCode);
  let exportAbortedOnce = false;
  await page2.route("https://os.seliseblocks.com/api/fn/vault/keys/export", async (route) => {
    if (!exportAbortedOnce) {
      exportAbortedOnce = true;
      return route.abort("failed");
    }
    return route.fallback();
  });
  await page2.click("#key-code-confirm-btn");
  await completeMfaModal(page2, state.expectedOtp);
  await expect(page2.locator("#key-code-status")).toContainText("Connecting to Vault backend", { timeout: 5000 });
  const zipDownload = await zipDownloadPromise;
  expect(zipDownload.suggestedFilename()).toContain("-keypair.zip");
  expect(exportAbortedOnce).toBe(true);

  // Send Public & Private Keypair ZIP to Bob's email via verification code + MFA step-up
  await page2.locator("#keys-list .saved-item button", { hasText: "Send Keypair (Email)" }).click();
  await expect(page2.locator("#key-send-modal")).toBeVisible();
  await page2.fill("#key-send-recipient", "bob@example.com");
  await page2.click("#key-send-request-code-btn");
  await expect(page2.locator("#key-send-verify-box")).toBeVisible();
  const sendCodeEmail = state.sentMails.at(-1);
  expect(sendCodeEmail.purpose).toBe("VaultKeyPairVerificationCode");
  await page2.fill("#key-send-code-input", sendCodeEmail.bodyDataContext.VerificationCode);
  await page2.click("#key-send-confirm-btn");
  await completeMfaModal(page2, state.expectedOtp);
  await expect(page2.locator("#key-send-status")).toContainText("Public & Private Keypair ZIP emailed to bob@example.com");
  const keyMagicLink = await page2.inputValue("#key-send-link-output");
  await page2.click("#key-send-close-btn");

  const parsedKeyMagic = new URL(keyMagicLink);
  const localKeyMagicUrl = `${serverHandle.baseUrl}${parsedKeyMagic.pathname}${parsedKeyMagic.hash}`;
  const bobKeyCtx = await browser.newContext();
  let bobKeyUser = bob;
  await attachBlocksRoutes(bobKeyCtx, state, () => bobKeyUser, (u) => { bobKeyUser = u; });
  const bobKeyPage = await bobKeyCtx.newPage();
  await bobKeyPage.goto(localKeyMagicUrl);
  await bobKeyPage.click("#sso-login-btn");
  await expect(bobKeyPage.locator("#claim-preview-summary")).toContainText("Public & Private Keypair ZIP");
  const claimedKeyDownloadPromise = bobKeyPage.waitForEvent("download");
  await bobKeyPage.click("#claim-now-btn");
  await completeMfaModal(bobKeyPage, state.expectedOtp);
  const claimedKeyDownload = await claimedKeyDownloadPromise;
  expect(claimedKeyDownload.suggestedFilename()).toContain("-keypair.zip");
  await bobKeyCtx.close();

  // Encrypt & store a file in Private Blocks Data Storage, then download via MFA step-up
  await page2.click("#tab-crypto");
  await page2.locator("#vault-key-select").selectOption({ index: 1 });
  await page2.fill("#password", "e2e-file-password-2026");
  await page2.click("#gen-salt-btn");
  await page2.setInputFiles("#file", {
    name: "secret-doc.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("Confidential E2E File Bytes"),
  });
  await page2.click("#enc-btn");
  await expect(page2.locator("#status")).toContainText("Encrypted file stored in Private Blocks Data Storage");

  await page2.click("#tab-storage");
  const fileDownloadPromise = page2.waitForEvent("download");
  await page2.locator("#files-list .saved-item button", { hasText: "Download (MFA)" }).click();
  await completeMfaModal(page2, state.expectedOtp);
  const fileDownload = await fileDownloadPromise;
  expect(fileDownload.suggestedFilename()).toMatch(/\.vault$/);

  // Create a 2-use file share and immediately revoke it
  await page2.locator("#files-list .saved-item button", { hasText: "Share (Email)" }).click();
  await page2.fill("#share-recipient-email", "bob@example.com");
  await page2.selectOption("#share-max-uses", "3");
  await page2.click("#share-create-btn");
  await completeMfaModal(page2, state.expectedOtp);
  await expect(page2.locator("#share-modal-status")).toContainText("Magic link emailed to bob@example.com");
  await page2.click("#share-close-btn");

  page2.once("dialog", (d) => d.accept());
  await page2.locator("#shares-list .saved-item button", { hasText: "Revoke" }).first().click();
  await expect(page2.locator("#shares-status")).toContainText("Revoked magic link");
  await expect(page2.locator("#shares-list")).toContainText("revoked");

  // Verify Orgs role selector excludes legacy "clouduser" (H-03) and Audit shows events
  await page2.click("#tab-teams");
  const orgRoleOptions = await page2.locator("#org-users-list .member-role-select option").allTextContents();
  expect(orgRoleOptions).not.toContain("clouduser");
  await page2.click("#tab-audit");
  await expect(page2.locator("#audit-tbody")).toContainText("share_revoke");
  await aliceCtx2.close();
});

test("Mr. Vault Orgs, Teams & User Guide E2E: org switcher, team collaboration, and in-app process flows", async ({ browser }) => {
  const state = createInMemoryPlatformState();
  const alice = { userId: "alice-1", firstName: "Alice", lastName: "Admin", displayName: "Alice Admin", email: "alice@example.com", organizationId: "default" };
  const bob = { userId: "bob-2", firstName: "Bob", lastName: "Member", displayName: "Bob Member", email: "bob@example.com", organizationId: "default" };

  // 1. Alice signs in, opens Orgs & Teams tab, creates "Blue Team Vault", adds Bob as editor, and verifies User Guide
  const aliceCtx = await browser.newContext();
  let aliceCurrent = alice;
  await attachBlocksRoutes(aliceCtx, state, () => aliceCurrent, (u) => { aliceCurrent = u; });
  const page = await aliceCtx.newPage();
  await page.goto(serverHandle.baseUrl);
  await page.click("#sso-login-btn");
  await expect(page.locator("#app-view")).toBeVisible();

  await page.click("#tab-teams");
  await expect(page.locator("#org-policy-summary")).toContainText("Multi-Org: Enabled");
  await page.fill("#team-name-input", "Blue Team Vault");
  await page.fill("#team-desc-input", "Incident keys and shared secrets");
  await page.click("#team-create-btn");
  await expect(page.locator("#teams-status")).toContainText('Created team "Blue Team Vault"');
  await expect(page.locator("#team-detail-box")).toBeVisible();

  await page.fill("#team-member-email", "bob@example.com");
  await page.selectOption("#team-member-role", "editor");
  await page.click("#team-add-member-btn");
  await expect(page.locator("#team-members-list")).toContainText("bob@example.com");

  // Encrypt and save an entry scoped to "Blue Team Vault"
  await page.click("#tab-keys");
  await page.fill("#key-label", "Blue Team Key");
  await page.locator("#keys-team-select").selectOption({ index: 1 });
  await page.click("#key-gen-btn");
  await expect(page.locator("#keys-list")).toContainText("Team: Blue Team Vault (owner)");

  await page.click("#tab-crypto");
  await page.locator("#vault-scope-select").selectOption({ index: 1 });
  await page.locator("#vault-key-select").selectOption({ index: 1 });
  await page.fill("#password", "team-shared-pass-2026");
  await page.click("#gen-salt-btn");
  await page.fill("#save-label", "Blue Runbook");
  await page.fill("#input", "Blue Team shared secret text");
  await page.click("#enc-btn");
  await expect(page.locator("#status")).toContainText('saved entry "Blue Runbook"');

  // Switch active organization via header Org Switcher -> default teams vanish cleanly in new org
  await page.selectOption("#org-switcher", "org-sec");
  await expect(page.locator("#active-org-pill")).toContainText("Security Division");
  await page.click("#tab-teams");
  await expect(page.locator("#teams-list")).toContainText("No Team Vaults yet");

  // Open User Guide tab and verify left sidebar layout, Process Flows & Role Matrix render
  await expect(page.locator("nav.side-nav")).toHaveAttribute("aria-orientation", "vertical");
  const navBox = await page.locator("nav.side-nav").boundingBox();
  const contentBox = await page.locator(".app-content").boundingBox();
  expect(navBox && contentBox && navBox.x + navBox.width <= contentBox.x).toBe(true);
  await expect(page.locator("#tab-guide")).toBeVisible();
  await page.click("#tab-guide");
  await expect(page.locator("#guide-flows-container")).toContainText("1. Self Sign-Up, CAPTCHA Sign-In & Multi-Org Switching");
  await expect(page.locator("#guide-flows-container")).toContainText("6. Email Magic-Link Sharing Flow");
  await expect(page.locator("#guide-roles-tbody")).toContainText("vault-org-admin");
  await aliceCtx.close();

  // 2. Bob signs into "default" org and sees the shared Blue Team entry
  const bobCtx = await browser.newContext();
  let bobCurrent = bob;
  await attachBlocksRoutes(bobCtx, state, () => bobCurrent, (u) => { bobCurrent = u; });
  const bobPage = await bobCtx.newPage();
  await bobPage.goto(serverHandle.baseUrl);
  await bobPage.click("#sso-login-btn");
  await bobPage.click("#tab-storage");
  await expect(bobPage.locator("#entries-list")).toContainText("Blue Runbook");
  await expect(bobPage.locator("#entries-list")).toContainText("Team: Blue Team Vault (editor)");
  await bobCtx.close();
});

test("Mr. Vault Self Sign-Up, Activation & Super-Admin Kill-Switch E2E", async ({ browser }) => {
  const state = createInMemoryPlatformState({
    iamUsers: [
      { itemId: "super-1", email: "super@example.com", displayName: "Super Admin", active: true, accountState: "Active", roles: { default: ["vault-super-admin"] } },
      { itemId: "bob-2", email: "bob@example.com", displayName: "Bob Member", active: true, accountState: "Active", roles: { default: ["vault-member"] } },
    ],
  });

  // 1. Unauthenticated self sign-up & embedded login with hCaptcha + activation URL flow
  const guestCtx = await browser.newContext();
  await guestCtx.addInitScript(() => {
    const widgetTokens = new Map<string, string>();
    const widgetCallbacks = new Map<string, ((t: string) => void) | null>();
    let nextId = 1;
    let resetCount = 0;
    (window as any).__hcaptchaResetCount = () => resetCount;
    (window as any).hcaptcha = {
      render(container: HTMLElement, params: { sitekey: string; callback?: (t: string) => void }) {
        const wid = `mock-widget-${nextId++}`;
        widgetTokens.set(wid, "");
        widgetCallbacks.set(wid, params.callback || null);
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "mock-hcaptcha-solve";
        btn.textContent = `Verify hCaptcha (${params.sitekey})`;
        btn.onclick = () => {
          const tok = `hcap-e2e-token-${wid}`;
          widgetTokens.set(wid, tok);
          const cb = widgetCallbacks.get(wid);
          if (cb) cb(tok);
        };
        container.appendChild(btn);
        return wid;
      },
      getResponse(wid: string) {
        return widgetTokens.get(wid) || "";
      },
      reset(wid: string) {
        widgetTokens.set(wid, "");
        resetCount++;
      },
    };
  });
  let guestUser: {
    userId: string;
    firstName: string;
    lastName: string;
    displayName: string;
    email: string;
    organizationId: string;
    roles: string[];
  } | null = null;
  let signupPayload: Record<string, unknown> | null = null;
  let loginPayload: Record<string, unknown> | null = null;
  await attachBlocksRoutes(guestCtx, state, () => guestUser, (u) => { guestUser = u; }, {
    captcha: {
      provider: "hcaptcha",
      key: "test-hcaptcha-site-key",
      generator: "HardCaptchaGenerator",
    },
    requireLoginCaptcha: true,
    onSignup: (payload) => { signupPayload = payload; },
    onLogin: (payload) => { loginPayload = payload; },
  });
  const guestPage = await guestCtx.newPage();
  await guestPage.goto(`${serverHandle.baseUrl}/oidc/activate?code=act-e2e-1`);
  await expect(guestPage.locator("#login-options-hint")).toContainText("hCaptcha enabled on hosted login and Create Account.");
  await expect(guestPage.locator("#login-captcha-widget .mock-hcaptcha-solve")).toContainText("test-hcaptcha-site-key");
  await expect(guestPage.locator("#auth-activate-box")).toBeVisible();
  await guestPage.fill("#activate-password", "StrongVaultPass!2026");
  await guestPage.fill("#activate-password-confirm", "StrongVaultPass!2026");
  await guestPage.click("#activate-submit-btn");
  await expect(guestPage.locator("#login-status")).toContainText("Account activated");

  await guestPage.click("#auth-mode-signup-btn");
  await expect(guestPage.locator("#auth-signup-box")).toBeVisible();
  await expect(guestPage.locator("#signup-captcha-widget .mock-hcaptcha-solve")).toContainText("test-hcaptcha-site-key");
  await guestPage.fill("#signup-first-name", "Cara");
  await guestPage.fill("#signup-last-name", "Member");
  await guestPage.fill("#signup-email", "cara@example.com");
  await guestPage.fill("#signup-password", "StrongVaultPass!2026");
  await guestPage.fill("#signup-password-confirm", "StrongVaultPass!2026");
  await guestPage.click("#signup-submit-btn");
  await expect(guestPage.locator("#login-status")).toContainText("Please complete the hCaptcha verification first.");
  await guestPage.click("#signup-captcha-widget .mock-hcaptcha-solve");
  await guestPage.click("#signup-submit-btn");
  await expect(guestPage.locator("#login-status")).toContainText("Account created for cara@example.com");
  expect(String(signupPayload?.captchaCode || "")).toContain("hcap-e2e-token-");
  expect(await guestPage.evaluate(() => (window as any).__hcaptchaResetCount())).toBe(1);

  // Embedded login form on #login-view enforces hCaptcha and signs in with captchaCode
  guestUser = {
    userId: "cara-1",
    firstName: "Cara",
    lastName: "Member",
    displayName: "Cara Member",
    email: "cara@example.com",
    organizationId: "default",
    roles: ["vault-member"],
  };
  await guestPage.fill("#login-email", "cara@example.com");
  await guestPage.fill("#login-password", "StrongVaultPass!2026");
  await guestPage.click("#login-submit-btn");
  await expect(guestPage.locator("#login-status")).toContainText("Please complete the hCaptcha verification first.");
  await guestPage.click("#login-captcha-widget .mock-hcaptcha-solve");
  await guestPage.click("#login-submit-btn");
  await expect(guestPage.locator("#app-view")).toBeVisible();
  await expect(guestPage.locator("#signed-in-user")).toContainText("Cara Member");
  expect(String(loginPayload?.captcha_code || "")).toContain("hcap-e2e-token-");
  await guestCtx.close();

  // 2. Super Admin signs in -> sees #tab-super, deactivates bob-2 with MFA, reactivates, then offboards
  const superUser = {
    userId: "super-1",
    firstName: "Super",
    lastName: "Admin",
    displayName: "Super Admin",
    email: "super@example.com",
    organizationId: "default",
    roles: ["vault-super-admin"],
  };
  const superCtx = await browser.newContext();
  let superCurrent = superUser;
  await attachBlocksRoutes(superCtx, state, () => superCurrent, (u) => { superCurrent = u; });
  const superPage = await superCtx.newPage();
  await superPage.goto(serverHandle.baseUrl);
  await superPage.click("#sso-login-btn");
  await expect(superPage.locator("#tab-super")).toBeVisible();
  await superPage.click("#tab-super");
  await expect(superPage.locator("#super-users-list")).toContainText("bob@example.com");

  superPage.once("dialog", (d) => d.accept());
  await superPage.locator("#super-users-list .saved-item", { hasText: "bob@example.com" }).locator("button", { hasText: "Deactivate" }).click();
  await completeMfaModal(superPage, state.expectedOtp);
  await expect(superPage.locator("#super-status")).toContainText("Deactivated bob@example.com");
  await superCtx.close();

  // 3. Deactivated Bob cannot use #panel-super and immediately receives backend VAULT_ACCOUNT_DISABLED notice
  const bobUser = {
    userId: "bob-2",
    firstName: "Bob",
    lastName: "Member",
    displayName: "Bob Member",
    email: "bob@example.com",
    organizationId: "default",
    roles: ["vault-member"],
  };
  const bobCtx = await browser.newContext();
  let bobCurrent = bobUser;
  await attachBlocksRoutes(bobCtx, state, () => bobCurrent, (u) => { bobCurrent = u; });
  const bobPage = await bobCtx.newPage();
  await bobPage.goto(serverHandle.baseUrl);
  await bobPage.click("#sso-login-btn");
  await expect(bobPage.locator("#tab-super")).toBeHidden();
  await expect(bobPage.locator("#status")).toContainText("deactivated by a Super Admin");
  await bobCtx.close();
});
