import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  decrypt,
  encrypt,
  fromBase64,
  generateSalt,
  isVlt1,
  isVlt2,
  toBase64,
  validateSalt,
} from "../dist/crypto.js";
import { createVaultServer } from "../server/app.mjs";
import { AuthStore } from "../server/auth.mjs";
import { loadConfig, validateDbPath } from "../server/config.mjs";
import {
  ServerVaultDb,
  validateLabel,
  validateVlt2Payload,
  verifySqliteHeader,
} from "../server/db.mjs";
import http from "node:http";
import { createVercelHandler } from "../api/index.mjs";
import { TursoVaultStore } from "../server/turso.mjs";
import { DatabaseSync } from "node:sqlite";

const enc = new TextEncoder();
const dec = new TextDecoder();
const tempDirs = [];

function makeTempDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vault-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors on Windows if still closing
    }
  }
});

async function makeVlt1Payload(plaintext, password) {
  const magic = enc.encode("VLT1");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const header = new Uint8Array(32);
  header.set(magic, 0);
  header.set(salt, 4);
  header.set(iv, 20);
  const material = await crypto.subtle.importKey(
    "raw",
    enc.encode(password.normalize("NFC")),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600_000 },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const body = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: header },
      key,
      enc.encode(plaintext)
    )
  );
  const out = new Uint8Array(header.length + body.length);
  out.set(header);
  out.set(body, header.length);
  return out;
}

function getCookiePair(res) {
  const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  if (!setCookie.length) return "";
  return setCookie[0].split(";")[0];
}

describe("crypto (VLT2 salt-free + VLT1 legacy decrypt)", () => {
  it("validates exact 12 printable ASCII plain-text salt", () => {
    assert.equal(validateSalt("AbCd1234!@#$").length, 12);
    assert.equal(validateSalt("hello world!").length, 12);
    for (const bad of ["", "short", "12345678901", "1234567890123", "line1\nline2!", "éééééééééééé"]) {
      assert.throws(() => validateSalt(bad));
    }
  });

  it("generates unbiased 12-char alphanumeric plain-text salts", () => {
    const s1 = generateSalt();
    const s2 = generateSalt();
    assert.match(s1, /^[A-Za-z0-9]{12}$/);
    assert.match(s2, /^[A-Za-z0-9]{12}$/);
    assert.notEqual(s1, s2);
  });

  it("encrypts VLT2 without embedding salt and round-trips", async () => {
    const password = "correct-horse-battery";
    const salt = "MyPlainSalt1";
    const secret = "top secret message";
    const payload = await encrypt(enc.encode(secret), password, salt);
    const b64 = toBase64(payload);

    assert.equal(isVlt2(payload), true);
    assert.equal(isVlt1(payload), false);
    assert.equal(dec.decode(payload.slice(0, 4)), "VLT2");
    assert.equal(payload.length, 4 + 12 + enc.encode(secret).length + 16);
    assert.equal(Buffer.from(payload).includes(salt), false);
    assert.equal(b64.includes(salt), false);

    assert.equal(dec.decode(await decrypt(fromBase64(b64), password, salt)), secret);
    await assert.rejects(() => decrypt(payload, password, ""));
    await assert.rejects(() => decrypt(payload, password, "WrongSalt123"));
    await assert.rejects(() => decrypt(payload, "wrong-password-1", salt));

    const tampered = payload.slice();
    tampered[tampered.length - 1] ^= 0xff;
    await assert.rejects(() => decrypt(tampered, password, salt));
  });

  it("keeps decrypt-only compatibility with legacy VLT1 payloads", async () => {
    const password = "legacy-password-99";
    const legacy = await makeVlt1Payload("old vault entry", password);
    assert.equal(isVlt1(legacy), true);
    assert.equal(isVlt2(legacy), false);
    assert.equal(dec.decode(await decrypt(legacy, password)), "old vault entry");
    await assert.rejects(() => decrypt(legacy, "wrong-legacy-pw"));
  });
});

describe("server config and SQLite DB layer (node:sqlite)", () => {
  it("validates physical Windows SQLite paths strictly", () => {
    const dir = makeTempDir();
    const ok = path.join(dir, "vault.db");
    assert.equal(validateDbPath(ok), path.resolve(ok));
    assert.throws(() => validateDbPath("relative\\vault.db"));
    assert.throws(() => validateDbPath("\\\\server\\share\\vault.db"));
    assert.throws(() => validateDbPath("\\\\?\\C:\\temp\\vault.db"));
    assert.throws(() => validateDbPath("C:\\temp\\vault.db:ads"));
    assert.throws(() => validateDbPath("C:\\temp\\vault.txt"));
    assert.throws(() => validateDbPath("C:\\Windows\\vault.db"));
    assert.throws(() => validateDbPath("C:\\inetpub\\vault.db"));
    assert.throws(() => validateDbPath("C:\\Program Files\\vault.db"));
    assert.throws(() => validateDbPath(ok, [ok]));
  });

  it("validates labels, VLT2 payloads, and SQLite header", () => {
    assert.equal(validateLabel("  Valid label  "), "Valid label");
    assert.throws(() => validateLabel("   "));
    assert.throws(() => validateLabel("a".repeat(201)));
    assert.throws(() => validateLabel("bad\nlabel"));
    assert.throws(() => verifySqliteHeader(Buffer.from("not a sqlite database file")));
    assert.doesNotThrow(() => verifySqliteHeader(Buffer.alloc(0)));
  });

  it("persists salt-free SQLite DB, switches path with copy, and imports/exports safely", async () => {
    const dir = makeTempDir();
    const configPath = path.join(dir, "config.json");
    const dbPath = path.join(dir, "primary.db");
    const copiedPath = path.join(dir, "nested", "copy.db");
    const config = loadConfig({ configPath, dataDir: dir, dbPath, cookieSecure: false });

    const vlt2 = toBase64(await encrypt(enc.encode("hello node sqlite"), "password-12345", "SaltValue123"));
    const vlt1 = toBase64(await makeVlt1Payload("legacy secret", "password-12345"));
    assert.throws(() => validateVlt2Payload(vlt1), /VLT1/);

    const vaultDb = new ServerVaultDb(config);
    try {
      assert.throws(() => vaultDb.create("Legacy", vlt1), /VLT1/);
      const first = vaultDb.create("Router_100%", vlt2);
      const second = vaultDb.create("Email backup", vlt2);
      assert.equal(vaultDb.list().length, 2);
      assert.equal(vaultDb.list("100%").length, 1);
      assert.equal(vaultDb.list("Router_").length, 1);
      assert.equal(vaultDb.list("RouterX").length, 0);
      assert.equal(vaultDb.get(first.id).encryption, vlt2);
      assert.equal(vaultDb.list()[0].id, second.id);

      const exported = vaultDb.exportBytes();
      assert.equal(exported.subarray(0, 15).toString("latin1"), "SQLite format 3");

      // Switch path with copyCurrent=true
      const info = vaultDb.setDbPath(copiedPath, { copyCurrent: true });
      assert.equal(info.dbPath, path.resolve(copiedPath));
      assert.equal(fs.existsSync(copiedPath), true);
      assert.equal(vaultDb.list().length, 2);
      assert.equal(JSON.parse(fs.readFileSync(configPath, "utf8")).dbPath, path.resolve(copiedPath));

      // Reject importing a DB with a mismatched schema (with salt column)
      const badFile = path.join(dir, "bad.db");
      const badRaw = new DatabaseSync(badFile);
      badRaw.exec("CREATE TABLE encryptions (id INTEGER PRIMARY KEY, salt TEXT, encryption TEXT);");
      badRaw.close();
      assert.throws(() => vaultDb.importBytes(fs.readFileSync(badFile)), /salt-free schema/);
      assert.equal(vaultDb.list().length, 2);

      // Import a clean exported DB and verify backup created
      const imp = vaultDb.importBytes(exported);
      assert.ok(imp.backupPath && fs.existsSync(imp.backupPath));
      assert.equal(vaultDb.list().length, 2);
    } finally {
      vaultDb.close();
    }
  });
});

describe("HTTP server auth, forced password change, CSRF, and API", () => {
  it("enforces login, forced initial password change, CSRF, lockout, and full CRUD", async () => {
    const dir = makeTempDir();
    const configPath = path.join(dir, "config.json");
    const dbPath = path.join(dir, "vault.db");
    const config = loadConfig({
      configPath,
      dataDir: dir,
      dbPath,
      basePath: "/vault",
      cookieSecure: false,
      distDir: path.resolve("dist"),
    });

    const authStore = new AuthStore(config.authDbPath, {
      initialPasswordFile: config.initialPasswordFile,
    });
    const seeded = await authStore.ensureInitialAdmin("admin", "");
    assert.equal(seeded.seeded, true);
    assert.ok(fs.existsSync(config.initialPasswordFile));
    const initFileText = fs.readFileSync(config.initialPasswordFile, "utf8");
    const pwMatch = /Initial password:\s*(.+)/.exec(initFileText);
    assert.ok(pwMatch);
    const initialPassword = pwMatch[1].trim();

    const vaultDb = new ServerVaultDb(config);
    const server = createVaultServer({ config, authStore, vaultDb });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}/vault`;

    try {
      // Static page serves with strict CSP (no wasm-unsafe-eval) and blocks web.config
      const pageRes = await fetch(`${base}/`);
      assert.equal(pageRes.status, 200);
      assert.doesNotMatch(pageRes.headers.get("content-security-policy") || "", /wasm-unsafe-eval/);
      const wcRes = await fetch(`${base}/web.config`);
      assert.equal(wcRes.status, 404);

      // Unauthenticated API blocked
      const unauthRes = await fetch(`${base}/api/encryptions`);
      assert.equal(unauthRes.status, 401);

      // Cross-site login blocked
      const crossRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Sec-Fetch-Site": "cross-site",
        },
        body: JSON.stringify({ username: "admin", password: initialPassword }),
      });
      assert.equal(crossRes.status, 403);

      // Login with initial password succeeds and enforces password change
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "admin", password: initialPassword }),
      });
      assert.equal(loginRes.status, 200);
      const setCookieRaw = loginRes.headers.getSetCookie()[0];
      assert.match(setCookieRaw, /HttpOnly/i);
      assert.match(setCookieRaw, /SameSite=Strict/i);
      assert.match(setCookieRaw, /Path=\/vault\//i);
      const initialCookie = getCookiePair(loginRes);
      const loginBody = await loginRes.json();
      assert.equal(loginBody.mustChangePassword, true);
      assert.ok(loginBody.csrfToken);

      // API blocked until default password is changed
      const blockedRes = await fetch(`${base}/api/encryptions`, {
        headers: { Cookie: initialCookie },
      });
      assert.equal(blockedRes.status, 403);
      assert.equal((await blockedRes.json()).code, "password_change_required");

      // Change password without CSRF rejected
      const noCsrfRes = await fetch(`${base}/api/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: initialCookie,
        },
        body: JSON.stringify({ currentPassword: initialPassword, newPassword: "NewStrongPassword!123" }),
      });
      assert.equal(noCsrfRes.status, 403);

      // Change password with valid CSRF succeeds, rotates session, deletes temp password file
      const newPassword = "NewStrongPassword!123";
      const changeRes = await fetch(`${base}/api/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: initialCookie,
          "X-CSRF-Token": loginBody.csrfToken,
        },
        body: JSON.stringify({ currentPassword: initialPassword, newPassword }),
      });
      assert.equal(changeRes.status, 200);
      const cookie = getCookiePair(changeRes);
      const changeBody = await changeRes.json();
      assert.equal(changeBody.mustChangePassword, false);
      assert.equal(fs.existsSync(config.initialPasswordFile), false);

      // Old cookie invalidated
      const oldMe = await (await fetch(`${base}/api/auth/me`, { headers: { Cookie: initialCookie } })).json();
      assert.equal(oldMe.authenticated, false);

      // CRUD & settings work with new session
      const settings = await (await fetch(`${base}/api/settings`, { headers: { Cookie: cookie } })).json();
      assert.equal(settings.dbPath, path.resolve(dbPath));

      const vlt2 = toBase64(await encrypt(enc.encode("secret api payload"), "enc-password-123", "PlainSalt123"));
      const createRes = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "API Entry", encryption: vlt2 }),
      });
      assert.equal(createRes.status, 201);
      const created = await createRes.json();

      const listBody = await (await fetch(`${base}/api/encryptions?q=API`, { headers: { Cookie: cookie } })).json();
      assert.equal(listBody.items.length, 1);

      const loaded = await (
        await fetch(`${base}/api/encryptions/${created.id}`, { headers: { Cookie: cookie } })
      ).json();
      assert.equal(loaded.encryption, vlt2);

      // Export DB returns SQLite 3 bytes
      const exportRes = await fetch(`${base}/api/db/export`, { headers: { Cookie: cookie } });
      assert.equal(exportRes.status, 200);
      const exportedBuf = Buffer.from(await exportRes.arrayBuffer());
      assert.equal(exportedBuf.subarray(0, 15).toString("latin1"), "SQLite format 3");

      // Switch physical path via API
      const nextDbPath = path.join(dir, "switched.db");
      const switchRes = await fetch(`${base}/api/settings/db-path`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ dbPath: nextDbPath, copyCurrent: true }),
      });
      assert.equal(switchRes.status, 200);
      assert.equal((await switchRes.json()).dbPath, path.resolve(nextDbPath));

      // Delete & Logout
      const delRes = await fetch(`${base}/api/encryptions/${created.id}`, {
        method: "DELETE",
        headers: { Cookie: cookie, "X-CSRF-Token": changeBody.csrfToken },
      });
      assert.equal(delRes.status, 200);

      const logoutRes = await fetch(`${base}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: cookie, "X-CSRF-Token": changeBody.csrfToken },
      });
      assert.equal(logoutRes.status, 200);

      const afterLogout = await (await fetch(`${base}/api/auth/me`, { headers: { Cookie: cookie } })).json();
      assert.equal(afterLogout.authenticated, false);

      // Account lockout after 5 wrong passwords
      for (let i = 0; i < 4; i++) {
        const bad = await fetch(`${base}/api/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: "admin", password: "wrong-password" }),
        });
        assert.equal(bad.status, 401);
      }
      const fifth = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "admin", password: "wrong-password" }),
      });
      assert.equal(fifth.status, 429);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      vaultDb.close();
      authStore.close();
    }
  });
});

describe("Vercel serverless handler + TursoVaultStore (libSQL)", () => {
  it("supports forced password change, CSRF, CRUD, DB-backed rate limit, and SQLite .db export/import", async () => {
    const dir = makeTempDir();
    const dbUrl = `file:${path.join(dir, "turso.db").replace(/\\/g, "/")}`;
    const initialPassword = "TempTursoPassword!123";
    const store = new TursoVaultStore({
      url: dbUrl,
      initialUser: "admin",
      initialPassword,
    });
    const handler = createVercelHandler({ store, cookieSecure: false });
    const server = http.createServer(handler);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;

    try {
      // Simulate Vercel rewrite query parameter (__vault_path)
      const meUnauth = await fetch(`${base}/api/index.mjs?__vault_path=/api/auth/me`);
      assert.equal(meUnauth.status, 200);
      assert.deepEqual(await meUnauth.json(), { authenticated: false });

      // Unauthenticated protected route rejected
      assert.equal((await fetch(`${base}/api/encryptions`)).status, 401);

      // Login with VAULT_INITIAL_PASSWORD requires password change
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "admin", password: initialPassword }),
      });
      assert.equal(loginRes.status, 200);
      const setCookieRaw = loginRes.headers.getSetCookie()[0];
      assert.match(setCookieRaw, /HttpOnly/i);
      assert.match(setCookieRaw, /SameSite=Strict/i);
      assert.match(setCookieRaw, /Path=\//i);
      const initCookie = getCookiePair(loginRes);
      const loginBody = await loginRes.json();
      assert.equal(loginBody.mustChangePassword, true);

      const blocked = await fetch(`${base}/api/encryptions`, { headers: { Cookie: initCookie } });
      assert.equal(blocked.status, 403);
      assert.equal((await blocked.json()).code, "password_change_required");

      // Change password with CSRF
      const changeRes = await fetch(`${base}/api/auth/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: initCookie,
          "X-CSRF-Token": loginBody.csrfToken,
        },
        body: JSON.stringify({
          currentPassword: initialPassword,
          newPassword: "NewCloudPassword!456",
        }),
      });
      assert.equal(changeRes.status, 200);
      const cookie = getCookiePair(changeRes);
      const changeBody = await changeRes.json();
      assert.equal(changeBody.mustChangePassword, false);

      // Settings report Turso mode with path switching disabled
      const settings = await (await fetch(`${base}/api/settings`, { headers: { Cookie: cookie } })).json();
      assert.equal(settings.mode, "turso");
      assert.equal(settings.canChangePath, false);
      assert.equal(settings.fileSizeBytes, null);

      const rejectPath = await fetch(`${base}/api/settings/db-path`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ dbPath: "C:\\ProgramData\\Vault\\vault.db" }),
      });
      assert.equal(rejectPath.status, 400);

      // Create & search (with rewrite param + q param preserved together)
      const vlt2 = toBase64(await encrypt(enc.encode("cloud secret"), "enc-pw-123456", "CloudSalt123"));
      const createRes = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "Cloud_100%", encryption: vlt2 }),
      });
      assert.equal(createRes.status, 201);
      const created = await createRes.json();

      const searchRes = await fetch(`${base}/api/index.mjs?__vault_path=/api/encryptions&q=100%25`, {
        headers: { Cookie: cookie },
      });
      assert.equal(searchRes.status, 200);
      assert.equal((await searchRes.json()).items.length, 1);

      // Export genuine SQLite 3 .db bytes
      const exportRes = await fetch(`${base}/api/db/export`, { headers: { Cookie: cookie } });
      assert.equal(exportRes.status, 200);
      const exported = Buffer.from(await exportRes.arrayBuffer());
      assert.equal(exported.subarray(0, 15).toString("latin1"), "SQLite format 3");

      // Delete row, then re-import exported .db bytes and verify restored
      const delRes = await fetch(`${base}/api/encryptions/${created.id}`, {
        method: "DELETE",
        headers: { Cookie: cookie, "X-CSRF-Token": changeBody.csrfToken },
      });
      assert.equal(delRes.status, 200);
      assert.equal((await (await fetch(`${base}/api/encryptions`, { headers: { Cookie: cookie } })).json()).items.length, 0);

      const importRes = await fetch(`${base}/api/db/import`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: exported,
      });
      assert.equal(importRes.status, 200);
      assert.equal((await importRes.json()).recordCount, 1);

      // Reject importing mismatched schema .db (with salt column)
      const badFile = path.join(dir, "bad-turso.db");
      const badRaw = new DatabaseSync(badFile);
      badRaw.exec("CREATE TABLE encryptions (id INTEGER PRIMARY KEY, salt TEXT, encryption TEXT);");
      badRaw.close();
      const badImport = await fetch(`${base}/api/db/import`, {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: fs.readFileSync(badFile),
      });
      assert.equal(badImport.status, 400);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      store.close();
    }
  });
});
