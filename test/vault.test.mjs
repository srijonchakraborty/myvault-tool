import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  decrypt,
  encrypt,
  fromBase64,
  generateSalt,
  isVlt2,
  toBase64,
  validateSalt,
} from "../dist/crypto.js";
import {
  decryptVltQ,
  encryptVltQ,
  generatePqcKeyPair,
  isVltQ,
  parsePublicKeyJson,
  parseSecretKeyJson,
  serializePublicKey,
  serializeSecretKey,
  unwrapWithPqc,
  wrapWithPqc,
} from "../dist/pqc.js";
import { crc32, createZip } from "../dist/zip.js";
import { createVaultServer } from "../server/app.mjs";
import { AuthStore } from "../server/auth.mjs";
import { loadConfig, validateDbPath } from "../server/config.mjs";
import {
  ServerVaultDb,
  validateLabel,
  validateVaultPayload,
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

  it("rejects legacy VLT1 decryption", async () => {
    const password = "legacy-password-99";
    const legacy = await makeVlt1Payload("old vault entry", password);
    assert.equal(isVlt2(legacy), false);
    await assert.rejects(() => decrypt(legacy, password));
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

    const kp = generatePqcKeyPair();
    const vltq = toBase64(await encryptVltQ(enc.encode("hello node sqlite"), "password-12345", "SaltValue123", kp.publicKey));
    const vlt2 = toBase64(await encrypt(enc.encode("hello node sqlite"), "password-12345", "SaltValue123"));
    const vlt1 = toBase64(await makeVlt1Payload("legacy secret", "password-12345"));
    assert.throws(() => validateVlt2Payload(vlt1), /VLT1/);
    assert.throws(() => validateVaultPayload(vlt2), /VLT2.*disabled/);

    const vaultDb = new ServerVaultDb(config);
    try {
      assert.throws(() => vaultDb.create("Legacy", vlt1), /VLT1.*disabled/);
      assert.throws(() => vaultDb.create("Standalone VLT2", vlt2), /VLT2.*disabled/);
      const first = vaultDb.create("Router_100%", vltq);
      const second = vaultDb.create("Email backup", vltq);
      assert.equal(vaultDb.list().length, 2);
      assert.equal(vaultDb.list("100%").length, 1);
      assert.equal(vaultDb.list("Router_").length, 1);
      assert.equal(vaultDb.list("RouterX").length, 0);
      assert.equal(vaultDb.get(first.id).encryption, vltq);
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

      const apiKp = generatePqcKeyPair();
      const vltqApi = toBase64(
        await encryptVltQ(enc.encode("secret api payload"), "enc-password-123", "PlainSalt123", apiKp.publicKey)
      );
      const vlt2Api = toBase64(await encrypt(enc.encode("secret api payload"), "enc-password-123", "PlainSalt123"));
      const rejectVlt2 = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "Rejected VLT2", encryption: vlt2Api }),
      });
      assert.equal(rejectVlt2.status, 400);

      const createRes = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "API Entry", encryption: vltqApi }),
      });
      assert.equal(createRes.status, 201);
      const created = await createRes.json();

      const listBody = await (await fetch(`${base}/api/encryptions?q=API`, { headers: { Cookie: cookie } })).json();
      assert.equal(listBody.items.length, 1);

      const loaded = await (
        await fetch(`${base}/api/encryptions/${created.id}`, { headers: { Cookie: cookie } })
      ).json();
      assert.equal(loaded.encryption, vltqApi);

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
      const tursoKp = generatePqcKeyPair();
      const vltqTurso = toBase64(
        await encryptVltQ(enc.encode("cloud secret"), "enc-pw-123456", "CloudSalt123", tursoKp.publicKey)
      );
      const vlt2Turso = toBase64(await encrypt(enc.encode("cloud secret"), "enc-pw-123456", "CloudSalt123"));
      const rejectTursoVlt2 = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "Rejected VLT2", encryption: vlt2Turso }),
      });
      assert.equal(rejectTursoVlt2.status, 400);

      const createRes = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "Cloud_100%", encryption: vltqTurso }),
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

      // Save, fetch, unwrap, and decrypt a VLTQ payload through TursoVaultStore
      const kp = generatePqcKeyPair();
      const vlt2ForTurso = toBase64(await encrypt(enc.encode("pqc turso secret"), "enc-pw-123456", "CloudSalt123"));
      const vltqBytes = await wrapWithPqc(fromBase64(vlt2ForTurso), kp.publicKey);
      const vltqB64 = toBase64(vltqBytes);
      const pqcCreate = await fetch(`${base}/api/encryptions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          "X-CSRF-Token": changeBody.csrfToken,
        },
        body: JSON.stringify({ label: "PQC Cloud", encryption: vltqB64 }),
      });
      assert.equal(pqcCreate.status, 201);
      const pqcCreated = await pqcCreate.json();
      const pqcLoaded = await (
        await fetch(`${base}/api/encryptions/${pqcCreated.id}`, { headers: { Cookie: cookie } })
      ).json();
      assert.equal(pqcLoaded.encryption, vltqB64);
      const unwrappedTurso = await unwrapWithPqc(fromBase64(pqcLoaded.encryption), kp.secretKey);
      assert.equal(dec.decode(await decrypt(unwrappedTurso, "enc-pw-123456", "CloudSalt123")), "pqc turso secret");
    } finally {
      await new Promise((resolve) => server.close(resolve));
      store.close();
    }
  });
});

describe("post-quantum outer layer (VLTQ hybrid ML-KEM-768 + X25519)", () => {
  it("serializes/validates keypair JSON and rejects swapped or corrupted keys", () => {
    const kp = generatePqcKeyPair();
    const pubJson = serializePublicKey(kp.publicKey);
    const keyJson = serializeSecretKey(kp.secretKey);

    assert.deepEqual(parsePublicKeyJson(pubJson), kp.publicKey);
    assert.deepEqual(parseSecretKeyJson(keyJson), kp.secretKey);

    assert.throws(() => parsePublicKeyJson(keyJson), /private key/i);
    assert.throws(() => parseSecretKeyJson(pubJson), /public key/i);
    assert.throws(() => parsePublicKeyJson("not-json"));
    assert.throws(() =>
      parseSecretKeyJson(
        JSON.stringify({
          format: "VLTQ-KEY",
          version: 1,
          suite: "ml_kem768_x25519",
          secretKey: "AAAA",
        })
      )
    );
  });

  it("wraps VLT2 output in VLTQ, enforces inner VLT2, detects tampering, and round-trips", async () => {
    const kp = generatePqcKeyPair();
    const otherKp = generatePqcKeyPair();
    const password = "inner-password-12345";
    const salt = "SaltPlain123";
    const secret = "double-encrypted post-quantum payload";

    // Inner encryption stays exact VLT2
    const innerVlt2 = await encrypt(enc.encode(secret), password, salt);
    assert.equal(isVlt2(innerVlt2), true);

    // Outer layer wraps the VLT2 result into VLTQ
    const wrapped = await wrapWithPqc(innerVlt2, kp.publicKey);
    const wrappedB64 = toBase64(wrapped);
    assert.equal(isVltQ(wrapped), true);
    assert.equal(isVlt2(wrapped), false);
    assert.equal(dec.decode(wrapped.slice(0, 4)), "VLTQ");
    assert.equal(Buffer.from(wrapped).includes(salt), false);
    assert.equal(wrappedB64.includes(salt), false);
    assert.equal(validateVaultPayload(wrappedB64), wrappedB64);

    // Unwrap -> inner VLT2 -> plaintext
    const unwrapped = await unwrapWithPqc(fromBase64(wrappedB64), kp.secretKey);
    assert.equal(isVlt2(unwrapped), true);
    assert.equal(dec.decode(await decrypt(unwrapped, password, salt)), secret);

    // Reject wrong private key
    await assert.rejects(() => unwrapWithPqc(wrapped, otherKp.secretKey));

    // Reject tampered ciphertext and tampered header
    const tamperedBody = wrapped.slice();
    tamperedBody[tamperedBody.length - 1] ^= 0xff;
    await assert.rejects(() => unwrapWithPqc(tamperedBody, kp.secretKey));
    const tamperedHeader = wrapped.slice();
    tamperedHeader[10] ^= 0x01;
    await assert.rejects(() => unwrapWithPqc(tamperedHeader, kp.secretKey));

    // Reject wrapping non-VLT2 data (raw plaintext or legacy VLT1)
    await assert.rejects(() => wrapWithPqc(enc.encode("not vlt2"), kp.publicKey));
    const vlt1 = await makeVlt1Payload("legacy", password);
    await assert.rejects(() => wrapWithPqc(vlt1, kp.publicKey));

    // Server payload validator rejects truncated VLTQ and wrong version
    const truncated = Buffer.from(wrapped.slice(0, 100)).toString("base64");
    assert.throws(() => validateVaultPayload(truncated), /Truncated VLTQ/);
    const badVer = wrapped.slice();
    badVer[4] = 99;
    assert.throws(() => validateVaultPayload(toBase64(badVer)), /Unsupported VLTQ/);

    // Reject standalone VLT2 in decryptVltQ and ServerVaultDb
    await assert.rejects(() => decryptVltQ(innerVlt2, password, salt, kp.secretKey), /VLTQ/);
    assert.throws(() => validateVaultPayload(toBase64(innerVlt2)), /VLT2.*disabled/);
    assert.throws(() => validateVaultPayload(toBase64(vlt1)), /VLT1.*disabled/);

    // Local ServerVaultDb accepts VLTQ and rejects standalone VLT2
    const dir = makeTempDir();
    const cfg = loadConfig({
      configPath: path.join(dir, "config.json"),
      dataDir: dir,
      dbPath: path.join(dir, "pqc.db"),
      cookieSecure: false,
    });
    const db = new ServerVaultDb(cfg);
    try {
      const savedQ = db.create("PQC Entry", wrappedB64);
      assert.equal(db.get(savedQ.id).encryption, wrappedB64);
      assert.throws(() => db.create("VLT2 Entry", toBase64(innerVlt2)), /VLT2.*disabled/);
    } finally {
      db.close();
    }
  });

  it("packages vault-pqc.pub.json and vault-pqc.key.json into a valid ZIP archive", () => {
    assert.equal(crc32(enc.encode("123456789")), 0xcbf43926);
    assert.throws(() => createZip([]));
    assert.throws(() => createZip([{ name: "../evil.json", data: "{}" }]));

    const kp = generatePqcKeyPair();
    const pubJson = serializePublicKey(kp.publicKey);
    const keyJson = serializeSecretKey(kp.secretKey);
    const zipBytes = createZip([
      { name: "vault-pqc.pub.json", data: pubJson },
      { name: "vault-pqc.key.json", data: keyJson },
    ]);

    const dir = makeTempDir();
    const zipPath = path.join(dir, "vault-pqc-keypair.zip");
    const outDir = path.join(dir, "extracted");
    fs.writeFileSync(zipPath, zipBytes);
    execFileSync("powershell.exe", [
      "-NoProfile",
      "-Command",
      `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${outDir.replace(/'/g, "''")}' -Force`,
    ]);
    assert.equal(fs.readFileSync(path.join(outDir, "vault-pqc.pub.json"), "utf8"), pubJson);
    assert.equal(fs.readFileSync(path.join(outDir, "vault-pqc.key.json"), "utf8"), keyJson);
    assert.deepEqual(parsePublicKeyJson(fs.readFileSync(path.join(outDir, "vault-pqc.pub.json"), "utf8")), kp.publicKey);
    assert.deepEqual(parseSecretKeyJson(fs.readFileSync(path.join(outDir, "vault-pqc.key.json"), "utf8")), kp.secretKey);
  });
});
