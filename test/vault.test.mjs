import assert from "node:assert/strict";
import { describe, it } from "node:test";
import initSqlJs from "sql.js";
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
import {
  VaultDb,
  validateLabel,
  validateVlt2Payload,
  verifySqliteBytes,
} from "../dist/db.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

async function makeVlt1Payload(plaintext, password) {
  const magic = enc.encode("VLT1");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const header = new Uint8Array(32);
  header.set(magic, 0);
  header.set(salt, 4);
  header.set(iv, 20);
  const material = await crypto.subtle.importKey(
    "raw", enc.encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600_000 },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const body = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, enc.encode(plaintext))
  );
  const out = new Uint8Array(header.length + body.length);
  out.set(header);
  out.set(body, header.length);
  return out;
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

describe("browser SQLite DB (src/db.ts via sql.js WASM)", () => {
  it("validates labels, VLT2 payloads, and SQLite header", () => {
    assert.equal(validateLabel("  Valid label  "), "Valid label");
    assert.throws(() => validateLabel("   "));
    assert.throws(() => validateLabel("a".repeat(201)));
    assert.throws(() => validateLabel("bad\nlabel"));
    assert.throws(() => verifySqliteBytes(enc.encode("not a sqlite database file")));
    assert.doesNotThrow(() => verifySqliteBytes(new Uint8Array()));
  });

  it("creates salt-free schema, exports real SQLite bytes, searches safely, and rejects legacy/mismatched DBs", async () => {
    const SQL = await initSqlJs();
    const vlt2 = toBase64(await encrypt(enc.encode("hello wasm sqlite"), "password-12345", "SaltValue123"));
    const vlt1 = toBase64(await makeVlt1Payload("legacy secret", "password-12345"));
    const vlt3Bytes = new Uint8Array(36);
    vlt3Bytes.set(enc.encode("VLT3"));
    const vlt3 = toBase64(vlt3Bytes);

    assert.throws(() => validateVlt2Payload(vlt1), /VLT1/);
    assert.throws(() => validateVlt2Payload(vlt3), /VLT3/);
    assert.throws(() => validateVlt2Payload("not-base64!!!"));
    assert.throws(() => validateVlt2Payload(Buffer.from("VLT2tiny").toString("base64")));

    const db = new VaultDb(SQL);
    try {
      assert.throws(() => db.create("Legacy", vlt1), /VLT1/);

      const first = db.create("Router_100%", vlt2);
      const second = db.create("Email backup", vlt2);
      assert.equal(Number.isNaN(Date.parse(first.encrypted_at)), false);

      const list = db.list();
      assert.equal(list.length, 2);
      assert.deepEqual(Object.keys(list[0]).sort(), ["encrypted_at", "id", "label"]);
      assert.equal(list[0].id, second.id);

      // LIKE wildcard characters are matched literally.
      assert.equal(db.list("100%").length, 1);
      assert.equal(db.list("Router_").length, 1);
      assert.equal(db.list("RouterX").length, 0);

      assert.equal(db.get(first.id).encryption, vlt2);

      // Export real SQLite 3 bytes and re-open in a fresh VaultDb instance.
      const exported = db.exportBytes();
      assert.equal(dec.decode(exported.slice(0, 15)), "SQLite format 3");

      const reopened = new VaultDb(SQL, exported);
      try {
        assert.equal(reopened.list().length, 2);
        assert.equal(reopened.get(first.id).label, "Router_100%");
        assert.equal(reopened.remove(first.id), true);
        assert.equal(reopened.remove(first.id), false);
        assert.equal(reopened.get(first.id), undefined);
      } finally {
        reopened.close();
      }
    } finally {
      db.close();
    }

    // Reject an existing SQLite DB whose 'encryptions' table includes a salt column.
    const rawBad = new SQL.Database();
    rawBad.run("CREATE TABLE encryptions (id INTEGER PRIMARY KEY, salt TEXT, encryption TEXT);");
    const badBytes = rawBad.export();
    rawBad.close();
    assert.throws(() => new VaultDb(SQL, badBytes), /salt-free schema/);

    // Verify exact column list via raw sql.js inspection.
    const fresh = new VaultDb(SQL);
    const bytes = fresh.exportBytes();
    fresh.close();
    const inspector = new SQL.Database(bytes);
    const stmt = inspector.prepare("PRAGMA table_info(encryptions)");
    const cols = [];
    while (stmt.step()) cols.push(stmt.getAsObject().name);
    stmt.free();
    inspector.close();
    assert.deepEqual(cols, ["id", "label", "encryption", "encrypted_at"]);
  });
});
