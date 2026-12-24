import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import initSqlJs from "sql.js";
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
  VaultDb,
  validateLabel,
  validateVaultPayload,
  verifySqliteBytes,
} from "../dist/db.js";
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

describe("inner VLT2 layer and rejection of legacy VLT1", () => {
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

  it("keeps VLT2 inner encryption salt-free and rejects legacy VLT1 decryption", async () => {
    const password = "correct-horse-battery";
    const salt = "MyPlainSalt1";
    const secret = "top secret message";
    const payload = await encrypt(enc.encode(secret), password, salt);
    assert.equal(isVlt2(payload), true);
    assert.equal(dec.decode(payload.slice(0, 4)), "VLT2");
    assert.equal(Buffer.from(payload).includes(salt), false);
    assert.equal(dec.decode(await decrypt(payload, password, salt)), secret);

    const legacy = await makeVlt1Payload("old vault entry", password);
    await assert.rejects(() => decrypt(legacy, password));
  });
});

describe("strict VLTQ-only post-quantum layered encryption & sql.js storage", () => {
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
        JSON.stringify({ format: "VLTQ-KEY", version: 1, suite: "ml_kem768_x25519", secretKey: "AAAA" })
      )
    );
  });

  it("allows only VLTQ for encrypt, decrypt, and SQLite storage (rejects VLT1, VLT2, VLT3)", async () => {
    const SQL = await initSqlJs();
    const kp = generatePqcKeyPair();
    const otherKp = generatePqcKeyPair();
    const password = "inner-password-12345";
    const salt = "SaltPlain123";
    const secret = "strict vltq secret";

    const wrapped = await encryptVltQ(enc.encode(secret), password, salt, kp.publicKey);
    const wrappedB64 = toBase64(wrapped);
    assert.equal(isVltQ(wrapped), true);
    assert.equal(isVlt2(wrapped), false);
    assert.equal(Buffer.from(wrapped).includes(salt), false);
    assert.equal(wrappedB64.includes(salt), false);
    assert.equal(validateVaultPayload(wrappedB64), wrappedB64);

    // Round-trip via decryptVltQ
    assert.equal(dec.decode(await decryptVltQ(fromBase64(wrappedB64), password, salt, kp.secretKey)), secret);

    // Wrong private key, wrong salt, wrong password, tampered body/header all fail
    await assert.rejects(() => decryptVltQ(wrapped, password, salt, otherKp.secretKey));
    await assert.rejects(() => decryptVltQ(wrapped, password, "WrongSalt123", kp.secretKey));
    await assert.rejects(() => decryptVltQ(wrapped, "wrong-password-1", salt, kp.secretKey));
    const tampered = wrapped.slice();
    tampered[tampered.length - 1] ^= 0xff;
    await assert.rejects(() => decryptVltQ(tampered, password, salt, kp.secretKey));
    const tamperedHdr = wrapped.slice();
    tamperedHdr[10] ^= 0x01;
    await assert.rejects(() => unwrapWithPqc(tamperedHdr, kp.secretKey));

    // Reject standalone VLT2, legacy VLT1, and VLT3 in BOTH decryptVltQ and VaultDb
    const standaloneVlt2 = await encrypt(enc.encode(secret), password, salt);
    const vlt2B64 = toBase64(standaloneVlt2);
    const legacyVlt1 = await makeVlt1Payload(secret, password);
    const vlt1B64 = toBase64(legacyVlt1);
    const vlt3Bytes = new Uint8Array(36);
    vlt3Bytes.set(enc.encode("VLT3"));
    const vlt3B64 = toBase64(vlt3Bytes);

    await assert.rejects(() => decryptVltQ(standaloneVlt2, password, salt, kp.secretKey), /VLTQ/);
    await assert.rejects(() => decryptVltQ(legacyVlt1, password, salt, kp.secretKey), /VLTQ/);
    await assert.rejects(() => wrapWithPqc(enc.encode("not vlt2"), kp.publicKey));
    await assert.rejects(() => wrapWithPqc(legacyVlt1, kp.publicKey));

    assert.throws(() => validateVaultPayload(vlt2B64), /VLT2.*disabled/);
    assert.throws(() => validateVaultPayload(vlt1B64), /VLT1.*disabled/);
    assert.throws(() => validateVaultPayload(vlt3B64), /VLT3.*disabled/);
    assert.throws(() => validateVaultPayload(Buffer.from(wrapped.slice(0, 100)).toString("base64")), /Truncated VLTQ/);

    assert.equal(validateLabel("  Valid label  "), "Valid label");
    assert.throws(() => verifySqliteBytes(enc.encode("not a sqlite database file")));

    const db = new VaultDb(SQL);
    try {
      assert.throws(() => db.create("Old VLT2", vlt2B64), /VLT2.*disabled/);
      assert.throws(() => db.create("Old VLT1", vlt1B64), /VLT1.*disabled/);

      const first = db.create("Router_100%", wrappedB64);
      const second = db.create("Email backup", wrappedB64);
      assert.equal(db.list().length, 2);
      assert.equal(db.list("100%").length, 1);
      assert.equal(db.list("Router_").length, 1);
      assert.equal(db.list("RouterX").length, 0);
      assert.equal(db.get(first.id).encryption, wrappedB64);
      assert.equal(db.list()[0].id, second.id);

      const exported = db.exportBytes();
      const reopened = new VaultDb(SQL, exported);
      try {
        assert.equal(reopened.list().length, 2);
        assert.equal(reopened.remove(first.id), true);
        assert.equal(reopened.get(first.id), undefined);
      } finally {
        reopened.close();
      }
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

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vault-zip-test-"));
    try {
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
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
