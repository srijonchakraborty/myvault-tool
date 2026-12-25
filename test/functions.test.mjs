import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { after, before, describe, it } from "node:test";
import { build } from "esbuild";

const enc = new TextEncoder();
const dec = new TextDecoder();

let tmpDir;
let cryptoMod;
let pqcMod;
let envelopeMod;
let mfaMod;
let valMod;
let auditMod;
let zipMod;
let shareMod;

async function loadTsModule(relPath, outName) {
  const entry = path.resolve("functions-app/lib", relPath);
  const outFile = path.join(tmpDir, outName);
  await build({
    entryPoints: [entry],
    bundle: true,
    format: "esm",
    platform: "node",
    target: "es2022",
    outfile: outFile,
    logLevel: "silent",
  });
  return import(pathToFileURL(outFile).href);
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mr-vault-fn-test-"));
  [cryptoMod, pqcMod, envelopeMod, mfaMod, valMod, auditMod, zipMod, shareMod] = await Promise.all([
    loadTsModule("crypto.ts", "crypto.mjs"),
    loadTsModule("pqc.ts", "pqc.mjs"),
    loadTsModule("envelope.ts", "envelope.mjs"),
    loadTsModule("mfa-guard.ts", "mfa-guard.mjs"),
    loadTsModule("validation.ts", "validation.mjs"),
    loadTsModule("audit.ts", "audit.mjs"),
    loadTsModule("zip.ts", "zip.mjs"),
    loadTsModule("share.ts", "share.mjs"),
  ]);
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("backend VLT2 & VLTQ cryptography (functions-app/lib)", () => {
  it("validates and generates exact 12-char printable ASCII salts", () => {
    assert.equal(cryptoMod.validateSalt("AbCd1234!@#$").length, 12);
    for (const bad of ["", "short", "1234567890123", "bad\nsalt1234"]) {
      assert.throws(() => cryptoMod.validateSalt(bad));
    }
    const s1 = cryptoMod.generateSalt();
    const s2 = cryptoMod.generateSalt();
    assert.match(s1, /^[A-Za-z0-9]{12}$/);
    assert.notEqual(s1, s2);
  });

  it("encrypts and decrypts VLTQ layered payloads and rejects tampering and legacy formats", async () => {
    const kp = pqcMod.generatePqcKeyPair();
    const otherKp = pqcMod.generatePqcKeyPair();
    const salt = cryptoMod.generateSalt();
    const password = "strong-vault-password-2026";
    const secret = "classified backend-encrypted payload";

    assert.equal(pqcMod.verifyKeyPairMatch(kp.publicKey, kp.secretKey), true);
    assert.equal(pqcMod.verifyKeyPairMatch(kp.publicKey, otherKp.secretKey), false);

    const fp = await pqcMod.computeKeyFingerprint(kp.publicKey);
    assert.match(fp, /^[a-f0-9]{64}$/);

    const encrypted = await pqcMod.encryptVltQ(enc.encode(secret), password, salt, kp.publicKey);
    const b64 = cryptoMod.toBase64(encrypted);
    assert.equal(pqcMod.isVltQ(encrypted), true);
    assert.equal(b64.includes(salt), false);

    const decrypted = await pqcMod.decryptVltQ(encrypted, password, salt, kp.secretKey);
    assert.equal(dec.decode(decrypted), secret);

    await assert.rejects(() => pqcMod.decryptVltQ(encrypted, password, salt, otherKp.secretKey));
    await assert.rejects(() => pqcMod.decryptVltQ(encrypted, "wrong-password-2026", salt, kp.secretKey));
    await assert.rejects(() => pqcMod.decryptVltQ(encrypted, password, "WrongSalt123", kp.secretKey));

    const tampered = encrypted.slice();
    tampered[tampered.length - 1] ^= 0xff;
    await assert.rejects(() => pqcMod.decryptVltQ(tampered, password, salt, kp.secretKey));

    // Reject standalone VLT2 and legacy VLT1
    const standaloneVlt2 = await cryptoMod.encryptVlt2(enc.encode(secret), password, salt);
    assert.throws(() => pqcMod.validateVltQHeader(standaloneVlt2), /VLT2/);
    const fakeVlt1 = new Uint8Array([0x56, 0x4c, 0x54, 0x31, 0, 0, 0, 0]);
    assert.throws(() => pqcMod.validateVltQHeader(fakeVlt1), /VLT1/);
  });

  it("serializes/parses keypair JSON and blocks swapped key types", () => {
    const kp = pqcMod.generatePqcKeyPair();
    const pubJson = pqcMod.serializePublicKey(kp.publicKey);
    const keyJson = pqcMod.serializeSecretKey(kp.secretKey);
    assert.deepEqual(pqcMod.parsePublicKeyJson(pubJson), kp.publicKey);
    assert.deepEqual(pqcMod.parseSecretKeyJson(keyJson), kp.secretKey);
    assert.throws(() => pqcMod.parsePublicKeyJson(keyJson), /private key/i);
    assert.throws(() => pqcMod.parseSecretKeyJson(pubJson), /public key/i);
  });
});

describe("envelope-encrypted PQC private key store", () => {
  it("seals and opens private keys with KEK-wrapped DEK and optional passphrase", async () => {
    const masterKek = crypto.randomBytes(32).toString("base64");
    const wrongKek = crypto.randomBytes(32).toString("base64");
    const kp = pqcMod.generatePqcKeyPair();
    const fp = await pqcMod.computeKeyFingerprint(kp.publicKey);
    const rawKeyCopy = kp.secretKey.slice();

    const env = await envelopeMod.sealPrivateKey(kp.secretKey, {
      envelopeRef: "env-0011223344556677",
      keyPairId: "key-abc-123",
      ownerUserId: "user-1",
      keyFingerprint: fp,
      masterKekBase64: masterKek,
    });
    assert.equal(env.hasPassphraseLayer, false);
    assert.equal(env.encryptedSecretKey.includes(cryptoMod.toBase64(rawKeyCopy)), false);

    const opened = await envelopeMod.openPrivateKey(env, masterKek, "user-1");
    assert.deepEqual(opened, rawKeyCopy);

    // Reject wrong owner, wrong KEK, tampered DEK, tampered ciphertext
    await assert.rejects(() => envelopeMod.openPrivateKey(env, masterKek, "user-2"), /does not belong/);
    await assert.rejects(() => envelopeMod.openPrivateKey(env, wrongKek, "user-1"), /unwrap keystore DEK/);
    await assert.rejects(
      () => envelopeMod.openPrivateKey({ ...env, wrappedDek: crypto.randomBytes(48).toString("base64") }, masterKek, "user-1")
    );
    await assert.rejects(
      () => envelopeMod.openPrivateKey({ ...env, encryptedSecretKey: crypto.randomBytes(48).toString("base64") }, masterKek, "user-1")
    );

    // Optional passphrase layer
    const envWithPass = await envelopeMod.sealPrivateKey(kp.secretKey, {
      envelopeRef: "env-pass-11223344",
      keyPairId: "key-pass-456",
      ownerUserId: "user-1",
      keyFingerprint: fp,
      masterKekBase64: masterKek,
      passphrase: "my-key-passphrase-2026",
    });
    assert.equal(envWithPass.hasPassphraseLayer, true);
    await assert.rejects(() => envelopeMod.openPrivateKey(envWithPass, masterKek, "user-1"), /passphrase/);
    await assert.rejects(
      () => envelopeMod.openPrivateKey(envWithPass, masterKek, "user-1", "wrong-passphrase-2026"),
      /Wrong key-protection passphrase/
    );
    const openedPass = await envelopeMod.openPrivateKey(
      envWithPass,
      masterKek,
      "user-1",
      "my-key-passphrase-2026"
    );
    assert.deepEqual(openedPass, rawKeyCopy);
  });
});

describe("MFA step-up grant signing, verification, and IAM result check", () => {
  it("signs, verifies, and rejects tampered/expired step-up tokens", async () => {
    const secret = new Uint8Array(crypto.randomBytes(32));
    const wrongSecret = new Uint8Array(crypto.randomBytes(32));
    const now = Date.now();
    const payload = {
      v: 1,
      jti: "0123456789abcdef0123456789abcdef",
      uid: "user-42",
      pur: "file_download",
      rid: "file-99",
      iat: now,
      exp: now + 60_000,
    };
    const token = await mfaMod.signStepUpToken(payload, secret);
    const verified = await mfaMod.verifyStepUpToken(token, secret, now + 1000);
    assert.deepEqual(verified, payload);

    assert.equal(await mfaMod.verifyStepUpToken(token, wrongSecret, now + 1000), null);
    assert.equal(await mfaMod.verifyStepUpToken(token, secret, now + 61_000), null);
    assert.equal(await mfaMod.verifyStepUpToken(token + "x", secret, now + 1000), null);
    assert.equal(await mfaMod.verifyStepUpToken("bad.token", secret, now + 1000), null);
  });

  it("evaluates IAM MFA verify responses strictly (fail closed)", () => {
    assert.equal(mfaMod.isIamMfaVerifySuccess({ isSuccess: true }), true);
    assert.equal(mfaMod.isIamMfaVerifySuccess({ verified: true }), true);
    assert.equal(mfaMod.isIamMfaVerifySuccess({ isSuccess: false }), false);
    assert.equal(mfaMod.isIamMfaVerifySuccess({ isSuccess: true, error: "invalid_code" }), false);
    assert.equal(mfaMod.isIamMfaVerifySuccess({ isSuccess: true, errors: { code: "bad" } }), false);
    assert.equal(mfaMod.isIamMfaVerifySuccess({}), false);
    assert.equal(mfaMod.isIamMfaVerifySuccess(null), false);
    assert.equal(mfaMod.isMfaStepUpEnabled({ config: {} }), true);
    assert.equal(mfaMod.isMfaStepUpEnabled({ config: { MFA_STEP_UP_ENABLED: "true" } }), true);
    assert.equal(mfaMod.isMfaStepUpEnabled({ config: { MFA_STEP_UP_ENABLED: "false" } }), false);
  });
});

describe("validation, audit redaction, and ZIP packaging", () => {
  it("sanitizes filenames, redacts logs, and creates valid PKZIP archives", () => {
    assert.equal(valMod.sanitizeFileName("../../secret/report.pdf"), "report.pdf");
    assert.match(valMod.toStoredVaultFileName("report.pdf", "abcdef123456"), /^report\.pdf-abcdef123456\.vault$/);
    assert.equal(valMod.validateLabel("  Vault Key  "), "Vault Key");
    assert.throws(() => valMod.validateLabel("bad\nlabel"));

    const redacted = auditMod.redactLogData({
      action: "key_export",
      password: "super-secret-password",
      salt: "AbCd12345678",
      verificationCode: "123456",
      stepUpToken: "eyJ.sig",
      magicToken: "share.sig",
      magicLink: "https://dxtabn-exboa.slsblx.com/share#secret",
      wrappedDek: "base64",
    });
    assert.equal(redacted.action, "key_export");
    assert.equal(redacted.password, "[REDACTED]");
    assert.equal(redacted.salt, "[REDACTED]");
    assert.equal(redacted.verificationCode, "[REDACTED]");
    assert.equal(redacted.stepUpToken, "[REDACTED]");
    assert.equal(redacted.magicToken, "[REDACTED]");
    assert.equal(redacted.magicLink, "[REDACTED]");
    assert.equal(redacted.wrappedDek, "[REDACTED]");

    assert.equal(zipMod.crc32(enc.encode("123456789")), 0xcbf43926);
    const zipBytes = zipMod.createZip([{ name: "vault-pqc.pub.json", data: "{}" }]);
    assert.equal(zipBytes[0], 0x50); // 'P'
    assert.equal(zipBytes[1], 0x4b); // 'K'
    assert.throws(() => zipMod.createZip([{ name: "../escape.json", data: "{}" }]));
  });
});

describe("magic-link email sharing (functions-app/lib/share.ts)", () => {
  it("signs, verifies, and extracts domain-separated magic share tokens", async () => {
    const grantSecret = new Uint8Array(crypto.randomBytes(32));
    const wrongSecret = new Uint8Array(crypto.randomBytes(32));
    const now = Date.now();
    const payload = {
      v: 1,
      sid: "0123456789abcdef0123456789abcdef",
      jti: "fedcba9876543210fedcba9876543210",
      uid: "owner-user-1",
      rem: "alice@example.com",
      iat: now,
      exp: now + 3600_000,
    };

    const token = await shareMod.signMagicShareToken(payload, grantSecret);
    const verified = await shareMod.verifyMagicShareToken(token, grantSecret, now + 1000);
    assert.deepEqual(verified, payload);

    // Must not verify as an MFA step-up token (domain separation via HKDF)
    assert.equal(await mfaMod.verifyStepUpToken(token, grantSecret, now + 1000), null);
    assert.equal(await shareMod.verifyMagicShareToken(token, wrongSecret, now + 1000), null);
    assert.equal(await shareMod.verifyMagicShareToken(token, grantSecret, now + 3601_000), null);
    assert.equal(await shareMod.verifyMagicShareToken(token + "x", grantSecret, now + 1000), null);

    const url = shareMod.buildMagicShareUrl("https://dxtabn-exboa.slsblx.com", token);
    assert.equal(url, `https://dxtabn-exboa.slsblx.com/share#${token}`);
    assert.equal(shareMod.extractMagicTokenInput(url), token);
    assert.equal(shareMod.extractMagicTokenInput(`https://dxtabn-exboa.slsblx.com/share?share=${token}`), token);

    assert.equal(shareMod.validateRecipientEmail("  Alice@Example.COM "), "alice@example.com");
    assert.throws(() => shareMod.validateRecipientEmail("not-an-email"));
    assert.equal(shareMod.validateShareTtlHours(undefined), 24);
    assert.throws(() => shareMod.validateShareTtlHours(200));
    assert.equal(shareMod.validateShareMaxUses(3), 3);
    assert.throws(() => shareMod.validateShareMaxUses(0));
  });

  it("seals and opens multi-chunk VLTQ payloads and rejects tampering or recipient mismatch", async () => {
    const masterKek = crypto.randomBytes(32).toString("base64");
    const wrongKek = crypto.randomBytes(32).toString("base64");
    const kp = pqcMod.generatePqcKeyPair();
    const salt = cryptoMod.generateSalt();
    // Large plaintext (> 400 KiB) so sealing splits into >= 2 chunks
    const largePlain = crypto.randomBytes(420 * 1024);
    const vltqPayload = await pqcMod.encryptVltQ(largePlain, "strong-share-password-2026", salt, kp.publicKey);

    const sealed = await shareMod.sealSharePayload(vltqPayload, {
      shareId: "share-id-0011223344556677",
      ownerUserId: "owner-1",
      recipientEmail: "alice@example.com",
      masterKekBase64: masterKek,
    });
    assert.ok(sealed.chunkCount >= 2, "Expected multi-chunk sealed output");

    const opened = await shareMod.openShareChunks(
      {
        shareId: "share-id-0011223344556677",
        ownerUserId: "owner-1",
        recipientEmail: "alice@example.com",
        wrappedDek: sealed.wrappedDek,
        dekIv: sealed.dekIv,
        kekId: sealed.kekId,
        payloadSha256: sealed.payloadSha256,
        chunkCount: sealed.chunkCount,
        masterKekBase64: masterKek,
      },
      sealed.chunks
    );
    assert.deepEqual(opened, vltqPayload);

    // Reject wrong recipient AAD, wrong KEK, missing chunk, and tampered chunk
    await assert.rejects(() =>
      shareMod.openShareChunks(
        {
          shareId: "share-id-0011223344556677",
          ownerUserId: "owner-1",
          recipientEmail: "eve@example.com",
          wrappedDek: sealed.wrappedDek,
          dekIv: sealed.dekIv,
          kekId: sealed.kekId,
          payloadSha256: sealed.payloadSha256,
          chunkCount: sealed.chunkCount,
          masterKekBase64: masterKek,
        },
        sealed.chunks
      )
    );
    await assert.rejects(() =>
      shareMod.openShareChunks(
        {
          shareId: "share-id-0011223344556677",
          ownerUserId: "owner-1",
          recipientEmail: "alice@example.com",
          wrappedDek: sealed.wrappedDek,
          dekIv: sealed.dekIv,
          kekId: sealed.kekId,
          payloadSha256: sealed.payloadSha256,
          chunkCount: sealed.chunkCount,
          masterKekBase64: wrongKek,
        },
        sealed.chunks
      )
    );
    await assert.rejects(() =>
      shareMod.openShareChunks(
        {
          shareId: "share-id-0011223344556677",
          ownerUserId: "owner-1",
          recipientEmail: "alice@example.com",
          wrappedDek: sealed.wrappedDek,
          dekIv: sealed.dekIv,
          kekId: sealed.kekId,
          payloadSha256: sealed.payloadSha256,
          chunkCount: sealed.chunkCount,
          masterKekBase64: masterKek,
        },
        sealed.chunks.slice(0, 1)
      )
    );

    // Reject non-VLTQ bytes
    await assert.rejects(() =>
      shareMod.sealSharePayload(enc.encode("not-vltq"), {
        shareId: "share-id-bad",
        ownerUserId: "owner-1",
        recipientEmail: "alice@example.com",
        masterKekBase64: masterKek,
      })
    );
  });
});
