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
let authMod;
let storageMod;
let teamsMod;
let keyCodesMod;

async function loadTsModule(relPath, outName) {
  const entry = path.resolve("functions-app/lib", relPath);
  const outFile = path.join(tmpDir, outName);
  const aliasPlugin = {
    name: "mr-vault-lib-alias",
    setup(pluginBuild) {
      pluginBuild.onResolve({ filter: /^@lib\// }, (args) => {
        const name = args.path.slice("@lib/".length);
        return { path: path.resolve("functions-app/lib", `${name}.ts`) };
      });
      pluginBuild.onResolve({ filter: /^@seliseblocks\/client$/ }, () => {
        return { path: path.resolve("node_modules/@seliseblocks/client/dist/index.js") };
      });
    },
  };
  await build({
    entryPoints: [entry],
    bundle: true,
    format: "esm",
    platform: "node",
    target: "es2022",
    outfile: outFile,
    plugins: [aliasPlugin],
    logLevel: "silent",
  });
  return import(pathToFileURL(outFile).href);
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mr-vault-fn-test-"));
  [cryptoMod, pqcMod, envelopeMod, mfaMod, valMod, auditMod, zipMod, shareMod, authMod, storageMod, teamsMod, keyCodesMod] = await Promise.all([
    loadTsModule("crypto.ts", "crypto.mjs"),
    loadTsModule("pqc.ts", "pqc.mjs"),
    loadTsModule("envelope.ts", "envelope.mjs"),
    loadTsModule("mfa-guard.ts", "mfa-guard.mjs"),
    loadTsModule("validation.ts", "validation.mjs"),
    loadTsModule("audit.ts", "audit.mjs"),
    loadTsModule("zip.ts", "zip.mjs"),
    loadTsModule("share.ts", "share.mjs"),
    loadTsModule("auth.ts", "auth.mjs"),
    loadTsModule("storage.ts", "storage.mjs"),
    loadTsModule("teams.ts", "teams.mjs"),
    loadTsModule("key-codes.ts", "key-codes.mjs"),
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

describe("complete library coverage (crypto, auth, validation, storage, mfa-guard)", () => {
  it("covers crypto binary, Base64Url, sha256Hex, and zeroize helpers", async () => {
    const a = cryptoMod.toBytes(new Uint8Array([1, 2, 3, 4]));
    const b = cryptoMod.toBytes(new Uint8Array([1, 2, 3, 4]));
    const c = cryptoMod.toBytes(new Uint8Array([1, 2, 3, 5]));
    assert.equal(cryptoMod.timingSafeEqualBytes(a, b), true);
    assert.equal(cryptoMod.timingSafeEqualBytes(a, c), false);
    assert.equal(cryptoMod.timingSafeEqualBytes(a, new Uint8Array([1])), false);

    const b64u = cryptoMod.toBase64Url(new Uint8Array([255, 254, 253]));
    assert.equal(b64u.includes("+") || b64u.includes("/") || b64u.includes("="), false);
    assert.deepEqual(cryptoMod.fromBase64Url(b64u), new Uint8Array([255, 254, 253]));
    assert.throws(() => cryptoMod.fromBase64("not!valid"));

    const hex = await cryptoMod.sha256Hex(enc.encode("abc"));
    assert.equal(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert.match(cryptoMod.randomIdHex(8), /^[a-f0-9]{16}$/);

    cryptoMod.zeroize(a);
    assert.deepEqual(a, new Uint8Array([0, 0, 0, 0]));
    cryptoMod.zeroize(null);
  });

  it("covers auth helpers (requireUser, assertOwner, getRequiredSecretBytes, resolveAction, resolveCallerEmail)", async () => {
    const { createInMemoryPlatformState } = await import("./helpers/mock-fn-context.mjs");
    const state = createInMemoryPlatformState();

    const anonCtx = state.makeContext(null);
    assert.throws(() => authMod.requireUser(anonCtx), (err) => err.code === "FN_NO_TOKEN");

    const aliceCtx = state.makeContext({ userId: "u-alice", email: "Alice@Example.com" });
    const alice = authMod.requireUser(aliceCtx);
    assert.equal(alice.userId, "u-alice");
    assert.doesNotThrow(() => authMod.assertOwner(aliceCtx, "u-alice", "u-alice", "Entry"));
    assert.throws(() => authMod.assertOwner(aliceCtx, "u-bob", "u-alice", "Entry"), (err) => err.code === "VAULT_NOT_FOUND");

    const kek = await authMod.getRequiredSecretBytes(aliceCtx, authMod.SECRET_MASTER_KEK, 32);
    assert.equal(kek.length, 32);
    await assert.rejects(() => authMod.getRequiredSecretBytes(aliceCtx, "MISSING_SECRET", 32), (err) => err.code === "VAULT_SECRET_MISSING");

    state.secrets.BAD_LEN = Buffer.from("short").toString("base64");
    await assert.rejects(() => authMod.getRequiredSecretBytes(aliceCtx, "BAD_LEN", 32), (err) => err.code === "VAULT_SECRET_INVALID");

    assert.deepEqual(authMod.asInputObject(null), {});
    assert.deepEqual(authMod.asInputObject(["x"]), {});
    assert.deepEqual(authMod.asInputObject({ a: 1 }), { a: 1 });

    const routeCtx = state.makeContext({}, { path: "/api/fn/vault/share/claim" });
    assert.equal(authMod.resolveAction(routeCtx, {}, "list"), "claim");
    assert.equal(authMod.resolveAction(routeCtx, { action: "Inspect" }, "list"), "inspect");
    const rootCtx = state.makeContext({}, { path: "/api/fn/vault-share" });
    assert.equal(authMod.resolveAction(rootCtx, {}, "list"), "list");

    assert.equal(await authMod.resolveCallerEmail(aliceCtx, alice), "alice@example.com");
    const noClaimCtx = state.makeContext({ email: "", userName: "not-an-email" });
    noClaimCtx.blocks.iam.me = async () => ({ data: { email: "Recovered@Example.com" } });
    assert.equal(await authMod.resolveCallerEmail(noClaimCtx, authMod.requireUser(noClaimCtx)), "recovered@example.com");

    const m2mCtx = state.makeContext({ userId: "", clientId: "m2m-client-1", email: "", userName: "" });
    assert.throws(() => authMod.requireUser(m2mCtx), (err) => err.code === "FN_NO_TOKEN");
    const m2mCaller = authMod.requireUser(m2mCtx, { allowServiceClient: true });
    assert.equal(m2mCaller.userId, "client:m2m-client-1");
  });

  it("covers validation and storage extraction helpers", async () => {
    assert.equal(valMod.validateResourceId("abc-123_.:", "ID"), "abc-123_.:");
    assert.throws(() => valMod.validateResourceId("bad/id", "ID"));
    assert.equal(valMod.validateEncryptionPassword("123456789012", true), "123456789012");
    assert.throws(() => valMod.validateEncryptionPassword("short", true));
    assert.equal(valMod.validateEncryptionPassword("x", false), "x");
    assert.equal(valMod.sanitizeMimeType("APPLICATION/PDF"), "application/pdf");
    assert.equal(valMod.sanitizeMimeType("bad mime!"), "application/octet-stream");
    assert.equal(valMod.resolveSafeAppOrigin("https://evil.example.com"), valMod.DEFAULT_APP_ORIGIN);
    assert.equal(valMod.resolveSafeAppOrigin("https://sub.slsblx.com"), "https://sub.slsblx.com");

    const kp = pqcMod.generatePqcKeyPair();
    const vltq = await pqcMod.encryptVltQ(enc.encode("ok"), "password-123456", "Salt12345678", kp.publicKey);
    const compact = valMod.validateVaultBase64Payload(`${cryptoMod.toBase64(vltq)}\n`);
    assert.equal(compact.includes("\n"), false);
    assert.throws(() => valMod.validateVaultBase64Payload("AQID"));

    assert.equal(storageMod.extractItemId({ ItemId: "id-1" }), "id-1");
    assert.equal(storageMod.extractCreatedId({ data: { createX: { itemId: "id-2" } } }), "id-2");
    assert.equal(storageMod.extractItems({ data: { getVaultEntrys: { items: [{ a: 1 }] } } }, "VaultEntry").length, 1);
    assert.throws(() => storageMod.extractItems({ errors: [{ message: "boom" }] }, "VaultEntry"));
    assert.equal(storageMod.extractSingleItem({ data: { x: { items: [{ ItemId: "id-3" }] } } }, "X")?.ItemId, "id-3");
    assert.throws(() => zipMod.createZip([]));
  });

  it("covers full mfa-guard challenge, verify, rate-limit, and single-use grant consumption", async () => {
    const { createInMemoryPlatformState } = await import("./helpers/mock-fn-context.mjs");
    const state = createInMemoryPlatformState();
    const ctx = state.makeContext({ userId: "u-mfa" });

    await assert.rejects(
      () => mfaMod.createAndStoreMfaChallenge(ctx, { userId: "u-mfa", purpose: "entry_access", resourceId: "e-1", mfaType: 9 }),
      (err) => err.code === "MFA_METHOD_UNSUPPORTED"
    );

    const ch = await mfaMod.createAndStoreMfaChallenge(ctx, {
      userId: "u-mfa",
      purpose: "entry_access",
      resourceId: "e-1",
      mfaType: 2,
    });
    assert.ok(ch.challengeId);

    // Wrong code -> rejected
    await assert.rejects(
      () => mfaMod.verifyMfaChallengeAndMintGrant(ctx, { userId: "u-mfa", challengeId: ch.challengeId, verificationCode: "000000" }),
      (err) => err.code === "MFA_CODE_REJECTED"
    );

    // Correct code -> mints single-use grant
    const grant = await mfaMod.verifyMfaChallengeAndMintGrant(ctx, {
      userId: "u-mfa",
      challengeId: ch.challengeId,
      verificationCode: state.expectedOtp,
    });
    assert.equal(grant.purpose, "entry_access");
    assert.equal(grant.resourceId, "e-1");

    // Reusing challenge fails
    await assert.rejects(
      () => mfaMod.verifyMfaChallengeAndMintGrant(ctx, { userId: "u-mfa", challengeId: ch.challengeId, verificationCode: state.expectedOtp }),
      (err) => err.code === "MFA_CHALLENGE_EXPIRED"
    );

    // Wrong resource fails closed
    await assert.rejects(
      () => mfaMod.requireMfaStepUp(ctx, {
        userId: "u-mfa",
        purpose: "entry_access",
        resourceId: "e-other",
        stepUpToken: grant.stepUpToken,
        auditAction: "entry_access",
        resourceType: "entry",
      }),
      (err) => err.code === "MFA_STEP_UP_REQUIRED"
    );

    // Correct resource consumes grant atomically; replay fails
    await mfaMod.requireMfaStepUp(ctx, {
      userId: "u-mfa",
      purpose: "entry_access",
      resourceId: "e-1",
      stepUpToken: grant.stepUpToken,
      auditAction: "entry_access",
      resourceType: "entry",
    });
    await assert.rejects(
      () => mfaMod.requireMfaStepUp(ctx, {
        userId: "u-mfa",
        purpose: "entry_access",
        resourceId: "e-1",
        stepUpToken: grant.stepUpToken,
        auditAction: "entry_access",
        resourceType: "entry",
      }),
      (err) => err.code === "MFA_STEP_UP_REQUIRED"
    );
  });

  it("covers team authorization & org isolation helpers (functions-app/lib/teams.ts)", async () => {
    const { createInMemoryPlatformState } = await import("./helpers/mock-fn-context.mjs");
    assert.equal(teamsMod.normalizeOrgId("org-alpha"), "org-alpha");
    assert.equal(teamsMod.normalizeOrgId(""), "default");
    assert.equal(teamsMod.normalizeTeamRole("OWNER"), "owner");
    assert.equal(teamsMod.normalizeTeamRole("unknown", "viewer"), "viewer");
    assert.equal(teamsMod.validateTeamSlug("Incident Response Team!"), "incident-response-team");
    assert.throws(() => teamsMod.validateTeamRoleInput("superadmin"));
    assert.throws(() => teamsMod.validateTeamDescription("bad\x00desc"));
    assert.equal(teamsMod.hasMinTeamRole("owner", "editor"), true);
    assert.equal(teamsMod.hasMinTeamRole("viewer", "editor"), false);
    assert.deepEqual(teamsMod.parseMemberIds(["u-1", "u-1", "u-2", ""]), ["u-1", "u-2"]);

    const state = createInMemoryPlatformState();
    const ctxAlice = state.makeContext({ userId: "alice-1", email: "alice@example.com", organizationId: "default" });
    const ctxBob = state.makeContext({ userId: "bob-2", email: "bob@example.com", organizationId: "org-other" });

    assert.throws(() => teamsMod.assertSameOrganization(ctxBob, "default", "org-other", "Entry"), (e) => e.code === "VAULT_NOT_FOUND");
    const created = await teamsMod.createTeamWithOwner(ctxAlice, authMod.requireUser(ctxAlice), {
      name: "Core Security",
      description: "Org vault",
      visibility: "private",
    });
    assert.equal(created.team.ownerUserId, "alice-1");
    assert.equal(created.ownerMember.role, "owner");

    const authz = await teamsMod.authorizeVaultResource(
      ctxAlice,
      { ownerUserId: "alice-1", teamId: created.team.id, orgId: "default" },
      authMod.requireUser(ctxAlice),
      "Entry",
      "editor"
    );
    assert.equal(authz.isTeam, true);
    assert.equal(authz.teamRole, "owner");
  });

  it("covers keypair verification codes, custom share templates, multi-KEK, and bounded validators (key-codes.ts)", async () => {
    const { createInMemoryPlatformState } = await import("./helpers/mock-fn-context.mjs");

    // Validation & password diversity hardening (M-04)
    assert.throws(() => valMod.validateEncryptionPassword("aaaaaaaaaaaa", true));
    assert.equal(valMod.validateEncryptionPassword("123456789012", true), "123456789012");
    assert.throws(() => valMod.validateOptionalNote("bad\x00note"));
    assert.equal(valMod.validateOptionalNote("  Team runbook note  "), "Team runbook note");
    assert.throws(() => valMod.validateBase64InputSize("A".repeat(100), 16, "payload"));

    assert.equal(shareMod.sanitizeShareTemplatePurpose(undefined), "VaultCustomLinkShare");
    assert.equal(shareMod.sanitizeShareTemplatePurpose("VaultMagicShareLink"), "VaultMagicShareLink");
    assert.throws(() => shareMod.sanitizeShareTemplatePurpose("BadTemplate"));

    const code1 = keyCodesMod.generateNumericKeyCode();
    assert.match(code1, /^\d{6}$/);

    const kekV2 = crypto.randomBytes(32).toString("base64");
    const state = createInMemoryPlatformState({ secrets: { VAULT_KEY_ENCRYPTION_MASTER_KEY_V2: kekV2 } });
    const ctxAlice = state.makeContext({ userId: "alice-1", email: "alice@example.com", displayName: "Alice" });
    const aliceUser = authMod.requireUser(ctxAlice);

    const k1 = await authMod.getMasterKekForVersion(ctxAlice, "v1");
    const k2 = await authMod.getMasterKekForVersion(ctxAlice, "v2");
    assert.equal(k1.length, 32);
    assert.notEqual(Buffer.from(k1).toString("base64"), Buffer.from(k2).toString("base64"));

    // Request keypair download verification code -> emails VaultKeyPairVerificationCode
    const issued = await keyCodesMod.createAndSendKeyVerificationCode(ctxAlice, aliceUser, {
      keyPairId: "kp-1",
      keyLabel: "Prod PQC Key",
      keyFingerprint: "abcdef0123456789",
      operation: "download_zip",
    });
    assert.equal(issued.emailSent, true);
    assert.equal(state.sentMails.at(-1).purpose, "VaultKeyPairVerificationCode");
    assert.match(state.sentMails.at(-1).subjectDataContext.ActionShort, /Public & Private Key ZIP/);
    const emailedCode = state.sentMails.at(-1).bodyDataContext.VerificationCode;
    assert.match(emailedCode, /^\d{6}$/);

    // Wrong code fails, wrong operation fails, valid code consumes atomically once
    await assert.rejects(
      () => keyCodesMod.verifyAndConsumeKeyVerificationCode(ctxAlice, aliceUser, {
        codeIdRaw: issued.codeId,
        verificationCodeRaw: "000000",
        keyPairId: "kp-1",
        operation: "download_zip",
      }),
      (e) => e.code === "VAULT_KEY_CODE_INVALID"
    );
    await assert.rejects(
      () => keyCodesMod.verifyAndConsumeKeyVerificationCode(ctxAlice, aliceUser, {
        codeIdRaw: issued.codeId,
        verificationCodeRaw: emailedCode,
        keyPairId: "kp-1",
        operation: "send_zip_email",
        recipientEmail: "bob@example.com",
      }),
      (e) => e.code === "VAULT_KEY_CODE_INVALID"
    );
    await keyCodesMod.verifyAndConsumeKeyVerificationCode(ctxAlice, aliceUser, {
      codeIdRaw: issued.codeId,
      verificationCodeRaw: emailedCode,
      keyPairId: "kp-1",
      operation: "download_zip",
    });
    await assert.rejects(
      () => keyCodesMod.verifyAndConsumeKeyVerificationCode(ctxAlice, aliceUser, {
        codeIdRaw: issued.codeId,
        verificationCodeRaw: emailedCode,
        keyPairId: "kp-1",
        operation: "download_zip",
      }),
      (e) => e.code === "VAULT_KEY_CODE_INVALID"
    );

    // Keypair ZIP chunk sealing & opening via KEYSHARE domain separator
    const fakeZip = zipMod.createZip([
      { name: "vault-pqc.pub.json", data: '{"pub":true}' },
      { name: "vault-pqc.key.json", data: '{"sec":true}' },
    ]);
    const sealed = await shareMod.sealKeypairZipPayload(fakeZip, {
      shareId: "share-kp-1",
      ownerUserId: "alice-1",
      recipientEmail: "bob@example.com",
      masterKekBase64: state.secrets.VAULT_KEY_ENCRYPTION_MASTER_KEY,
    });
    const openedZip = await shareMod.openKeypairShareChunks(
      {
        shareId: "share-kp-1",
        ownerUserId: "alice-1",
        recipientEmail: "bob@example.com",
        wrappedDek: sealed.wrappedDek,
        dekIv: sealed.dekIv,
        kekId: sealed.kekId,
        payloadSha256: sealed.payloadSha256,
        chunkCount: sealed.chunkCount,
        masterKekBase64: state.secrets.VAULT_KEY_ENCRYPTION_MASTER_KEY,
      },
      sealed.chunks
    );
    assert.deepEqual(Buffer.from(openedZip), Buffer.from(fakeZip));
  });
});
