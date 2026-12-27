import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  compileFunctionsBundle,
  createInMemoryPlatformState,
  withStorageFetchMock,
} from "./helpers/mock-fn-context.mjs";

let tmpDir;
let handlers;

async function mintStepUp(state, user, purpose, resourceId) {
  const ctx = state.makeContext(user, { functionId: "vault-mfa", path: "/api/fn/vault/mfa/challenge" });
  const ch = await handlers["vault-mfa"]({ action: "challenge", purpose, resourceId, mfaType: 2 }, ctx);
  const v = await handlers["vault-mfa"](
    { action: "verify", challengeId: ch.challengeId, verificationCode: state.expectedOtp },
    state.makeContext(user, { functionId: "vault-mfa", path: "/api/fn/vault/mfa/verify" })
  );
  return v.stepUpToken;
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mr-vault-handlers-test-"));
  handlers = await compileFunctionsBundle(tmpDir);
});

after(() => {
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe("Blocks Function handlers end-to-end (functions-app/functions/*.ts)", () => {
  it("runs vault-salt and vault-mfa status/challenge/verify", async () => {
    const state = createInMemoryPlatformState();
    const alice = { userId: "alice-1", email: "alice@example.com", displayName: "Alice" };

    await assert.rejects(() => handlers["vault-salt"]({}, state.makeContext(null)), (e) => e.code === "FN_NO_TOKEN");
    const saltRes = await handlers["vault-salt"]({}, state.makeContext(alice));
    assert.equal(saltRes.length, 12);
    assert.match(saltRes.salt, /^[A-Za-z0-9]{12}$/);

    const status = await handlers["vault-mfa"]({ action: "status" }, state.makeContext(alice));
    assert.equal(status.userId, "alice-1");
    assert.equal(status.stepUpEnabled, true);
    assert.ok(status.purposes.includes("share_create"));
    assert.ok(status.purposes.includes("share_claim"));

    // M2M client_credentials caller can use salt + mfa status, but NOT user MFA challenge/verify.
    const m2m = { userId: "", clientId: "m2m-dotnet-1", email: "", userName: "", roles: ["vault-member"] };
    const m2mSalt = await handlers["vault-salt"]({}, state.makeContext(m2m));
    assert.equal(m2mSalt.length, 12);
    const m2mStatus = await handlers["vault-mfa"]({ action: "status" }, state.makeContext(m2m));
    assert.equal(m2mStatus.userId, "client:m2m-dotnet-1");
    await assert.rejects(
      () => handlers["vault-mfa"]({ action: "challenge", purpose: "entry_access", resourceId: "e-1" }, state.makeContext(m2m)),
      (e) => e.code === "FN_NO_TOKEN"
    );
  });

  it("runs vault-keys generate, import, list, revoke, and MFA-gated export", async () => {
    const state = createInMemoryPlatformState();
    const alice = { userId: "alice-1", email: "alice@example.com", displayName: "Alice" };
    const bob = { userId: "bob-2", email: "bob@example.com", displayName: "Bob" };

    const gen = await handlers["vault-keys"](
      { action: "generate", label: "Alice Key", passphrase: "key-passphrase-2026" },
      state.makeContext(alice)
    );
    assert.equal(gen.item.hasPassphraseLayer, true);

    const listAlice = await handlers["vault-keys"]({ action: "list" }, state.makeContext(alice));
    const listBob = await handlers["vault-keys"]({ action: "list" }, state.makeContext(bob));
    assert.equal(listAlice.items.length, 1);
    assert.equal(listBob.items.length, 0);

    // Export fails without MFA first (does not consume any code), then requires 6-digit email verification code
    await assert.rejects(
      () => handlers["vault-keys"]({ action: "export", keyPairId: gen.item.id }, state.makeContext(alice)),
      (e) => e.code === "MFA_STEP_UP_REQUIRED"
    );

    const exportTokMissingCode = await mintStepUp(state, alice, "key_export", gen.item.id);
    await assert.rejects(
      () => handlers["vault-keys"]({ action: "export", keyPairId: gen.item.id, stepUpToken: exportTokMissingCode }, state.makeContext(alice)),
      (e) => e.code === "VAULT_KEY_CODE_REQUIRED"
    );

    const dlCodeReq = await handlers["vault-keys"](
      { action: "request-code", keyPairId: gen.item.id, operation: "download_zip" },
      state.makeContext(alice)
    );
    assert.equal(dlCodeReq.emailSent, true);
    assert.equal(state.sentMails.at(-1).purpose, "VaultKeyPairVerificationCode");
    const dlCode = state.sentMails.at(-1).bodyDataContext.VerificationCode;

    const exportToken = await mintStepUp(state, alice, "key_export", gen.item.id);
    const exported = await handlers["vault-keys"](
      {
        action: "export",
        keyPairId: gen.item.id,
        codeId: dlCodeReq.codeId,
        verificationCode: dlCode,
        stepUpToken: exportToken,
        passphrase: "key-passphrase-2026",
      },
      state.makeContext(alice)
    );
    assert.equal(exported.contentType, "application/zip");
    assert.ok(Buffer.from(exported.zipBase64, "base64").subarray(0, 2).toString() === "PK");

    // Replaying the same verification code fails closed
    const exportTokenReplay = await mintStepUp(state, alice, "key_export", gen.item.id);
    await assert.rejects(
      () => handlers["vault-keys"](
        {
          action: "export",
          keyPairId: gen.item.id,
          codeId: dlCodeReq.codeId,
          verificationCode: dlCode,
          stepUpToken: exportTokenReplay,
          passphrase: "key-passphrase-2026",
        },
        state.makeContext(alice)
      ),
      (e) => e.code === "VAULT_KEY_CODE_INVALID"
    );

    // Send keypair ZIP to specific email (verification code + MFA step-up + VaultKeyPairEmailShare claim)
    const sendCodeReq = await handlers["vault-keys"](
      { action: "request-code", keyPairId: gen.item.id, operation: "send_zip_email", recipientEmail: "bob@example.com" },
      state.makeContext(alice)
    );
    assert.equal(sendCodeReq.emailSent, true);
    const sendCode = state.sentMails.at(-1).bodyDataContext.VerificationCode;

    const sendMfaTok = await mintStepUp(state, alice, "key_export", gen.item.id);
    const sentShare = await handlers["vault-keys"](
      {
        action: "send-email",
        keyPairId: gen.item.id,
        recipientEmail: "bob@example.com",
        codeId: sendCodeReq.codeId,
        verificationCode: sendCode,
        stepUpToken: sendMfaTok,
        passphrase: "key-passphrase-2026",
      },
      state.makeContext(alice)
    );
    assert.equal(sentShare.emailSent, true);
    assert.equal(state.sentMails.at(-1).purpose, "VaultKeyPairEmailShare");
    assert.equal(sentShare.share.resourceType, "keypair");

    const kpInspect = await handlers["vault-share"]({ action: "inspect", magicToken: sentShare.magicLink }, state.makeContext(bob));
    assert.equal(kpInspect.share.resourceType, "keypair");
    const kpClaimTok = await mintStepUp(state, bob, "share_claim", sentShare.share.shareId);
    const kpClaim = await handlers["vault-share"](
      { action: "claim", magicToken: sentShare.magicLink, stepUpToken: kpClaimTok },
      state.makeContext(bob)
    );
    assert.equal(kpClaim.mode, "keypair");
    assert.ok(Buffer.from(kpClaim.zipBase64, "base64").subarray(0, 2).toString() === "PK");

    const revoked = await handlers["vault-keys"]({ action: "revoke", keyPairId: gen.item.id }, state.makeContext(alice));
    assert.equal(revoked.status, "revoked");
  });

  it("runs vault-encrypt, vault-entries, vault-files, vault-decrypt, and vault-audit with RLS & MFA", async () => {
    const state = createInMemoryPlatformState();
    const alice = { userId: "alice-1", email: "alice@example.com", displayName: "Alice" };
    const bob = { userId: "bob-2", email: "bob@example.com", displayName: "Bob" };

    const kp = await handlers["vault-keys"]({ action: "generate", label: "Main Key" }, state.makeContext(alice));
    const salt = (await handlers["vault-salt"]({}, state.makeContext(alice))).salt;

    // 1. Encrypt & save text entry
    const encText = await handlers["vault-encrypt"](
      {
        plaintext: "top-secret-vault-note",
        saveLabel: "My Note",
        password: "master-vault-password",
        salt,
        keyPairId: kp.item.id,
      },
      state.makeContext(alice)
    );
    assert.equal(encText.saved, true);
    assert.equal(encText.format, "VLTQ");

    // 2. Entry list + MFA-gated get + cross-user denial
    const entries = await handlers["vault-entries"]({ action: "list" }, state.makeContext(alice));
    assert.equal(entries.items.length, 1);
    const entryId = entries.items[0].id;
    await assert.rejects(
      () => handlers["vault-entries"]({ action: "get", entryId }, state.makeContext(alice)),
      (e) => e.code === "MFA_STEP_UP_REQUIRED"
    );
    const getTok = await mintStepUp(state, alice, "entry_access", entryId);
    const gotEntry = await handlers["vault-entries"]({ action: "get", entryId, stepUpToken: getTok }, state.makeContext(alice));
    assert.equal(gotEntry.item.encryption, encText.ciphertextBase64);
    assert.equal((await handlers["vault-entries"]({ action: "list" }, state.makeContext(bob))).items.length, 0);

    // 3. Decrypt stored entry with MFA step-up
    const decTok = await mintStepUp(state, alice, "vault_decrypt", entryId);
    const decText = await handlers["vault-decrypt"](
      {
        entryId,
        keyPairId: kp.item.id,
        stepUpToken: decTok,
        password: "master-vault-password",
        salt,
      },
      state.makeContext(alice)
    );
    assert.equal(decText.plaintext, "top-secret-vault-note");

    // 4. Encrypt & store file + MFA-gated download + decrypt file
    await withStorageFetchMock(state, async () => {
      const encFile = await handlers["vault-encrypt"](
        {
          fileBase64: Buffer.from("secret-binary-document").toString("base64"),
          fileName: "report.txt",
          mimeType: "text/plain",
          saveToStorage: true,
          password: "master-vault-password",
          salt,
          keyPairId: kp.item.id,
        },
        state.makeContext(alice)
      );
      assert.equal(encFile.saved, true);
      const vaultFileId = encFile.vaultFile.id;

      const dlTok = await mintStepUp(state, alice, "file_download", vaultFileId);
      const dlRes = await handlers["vault-files"](
        { action: "download", vaultFileId, stepUpToken: dlTok },
        state.makeContext(alice)
      );
      assert.equal(dlRes.sha256, encFile.vaultFile.sha256);

      const decFileTok = await mintStepUp(state, alice, "vault_decrypt", vaultFileId);
      const decFile = await handlers["vault-decrypt"](
        {
          vaultFileId,
          keyPairId: kp.item.id,
          stepUpToken: decFileTok,
          password: "master-vault-password",
          salt,
        },
        state.makeContext(alice)
      );
      assert.equal(Buffer.from(decFile.fileBase64, "base64").toString("utf8"), "secret-binary-document");

      // Delete file & entry
      await handlers["vault-files"]({ action: "delete", vaultFileId }, state.makeContext(alice));
      await handlers["vault-entries"]({ action: "delete", entryId }, state.makeContext(alice));
    });

    // 5. Audit log contains Alice's events only
    const auditAlice = await handlers["vault-audit"]({}, state.makeContext(alice));
    const auditBob = await handlers["vault-audit"]({}, state.makeContext(bob));
    assert.ok(auditAlice.items.length >= 6);
    assert.equal(auditBob.items.length, 0);
  });

  it("runs vault-share create, mail delivery, inspect, recipient binding, MFA claim, exhaustion, and revoke", async () => {
    const state = createInMemoryPlatformState();
    const alice = { userId: "alice-1", email: "alice@example.com", displayName: "Alice" };
    const bob = { userId: "bob-2", email: "bob@example.com", displayName: "Bob" };
    const eve = { userId: "eve-3", email: "eve@example.com", displayName: "Eve" };

    const kp = await handlers["vault-keys"]({ action: "generate", label: "Bob/Shared Key" }, state.makeContext(alice));
    const salt = (await handlers["vault-salt"]({}, state.makeContext(alice))).salt;
    const encText = await handlers["vault-encrypt"](
      {
        plaintext: "shared-secret-via-magic-link",
        saveLabel: "Shared Secret",
        password: "shared-password-2026",
        salt,
        keyPairId: kp.item.id,
      },
      state.makeContext(alice)
    );
    const entryId = encText.entry.id;

    // Create single-use magic link to Bob
    const shareCreateTok = await mintStepUp(state, alice, "share_create", entryId);
    const created = await handlers["vault-share"](
      {
        action: "create",
        resourceType: "entry",
        resourceId: entryId,
        recipientEmail: "Bob@Example.com",
        expiresInHours: 24,
        maxUses: 1,
        sendEmail: true,
        customNote: "Out-of-band key fingerprint verified.",
        stepUpToken: shareCreateTok,
      },
      state.makeContext(alice)
    );
    assert.equal(created.emailSent, true);
    assert.equal(state.sentMails.length, 1);
    assert.equal(state.sentMails[0].purpose, "VaultCustomLinkShare");
    assert.equal(state.sentMails[0].bodyDataContext.SenderNote, "Out-of-band key fingerprint verified.");
    assert.deepEqual(state.sentMails[0].to, ["bob@example.com"]);
    assert.match(created.magicLink, /^https:\/\/dxtabn-exboa\.slsblx\.com\/share#/);

    // List never leaks tokenHash or wrappedDek
    const sentList = await handlers["vault-share"]({ action: "list" }, state.makeContext(alice));
    assert.equal(sentList.items.length, 1);
    assert.equal("tokenHash" in sentList.items[0], false);
    assert.equal("wrappedDek" in sentList.items[0], false);

    // Eve cannot inspect or claim Bob's magic link
    await assert.rejects(
      () => handlers["vault-share"]({ action: "inspect", magicToken: created.magicLink }, state.makeContext(eve)),
      (e) => e.code === "VAULT_SHARE_RECIPIENT_MISMATCH"
    );

    // Bob inspects (does not consume a claim)
    const inspected = await handlers["vault-share"](
      { action: "inspect", magicToken: created.magicLink },
      state.makeContext(bob)
    );
    assert.equal(inspected.share.status, "active");
    assert.equal(inspected.share.remainingUses, 1);

    // Bob must pass MFA step-up to claim
    await assert.rejects(
      () => handlers["vault-share"]({ action: "claim", magicToken: created.magicLink }, state.makeContext(bob)),
      (e) => e.code === "MFA_STEP_UP_REQUIRED"
    );

    const claimTok = await mintStepUp(state, bob, "share_claim", created.share.shareId);
    const claimed = await handlers["vault-share"](
      { action: "claim", magicToken: created.magicLink, stepUpToken: claimTok },
      state.makeContext(bob)
    );
    assert.equal(claimed.mode, "entry");
    assert.equal(claimed.ciphertextBase64, encText.ciphertextBase64);
    assert.equal(claimed.remainingUses, 0);

    // Second claim attempt fails because maxUses=1 is exhausted
    const claimTok2 = await mintStepUp(state, bob, "share_claim", created.share.shareId);
    await assert.rejects(
      () => handlers["vault-share"]({ action: "claim", magicToken: created.magicLink, stepUpToken: claimTok2 }, state.makeContext(bob)),
      (e) => e.code === "VAULT_SHARE_EXHAUSTED"
    );

    // File share + mail failure fallback + revoke
    await withStorageFetchMock(state, async () => {
      const encFile = await handlers["vault-encrypt"](
        {
          fileBase64: Buffer.from("file-to-share").toString("base64"),
          fileName: "contract.pdf",
          saveToStorage: true,
          password: "shared-password-2026",
          salt,
          keyPairId: kp.item.id,
        },
        state.makeContext(alice)
      );
      state.mailMode = "fail";
      const fileShareTok = await mintStepUp(state, alice, "share_create", encFile.vaultFile.id);
      const fileShare = await handlers["vault-share"](
        {
          action: "create",
          resourceType: "file",
          resourceId: encFile.vaultFile.id,
          recipientEmail: "bob@example.com",
          maxUses: 2,
          sendEmail: true,
          stepUpToken: fileShareTok,
        },
        state.makeContext(alice)
      );
      assert.equal(fileShare.emailSent, false);
      assert.ok(fileShare.emailWarning);

      // Revoking immediately deletes sealed chunks and blocks claim
      const revoked = await handlers["vault-share"](
        { action: "revoke", shareId: fileShare.share.shareId },
        state.makeContext(alice)
      );
      assert.equal(revoked.status, "revoked");
      const bobTok = await mintStepUp(state, bob, "share_claim", fileShare.share.shareId);
      await assert.rejects(
        () => handlers["vault-share"]({ action: "claim", magicToken: fileShare.magicLink, stepUpToken: bobTok }, state.makeContext(bob)),
        (e) => e.code === "VAULT_SHARE_REVOKED"
      );
    });
  });

  it("runs vault-teams lifecycle, role hierarchy (owner/editor/viewer), and cross-org isolation", async () => {
    const state = createInMemoryPlatformState();
    const alice = { userId: "alice-1", email: "alice@example.com", displayName: "Alice", organizationId: "default" };
    const bob = { userId: "bob-2", email: "bob@example.com", displayName: "Bob", organizationId: "default" };
    const eve = { userId: "eve-3", email: "eve@example.com", displayName: "Eve", organizationId: "default" };
    const bobOtherOrg = { ...bob, organizationId: "org-acme" };

    // 1. Alice creates a team vault in "default" org and adds Bob (editor) + Eve (viewer)
    const createdTeam = await handlers["vault-teams"](
      { action: "create", name: "Security Ops", description: "Shared PQC keys and runbooks", visibility: "private" },
      state.makeContext(alice)
    );
    const teamId = createdTeam.team.id;
    assert.equal(createdTeam.team.myRole, "owner");

    await handlers["vault-teams"](
      { action: "members/add", teamId, email: "bob@example.com", role: "editor" },
      state.makeContext(alice)
    );
    const withEve = await handlers["vault-teams"](
      { action: "members/add", teamId, email: "eve@example.com", role: "viewer" },
      state.makeContext(alice)
    );
    assert.equal(withEve.members.length, 3);

    // Directory lookup returns org users without secrets
    const dir = await handlers["vault-teams"]({ action: "directory" }, state.makeContext(alice));
    assert.equal(dir.available, true);
    assert.ok(dir.users.some((u) => u.email === "bob@example.com"));

    // 2. Alice generates a team keypair, Bob (editor) encrypts an entry + file under the team
    const teamKp = await handlers["vault-keys"](
      { action: "generate", label: "SecOps Team Key", teamId },
      state.makeContext(alice)
    );
    assert.equal(teamKp.item.teamId, teamId);

    const salt = (await handlers["vault-salt"]({}, state.makeContext(bob))).salt;
    const teamEntry = await handlers["vault-encrypt"](
      {
        plaintext: "team-secret-runbook",
        saveLabel: "Incident Runbook",
        password: "team-password-2026",
        salt,
        keyPairId: teamKp.item.id,
        teamId,
      },
      state.makeContext(bob)
    );
    assert.equal(teamEntry.saved, true);

    await withStorageFetchMock(state, async () => {
      const teamFile = await handlers["vault-encrypt"](
        {
          fileBase64: Buffer.from("team-backup-payload").toString("base64"),
          fileName: "keys-backup.txt",
          saveToStorage: true,
          password: "team-password-2026",
          salt,
          keyPairId: teamKp.item.id,
          teamId,
        },
        state.makeContext(bob)
      );
      assert.equal(teamFile.vaultFile.teamId, teamId);

      // 3. Eve (viewer) can decrypt team entry/file after MFA, but CANNOT encrypt/share/export/delete
      const decTok = await mintStepUp(state, eve, "vault_decrypt", teamEntry.entry.id);
      const eveDec = await handlers["vault-decrypt"](
        { entryId: teamEntry.entry.id, keyPairId: teamKp.item.id, stepUpToken: decTok, password: "team-password-2026", salt },
        state.makeContext(eve)
      );
      assert.equal(eveDec.plaintext, "team-secret-runbook");

      const dlTok = await mintStepUp(state, eve, "file_download", teamFile.vaultFile.id);
      const eveDl = await handlers["vault-files"](
        { action: "download", vaultFileId: teamFile.vaultFile.id, stepUpToken: dlTok },
        state.makeContext(eve)
      );
      assert.ok(eveDl.encryptedBase64.length > 20);

      await assert.rejects(
        () => handlers["vault-encrypt"]({ plaintext: "x", saveLabel: "Fail", password: "team-password-2026", salt, keyPairId: teamKp.item.id, teamId }, state.makeContext(eve)),
        (e) => e.code === "VAULT_TEAM_ROLE_DENIED"
      );
      await assert.rejects(
        () => handlers["vault-entries"]({ action: "delete", entryId: teamEntry.entry.id }, state.makeContext(bob)),
        (e) => e.code === "VAULT_TEAM_ROLE_DENIED"
      );
      const shareTok = await mintStepUp(state, eve, "share_create", teamEntry.entry.id);
      await assert.rejects(
        () => handlers["vault-share"](
          { action: "create", resourceType: "entry", resourceId: teamEntry.entry.id, recipientEmail: "alice@example.com", sendEmail: false, stepUpToken: shareTok },
          state.makeContext(eve)
        ),
        (e) => e.code === "VAULT_TEAM_ROLE_DENIED"
      );

      // 4. Cross-organization isolation: Bob in "org-acme" cannot see "default" org teams, keys, entries, or files
      assert.equal((await handlers["vault-teams"]({ action: "list" }, state.makeContext(bobOtherOrg))).teams.length, 0);
      assert.equal((await handlers["vault-entries"]({ action: "list" }, state.makeContext(bobOtherOrg))).items.length, 0);
      assert.equal((await handlers["vault-keys"]({ action: "list" }, state.makeContext(bobOtherOrg))).items.length, 0);
      await assert.rejects(
        () => handlers["vault-teams"]({ action: "get", teamId }, state.makeContext(bobOtherOrg)),
        (e) => e.code === "VAULT_NOT_FOUND"
      );
    });

    // 5. Last-owner guard: Alice cannot demote or remove herself as the sole remaining owner
    await assert.rejects(
      () => handlers["vault-teams"]({ action: "members/role", teamId, userId: "alice-1", role: "viewer" }, state.makeContext(alice)),
      (e) => e.code === "VAULT_LAST_OWNER"
    );
    await assert.rejects(
      () => handlers["vault-teams"]({ action: "members/remove", teamId, userId: "alice-1" }, state.makeContext(alice)),
      (e) => e.code === "VAULT_LAST_OWNER"
    );

    // 6. C-02 / H-01 / H-02 / H-05 / L-03 security guards:
    // Forged Data Gateway VaultTeamMember row cannot elevate Eve to team owner
    state.gatewayDocs.get("VaultTeamMember").set("forged-gw-member", {
      ItemId: "forged-gw-member",
      teamId,
      orgId: "default",
      userId: "eve-3",
      role: "owner",
      status: "active",
      CreatedBy: "eve-3",
    });
    await assert.rejects(
      () => handlers["vault-teams"]({ action: "members/role", teamId, userId: "bob-2", role: "viewer" }, state.makeContext(eve)),
      (e) => e.code === "VAULT_TEAM_ROLE_DENIED"
    );

    // Cross-org directory & invite blocking (H-02)
    state.iamUsers.push({
      itemId: "outsider-9",
      email: "outsider@acme.test",
      displayName: "Outsider",
      active: true,
      roles: { "org-acme": ["vault-member"] },
    });
    const dirDefault = await handlers["vault-teams"]({ action: "directory" }, state.makeContext(alice));
    assert.equal(dirDefault.users.some((u) => u.userId === "outsider-9"), false);
    await assert.rejects(
      () => handlers["vault-teams"]({ action: "members/add", teamId, email: "outsider@acme.test", role: "viewer" }, state.makeContext(alice)),
      (e) => e.code === "VAULT_ORG_MISMATCH"
    );

    // Team share auto-revoked and directory ACL revoked when Bob is removed (H-01, H-05)
    const bobShareTok = await mintStepUp(state, bob, "share_create", teamEntry.entry.id);
    const bobTeamShare = await handlers["vault-share"](
      { action: "create", resourceType: "entry", resourceId: teamEntry.entry.id, recipientEmail: "eve@example.com", sendEmail: false, stepUpToken: bobShareTok },
      state.makeContext(bob)
    );
    const dirId = [...state.storageDirs.keys()].find((id) => state.storageDirs.get(id)?.name?.includes(teamId));
    assert.equal(state.dirGrants.get(dirId)?.has("bob-2"), true);

    // Historical audit log scoping (L-03): pre-join team events are hidden from non-owner viewer Eve
    const teamMemberRows = state.dbDocs.get("mr_vault_team_members") || [];
    const eveMembership = teamMemberRows.find((m) => m.teamId === teamId && m.userId === "eve-3");
    eveMembership.joinedAt = "2099-01-01T00:00:00.000Z";
    const eveAudit = await handlers["vault-audit"]({ teamId }, state.makeContext(eve));
    assert.equal(eveAudit.items.some((ev) => ev.actorUserId === "bob-2"), false);
    const aliceAudit = await handlers["vault-audit"]({ teamId }, state.makeContext(alice));
    assert.equal(aliceAudit.items.some((ev) => ev.actorUserId === "bob-2"), true);

    await handlers["vault-teams"]({ action: "members/remove", teamId, userId: "bob-2" }, state.makeContext(alice));
    assert.equal(state.dirGrants.get(dirId)?.has("bob-2"), false);
    const revInspect = await handlers["vault-share"]({ action: "inspect", magicToken: bobTeamShare.magicLink }, state.makeContext(eve));
    assert.equal(revInspect.share.status, "revoked");
    const eveClaimTok = await mintStepUp(state, eve, "share_claim", bobTeamShare.share.shareId);
    await assert.rejects(
      () => handlers["vault-share"]({ action: "claim", magicToken: bobTeamShare.magicLink, stepUpToken: eveClaimTok }, state.makeContext(eve)),
      (e) => e.code === "VAULT_SHARE_REVOKED"
    );
  });

  it("runs vault-super governance (deactivate, immediate kill-switch, activate, delete) and non-admin team invites", async () => {
    const superAdmin = {
      userId: "super-1",
      email: "super@example.com",
      displayName: "Super Admin",
      roles: ["vault-super-admin"],
      organizationId: "default",
    };
    const superAdminNonDefault = { ...superAdmin, organizationId: "org-acme" };
    const state = createInMemoryPlatformState({
      iamUsers: [
        { itemId: "super-1", email: "super@example.com", displayName: "Super Admin", active: true, accountState: "Active", roles: { default: ["vault-super-admin"] } },
        { itemId: "bob-2", email: "bob@example.com", displayName: "Bob Member", active: true, accountState: "Active", roles: { default: ["vault-member"] } },
        { itemId: "carol-4", email: "carol@example.com", displayName: "Carol Member", active: true, accountState: "Active", roles: { default: ["vault-member"] } },
      ],
    });
    const bob = { userId: "bob-2", email: "bob@example.com", displayName: "Bob", roles: ["vault-member"] };
    const carol = { userId: "carol-4", email: "carol@example.com", displayName: "Carol", roles: ["vault-member"] };

    // 1. Non-super-admin caller cannot access vault-super
    await assert.rejects(
      () => handlers["vault-super"]({ action: "users/list" }, state.makeContext(bob)),
      (e) => e.code === "VAULT_SUPER_ADMIN_REQUIRED"
    );

    // 2. Super-admin can list users, cannot self-deactivate, and must be in default org
    const listed = await handlers["vault-super"]({ action: "users/list" }, state.makeContext(superAdmin));
    assert.equal(listed.users.length, 3);
    await assert.rejects(
      () => handlers["vault-super"]({ action: "users/deactivate", userId: "super-1" }, state.makeContext(superAdmin)),
      (e) => e.code === "VAULT_SELF_ACTION_BLOCKED"
    );
    await assert.rejects(
      () => handlers["vault-super"]({ action: "users/deactivate", userId: "bob-2" }, state.makeContext(superAdminNonDefault)),
      (e) => e.code === "VAULT_DEFAULT_ORG_REQUIRED"
    );
    await assert.rejects(
      () => handlers["vault-super"]({ action: "users/deactivate", userId: "bob-2" }, state.makeContext(superAdmin)),
      (e) => e.code === "MFA_STEP_UP_REQUIRED"
    );

    // 3. Provision personal key, team membership (with non-admin invite fallback), and active share for Bob
    await handlers["vault-teams"]({ action: "list" }, state.makeContext(carol));
    const bobTeam = await handlers["vault-teams"]({ action: "create", name: "Bob Personal Team" }, state.makeContext(bob));
    // Simulate vault-member lacking blocks-iam::iam::users on IAM calls for Carol lookup -> falls back to mr_vault_user_profiles
    const bobCtxNoDir = state.makeContext(bob);
    bobCtxNoDir.blocks.iam.users.exists = async () => { throw new Error("403"); };
    bobCtxNoDir.blocks.iam.users.list = async () => { throw new Error("403"); };
    await handlers["vault-teams"]({ action: "members/add", teamId: bobTeam.team.id, email: "carol@example.com", role: "editor" }, bobCtxNoDir);

    const bobKey = await handlers["vault-keys"]({ action: "generate", label: "Bob Personal Key" }, state.makeContext(bob));
    const bobEntry = await handlers["vault-encrypt"](
      { plaintext: "bob secret", password: "bob-strong-pass-2026", salt: "SaltVal12345", keyPairId: bobKey.item.id, saveLabel: "Bob Note" },
      state.makeContext(bob)
    );
    const shareTok = await mintStepUp(state, bob, "share_create", bobEntry.entry.id);
    const bobShare = await handlers["vault-share"](
      { action: "create", resourceType: "entry", resourceId: bobEntry.entry.id, recipientEmail: "carol@example.com", sendEmail: false, stepUpToken: shareTok },
      state.makeContext(bob)
    );

    // 4. Super Admin deactivates Bob -> immediate backend kill-switch blocks Bob across all functions
    const deactTok = await mintStepUp(state, superAdmin, "super_user_admin", "bob-2");
    const deactRes = await handlers["vault-super"](
      { action: "users/deactivate", userId: "bob-2", reason: "Policy hold", stepUpToken: deactTok },
      state.makeContext(superAdmin)
    );
    assert.equal(deactRes.status, "inactive");
    assert.ok(deactRes.revokedShares >= 1);
    const revShareInspect1 = await handlers["vault-share"]({ action: "inspect", magicToken: bobShare.magicLink }, state.makeContext(carol));
    assert.equal(revShareInspect1.share.status, "revoked");
    await assert.rejects(
      () => handlers["vault-salt"]({}, state.makeContext(bob)),
      (e) => e.code === "VAULT_ACCOUNT_DISABLED"
    );
    await assert.rejects(
      () => handlers["vault-keys"]({ action: "list" }, state.makeContext(bob)),
      (e) => e.code === "VAULT_ACCOUNT_DISABLED"
    );

    // 5. Reactivate Bob -> immediately restores access, then create a second share before permanent delete
    const actTok = await mintStepUp(state, superAdmin, "super_user_admin", "bob-2");
    const actRes = await handlers["vault-super"](
      { action: "users/activate", userId: "bob-2", reason: "Review completed", stepUpToken: actTok },
      state.makeContext(superAdmin)
    );
    assert.equal(actRes.status, "active");
    const restoredSalt = await handlers["vault-salt"]({}, state.makeContext(bob));
    assert.equal(restoredSalt.length, 12);

    const shareTok2 = await mintStepUp(state, bob, "share_create", bobEntry.entry.id);
    const bobShare2 = await handlers["vault-share"](
      { action: "create", resourceType: "entry", resourceId: bobEntry.entry.id, recipientEmail: "carol@example.com", sendEmail: false, stepUpToken: shareTok2 },
      state.makeContext(bob)
    );

    // 6. Permanently Delete / Offboard Bob -> revokes team membership, magic share, personal key envelope, and cannot reactivate
    const delTok = await mintStepUp(state, superAdmin, "super_user_admin", "bob-2");
    const delRes = await handlers["vault-super"](
      { action: "users/delete", userId: "bob-2", reason: "Offboarded user", stepUpToken: delTok },
      state.makeContext(superAdmin)
    );
    assert.equal(delRes.status, "deleted");
    assert.ok(delRes.cleanedTeams >= 1);
    assert.ok(delRes.revokedShares >= 1);
    assert.ok(delRes.purgedKeyEnvelopes >= 1);

    await assert.rejects(
      () => handlers["vault-salt"]({}, state.makeContext(bob)),
      (e) => e.code === "VAULT_ACCOUNT_DISABLED"
    );
    const revShareInspect = await handlers["vault-share"]({ action: "inspect", magicToken: bobShare2.magicLink }, state.makeContext(carol));
    assert.equal(revShareInspect.share.status, "revoked");
    const reactAfterDeleteTok = await mintStepUp(state, superAdmin, "super_user_admin", "bob-2");
    await assert.rejects(
      () => handlers["vault-super"]({ action: "users/activate", userId: "bob-2", reason: "Try restore", stepUpToken: reactAfterDeleteTok }, state.makeContext(superAdmin)),
      (e) => e.code === "VAULT_USER_DELETED"
    );
  });
});
