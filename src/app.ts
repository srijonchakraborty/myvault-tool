// Thin zero-crypto Mr. Vault browser client wired exclusively to @seliseblocks/client.
// All encryption, decryption, salt generation, PQC keypair operations, envelope sealing,
// private file downloads, and MFA step-up verification execute on SELISE Blocks Functions.
import { PROCESS_FLOW_CARDS, ROLE_CAPABILITY_ROWS } from "./features/guide-content.js";
import {
  type AuditLogItem,
  type EntrySummary,
  type KeyPairSummary,
  type MfaPurpose,
  type ShareInspectResult,
  type ShareLinkSummary,
  type SuperUserSummary,
  type TeamDirectoryUser,
  type TeamRole,
  type VaultFileSummary,
  type VaultTeamMemberSummary,
  type VaultTeamSummary,
  createVaultFunctionsApi,
} from "./lib/blocks/api.js";
import {
  activateAccount,
  completeHostedLoginCallback,
  createTenantOrganization,
  fetchCaptchaConfig,
  fetchLoginOptions,
  fetchMyOrganizations,
  fetchOrganizationPolicy,
  inviteOrgUser,
  isOidcCallbackUrl,
  isOidcConfigured,
  isSuperAdmin,
  listAssignableOrgRoles,
  listTenantOrganizations,
  parseAuthUrlAction,
  recoverAccount,
  resendActivationEmail,
  resetAccountPassword,
  resolveCurrentSession,
  revokeOrgUserMembership,
  signInWithPassword,
  signOut,
  signUpAccount,
  startHostedLogin,
  switchActiveOrganization,
  updateOrgUserRoles,
  validateActivationCode,
  type CaptchaUiConfig,
  type OrganizationSummary,
  type SessionUser,
} from "./lib/blocks/auth.js";
import { blocksClient } from "./lib/blocks/client.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const MAX_FILE_BYTES = 5 * 1024 * 1024;
type StatusTone = "info" | "success" | "warning" | "error";

// Views
const loginView = $("login-view");
const appView = $("app-view");
const loginForm = $<HTMLFormElement>("login-form");
const loginEmail = $<HTMLInputElement>("login-email");
const loginPassword = $<HTMLInputElement>("login-password");
const loginCaptchaWidget = $("login-captcha-widget");
const loginCaptchaHint = $("login-captcha-hint");
const loginSubmitBtn = $<HTMLButtonElement>("login-submit-btn");
const ssoLoginBtn = $<HTMLButtonElement>("sso-login-btn");
const authModeSignupBtn = $<HTMLButtonElement>("auth-mode-signup-btn");
const authModeActivateBtn = $<HTMLButtonElement>("auth-mode-activate-btn");
const authModeRecoverBtn = $<HTMLButtonElement>("auth-mode-recover-btn");
const loginOptionsHint = $("login-options-hint");
const loginStatus = $("login-status");
const authSignupBox = $("auth-signup-box");
const signupForm = $<HTMLFormElement>("signup-form");
const signupFirstName = $<HTMLInputElement>("signup-first-name");
const signupLastName = $<HTMLInputElement>("signup-last-name");
const signupEmail = $<HTMLInputElement>("signup-email");
const signupPassword = $<HTMLInputElement>("signup-password");
const signupPasswordConfirm = $<HTMLInputElement>("signup-password-confirm");
const signupCaptchaWidget = $("signup-captcha-widget");
const signupCaptchaHint = $("signup-captcha-hint");
const signupSubmitBtn = $<HTMLButtonElement>("signup-submit-btn");
const authActivateBox = $("auth-activate-box");
const activateForm = $<HTMLFormElement>("activate-form");
const activateCode = $<HTMLInputElement>("activate-code");
const activateFirstName = $<HTMLInputElement>("activate-first-name");
const activateLastName = $<HTMLInputElement>("activate-last-name");
const activatePassword = $<HTMLInputElement>("activate-password");
const activatePasswordConfirm = $<HTMLInputElement>("activate-password-confirm");
const activateSubmitBtn = $<HTMLButtonElement>("activate-submit-btn");
const resendActivationEmailInput = $<HTMLInputElement>("resend-activation-email");
const resendActivationBtn = $<HTMLButtonElement>("resend-activation-btn");
const authRecoverBox = $("auth-recover-box");
const recoverForm = $<HTMLFormElement>("recover-form");
const recoverEmail = $<HTMLInputElement>("recover-email");
const recoverSubmitBtn = $<HTMLButtonElement>("recover-submit-btn");
const resetPasswordForm = $<HTMLFormElement>("reset-password-form");
const resetCode = $<HTMLInputElement>("reset-code");
const resetPasswordInput = $<HTMLInputElement>("reset-password");
const resetPasswordConfirm = $<HTMLInputElement>("reset-password-confirm");
const resetSubmitBtn = $<HTMLButtonElement>("reset-submit-btn");
const signedInUser = $("signed-in-user");
const orgSwitcher = $<HTMLSelectElement>("org-switcher");
const activeOrgPill = $("active-org-pill");
const logoutBtn = $<HTMLButtonElement>("logout-btn");

// Tabs
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));
const keysTabCount = $("keys-tab-count");
const storageTabCount = $("storage-tab-count");
const teamsTabCount = $("teams-tab-count");
const tabSuper = $<HTMLButtonElement>("tab-super");
const superTabCount = $("super-tab-count");

// Workspace Scope & Team Filters
const vaultScopeSelect = $<HTMLSelectElement>("vault-scope-select");
const keysTeamSelect = $<HTMLSelectElement>("keys-team-select");
const storageTeamFilter = $<HTMLSelectElement>("storage-team-filter");
const filesUploadTeam = $<HTMLSelectElement>("files-upload-team");
const auditTeamFilter = $<HTMLSelectElement>("audit-team-filter");

// Encrypt / Decrypt controls
const passwordInput = $<HTMLInputElement>("password");
const saltInput = $<HTMLInputElement>("salt");
const saltCount = $("salt-count");
const genSaltBtn = $<HTMLButtonElement>("gen-salt-btn");
const vaultKeySelect = $<HTMLSelectElement>("vault-key-select");
const vaultKeyPassphrase = $<HTMLInputElement>("vault-key-passphrase");
const externalPubFile = $<HTMLInputElement>("external-pub-file");
const externalKeyFile = $<HTMLInputElement>("external-key-file");
const pqcStatus = $("pqc-status");
const activeTargetBanner = $("active-target-banner");
const inputText = $<HTMLTextAreaElement>("input");
const fileInput = $<HTMLInputElement>("file");
const saveLabelInput = $<HTMLInputElement>("save-label");
const saveFileStorage = $<HTMLInputElement>("save-file-storage");
const encBtn = $<HTMLButtonElement>("enc-btn");
const decBtn = $<HTMLButtonElement>("dec-btn");
const clearBtn = $<HTMLButtonElement>("clear-btn");
const statusEl = $("status");
const outputText = $<HTMLTextAreaElement>("output");
const copyOutputBtn = $<HTMLButtonElement>("copy-output-btn");
const segWorkspace = document.getElementById("seg-workspace") as HTMLDetailsElement;

// Keys controls
const keyGenForm = $<HTMLFormElement>("key-gen-form");
const keyLabelInput = $<HTMLInputElement>("key-label");
const keyPassphraseInput = $<HTMLInputElement>("key-passphrase");
const keyGenBtn = $<HTMLButtonElement>("key-gen-btn");
const importPubFile = $<HTMLInputElement>("import-pub-file");
const importKeyFile = $<HTMLInputElement>("import-key-file");
const keyImportBtn = $<HTMLButtonElement>("key-import-btn");
const keysRefreshBtn = $<HTMLButtonElement>("keys-refresh-btn");
const keysStatus = $("keys-status");
const keysList = $<HTMLUListElement>("keys-list");

// Storage controls
const filesSearch = $<HTMLInputElement>("files-search");
const filesUploadTrigger = $<HTMLButtonElement>("files-upload-trigger");
const filesUploadInput = $<HTMLInputElement>("files-upload-input");
const filesRefreshBtn = $<HTMLButtonElement>("files-refresh-btn");
const filesStatus = $("files-status");
const filesList = $<HTMLUListElement>("files-list");
const entriesSearch = $<HTMLInputElement>("entries-search");
const entriesRefreshBtn = $<HTMLButtonElement>("entries-refresh-btn");
const entriesStatus = $("entries-status");
const entriesList = $<HTMLUListElement>("entries-list");

// Magic-Link Sharing controls
const segShares = document.getElementById("seg-shares") as HTMLDetailsElement;
const claimMagicInput = $<HTMLInputElement>("claim-magic-input");
const claimInspectBtn = $<HTMLButtonElement>("claim-inspect-btn");
const claimPreviewBox = $("claim-preview-box");
const claimPreviewSummary = $("claim-preview-summary");
const claimNowBtn = $<HTMLButtonElement>("claim-now-btn");
const claimStatus = $("claim-status");
const sharesRefreshBtn = $<HTMLButtonElement>("shares-refresh-btn");
const sharesStatus = $("shares-status");
const sharesList = $<HTMLUListElement>("shares-list");

// Share Modal
const shareModal = document.getElementById("share-modal") as HTMLDialogElement;
const shareModalDesc = $("share-modal-desc");
const shareRecipientEmail = $<HTMLInputElement>("share-recipient-email");
const shareTtlHours = $<HTMLSelectElement>("share-ttl-hours");
const shareMaxUses = $<HTMLSelectElement>("share-max-uses");
const shareTemplatePurpose = $<HTMLSelectElement>("share-template-purpose");
const shareCustomNote = $<HTMLInputElement>("share-custom-note");
const shareSendEmail = $<HTMLInputElement>("share-send-email");
const shareModalStatus = $("share-modal-status");
const shareResultBox = $("share-result-box");
const shareLinkOutput = $<HTMLTextAreaElement>("share-link-output");
const shareCopyBtn = $<HTMLButtonElement>("share-copy-btn");
const shareCreateBtn = $<HTMLButtonElement>("share-create-btn");
const shareCloseBtn = $<HTMLButtonElement>("share-close-btn");

// Keypair Download Verification Code Modal
const keyCodeModal = document.getElementById("key-code-modal") as HTMLDialogElement;
const keyCodeModalDesc = $("key-code-modal-desc");
const keyCodePassphraseRow = $("key-code-passphrase-row");
const keyCodePassphrase = $<HTMLInputElement>("key-code-passphrase");
const keyCodeResendBtn = $<HTMLButtonElement>("key-code-resend-btn");
const keyCodeInput = $<HTMLInputElement>("key-code-input");
const keyCodeStatus = $("key-code-status");
const keyCodeConfirmBtn = $<HTMLButtonElement>("key-code-confirm-btn");
const keyCodeCancelBtn = $<HTMLButtonElement>("key-code-cancel-btn");

// Send Keypair ZIP by Email Modal
const keySendModal = document.getElementById("key-send-modal") as HTMLDialogElement;
const keySendModalDesc = $("key-send-modal-desc");
const keySendRecipient = $<HTMLInputElement>("key-send-recipient");
const keySendTtlHours = $<HTMLSelectElement>("key-send-ttl-hours");
const keySendMaxUses = $<HTMLSelectElement>("key-send-max-uses");
const keySendPassphraseRow = $("key-send-passphrase-row");
const keySendPassphrase = $<HTMLInputElement>("key-send-passphrase");
const keySendRequestCodeBtn = $<HTMLButtonElement>("key-send-request-code-btn");
const keySendVerifyBox = $("key-send-verify-box");
const keySendCodeInput = $<HTMLInputElement>("key-send-code-input");
const keySendConfirmBtn = $<HTMLButtonElement>("key-send-confirm-btn");
const keySendStatus = $("key-send-status");
const keySendResultBox = $("key-send-result-box");
const keySendLinkOutput = $<HTMLTextAreaElement>("key-send-link-output");
const keySendCopyBtn = $<HTMLButtonElement>("key-send-copy-btn");
const keySendCloseBtn = $<HTMLButtonElement>("key-send-close-btn");

// MFA & Security controls
const totpSetupBtn = $<HTMLButtonElement>("totp-setup-btn");
const mfaUseTotpBtn = $<HTMLButtonElement>("mfa-use-totp-btn");
const mfaUseEmailBtn = $<HTMLButtonElement>("mfa-use-email-btn");
const totpSetupOutput = $("totp-setup-output");
const totpVerifyCode = $<HTMLInputElement>("totp-verify-code");
const totpVerifyBtn = $<HTMLButtonElement>("totp-verify-btn");
const mfaStatus = $("mfa-status");
const backupCountBtn = $<HTMLButtonElement>("backup-count-btn");
const backupGenBtn = $<HTMLButtonElement>("backup-gen-btn");
const backupCodesOutput = $("backup-codes-output");
const backupStatus = $("backup-status");

// Audit controls
const auditRefreshBtn = $<HTMLButtonElement>("audit-refresh-btn");
const auditStatus = $("audit-status");
const auditTbody = $<HTMLTableSectionElement>("audit-tbody");

// Organizations & Teams controls
const orgCurrentLabel = $("org-current-label");
const orgMyRoles = $("org-my-roles");
const orgPolicySummary = $("org-policy-summary");
const orgsRefreshBtn = $<HTMLButtonElement>("orgs-refresh-btn");
const orgsStatus = $("orgs-status");
const orgCreateForm = $<HTMLFormElement>("org-create-form");
const orgNameInput = $<HTMLInputElement>("org-name-input");
const orgDescInput = $<HTMLInputElement>("org-desc-input");
const orgCreateBtn = $<HTMLButtonElement>("org-create-btn");
const orgsList = $<HTMLUListElement>("orgs-list");
const orgInviteForm = $<HTMLFormElement>("org-invite-form");
const orgInviteEmail = $<HTMLInputElement>("org-invite-email");
const orgInviteRole = $<HTMLSelectElement>("org-invite-role");
const orgInviteFirst = $<HTMLInputElement>("org-invite-first");
const orgInviteLast = $<HTMLInputElement>("org-invite-last");
const orgInviteBtn = $<HTMLButtonElement>("org-invite-btn");
const orgUsersList = $<HTMLUListElement>("org-users-list");

const teamCreateForm = $<HTMLFormElement>("team-create-form");
const teamNameInput = $<HTMLInputElement>("team-name-input");
const teamVisibilitySelect = $<HTMLSelectElement>("team-visibility-select");
const teamDescInput = $<HTMLInputElement>("team-desc-input");
const teamCreateBtn = $<HTMLButtonElement>("team-create-btn");
const teamsRefreshBtn = $<HTMLButtonElement>("teams-refresh-btn");
const teamsStatus = $("teams-status");
const teamsList = $<HTMLUListElement>("teams-list");
const teamDetailBox = $("team-detail-box");
const teamDetailTitle = $("team-detail-title");
const teamDetailMeta = $("team-detail-meta");
const teamArchiveBtn = $<HTMLButtonElement>("team-archive-btn");
const teamAddMemberForm = $<HTMLFormElement>("team-add-member-form");
const teamMemberEmail = $<HTMLInputElement>("team-member-email");
const teamMemberRole = $<HTMLSelectElement>("team-member-role");
const teamAddMemberBtn = $<HTMLButtonElement>("team-add-member-btn");
const orgDirectoryDatalist = $<HTMLDataListElement>("org-directory-datalist");
const teamDetailStatus = $("team-detail-status");
const teamMembersList = $<HTMLUListElement>("team-members-list");

// User Guide controls
const guideFlowsContainer = $("guide-flows-container");
const guideRolesTbody = $<HTMLTableSectionElement>("guide-roles-tbody");

// Super Admin controls
const superSearchForm = $<HTMLFormElement>("super-search-form");
const superSearchInput = $<HTMLInputElement>("super-search-input");
const superRefreshBtn = $<HTMLButtonElement>("super-refresh-btn");
const superReasonInput = $<HTMLInputElement>("super-reason-input");
const superStatus = $("super-status");
const superUsersList = $<HTMLUListElement>("super-users-list");

// MFA Step-Up Modal
const mfaModal = document.getElementById("mfa-modal") as HTMLDialogElement;
const mfaModalDesc = $("mfa-modal-desc");
const mfaModalMethod = $<HTMLSelectElement>("mfa-modal-method");
const mfaSendBtn = $<HTMLButtonElement>("mfa-send-btn");
const mfaModalCode = $<HTMLInputElement>("mfa-modal-code");
const mfaModalStatus = $("mfa-modal-status");
const mfaConfirmBtn = $<HTMLButtonElement>("mfa-confirm-btn");
const mfaCancelBtn = $<HTMLButtonElement>("mfa-cancel-btn");

let loadedExternalPubJson = "";
let loadedExternalKeyJson = "";
let selectedDecryptTarget: { type: "entry" | "file"; id: string; label: string } | null = null;
let cachedKeys: KeyPairSummary[] = [];
let cachedTeams: VaultTeamSummary[] = [];
let currentSession: SessionUser | null = null;
let selectedTeamId = "";
let cachedEntriesCount = 0;
let cachedFilesCount = 0;

let activeChallengeId = "";
let mfaStepUpEnabled = true;
let pendingMfaResolve: ((token: string | null) => void) | null = null;
let pendingMfaContext: { purpose: MfaPurpose; resourceId: string; description: string } | null = null;
let pendingShareTarget: { resourceType: "entry" | "file"; resourceId: string; label: string } | null = null;
let inspectedShareMeta: ShareInspectResult["share"] | null = null;
let activeKeyCodeTarget: KeyPairSummary | null = null;
let activeKeyCodeRequestId = "";
let activeKeySendTarget: KeyPairSummary | null = null;
let activeKeySendCodeId = "";
let clipboardClearTimer: number | null = null;
let idleClearTimer: number | null = null;
const PENDING_SHARE_STORAGE_KEY = "mr_vault_pending_share";

function setStatus(el: HTMLElement, message: string, tone: StatusTone = "info"): void {
  el.textContent = message;
  if (message) el.dataset.tone = tone;
  else delete el.dataset.tone;
}

function resolveWakingStatusEl(): HTMLElement {
  if (mfaModal.open) return mfaModalStatus;
  if (keyCodeModal.open) return keyCodeStatus;
  if (keySendModal.open) return keySendStatus;
  if (shareModal.open) return shareModalStatus;
  return statusEl;
}

const api = createVaultFunctionsApi((msg) => setStatus(resolveWakingStatusEl(), msg, "info"));

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function downloadBlob(data: BlobPart, fileName: string, type = "application/octet-stream"): void {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: fileName });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copySensitiveText(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
  if (clipboardClearTimer !== null) {
    window.clearTimeout(clipboardClearTimer);
  }
  clipboardClearTimer = window.setTimeout(() => {
    clipboardClearTimer = null;
    if (document.hasFocus() && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText("").catch(() => {});
    }
  }, 45_000);
}

function clearSensitiveWorkspaceState(): void {
  passwordInput.value = "";
  saltInput.value = "";
  inputText.value = "";
  outputText.value = "";
  fileInput.value = "";
  saveLabelInput.value = "";
  vaultKeyPassphrase.value = "";
  externalPubFile.value = "";
  externalKeyFile.value = "";
  keyPassphraseInput.value = "";
  loadedExternalPubJson = "";
  loadedExternalKeyJson = "";
  claimMagicInput.value = "";
  claimPreviewBox.hidden = true;
  inspectedShareMeta = null;
  backupCodesOutput.textContent = "";
  backupCodesOutput.hidden = true;
  totpSetupOutput.textContent = "";
  totpSetupOutput.hidden = true;
  copyOutputBtn.disabled = true;
  setDecryptTarget(null);
  updateSaltCount();
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function updateSaltCount(): void {
  saltCount.textContent = `${saltInput.value.length}/12`;
  saltCount.dataset.ready = saltInput.value.length === 12 ? "true" : "false";
}

function updateStorageCount(): void {
  storageTabCount.textContent = String(cachedEntriesCount + cachedFilesCount);
}

function activateTab(tabId: string, focus = false): void {
  for (const btn of tabButtons) {
    const active = btn.id === tabId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
    if (active && focus) btn.focus();
  }
  for (const panel of tabPanels) {
    panel.hidden = panel.getAttribute("aria-labelledby") !== tabId;
  }
}

for (const btn of tabButtons) {
  btn.onclick = () => activateTab(btn.id);
  btn.onkeydown = (e) => {
    const visibleTabs = tabButtons.filter((b) => !b.hidden);
    const idx = visibleTabs.indexOf(btn);
    if (idx < 0 || visibleTabs.length === 0) return;
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      e.preventDefault();
      activateTab(visibleTabs[(idx + 1) % visibleTabs.length].id, true);
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      e.preventDefault();
      activateTab(visibleTabs[(idx - 1 + visibleTabs.length) % visibleTabs.length].id, true);
    }
  };
}

function setDecryptTarget(target: { type: "entry" | "file"; id: string; label: string } | null): void {
  selectedDecryptTarget = target;
  if (!target) {
    activeTargetBanner.hidden = true;
    activeTargetBanner.textContent = "";
    return;
  }
  activeTargetBanner.hidden = false;
  setStatus(
    activeTargetBanner,
    `Selected stored ${target.type}: "${target.label}". Enter password & 12-char salt, then click Decrypt (MFA step-up required).`,
    "warning"
  );
}

function requestMfaStepUp(purpose: MfaPurpose, resourceId: string, description: string): Promise<string | null> {
  if (!mfaStepUpEnabled) {
    return Promise.resolve("");
  }
  return new Promise((resolve) => {
    pendingMfaResolve = resolve;
    pendingMfaContext = { purpose, resourceId, description };
    activeChallengeId = "";
    mfaModalDesc.textContent = description;
    mfaModalCode.value = "";
    mfaConfirmBtn.disabled = true;
    setStatus(mfaModalStatus, "Choose Email OTP or TOTP and send a challenge.", "info");
    mfaModal.showModal();
  });
}

function closeMfaModal(token: string | null): void {
  if (mfaModal.open) mfaModal.close();
  const resolver = pendingMfaResolve;
  pendingMfaResolve = null;
  pendingMfaContext = null;
  activeChallengeId = "";
  resolver?.(token);
}

mfaSendBtn.onclick = async () => {
  if (!pendingMfaContext) return;
  mfaSendBtn.disabled = true;
  setStatus(mfaModalStatus, "Requesting server-verified MFA challenge…", "info");
  try {
    const res = await api.requestMfaChallenge({
      purpose: pendingMfaContext.purpose,
      resourceId: pendingMfaContext.resourceId,
      mfaType: Number(mfaModalMethod.value),
    });
    activeChallengeId = res.challengeId;
    mfaConfirmBtn.disabled = false;
    setStatus(
      mfaModalStatus,
      `Challenge issued (expires ${formatDate(res.expiresAt)}). Enter your verification code.`,
      "success"
    );
    mfaModalCode.focus();
  } catch (err) {
    setStatus(mfaModalStatus, err instanceof Error ? err.message : "Could not send MFA challenge.", "error");
  } finally {
    mfaSendBtn.disabled = false;
  }
};

mfaConfirmBtn.onclick = async () => {
  if (!activeChallengeId) return;
  const code = mfaModalCode.value.trim();
  if (!code) {
    setStatus(mfaModalStatus, "Enter the MFA verification code.", "error");
    return;
  }
  mfaConfirmBtn.disabled = true;
  setStatus(mfaModalStatus, "Verifying code with Blocks IAM…", "info");
  try {
    const res = await api.verifyMfaChallenge({
      challengeId: activeChallengeId,
      verificationCode: code,
    });
    closeMfaModal(res.stepUpToken);
  } catch (err) {
    mfaConfirmBtn.disabled = false;
    setStatus(mfaModalStatus, err instanceof Error ? err.message : "MFA verification failed.", "error");
  }
};

mfaCancelBtn.onclick = () => closeMfaModal(null);

function renderKeySelect(items: KeyPairSummary[]): void {
  const prev = vaultKeySelect.value;
  vaultKeySelect.replaceChildren();
  const extOpt = document.createElement("option");
  extOpt.value = "";
  extOpt.textContent = "Use external key file instead…";
  vaultKeySelect.appendChild(extOpt);

  for (const kp of items) {
    const opt = document.createElement("option");
    opt.value = kp.id;
    const scopeTag = kp.teamName ? ` [${kp.teamName}]` : "";
    const tag = kp.status === "revoked" ? " [revoked]" : kp.hasPassphraseLayer ? " [passphrase]" : "";
    opt.textContent = `${kp.label} (${kp.keyFingerprint.slice(0, 10)}…)${scopeTag}${tag}`;
    vaultKeySelect.appendChild(opt);
  }
  if (prev && items.some((k) => k.id === prev)) {
    vaultKeySelect.value = prev;
  }
}

function appendScopePill(parent: HTMLElement, teamName?: string, role?: string): void {
  const pill = document.createElement("span");
  pill.className = "mini-pill";
  if (teamName) {
    pill.dataset.tone = "ok";
    pill.textContent = role ? `Team: ${teamName} (${role})` : `Team: ${teamName}`;
  } else {
    pill.textContent = "Personal";
  }
  parent.appendChild(pill);
}

function renderKeysList(items: KeyPairSummary[]): void {
  keysList.replaceChildren();
  keysTabCount.textContent = String(items.length);
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No PQC keypairs stored yet. Generate or import one above.";
    keysList.appendChild(li);
    return;
  }

  for (const kp of items) {
    const li = document.createElement("li");
    li.className = "saved-item";

    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${kp.label} `;
    const statusPill = document.createElement("span");
    statusPill.className = "mini-pill";
    statusPill.dataset.tone = kp.status === "active" ? "ok" : "warn";
    statusPill.textContent = kp.status;
    title.appendChild(statusPill);
    appendScopePill(title, kp.teamName, kp.teamName ? kp.myRole : undefined);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `FP ${kp.keyFingerprint.slice(0, 16)}… · ${kp.suite} · ${kp.hasPassphraseLayer ? "Passphrase + KEK" : "Server KEK"}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";

    const pubBtn = document.createElement("button");
    pubBtn.type = "button";
    pubBtn.className = "plain small";
    pubBtn.textContent = "Public .json";
    pubBtn.onclick = () => downloadBlob(kp.publicKeyJson, `${kp.label.replace(/[^A-Za-z0-9._-]/g, "_")}.pub.json`, "application/json");

    const canAdminKey = !kp.teamId || kp.myRole === "owner";

    const expBtn = document.createElement("button");
    expBtn.type = "button";
    expBtn.className = "small";
    expBtn.textContent = "Download .zip (Code)";
    expBtn.disabled = !canAdminKey;
    expBtn.onclick = () => void openKeyCodeModal(kp);

    const emailBtn = document.createElement("button");
    emailBtn.type = "button";
    emailBtn.className = "plain small";
    emailBtn.textContent = "Send Keypair (Email)";
    emailBtn.disabled = !canAdminKey || kp.status === "revoked";
    emailBtn.onclick = () => openKeySendModal(kp);

    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger small";
    revokeBtn.textContent = kp.status === "revoked" ? "Revoked" : "Revoke";
    revokeBtn.disabled = kp.status === "revoked" || !canAdminKey;
    revokeBtn.onclick = () => void handleRevokeKey(kp);

    actions.append(pubBtn, expBtn, emailBtn, revokeBtn);
    li.append(meta, actions);
    keysList.appendChild(li);
  }
}

async function refreshKeys(): Promise<void> {
  try {
    const res = await api.listKeys();
    cachedKeys = res.items;
    renderKeySelect(res.items);
    renderKeysList(res.items);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Could not load keypairs.", "error");
  }
}

async function issueDownloadVerificationCode(kp: KeyPairSummary): Promise<void> {
  keyCodeResendBtn.disabled = true;
  keyCodeConfirmBtn.disabled = true;
  setStatus(keyCodeStatus, "Emailing Public & Private Key ZIP verification code…", "info");
  try {
    const res = await api.requestKeyVerificationCode({
      keyPairId: kp.id,
      operation: "download_zip",
    });
    activeKeyCodeRequestId = res.codeId;
    keyCodeConfirmBtn.disabled = false;
    setStatus(
      keyCodeStatus,
      `Verification code sent for "Public & Private Key ZIP Download" (expires ${formatDate(res.expiresAt)}).`,
      "success"
    );
  } catch (err) {
    setStatus(keyCodeStatus, err instanceof Error ? err.message : "Could not send verification code.", "error");
  } finally {
    keyCodeResendBtn.disabled = false;
  }
}

async function openKeyCodeModal(kp: KeyPairSummary): Promise<void> {
  activeKeyCodeTarget = kp;
  activeKeyCodeRequestId = "";
  keyCodeModalDesc.textContent = `Keypair "${kp.label}" · Purpose: Public & Private Keypair ZIP Download (FP ${kp.keyFingerprint.slice(0, 14)}…).`;
  keyCodePassphraseRow.hidden = !kp.hasPassphraseLayer;
  keyCodePassphrase.value = kp.hasPassphraseLayer ? vaultKeyPassphrase.value : "";
  keyCodeInput.value = "";
  keyCodeConfirmBtn.disabled = true;
  keyCodeModal.showModal();
  await issueDownloadVerificationCode(kp);
  keyCodeInput.focus();
}

keyCodeResendBtn.onclick = async () => {
  if (!activeKeyCodeTarget) return;
  await issueDownloadVerificationCode(activeKeyCodeTarget);
};

keyCodeCancelBtn.onclick = () => {
  if (keyCodeModal.open) keyCodeModal.close();
  activeKeyCodeTarget = null;
  activeKeyCodeRequestId = "";
  keyCodePassphrase.value = "";
  keyCodeInput.value = "";
};

keyCodeConfirmBtn.onclick = async () => {
  if (!activeKeyCodeTarget || !activeKeyCodeRequestId) return;
  const kp = activeKeyCodeTarget;
  const code = keyCodeInput.value.trim();
  if (!/^\d{6,8}$/.test(code)) {
    setStatus(keyCodeStatus, "Enter the 6-digit verification code sent to your email.", "error");
    return;
  }

  let stepUpToken = "";
  if (mfaStepUpEnabled) {
    if (keyCodeModal.open) keyCodeModal.close();
    const token = await requestMfaStepUp(
      "key_export",
      kp.id,
      `Export keypair "${kp.label}" (.zip containing private key).`
    );
    keyCodeModal.showModal();
    if (token === null) return;
    stepUpToken = token;
  }

  keyCodeConfirmBtn.disabled = true;
  setStatus(keyCodeStatus, "Verifying code & sealing keypair ZIP…", "info");
  try {
    const passphrase = kp.hasPassphraseLayer ? keyCodePassphrase.value : undefined;
    const res = await api.exportKeyPair({
      keyPairId: kp.id,
      codeId: activeKeyCodeRequestId,
      verificationCode: code,
      stepUpToken: stepUpToken || undefined,
      passphrase,
    });
    downloadBlob(base64ToBytes(res.zipBase64), res.fileName, res.contentType);
    if (keyCodeModal.open) keyCodeModal.close();
    activeKeyCodeTarget = null;
    activeKeyCodeRequestId = "";
    keyCodePassphrase.value = "";
    keyCodeInput.value = "";
    setStatus(keysStatus, `Downloaded "${res.fileName}" after Public & Private Key ZIP code verification.`, "success");
    await refreshAudit();
  } catch (err) {
    keyCodeConfirmBtn.disabled = false;
    setStatus(keyCodeStatus, err instanceof Error ? err.message : "Keypair ZIP download failed.", "error");
  }
};

function openKeySendModal(kp: KeyPairSummary): void {
  activeKeySendTarget = kp;
  activeKeySendCodeId = "";
  keySendModalDesc.textContent = `Deliver "${kp.label}" (vault-pqc.pub.json + vault-pqc.key.json ZIP) to an authorized recipient email.`;
  keySendRecipient.value = "";
  keySendTtlHours.value = "24";
  keySendMaxUses.value = "1";
  keySendPassphraseRow.hidden = !kp.hasPassphraseLayer;
  keySendPassphrase.value = kp.hasPassphraseLayer ? vaultKeyPassphrase.value : "";
  keySendCodeInput.value = "";
  keySendVerifyBox.hidden = true;
  keySendResultBox.hidden = true;
  keySendLinkOutput.value = "";
  keySendConfirmBtn.disabled = false;
  setStatus(keySendStatus, "");
  keySendModal.showModal();
  keySendRecipient.focus();
}

keySendCloseBtn.onclick = () => {
  if (keySendModal.open) keySendModal.close();
  activeKeySendTarget = null;
  activeKeySendCodeId = "";
  keySendPassphrase.value = "";
  keySendCodeInput.value = "";
};

keySendCopyBtn.onclick = async () => {
  if (!keySendLinkOutput.value) return;
  await copySensitiveText(keySendLinkOutput.value);
  setStatus(keySendStatus, "Keypair claim link copied to clipboard (auto-clears in 45s).", "success");
};

keySendRequestCodeBtn.onclick = async () => {
  if (!activeKeySendTarget) return;
  const recipientEmail = keySendRecipient.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(keySendStatus, "Enter a valid recipient email address first.", "error");
    return;
  }
  keySendRequestCodeBtn.disabled = true;
  setStatus(keySendStatus, "Sending Public & Private Key ZIP verification code to your email…", "info");
  try {
    const res = await api.requestKeyVerificationCode({
      keyPairId: activeKeySendTarget.id,
      operation: "send_zip_email",
      recipientEmail,
    });
    activeKeySendCodeId = res.codeId;
    keySendVerifyBox.hidden = false;
    keySendConfirmBtn.disabled = false;
    setStatus(
      keySendStatus,
      `Verification code sent to your account email for sending "${activeKeySendTarget.label}" to ${recipientEmail}.`,
      "success"
    );
    keySendCodeInput.focus();
  } catch (err) {
    setStatus(keySendStatus, err instanceof Error ? err.message : "Could not send verification code.", "error");
  } finally {
    keySendRequestCodeBtn.disabled = false;
  }
};

keySendConfirmBtn.onclick = async () => {
  if (!activeKeySendTarget || !activeKeySendCodeId) return;
  const kp = activeKeySendTarget;
  const recipientEmail = keySendRecipient.value.trim();
  const code = keySendCodeInput.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(keySendStatus, "Enter a valid recipient email address.", "error");
    return;
  }
  if (!/^\d{6,8}$/.test(code)) {
    setStatus(keySendStatus, "Enter the 6-digit verification code sent to your email.", "error");
    return;
  }

  let stepUpToken = "";
  if (mfaStepUpEnabled) {
    if (keySendModal.open) keySendModal.close();
    const token = await requestMfaStepUp(
      "key_export",
      kp.id,
      `Send keypair "${kp.label}" ZIP to ${recipientEmail}.`
    );
    keySendModal.showModal();
    if (token === null) return;
    stepUpToken = token;
  }

  keySendConfirmBtn.disabled = true;
  setStatus(keySendStatus, "Verifying code & emailing sealed keypair ZIP link…", "info");
  try {
    const passphrase = kp.hasPassphraseLayer ? keySendPassphrase.value : undefined;
    const res = await api.sendKeyPairByEmail({
      keyPairId: kp.id,
      recipientEmail,
      expiresInHours: Number(keySendTtlHours.value),
      maxUses: Number(keySendMaxUses.value),
      codeId: activeKeySendCodeId,
      verificationCode: code,
      passphrase,
      stepUpToken: stepUpToken || undefined,
    });
    keySendLinkOutput.value = res.magicLink;
    keySendResultBox.hidden = false;
    setStatus(
      keySendStatus,
      res.emailSent
        ? `Public & Private Keypair ZIP emailed to ${res.share.recipientEmail} (expires ${formatDate(res.share.expiresAt)}).`
        : `Keypair claim link created, but email failed (${res.emailWarning || "Blocks Mail unavailable"}). Copy the link below manually.`,
      res.emailSent ? "success" : "warning"
    );
    await Promise.all([refreshShares(), refreshAudit()]);
  } catch (err) {
    keySendConfirmBtn.disabled = false;
    setStatus(keySendStatus, err instanceof Error ? err.message : "Could not send keypair ZIP.", "error");
  }
};

async function handleRevokeKey(kp: KeyPairSummary): Promise<void> {
  if (!window.confirm(`Revoke "${kp.label}"? It will remain available for MFA-gated decryption of old data, but blocked for new encryptions.`)) return;
  try {
    await api.revokeKeyPair(kp.id);
    setStatus(keysStatus, `Revoked "${kp.label}".`, "warning");
    await Promise.all([refreshKeys(), refreshAudit()]);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Could not revoke keypair.", "error");
  }
}

function renderFilesList(items: VaultFileSummary[]): void {
  filesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No encrypted files stored in Blocks Data Storage yet.";
    filesList.appendChild(li);
    return;
  }
  for (const f of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${f.originalFileName} `;
    appendScopePill(title, f.teamName, f.teamName ? f.myRole : undefined);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${formatBytes(f.encryptedSizeBytes)} VLTQ · SHA-256 ${f.sha256.slice(0, 12)}… · ${formatDate(f.uploadedAt)}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";

    const dlBtn = document.createElement("button");
    dlBtn.type = "button";
    dlBtn.className = "small";
    dlBtn.textContent = "Download (MFA)";
    dlBtn.onclick = () => void handleDownloadFile(f);

    const decBtnItem = document.createElement("button");
    decBtnItem.type = "button";
    decBtnItem.className = "plain small";
    decBtnItem.textContent = "Decrypt";
    decBtnItem.onclick = () => {
      setDecryptTarget({ type: "file", id: f.id, label: f.originalFileName });
      if (f.keyPairId) vaultKeySelect.value = f.keyPairId;
      segWorkspace.open = true;
      activateTab("tab-crypto");
      passwordInput.focus();
    };

    const canWriteOrShare = !f.teamId || f.myRole === "owner" || f.myRole === "editor";
    const canDelete = !f.teamId || f.myRole === "owner";

    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "plain small";
    shareBtn.textContent = "Share (Email)";
    shareBtn.disabled = !canWriteOrShare;
    shareBtn.onclick = () => openShareModal({ resourceType: "file", resourceId: f.id, label: f.originalFileName });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.disabled = !canDelete;
    delBtn.onclick = () => void handleDeleteFile(f);

    actions.append(dlBtn, decBtnItem, shareBtn, delBtn);
    li.append(meta, actions);
    filesList.appendChild(li);
  }
}

async function refreshFiles(): Promise<void> {
  try {
    const teamFilter = storageTeamFilter.value;
    const res = await api.listFiles(filesSearch.value, teamFilter);
    if (!filesSearch.value.trim() && !teamFilter) {
      cachedFilesCount = res.items.length;
      updateStorageCount();
    }
    renderFilesList(res.items);
    setStatus(filesStatus, `${res.items.length} encrypted file(s) in Private Blocks Data Storage.`, "info");
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Could not list files.", "error");
  }
}

async function handleDownloadFile(f: VaultFileSummary): Promise<void> {
  const token = await requestMfaStepUp(
    "file_download",
    f.id,
    `Download encrypted file "${f.originalFileName}" from private Blocks Data Storage.`
  );
  if (token === null) return;
  setStatus(filesStatus, "Verifying access and integrity hash…", "info");
  try {
    const res = await api.downloadFile(f.id, token);
    downloadBlob(base64ToBytes(res.encryptedBase64), res.fileName, res.contentType);
    setStatus(filesStatus, `Downloaded "${res.fileName}" (SHA-256 verified).`, "success");
    await refreshAudit();
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Download failed.", "error");
  }
}

async function handleDeleteFile(f: VaultFileSummary): Promise<void> {
  if (!window.confirm(`Delete "${f.originalFileName}" from Private Blocks Data Storage?`)) return;
  try {
    await api.deleteFile(f.id);
    setStatus(filesStatus, `Deleted "${f.originalFileName}".`, "success");
    await Promise.all([refreshFiles(), refreshAudit()]);
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Delete failed.", "error");
  }
}

function renderEntriesList(items: EntrySummary[]): void {
  entriesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No saved VLTQ text entries yet.";
    entriesList.appendChild(li);
    return;
  }
  for (const e of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${e.label} `;
    appendScopePill(title, e.teamName, e.teamName ? e.myRole : undefined);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${e.format} · ${formatDate(e.encryptedAt)}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";

    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className = "small";
    loadBtn.textContent = "Load (MFA)";
    loadBtn.onclick = () => void handleLoadEntry(e);

    const decEntryBtn = document.createElement("button");
    decEntryBtn.type = "button";
    decEntryBtn.className = "plain small";
    decEntryBtn.textContent = "Decrypt";
    decEntryBtn.onclick = () => {
      setDecryptTarget({ type: "entry", id: e.id, label: e.label });
      if (e.keyPairId) vaultKeySelect.value = e.keyPairId;
      segWorkspace.open = true;
      activateTab("tab-crypto");
      passwordInput.focus();
    };

    const canWriteOrShare = !e.teamId || e.myRole === "owner" || e.myRole === "editor";
    const canDelete = !e.teamId || e.myRole === "owner";

    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "plain small";
    shareBtn.textContent = "Share (Email)";
    shareBtn.disabled = !canWriteOrShare;
    shareBtn.onclick = () => openShareModal({ resourceType: "entry", resourceId: e.id, label: e.label });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.disabled = !canDelete;
    delBtn.onclick = () => void handleDeleteEntry(e);

    actions.append(loadBtn, decEntryBtn, shareBtn, delBtn);
    li.append(meta, actions);
    entriesList.appendChild(li);
  }
}

async function refreshEntries(): Promise<void> {
  try {
    const teamFilter = storageTeamFilter.value;
    const res = await api.listEntries(entriesSearch.value, teamFilter);
    if (!entriesSearch.value.trim() && !teamFilter) {
      cachedEntriesCount = res.items.length;
      updateStorageCount();
    }
    renderEntriesList(res.items);
    setStatus(entriesStatus, `${res.items.length} saved VLTQ entry(s).`, "info");
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Could not load entries.", "error");
  }
}

async function handleLoadEntry(entry: EntrySummary): Promise<void> {
  const token = await requestMfaStepUp(
    "entry_access",
    entry.id,
    `Fetch ciphertext for saved entry "${entry.label}".`
  );
  if (token === null) return;
  try {
    const res = await api.getEntry(entry.id, token);
    inputText.value = res.item.encryption;
    if (res.item.keyPairId) vaultKeySelect.value = res.item.keyPairId;
    setDecryptTarget(null);
    segWorkspace.open = true;
    activateTab("tab-crypto");
    setStatus(statusEl, `Loaded "${entry.label}" after MFA verification.`, "success");
    await refreshAudit();
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Could not load entry.", "error");
  }
}

async function handleDeleteEntry(entry: EntrySummary): Promise<void> {
  if (!window.confirm(`Delete saved entry "${entry.label}"?`)) return;
  try {
    await api.deleteEntry(entry.id);
    setStatus(entriesStatus, `Deleted "${entry.label}".`, "success");
    await Promise.all([refreshEntries(), refreshAudit()]);
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Delete failed.", "error");
  }
}

function openShareModal(target: { resourceType: "entry" | "file"; resourceId: string; label: string }): void {
  pendingShareTarget = target;
  shareModalDesc.textContent = `Share ${target.resourceType === "file" ? "private encrypted file" : "saved VLTQ entry"} "${target.label}" via email magic link.`;
  shareRecipientEmail.value = "";
  shareTtlHours.value = "24";
  shareMaxUses.value = "1";
  shareTemplatePurpose.value = "VaultCustomLinkShare";
  shareCustomNote.value = "";
  shareSendEmail.checked = true;
  shareResultBox.hidden = true;
  shareLinkOutput.value = "";
  shareCreateBtn.disabled = false;
  setStatus(shareModalStatus, "");
  shareModal.showModal();
  shareRecipientEmail.focus();
}

shareCloseBtn.onclick = () => {
  if (shareModal.open) shareModal.close();
  pendingShareTarget = null;
};

shareCopyBtn.onclick = async () => {
  if (!shareLinkOutput.value) return;
  await copySensitiveText(shareLinkOutput.value);
  setStatus(shareModalStatus, "One-time magic link copied to clipboard (auto-clears in 45s).", "success");
};

shareCreateBtn.onclick = async () => {
  if (!pendingShareTarget) return;
  const recipientEmail = shareRecipientEmail.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(shareModalStatus, "Enter a valid recipient email address.", "error");
    return;
  }

  const target = pendingShareTarget;
  shareCreateBtn.disabled = true;
  try {
    const stepUpToken = await requestMfaStepUp(
      "share_create",
      target.resourceId,
      `Create email magic link for ${target.resourceType} "${target.label}" -> ${recipientEmail}.`
    );
    if (stepUpToken === null) {
      shareCreateBtn.disabled = false;
      return;
    }

    setStatus(shareModalStatus, "Sealing share payload and sending magic link…", "info");
    const res = await api.createShare({
      resourceType: target.resourceType,
      resourceId: target.resourceId,
      recipientEmail,
      expiresInHours: Number(shareTtlHours.value),
      maxUses: Number(shareMaxUses.value),
      sendEmail: shareSendEmail.checked,
      templatePurpose: shareTemplatePurpose.value === "VaultMagicShareLink" ? "VaultMagicShareLink" : "VaultCustomLinkShare",
      customNote: shareCustomNote.value.trim() || undefined,
      stepUpToken: stepUpToken || undefined,
    });

    shareLinkOutput.value = res.magicLink;
    shareResultBox.hidden = false;
    if (res.emailSent) {
      setStatus(
        shareModalStatus,
        `Magic link emailed to ${res.share.recipientEmail} (expires ${formatDate(res.share.expiresAt)}). Share decryption password & 12-char salt out-of-band.`,
        "success"
      );
    } else if (shareSendEmail.checked) {
      setStatus(
        shareModalStatus,
        `Share created, but email delivery failed (${res.emailWarning || "Blocks Mail unavailable"}). Copy and send the magic link below manually.`,
        "warning"
      );
    } else {
      setStatus(shareModalStatus, "Magic link created (email skipped). Copy and send the link below.", "success");
    }
    await Promise.all([refreshShares(), refreshAudit()]);
  } catch (err) {
    shareCreateBtn.disabled = false;
    setStatus(shareModalStatus, err instanceof Error ? err.message : "Could not create magic link.", "error");
  }
};

function renderSharesList(items: ShareLinkSummary[]): void {
  sharesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No sent magic links yet. Use 'Share (Email)' on any saved entry or encrypted file.";
    sharesList.appendChild(li);
    return;
  }
  for (const s of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";

    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${s.resourceLabel} → ${s.recipientEmail} `;
    const pill = document.createElement("span");
    pill.className = "mini-pill";
    pill.dataset.tone = s.status === "active" ? "ok" : s.status === "revoked" ? "err" : "warn";
    pill.textContent = s.status;
    title.appendChild(pill);

    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${s.resourceType.toUpperCase()} · Claims ${s.usesCount}/${s.maxUses} · Expires ${formatDate(s.expiresAt)}${s.emailSent ? " · Emailed" : ""}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger small";
    revokeBtn.textContent = s.status === "revoked" ? "Revoked" : "Revoke";
    revokeBtn.disabled = s.status === "revoked";
    revokeBtn.onclick = () => void handleRevokeShare(s);
    actions.appendChild(revokeBtn);

    li.append(meta, actions);
    sharesList.appendChild(li);
  }
}

async function refreshShares(preserveStatus = false): Promise<void> {
  try {
    const res = await api.listShares();
    renderSharesList(res.items);
    if (!preserveStatus) {
      setStatus(sharesStatus, `${res.items.length} sent magic link(s).`, "info");
    }
  } catch (err) {
    setStatus(sharesStatus, err instanceof Error ? err.message : "Could not load sent shares.", "error");
  }
}

async function handleRevokeShare(s: ShareLinkSummary): Promise<void> {
  if (!window.confirm(`Revoke magic link for "${s.resourceLabel}" sent to ${s.recipientEmail}? Sealed share chunks will be deleted immediately.`)) return;
  try {
    await api.revokeShare(s.shareId);
    setStatus(sharesStatus, `Revoked magic link for "${s.resourceLabel}".`, "warning");
    await Promise.all([refreshShares(true), refreshAudit()]);
  } catch (err) {
    setStatus(sharesStatus, err instanceof Error ? err.message : "Could not revoke share.", "error");
  }
}

async function inspectMagicShare(rawToken: string): Promise<void> {
  const token = rawToken.trim();
  if (!token) {
    setStatus(claimStatus, "Paste a magic link URL or token first.", "warning");
    return;
  }
  claimInspectBtn.disabled = true;
  claimPreviewBox.hidden = true;
  inspectedShareMeta = null;
  setStatus(claimStatus, "Inspecting magic link on SELISE Blocks backend…", "info");
  try {
    const res = await api.inspectShare(token);
    const s = res.share;
    inspectedShareMeta = s;
    const resourceKindLabel =
      s.resourceType === "keypair"
        ? "Public & Private Keypair ZIP"
        : s.resourceType === "file"
          ? "Encrypted File"
          : "Encrypted Text";
    claimPreviewSummary.textContent =
      `${resourceKindLabel}: "${s.resourceLabel}" · From: ${s.senderDisplayName} · Recipient: ${s.recipientEmail} · Remaining claims: ${s.remainingUses}/${s.maxUses} · Status: ${s.status} · Expires: ${formatDate(s.expiresAt)}`;
    claimPreviewBox.hidden = false;
    claimNowBtn.disabled = s.status !== "active";
    setStatus(
      claimStatus,
      s.status === "active"
        ? "Recipient verified. Click 'Claim & Load / Download (MFA)' to retrieve the VLTQ payload."
        : `This magic link is ${s.status} and cannot be claimed.`,
      s.status === "active" ? "success" : "warning"
    );
  } catch (err) {
    setStatus(claimStatus, err instanceof Error ? err.message : "Could not inspect magic link.", "error");
  } finally {
    claimInspectBtn.disabled = false;
  }
}

async function claimMagicShare(): Promise<void> {
  const rawToken = claimMagicInput.value.trim();
  if (!rawToken) return;
  if (!inspectedShareMeta) {
    await inspectMagicShare(rawToken);
    if (!inspectedShareMeta) return;
  }
  const meta = inspectedShareMeta;
  claimNowBtn.disabled = true;
  try {
    const stepUpToken = await requestMfaStepUp(
      "share_claim",
      meta.shareId,
      `Claim shared ${meta.resourceType} "${meta.resourceLabel}" from ${meta.senderDisplayName}.`
    );
    if (stepUpToken === null) {
      claimNowBtn.disabled = meta.status !== "active";
      return;
    }

    setStatus(claimStatus, "Verifying MFA and unsealing VLTQ payload…", "info");
    const res = await api.claimShare(rawToken, stepUpToken || undefined);
    if (res.mode === "keypair" && res.zipBase64) {
      downloadBlob(
        base64ToBytes(res.zipBase64),
        res.fileName || `${res.resourceLabel || "vault-pqc"}-keypair.zip`,
        "application/zip"
      );
      setStatus(
        claimStatus,
        `Downloaded shared Public & Private Keypair ZIP "${res.fileName}" (remaining claims: ${res.remainingUses}). Extract and store vault-pqc.key.json securely.`,
        "success"
      );
    } else if (res.mode === "file" && res.encryptedBase64) {
      downloadBlob(
        base64ToBytes(res.encryptedBase64),
        res.fileName || `${res.resourceLabel || "shared"}.vault`,
        "application/octet-stream"
      );
      setStatus(
        claimStatus,
        `Downloaded shared VLTQ file "${res.fileName}" (remaining claims: ${res.remainingUses}). Decrypt it in Encrypt / Decrypt using the out-of-band password, 12-char salt, and matching PQC private key.`,
        "success"
      );
    } else if (res.ciphertextBase64) {
      inputText.value = res.ciphertextBase64;
      setDecryptTarget(null);
      segWorkspace.open = true;
      activateTab("tab-crypto");
      setStatus(
        statusEl,
        `Claimed shared VLTQ entry "${res.resourceLabel}" (remaining claims: ${res.remainingUses}). Enter the out-of-band password, 12-char salt, and matching PQC private key, then click Decrypt (BE).`,
        "success"
      );
      setStatus(claimStatus, `Claimed "${res.resourceLabel}" and loaded into Encrypt / Decrypt.`, "success");
    }
    claimPreviewBox.hidden = true;
    inspectedShareMeta = null;
    await refreshAudit();
  } catch (err) {
    claimNowBtn.disabled = false;
    setStatus(claimStatus, err instanceof Error ? err.message : "Could not claim magic link.", "error");
  }
}

function capturePendingMagicLinkFromUrl(): string | null {
  try {
    const url = new URL(window.location.href);
    if (url.pathname === "/login/callback") return null;
    const rawHash = url.hash.replace(/^#(?:share=)?/i, "").trim();
    const looksLikeToken = /^[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/.test(rawHash);
    const token = url.pathname.startsWith("/share") || looksLikeToken ? rawHash : "";
    if (token) {
      sessionStorage.setItem(PENDING_SHARE_STORAGE_KEY, token);
      window.history.replaceState({}, document.title, "/");
      return token;
    }
    return sessionStorage.getItem(PENDING_SHARE_STORAGE_KEY);
  } catch {
    return null;
  }
}

function renderAudit(items: AuditLogItem[]): void {
  auditTbody.replaceChildren();
  if (items.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "hint";
    td.textContent = "No audit events yet.";
    tr.appendChild(td);
    auditTbody.appendChild(tr);
    return;
  }
  for (const item of items) {
    const tr = document.createElement("tr");
    const cols = [
      formatDate(item.occurredAt),
      item.action,
      item.outcome,
      item.teamName ? `${item.resourceType} [${item.teamName}]` : item.resourceType,
      item.mfaVerified ? "Verified" : "—",
      item.reason || "",
    ];
    cols.forEach((val, idx) => {
      const td = document.createElement("td");
      if (idx === 2) {
        const pill = document.createElement("span");
        pill.className = "mini-pill";
        pill.dataset.tone = val === "success" ? "ok" : val === "denied" ? "warn" : "err";
        pill.textContent = val;
        td.appendChild(pill);
      } else {
        td.textContent = val;
      }
      tr.appendChild(td);
    });
    auditTbody.appendChild(tr);
  }
}

async function refreshAudit(): Promise<void> {
  try {
    const res = await api.listAudit(auditTeamFilter.value);
    renderAudit(res.items);
    setStatus(auditStatus, `${res.items.length} audit event(s).`, "info");
  } catch (err) {
    setStatus(auditStatus, err instanceof Error ? err.message : "Could not load audit trail.", "error");
  }
}

function populateTeamSelect(
  selectEl: HTMLSelectElement,
  teams: VaultTeamSummary[],
  opts: { defaultLabel: string; includePersonalFilter?: boolean; minWriteRole?: boolean }
): void {
  const prev = selectEl.value;
  selectEl.replaceChildren();
  const baseOpt = document.createElement("option");
  baseOpt.value = "";
  baseOpt.textContent = opts.defaultLabel;
  selectEl.appendChild(baseOpt);

  if (opts.includePersonalFilter) {
    const pOpt = document.createElement("option");
    pOpt.value = "__personal__";
    pOpt.textContent = "Personal Vault only";
    selectEl.appendChild(pOpt);
  }

  for (const t of teams) {
    if (opts.minWriteRole && t.myRole === "viewer") continue;
    const opt = document.createElement("option");
    opt.value = t.id;
    opt.textContent = `Team: ${t.name} (${t.myRole})`;
    selectEl.appendChild(opt);
  }

  if (prev && Array.from(selectEl.options).some((o) => o.value === prev)) {
    selectEl.value = prev;
  }
}

function renderTeamScopeDropdowns(teams: VaultTeamSummary[]): void {
  teamsTabCount.textContent = String(teams.length);
  populateTeamSelect(vaultScopeSelect, teams, {
    defaultLabel: "Personal Vault (owner-only)",
    minWriteRole: true,
  });
  populateTeamSelect(keysTeamSelect, teams, {
    defaultLabel: "Personal Keystore (owner-only)",
    minWriteRole: true,
  });
  populateTeamSelect(filesUploadTeam, teams, {
    defaultLabel: "Upload to Personal Vault",
    minWriteRole: true,
  });
  populateTeamSelect(storageTeamFilter, teams, {
    defaultLabel: "All personal + team vaults",
    includePersonalFilter: true,
  });
  populateTeamSelect(auditTeamFilter, teams, {
    defaultLabel: "All org + team events",
  });
}

function renderOrgsList(items: OrganizationSummary[], activeOrgId: string): void {
  orgsList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "Only the active default organization is visible.";
    orgsList.appendChild(li);
    return;
  }
  for (const org of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${org.name} `;
    if (org.id === activeOrgId) {
      const pill = document.createElement("span");
      pill.className = "mini-pill";
      pill.dataset.tone = "ok";
      pill.textContent = "active";
      title.appendChild(pill);
    }
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${org.id}${org.description ? ` · ${org.description}` : ""}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const switchBtn = document.createElement("button");
    switchBtn.type = "button";
    switchBtn.className = "plain small";
    switchBtn.textContent = org.id === activeOrgId ? "Current" : "Switch Workspace";
    switchBtn.disabled = org.id === activeOrgId;
    switchBtn.onclick = () => void handleSwitchOrganization(org.id);
    actions.appendChild(switchBtn);

    li.append(meta, actions);
    orgsList.appendChild(li);
  }
}

function renderOrgDirectoryUsers(users: TeamDirectoryUser[], orgId: string): void {
  orgUsersList.replaceChildren();
  orgDirectoryDatalist.replaceChildren();
  for (const u of users) {
    if (u.email) {
      const opt = document.createElement("option");
      opt.value = u.email;
      opt.textContent = `${u.displayName} (${u.roles.join(", ") || "member"})`;
      orgDirectoryDatalist.appendChild(opt);
    }
  }
  if (users.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "Org-wide user directory is restricted to vault-org-admin; personal & team vaults remain active for your role.";
    orgUsersList.appendChild(li);
    return;
  }

  for (const u of users) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${u.displayName || u.email} `;
    const statePill = document.createElement("span");
    statePill.className = "mini-pill";
    statePill.dataset.tone = u.active ? "ok" : "warn";
    statePill.textContent = u.accountState || (u.active ? "Active" : "Pending");
    title.appendChild(statePill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${u.email} · Roles: ${u.roles.length > 0 ? u.roles.join(", ") : "none"}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const roleSelect = document.createElement("select");
    roleSelect.className = "member-role-select";
    for (const slug of ["vault-org-admin", "vault-member", "vault-viewer"]) {
      const opt = document.createElement("option");
      opt.value = slug;
      opt.textContent = slug;
      roleSelect.appendChild(opt);
    }
    if (u.roles[0]) roleSelect.value = u.roles[0];

    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.className = "plain small";
    applyBtn.textContent = "Set Role";
    applyBtn.onclick = async () => {
      const nextRole = roleSelect.value;
      if (!window.confirm(`Assign role "${nextRole}" to ${u.email} in organization "${orgId}"?`)) return;
      try {
        await updateOrgUserRoles({
          userId: u.userId,
          organizationId: orgId === "default" ? undefined : orgId,
          roles: [nextRole],
        });
        setStatus(orgsStatus, `Updated ${u.email} role to ${nextRole}.`, "success");
        await refreshOrgsAndUsers();
      } catch (err) {
        setStatus(orgsStatus, err instanceof Error ? err.message : "Could not update user role.", "error");
      }
    };

    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "danger small";
    removeBtn.textContent = "Remove";
    removeBtn.disabled = orgId === "default" || u.userId === currentSession?.userId;
    removeBtn.onclick = async () => {
      if (!window.confirm(`Remove ${u.email} from organization "${orgId}"?`)) return;
      try {
        await revokeOrgUserMembership({ userId: u.userId, organizationId: orgId });
        setStatus(orgsStatus, `Removed ${u.email} from ${orgId}.`, "warning");
        await refreshOrgsAndUsers();
      } catch (err) {
        setStatus(orgsStatus, err instanceof Error ? err.message : "Could not remove user from org.", "error");
      }
    };

    actions.append(roleSelect, applyBtn, removeBtn);
    li.append(meta, actions);
    orgUsersList.appendChild(li);
  }
}

async function refreshOrgSwitcher(): Promise<void> {
  const orgs = await fetchMyOrganizations();
  const activeOrgId = currentSession?.organizationId || "default";
  orgSwitcher.replaceChildren();
  for (const o of orgs) {
    const opt = document.createElement("option");
    opt.value = o.id;
    opt.textContent = o.name;
    orgSwitcher.appendChild(opt);
  }
  if (!Array.from(orgSwitcher.options).some((o) => o.value === activeOrgId)) {
    const activeOpt = document.createElement("option");
    activeOpt.value = activeOrgId;
    activeOpt.textContent = activeOrgId;
    orgSwitcher.appendChild(activeOpt);
  }
  orgSwitcher.value = activeOrgId;
  activeOrgPill.textContent = orgs.find((o) => o.id === activeOrgId)?.name || activeOrgId;
  orgCurrentLabel.textContent = `${activeOrgPill.textContent} (${activeOrgId})`;
  orgMyRoles.textContent = currentSession?.roles.length ? currentSession.roles.join(", ") : "none";
}

async function refreshOrgsAndUsers(): Promise<void> {
  const activeOrgId = currentSession?.organizationId || "default";
  await refreshOrgSwitcher();
  try {
    const [policy, myOrgs, allOrgsRes, assignable, dir] = await Promise.all([
      fetchOrganizationPolicy(),
      fetchMyOrganizations(),
      listTenantOrganizations(),
      listAssignableOrgRoles(),
      api.listTeamDirectory(),
    ]);

    if (policy) {
      orgPolicySummary.textContent = `Multi-Org: ${policy.isMultiOrgEnabled ? "Enabled" : "Disabled"} · Portal Org Creation: ${policy.allowOrgCreationFromPortal ? "Allowed" : "Off"} · In-App/Cloud Creation: ${policy.allowOrgCreationFromCloud ? "Allowed" : "Portal/Admin"} · Assignable Roles: ${assignable.map((r) => r.slug).join(", ") || "standard"}`;
    } else {
      orgPolicySummary.textContent = `Active org: ${activeOrgId}. Assignable roles: ${assignable.map((r) => r.slug).join(", ") || "use Blocks Portal for tenant policy"}.`;
    }

    const merged = allOrgsRes.available && allOrgsRes.items.length > 0 ? allOrgsRes.items : myOrgs;
    renderOrgsList(merged, activeOrgId);
    renderOrgDirectoryUsers(dir.users, activeOrgId);
  } catch (err) {
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not load organization metadata.", "error");
  }
}

async function handleSwitchOrganization(organizationId: string): Promise<void> {
  if (!organizationId || organizationId === currentSession?.organizationId) return;
  setStatus(orgsStatus, `Switching workspace to "${organizationId}"…`, "info");
  try {
    const updated = await switchActiveOrganization(organizationId);
    if (updated) {
      currentSession = updated;
      signedInUser.textContent = updated.displayName;
    }
    selectedTeamId = "";
    teamDetailBox.hidden = true;
    clearSensitiveWorkspaceState();
    await Promise.all([
      refreshOrgsAndUsers(),
      refreshTeams(),
      refreshKeys(),
      refreshFiles(),
      refreshEntries(),
      refreshShares(),
      refreshAudit(),
      refreshSuperUsers(),
    ]);
    setStatus(orgsStatus, `Switched active workspace to "${organizationId}".`, "success");
  } catch (err) {
    orgSwitcher.value = currentSession?.organizationId || "default";
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not switch organization.", "error");
  }
}

function renderTeamsList(teams: VaultTeamSummary[]): void {
  teamsList.replaceChildren();
  if (teams.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No Team Vaults yet in this organization. Create one above to collaborate securely.";
    teamsList.appendChild(li);
    return;
  }

  for (const t of teams) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${t.name} `;
    const rolePill = document.createElement("span");
    rolePill.className = "mini-pill";
    rolePill.dataset.tone = t.myRole === "owner" ? "ok" : "warn";
    rolePill.textContent = t.myRole;
    title.appendChild(rolePill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${t.memberCount} member(s) · ${t.visibility} · org ${t.orgId}${t.description ? ` · ${t.description}` : ""}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = selectedTeamId === t.id ? "small" : "plain small";
    openBtn.textContent = selectedTeamId === t.id ? "Inspecting" : "Members & Settings";
    openBtn.onclick = () => void openTeamDetail(t.id);
    actions.appendChild(openBtn);

    li.append(meta, actions);
    teamsList.appendChild(li);
  }
}

function renderTeamMembers(team: VaultTeamSummary, members: VaultTeamMemberSummary[]): void {
  teamMembersList.replaceChildren();
  const isOwner = team.myRole === "owner";
  teamAddMemberForm.hidden = !isOwner;
  teamArchiveBtn.hidden = !isOwner;

  if (members.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No active team members.";
    teamMembersList.appendChild(li);
    return;
  }

  for (const m of members) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${m.displayName || m.email || m.userId} `;
    const pill = document.createElement("span");
    pill.className = "mini-pill";
    pill.dataset.tone = m.role === "owner" ? "ok" : "warn";
    pill.textContent = m.role;
    title.appendChild(pill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${m.email || m.userId} · joined ${formatDate(m.joinedAt)}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    if (isOwner) {
      const roleSelect = document.createElement("select");
      roleSelect.className = "member-role-select";
      for (const r of ["owner", "editor", "viewer"] as TeamRole[]) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        roleSelect.appendChild(opt);
      }
      roleSelect.value = m.role;
      roleSelect.onchange = async () => {
        try {
          const updated = await api.updateTeamMemberRole({
            teamId: team.id,
            userId: m.userId,
            role: roleSelect.value as TeamRole,
          });
          setStatus(teamDetailStatus, `Updated role for ${m.email || m.userId} to ${roleSelect.value}.`, "success");
          renderTeamMembers(updated.team, updated.members);
          await Promise.all([refreshTeams(), refreshAudit()]);
        } catch (err) {
          roleSelect.value = m.role;
          setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not update role.", "error");
        }
      };
      actions.appendChild(roleSelect);
    }

    const canRemove = isOwner || m.userId === currentSession?.userId;
    if (canRemove) {
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "danger small";
      rmBtn.textContent = m.userId === currentSession?.userId ? "Leave" : "Remove";
      rmBtn.onclick = async () => {
        if (!window.confirm(`${rmBtn.textContent} "${m.email || m.displayName}" from team "${team.name}"?`)) return;
        try {
          const res = await api.removeTeamMember({ teamId: team.id, userId: m.userId });
          setStatus(teamDetailStatus, `Updated membership for "${team.name}".`, "warning");
          if (m.userId === currentSession?.userId) {
            selectedTeamId = "";
            teamDetailBox.hidden = true;
          } else {
            renderTeamMembers(res.team, res.members);
          }
          await Promise.all([refreshTeams(), refreshKeys(), refreshFiles(), refreshEntries(), refreshAudit()]);
        } catch (err) {
          setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not remove member.", "error");
        }
      };
      actions.appendChild(rmBtn);
    }

    li.append(meta, actions);
    teamMembersList.appendChild(li);
  }
}

async function openTeamDetail(teamId: string): Promise<void> {
  selectedTeamId = teamId;
  renderTeamsList(cachedTeams);
  teamDetailBox.hidden = false;
  setStatus(teamDetailStatus, "Loading team roster…", "info");
  try {
    const res = await api.getTeam(teamId);
    teamDetailTitle.textContent = res.team.name;
    teamDetailMeta.textContent = `Slug: ${res.team.slug} · Org: ${res.team.orgId} · Visibility: ${res.team.visibility} · Your role: ${res.team.myRole}`;
    renderTeamMembers(res.team, res.members);
    setStatus(teamDetailStatus, `${res.members.length} active member(s).`, "info");
  } catch (err) {
    setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not load team details.", "error");
  }
}

async function refreshTeams(preserveStatus = false): Promise<void> {
  try {
    const res = await api.listTeams();
    cachedTeams = res.teams;
    renderTeamScopeDropdowns(res.teams);
    renderTeamsList(res.teams);
    if (!preserveStatus) {
      setStatus(teamsStatus, `${res.teams.length} active team(s) in organization "${res.orgId}".`, "info");
    }
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not load teams.", "error");
  }
}

function renderUserGuide(): void {
  guideFlowsContainer.replaceChildren();
  for (const flow of PROCESS_FLOW_CARDS) {
    const card = document.createElement("article");
    card.className = "guide-card";
    const h3 = document.createElement("h3");
    h3.textContent = flow.title;
    const summary = document.createElement("p");
    summary.className = "hint";
    summary.textContent = flow.summary;
    const ol = document.createElement("ol");
    ol.className = "guide-steps";
    for (const stepText of flow.steps) {
      const li = document.createElement("li");
      li.textContent = stepText;
      ol.appendChild(li);
    }
    const guardrail = document.createElement("p");
    guardrail.className = "guide-guardrail";
    guardrail.textContent = `Security guardrail: ${flow.guardrail}`;
    card.append(h3, summary, ol, guardrail);
    guideFlowsContainer.appendChild(card);
  }

  guideRolesTbody.replaceChildren();
  for (const row of ROLE_CAPABILITY_ROWS) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    td1.textContent = row.surface;
    const td2 = document.createElement("td");
    const code = document.createElement("code");
    code.textContent = row.role;
    td2.appendChild(code);
    const td3 = document.createElement("td");
    td3.textContent = row.capabilities;
    tr.append(td1, td2, td3);
    guideRolesTbody.appendChild(tr);
  }
}

async function refreshSuperUsers(preserveStatus = false): Promise<void> {
  const allowed = isSuperAdmin(currentSession);
  tabSuper.hidden = !allowed;
  if (!allowed) {
    superUsersList.replaceChildren();
    superTabCount.textContent = "0";
    if (document.getElementById("tab-super")?.getAttribute("aria-selected") === "true") {
      activateTab("tab-crypto");
    }
    return;
  }
  if (!preserveStatus) setStatus(superStatus, "Loading tenant user directory…", "info");
  try {
    const res = await api.listSuperUsers(superSearchInput.value.trim());
    superTabCount.textContent = String(res.users.length);
    renderSuperUsers(res.users);
    if (!preserveStatus) setStatus(superStatus, `Loaded ${res.users.length} user record(s).`, "info");
  } catch (err) {
    setStatus(superStatus, err instanceof Error ? err.message : "Could not load users.", "error");
  }
}

function renderSuperUsers(users: SuperUserSummary[]): void {
  superUsersList.replaceChildren();
  if (users.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No matching user accounts found.";
    superUsersList.appendChild(li);
    return;
  }
  for (const u of users) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${u.displayName || u.email || u.userId} `;
    const statePill = document.createElement("span");
    statePill.className = "mini-pill";
    statePill.dataset.tone = u.active ? "ok" : "warn";
    statePill.textContent = u.blockStatus === "deleted" ? "Deleted" : u.active ? "Active" : "Inactive";
    title.appendChild(statePill);

    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${u.email || u.userId} · Roles: ${u.roles.join(", ") || "none"} · Orgs: ${u.organizations.join(", ") || "none"}${u.blockReason ? ` · Note: ${u.blockReason}` : ""}`;
    meta.append(title, sub);

    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const isSelf = u.userId === currentSession?.userId;

    if (u.blockStatus !== "deleted" && !isSelf) {
      if (u.active) {
        const deactBtn = document.createElement("button");
        deactBtn.type = "button";
        deactBtn.className = "plain small";
        deactBtn.textContent = "Deactivate";
        deactBtn.onclick = async () => {
          if (!window.confirm(`Deactivate ${u.email || u.userId} across all organizations immediately?`)) return;
          try {
            const stepUpToken = await requestMfaStepUp(
              "super_user_admin",
              u.userId,
              `Verify MFA to deactivate ${u.email || u.userId}`
            );
            if (stepUpToken === null) return;
            await api.deactivateSuperUser({
              userId: u.userId,
              reason: superReasonInput.value.trim() || "Deactivated by Super Admin",
              stepUpToken: stepUpToken || undefined,
            });
            setStatus(superStatus, `Deactivated ${u.email || u.userId}.`, "warning");
            await Promise.all([refreshSuperUsers(true), refreshAudit()]);
          } catch (err) {
            setStatus(superStatus, err instanceof Error ? err.message : "Could not deactivate user.", "error");
          }
        };
        actions.appendChild(deactBtn);
      } else {
        const actBtn = document.createElement("button");
        actBtn.type = "button";
        actBtn.className = "plain small";
        actBtn.textContent = "Activate";
        actBtn.onclick = async () => {
          const reason = superReasonInput.value.trim() || "Reactivated by Super Admin";
          if (!window.confirm(`Reactivate ${u.email || u.userId} with reason "${reason}"?`)) return;
          try {
            const stepUpToken = await requestMfaStepUp(
              "super_user_admin",
              u.userId,
              `Verify MFA to reactivate ${u.email || u.userId}`
            );
            if (stepUpToken === null) return;
            await api.activateSuperUser({
              userId: u.userId,
              reason,
              stepUpToken: stepUpToken || undefined,
            });
            setStatus(superStatus, `Reactivated ${u.email || u.userId}.`, "success");
            await Promise.all([refreshSuperUsers(true), refreshAudit()]);
          } catch (err) {
            setStatus(superStatus, err instanceof Error ? err.message : "Could not activate user.", "error");
          }
        };
        actions.appendChild(actBtn);
      }

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "danger small";
      delBtn.textContent = "Delete / Offboard";
      delBtn.onclick = async () => {
        if (
          !window.confirm(
            `Permanently remove & offboard ${u.email || u.userId}? This revokes all sessions, org memberships, team ACLs, shares, and personal key envelopes.`
          )
        ) {
          return;
        }
        try {
          const stepUpToken = await requestMfaStepUp(
            "super_user_admin",
            u.userId,
            `Verify MFA to permanently offboard ${u.email || u.userId}`
          );
          if (stepUpToken === null) return;
          const res = await api.deleteSuperUser({
            userId: u.userId,
            reason: superReasonInput.value.trim() || "Removed and offboarded by Super Admin",
            stepUpToken: stepUpToken || undefined,
          });
          setStatus(
            superStatus,
            `Offboarded ${u.email || u.userId} (teams cleaned: ${res.cleanedTeams}, shares revoked: ${res.revokedShares}, envelopes purged: ${res.purgedKeyEnvelopes}).`,
            "warning"
          );
          await Promise.all([refreshSuperUsers(true), refreshTeams(true), refreshAudit()]);
        } catch (err) {
          setStatus(superStatus, err instanceof Error ? err.message : "Could not delete user.", "error");
        }
      };
      actions.appendChild(delBtn);
    }

    li.append(meta, actions);
    superUsersList.appendChild(li);
  }
}

interface HCaptchaApi {
  render(
    container: HTMLElement,
    params: {
      sitekey: string;
      callback?: (token: string) => void;
      "expired-callback"?: () => void;
      "error-callback"?: () => void;
    }
  ): string | number;
  reset(widgetId?: string | number): void;
  getResponse(widgetId?: string | number): string;
}

const HCAPTCHA_SCRIPT_URL = "https://js.hcaptcha.com/1/api.js?render=explicit";
let hcaptchaScriptPromise: Promise<void> | null = null;
let cachedCaptchaConfigPromise: Promise<CaptchaUiConfig | null> | null = null;

function getHCaptchaApi(): HCaptchaApi | null {
  const api = (window as unknown as { hcaptcha?: HCaptchaApi }).hcaptcha;
  return api && typeof api.render === "function" ? api : null;
}

function loadHCaptchaScript(): Promise<void> {
  if (getHCaptchaApi()) return Promise.resolve();
  if (hcaptchaScriptPromise) return hcaptchaScriptPromise;
  hcaptchaScriptPromise = new Promise<void>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src="${HCAPTCHA_SCRIPT_URL}"]`);
    if (existing) {
      if (getHCaptchaApi()) {
        resolve();
        return;
      }
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener("error", () => {
        hcaptchaScriptPromise = null;
        reject(new Error("Could not load hCaptcha script."));
      }, { once: true });
      return;
    }
    const script = document.createElement("script");
    script.src = HCAPTCHA_SCRIPT_URL;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      script.remove();
      hcaptchaScriptPromise = null;
      reject(new Error("Could not load hCaptcha script. Check network or content blockers."));
    };
    document.head.appendChild(script);
  });
  return hcaptchaScriptPromise;
}

function getSharedCaptchaConfig(): Promise<CaptchaUiConfig | null> {
  if (!cachedCaptchaConfigPromise) {
    cachedCaptchaConfigPromise = fetchCaptchaConfig().catch(() => null);
  }
  return cachedCaptchaConfigPromise;
}

function createHCaptchaController(widgetEl: HTMLElement, hintEl: HTMLElement, readyMessage: string) {
  let config: CaptchaUiConfig | null = null;
  let widgetId: string | number | null = null;
  let token = "";
  let required = false;
  let setupPromise: Promise<void> | null = null;

  function reset(): void {
    token = "";
    const hcap = getHCaptchaApi();
    if (hcap && widgetId !== null) {
      try {
        hcap.reset(widgetId);
      } catch {
        // Ignore reset errors if widget was unmounted.
      }
    }
  }

  async function ensureReady(forceRefresh = false): Promise<void> {
    if (!forceRefresh && widgetId !== null && required) return;
    if (setupPromise) return setupPromise;
    if (forceRefresh) cachedCaptchaConfigPromise = null;
    setupPromise = (async () => {
      hintEl.textContent = "Loading CAPTCHA verification…";
      const cfg = await getSharedCaptchaConfig();
      config = cfg;
      if (cfg?.provider === "hcaptcha" && cfg.key) {
        required = true;
        await loadHCaptchaScript();
        const hcap = getHCaptchaApi();
        if (!hcap) {
          throw new Error("hCaptcha script loaded without exposing window.hcaptcha.");
        }
        if (widgetId === null) {
          widgetEl.textContent = "";
          widgetId = hcap.render(widgetEl, {
            sitekey: cfg.key,
            callback: (tok: string) => {
              token = tok;
            },
            "expired-callback": () => {
              token = "";
            },
            "error-callback": () => {
              token = "";
              hintEl.textContent = "hCaptcha failed to verify. Please retry the challenge.";
            },
          });
        }
        hintEl.textContent = readyMessage;
        return;
      }
      required = false;
      widgetEl.textContent = "";
      widgetId = null;
      if (cfg?.provider === "bcaptcha") {
        hintEl.textContent =
          "hCaptcha is not active yet in SELISE Blocks IAM (current login provider: bcaptcha, which only triggers after failed login attempts).";
      } else if (cfg) {
        hintEl.textContent = cfg.key
          ? `Active CAPTCHA provider in Blocks IAM is ${cfg.provider}; switch to hcaptcha in Blocks Portal to render the hCaptcha widget.`
          : `Active CAPTCHA provider (${cfg.provider}) has no site key configured yet.`;
      } else {
        hintEl.textContent = "Could not load CAPTCHA settings from SELISE Blocks IAM.";
      }
    })()
      .catch((err) => {
        hintEl.textContent =
          err instanceof Error ? err.message : "Could not initialize hCaptcha widget.";
      })
      .finally(() => {
        setupPromise = null;
      });
    return setupPromise;
  }

  function readToken(): { required: boolean; token: string; hasConfig: boolean } {
    const hcap = getHCaptchaApi();
    const resolved = token || (hcap && widgetId !== null ? hcap.getResponse(widgetId) : "");
    return { required, token: resolved, hasConfig: Boolean(config) };
  }

  return { ensureReady, reset, readToken };
}

const loginCaptcha = createHCaptchaController(
  loginCaptchaWidget,
  loginCaptchaHint,
  "Complete the hCaptcha check to sign in."
);
const signupCaptcha = createHCaptchaController(
  signupCaptchaWidget,
  signupCaptchaHint,
  "Complete the hCaptcha check to create your account."
);

function formatAuthCaptchaError(raw: unknown, fallback: string): string {
  const msg = raw instanceof Error ? raw.message : String(raw || fallback);
  if (/captcha_required|captcha_enabled/i.test(msg)) {
    return "CAPTCHA verification is required. Complete hCaptcha and try again.";
  }
  if (/captcha_invalid/i.test(msg)) {
    return "CAPTCHA verification failed or expired. Complete a fresh hCaptcha challenge and try again.";
  }
  return msg;
}

function toggleAuthBox(mode: "signup" | "activate" | "recover" | null): void {
  authSignupBox.hidden = mode !== "signup";
  authActivateBox.hidden = mode !== "activate";
  authRecoverBox.hidden = mode !== "recover";
  if (mode === "signup") {
    void signupCaptcha.ensureReady();
  }
}

authModeSignupBtn.onclick = () => toggleAuthBox(authSignupBox.hidden ? "signup" : null);
authModeActivateBtn.onclick = () => toggleAuthBox(authActivateBox.hidden ? "activate" : null);
authModeRecoverBtn.onclick = () => toggleAuthBox(authRecoverBox.hidden ? "recover" : null);

loginForm.onsubmit = async (e) => {
  e.preventDefault();
  const state = loginCaptcha.readToken();
  if (!state.hasConfig) {
    await loginCaptcha.ensureReady();
  }
  const latest = loginCaptcha.readToken();
  if (latest.required && !latest.token) {
    setStatus(loginStatus, "Please complete the hCaptcha verification first.", "error");
    return;
  }
  loginSubmitBtn.disabled = true;
  ssoLoginBtn.disabled = true;
  setStatus(loginStatus, "Signing in…", "info");
  try {
    await signInWithPassword({
      email: loginEmail.value.trim(),
      password: loginPassword.value,
      captchaCode: latest.token || undefined,
    });
    loginForm.reset();
    setStatus(loginStatus, "");
    await bootstrap();
  } catch (err) {
    const msg = formatAuthCaptchaError(err, "Sign-in failed.");
    setStatus(loginStatus, msg, "error");
    if (/captcha/i.test(msg) && !latest.required) {
      void loginCaptcha.ensureReady(true);
    }
  } finally {
    loginPassword.value = "";
    loginCaptcha.reset();
    loginSubmitBtn.disabled = false;
    ssoLoginBtn.disabled = false;
  }
};

signupForm.onsubmit = async (e) => {
  e.preventDefault();
  if (signupPassword.value !== signupPasswordConfirm.value) {
    setStatus(loginStatus, "Passwords do not match.", "error");
    return;
  }
  if (!signupCaptcha.readToken().hasConfig) {
    await signupCaptcha.ensureReady();
  }
  const latest = signupCaptcha.readToken();
  if (latest.required && !latest.token) {
    setStatus(loginStatus, "Please complete the hCaptcha verification first.", "error");
    return;
  }
  signupSubmitBtn.disabled = true;
  setStatus(loginStatus, "Creating your Mr. Vault account…", "info");
  try {
    const createdEmail = signupEmail.value.trim();
    const res = await signUpAccount({
      email: createdEmail,
      password: signupPassword.value,
      firstName: signupFirstName.value.trim(),
      lastName: signupLastName.value.trim(),
      captchaCode: latest.token || undefined,
    });
    const resErr =
      (typeof res.error_description === "string" && res.error_description) ||
      (typeof res.error === "string" && res.error) ||
      (res.isSuccess === false && typeof res.message === "string" && res.message) ||
      (res.isSuccess === false ? "Sign-up was rejected by SELISE Blocks IAM." : "");
    if (resErr) {
      throw new Error(resErr);
    }
    signupForm.reset();
    resendActivationEmailInput.value = createdEmail;
    toggleAuthBox("activate");
    setStatus(
      loginStatus,
      `Account created for ${createdEmail}. Check your email to activate your account, then sign in.`,
      "success"
    );
  } catch (err) {
    setStatus(loginStatus, formatAuthCaptchaError(err, "Sign-up failed."), "error");
  } finally {
    signupPassword.value = "";
    signupPasswordConfirm.value = "";
    signupCaptcha.reset();
    signupSubmitBtn.disabled = false;
  }
};

activateForm.onsubmit = async (e) => {
  e.preventDefault();
  if (activatePassword.value !== activatePasswordConfirm.value) {
    setStatus(loginStatus, "Passwords do not match.", "error");
    return;
  }
  activateSubmitBtn.disabled = true;
  setStatus(loginStatus, "Validating activation code…", "info");
  try {
    const code = activateCode.value.trim();
    const validRes = await validateActivationCode(code);
    if (validRes.valid === false || validRes.isValid === false) {
      throw new Error("Activation link/code is invalid or expired. Request a new activation email below.");
    }
    await activateAccount({
      code,
      password: activatePassword.value,
      firstName: activateFirstName.value.trim() || undefined,
      lastName: activateLastName.value.trim() || undefined,
    });
    activateForm.reset();
    toggleAuthBox(null);
    window.history.replaceState({}, document.title, "/");
    setStatus(loginStatus, "Account activated! Click Sign in with SELISE Blocks SSO to continue.", "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Activation failed.", "error");
  } finally {
    activateSubmitBtn.disabled = false;
  }
};

resendActivationBtn.onclick = async () => {
  const email = resendActivationEmailInput.value.trim();
  if (!email) {
    setStatus(loginStatus, "Enter your email address to resend the activation link.", "warning");
    return;
  }
  resendActivationBtn.disabled = true;
  try {
    await resendActivationEmail(email);
    setStatus(loginStatus, `Sent a fresh activation email to ${email}.`, "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Could not resend activation email.", "error");
  } finally {
    resendActivationBtn.disabled = false;
  }
};

recoverForm.onsubmit = async (e) => {
  e.preventDefault();
  const email = recoverEmail.value.trim();
  if (!email) return;
  recoverSubmitBtn.disabled = true;
  setStatus(loginStatus, `Sending password recovery email to ${email}…`, "info");
  try {
    await recoverAccount(email);
    setStatus(loginStatus, `If ${email} is registered, a password reset link/code has been emailed.`, "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Recovery request failed.", "error");
  } finally {
    recoverSubmitBtn.disabled = false;
  }
};

resetPasswordForm.onsubmit = async (e) => {
  e.preventDefault();
  if (resetPasswordInput.value !== resetPasswordConfirm.value) {
    setStatus(loginStatus, "New passwords do not match.", "error");
    return;
  }
  resetSubmitBtn.disabled = true;
  setStatus(loginStatus, "Updating password…", "info");
  try {
    await resetAccountPassword({
      code: resetCode.value.trim(),
      password: resetPasswordInput.value,
    });
    resetPasswordForm.reset();
    toggleAuthBox(null);
    window.history.replaceState({}, document.title, "/");
    setStatus(loginStatus, "Password updated. Sign in with SELISE Blocks SSO.", "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Password reset failed.", "error");
  } finally {
    resetSubmitBtn.disabled = false;
  }
};

superSearchForm.onsubmit = (e) => {
  e.preventDefault();
  void refreshSuperUsers();
};

// Event bindings
ssoLoginBtn.onclick = async () => {
  ssoLoginBtn.disabled = true;
  setStatus(loginStatus, "Redirecting to SELISE Blocks hosted login…", "info");
  try {
    await startHostedLogin();
  } catch (err) {
    ssoLoginBtn.disabled = false;
    setStatus(loginStatus, err instanceof Error ? err.message : "Login redirect failed.", "error");
  }
};

logoutBtn.onclick = async () => {
  clearSensitiveWorkspaceState();
  sessionStorage.removeItem(PENDING_SHARE_STORAGE_KEY);
  await signOut();
  appView.hidden = true;
  loginView.hidden = false;
  loginCaptcha.reset();
  void loginCaptcha.ensureReady();
  setStatus(loginStatus, "Signed out.", "info");
};

saltInput.oninput = updateSaltCount;

genSaltBtn.onclick = async () => {
  genSaltBtn.disabled = true;
  try {
    const res = await api.generateSalt();
    saltInput.value = res.salt;
    updateSaltCount();
    setStatus(statusEl, "Generated 12-char salt on backend CSPRNG. Save it offline — never stored.", "warning");
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Could not generate salt.", "error");
  } finally {
    genSaltBtn.disabled = false;
  }
};

externalPubFile.onchange = async () => {
  const f = externalPubFile.files?.[0];
  loadedExternalPubJson = f ? await f.text() : "";
  setStatus(pqcStatus, f ? `Loaded external public key "${f.name}".` : "External public key cleared.", "info");
};

externalKeyFile.onchange = async () => {
  const f = externalKeyFile.files?.[0];
  loadedExternalKeyJson = f ? await f.text() : "";
  setStatus(pqcStatus, f ? `Loaded external private key "${f.name}".` : "External private key cleared.", "info");
};

encBtn.onclick = async () => {
  encBtn.disabled = true;
  decBtn.disabled = true;
  copyOutputBtn.disabled = true;
  outputText.value = "";
  setStatus(statusEl, "Encrypting on SELISE Blocks backend…", "info");
  try {
    const chosenFile = fileInput.files?.[0];
    const keyPairId = vaultKeySelect.value || undefined;
    const selectedTeamScope = vaultScopeSelect.value || undefined;
    if (chosenFile) {
      if (chosenFile.size > MAX_FILE_BYTES) {
        throw new Error(`Choose a file under ${MAX_FILE_BYTES / (1024 * 1024)} MB.`);
      }
      const bytes = new Uint8Array(await chosenFile.arrayBuffer());
      const res = await api.encrypt({
        fileBase64: bytesToBase64(bytes),
        fileName: chosenFile.name,
        mimeType: chosenFile.type || "application/octet-stream",
        saveToStorage: saveFileStorage.checked,
        password: passwordInput.value,
        salt: saltInput.value,
        keyPairId,
        publicKeyJson: keyPairId ? undefined : loadedExternalPubJson,
        teamId: selectedTeamScope,
      });
      if (res.saved) {
        setStatus(statusEl, "Encrypted file stored in Private Blocks Data Storage (VLTQ). MFA required to download.", "success");
        await Promise.all([refreshFiles(), refreshAudit()]);
      } else {
        downloadBlob(base64ToBytes(String(res.encryptedBase64)), String(res.fileName));
        setStatus(statusEl, "Encrypted .vault file downloaded (not saved in storage).", "success");
      }
    } else {
      const res = await api.encrypt({
        plaintext: inputText.value,
        saveLabel: saveLabelInput.value.trim() || undefined,
        password: passwordInput.value,
        salt: saltInput.value,
        keyPairId,
        publicKeyJson: keyPairId ? undefined : loadedExternalPubJson,
        teamId: selectedTeamScope,
      });
      outputText.value = String(res.ciphertextBase64 || "");
      copyOutputBtn.disabled = !outputText.value;
      if (res.saved) {
        setStatus(statusEl, `Encrypted (VLTQ) and saved entry "${saveLabelInput.value.trim()}".`, "success");
        saveLabelInput.value = "";
        await Promise.all([refreshEntries(), refreshAudit()]);
      } else {
        setStatus(statusEl, "Encrypted on backend (VLTQ). Salt & password were not stored.", "success");
      }
    }
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Encryption failed.", "error");
  } finally {
    encBtn.disabled = false;
    decBtn.disabled = false;
  }
};

decBtn.onclick = async () => {
  encBtn.disabled = true;
  decBtn.disabled = true;
  copyOutputBtn.disabled = true;
  outputText.value = "";
  try {
    const keyPairId = vaultKeySelect.value || undefined;
    const chosenFile = fileInput.files?.[0];
    const target = selectedDecryptTarget;

    let stepUpToken: string | undefined;
    if (target) {
      const token = await requestMfaStepUp(
        "vault_decrypt",
        target.id,
        `Decrypt stored ${target.type} "${target.label}".`
      );
      if (token === null) return;
      stepUpToken = token || undefined;
    } else if (keyPairId && !loadedExternalKeyJson) {
      const kp = cachedKeys.find((k) => k.id === keyPairId);
      const token = await requestMfaStepUp(
        "vault_decrypt",
        keyPairId,
        `Decrypt using Vault-stored private key "${kp?.label || keyPairId}".`
      );
      if (token === null) return;
      stepUpToken = token || undefined;
    }

    setStatus(statusEl, "Decrypting on SELISE Blocks backend…", "info");
    const res = await api.decrypt({
      vaultFileId: target?.type === "file" ? target.id : undefined,
      entryId: target?.type === "entry" ? target.id : undefined,
      fileBase64: !target && chosenFile ? bytesToBase64(new Uint8Array(await chosenFile.arrayBuffer())) : undefined,
      fileName: !target && chosenFile ? chosenFile.name : undefined,
      ciphertextBase64: !target && !chosenFile ? inputText.value : undefined,
      keyPairId: keyPairId && !loadedExternalKeyJson ? keyPairId : undefined,
      secretKeyJson: !keyPairId || loadedExternalKeyJson ? loadedExternalKeyJson || undefined : undefined,
      passphrase: vaultKeyPassphrase.value || undefined,
      stepUpToken,
      password: passwordInput.value,
      salt: saltInput.value,
    });

    if (res.mode === "file") {
      downloadBlob(
        base64ToBytes(String(res.fileBase64)),
        String(res.fileName || "decrypted-file"),
        String(res.mimeType || "application/octet-stream")
      );
      setStatus(statusEl, `Decrypted "${String(res.fileName)}" downloaded.`, "success");
    } else {
      outputText.value = String(res.plaintext || "");
      copyOutputBtn.disabled = !outputText.value;
      setStatus(statusEl, "Decrypted on backend (VLTQ).", "success");
    }
    setDecryptTarget(null);
    await refreshAudit();
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Decryption failed.", "error");
  } finally {
    encBtn.disabled = false;
    decBtn.disabled = false;
  }
};

clearBtn.onclick = () => {
  clearSensitiveWorkspaceState();
  setStatus(statusEl, "");
};

copyOutputBtn.onclick = async () => {
  if (!outputText.value) return;
  await copySensitiveText(outputText.value);
  setStatus(statusEl, "Result copied to clipboard (auto-clears in 45s).", "success");
};

keyGenForm.onsubmit = async (e) => {
  e.preventDefault();
  keyGenBtn.disabled = true;
  setStatus(keysStatus, "Generating & sealing X-Wing keypair on backend…", "info");
  try {
    const res = await api.generateKeyPair({
      label: keyLabelInput.value.trim(),
      passphrase: keyPassphraseInput.value || undefined,
      teamId: keysTeamSelect.value || undefined,
    });
    keyLabelInput.value = "";
    keyPassphraseInput.value = "";
    setStatus(keysStatus, `Sealed "${res.item.label}" (FP ${res.item.keyFingerprint.slice(0, 12)}…). Private key never left backend unencrypted.`, "success");
    await Promise.all([refreshKeys(), refreshAudit()]);
    vaultKeySelect.value = res.item.id;
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Key generation failed.", "error");
  } finally {
    keyGenBtn.disabled = false;
  }
};

keyImportBtn.onclick = async () => {
  const pubFile = importPubFile.files?.[0];
  const keyFile = importKeyFile.files?.[0];
  const label = keyLabelInput.value.trim();
  if (!label || !pubFile || !keyFile) {
    setStatus(keysStatus, "Enter a label and choose both .pub.json and .key.json files.", "warning");
    return;
  }
  keyImportBtn.disabled = true;
  setStatus(keysStatus, "Verifying & sealing keypair on backend…", "info");
  try {
    const res = await api.importKeyPair({
      label,
      publicKeyJson: await pubFile.text(),
      secretKeyJson: await keyFile.text(),
      passphrase: keyPassphraseInput.value || undefined,
      teamId: keysTeamSelect.value || undefined,
    });
    importPubFile.value = "";
    importKeyFile.value = "";
    keyLabelInput.value = "";
    keyPassphraseInput.value = "";
    setStatus(keysStatus, `Imported & sealed "${res.item.label}".`, "success");
    await Promise.all([refreshKeys(), refreshAudit()]);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Key import failed.", "error");
  } finally {
    keyImportBtn.disabled = false;
  }
};

keysRefreshBtn.onclick = () => void refreshKeys();
filesRefreshBtn.onclick = () => void refreshFiles();
entriesRefreshBtn.onclick = () => void refreshEntries();
sharesRefreshBtn.onclick = () => void refreshShares();
auditRefreshBtn.onclick = () => void refreshAudit();
orgsRefreshBtn.onclick = () => void refreshOrgsAndUsers();
teamsRefreshBtn.onclick = () => void refreshTeams();
filesSearch.oninput = () => void refreshFiles();
entriesSearch.oninput = () => void refreshEntries();
storageTeamFilter.onchange = () => void Promise.all([refreshFiles(), refreshEntries()]);
auditTeamFilter.onchange = () => void refreshAudit();
orgSwitcher.onchange = () => void handleSwitchOrganization(orgSwitcher.value);
claimInspectBtn.onclick = () => void inspectMagicShare(claimMagicInput.value);
claimNowBtn.onclick = () => void claimMagicShare();

orgCreateForm.onsubmit = async (e) => {
  e.preventDefault();
  const name = orgNameInput.value.trim();
  if (!name) return;
  if (!window.confirm(`Create new Blocks organization "${name}"?`)) return;
  orgCreateBtn.disabled = true;
  setStatus(orgsStatus, `Creating organization "${name}"…`, "info");
  try {
    const created = await createTenantOrganization({ name, description: orgDescInput.value.trim() || undefined });
    const createdObj = (created.data && typeof created.data === "object" ? created.data : created) as Record<string, unknown>;
    const createdOrgId = String(createdObj.itemId || createdObj.organizationId || createdObj.id || "").trim();
    orgNameInput.value = "";
    orgDescInput.value = "";
    setStatus(
      orgsStatus,
      `Organization "${name}" created. Refreshing workspaces…`,
      "success"
    );
    await refreshOrgsAndUsers();
    if (createdOrgId && window.confirm(`Switch active workspace into your newly created organization "${name}" now?`)) {
      await handleSwitchOrganization(createdOrgId);
    }
  } catch (err) {
    setStatus(
      orgsStatus,
      err instanceof Error
        ? `${err.message} (If cloud org creation is off, create organizations from the SELISE Blocks Portal or CLI.)`
        : "Could not create organization.",
      "error"
    );
  } finally {
    orgCreateBtn.disabled = false;
  }
};

orgInviteForm.onsubmit = async (e) => {
  e.preventDefault();
  const email = orgInviteEmail.value.trim();
  const role = orgInviteRole.value || "vault-member";
  const activeOrgId = currentSession?.organizationId || "default";
  if (!email) return;
  if (!window.confirm(`Invite / add "${email}" with role "${role}" in organization "${activeOrgId}"?`)) return;
  orgInviteBtn.disabled = true;
  setStatus(orgsStatus, `Inviting ${email}…`, "info");
  try {
    await inviteOrgUser({
      email,
      firstName: orgInviteFirst.value.trim() || undefined,
      lastName: orgInviteLast.value.trim() || undefined,
      organizationId: activeOrgId === "default" ? undefined : activeOrgId,
      roles: [role],
    });
    orgInviteEmail.value = "";
    orgInviteFirst.value = "";
    orgInviteLast.value = "";
    setStatus(orgsStatus, `Invited ${email} with role "${role}".`, "success");
    await refreshOrgsAndUsers();
  } catch (err) {
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not invite user.", "error");
  } finally {
    orgInviteBtn.disabled = false;
  }
};

teamCreateForm.onsubmit = async (e) => {
  e.preventDefault();
  const name = teamNameInput.value.trim();
  if (!name) return;
  teamCreateBtn.disabled = true;
  setStatus(teamsStatus, `Creating team vault "${name}"…`, "info");
  try {
    const res = await api.createTeam({
      name,
      description: teamDescInput.value.trim() || undefined,
      visibility: teamVisibilitySelect.value === "org" ? "org" : "private",
    });
    teamNameInput.value = "";
    teamDescInput.value = "";
    setStatus(teamsStatus, `Created team "${res.team.name}". You are team owner.`, "success");
    await Promise.all([refreshTeams(true), refreshAudit()]);
    await openTeamDetail(res.team.id);
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not create team.", "error");
  } finally {
    teamCreateBtn.disabled = false;
  }
};

teamAddMemberForm.onsubmit = async (e) => {
  e.preventDefault();
  if (!selectedTeamId) return;
  const email = teamMemberEmail.value.trim();
  if (!email) return;
  teamAddMemberBtn.disabled = true;
  setStatus(teamDetailStatus, `Adding ${email} to team…`, "info");
  try {
    const res = await api.addTeamMember({
      teamId: selectedTeamId,
      email,
      role: (teamMemberRole.value as TeamRole) || "editor",
    });
    teamMemberEmail.value = "";
    setStatus(teamDetailStatus, `Added ${email} as ${teamMemberRole.value}.`, "success");
    renderTeamMembers(res.team, res.members);
    await Promise.all([refreshTeams(), refreshAudit()]);
  } catch (err) {
    setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not add team member.", "error");
  } finally {
    teamAddMemberBtn.disabled = false;
  }
};

teamArchiveBtn.onclick = async () => {
  if (!selectedTeamId) return;
  if (!window.confirm("Archive this Team Vault? Existing members will lose team workspace access.")) return;
  try {
    await api.archiveTeam(selectedTeamId);
    selectedTeamId = "";
    teamDetailBox.hidden = true;
    setStatus(teamsStatus, "Team archived.", "warning");
    await Promise.all([refreshTeams(true), refreshKeys(), refreshFiles(), refreshEntries(), refreshAudit()]);
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not archive team.", "error");
  }
};

filesUploadTrigger.onclick = () => filesUploadInput.click();
filesUploadInput.onchange = async () => {
  const f = filesUploadInput.files?.[0];
  filesUploadInput.value = "";
  if (!f) return;
  if (f.size > MAX_FILE_BYTES + 16_384) {
    setStatus(filesStatus, "Encrypted file exceeds maximum storage limit.", "error");
    return;
  }
  setStatus(filesStatus, "Uploading encrypted .vault file to Private Blocks Data Storage…", "info");
  try {
    const bytes = new Uint8Array(await f.arrayBuffer());
    await api.uploadEncryptedFile({
      fileName: f.name,
      mimeType: "application/octet-stream",
      sizeBytes: bytes.byteLength,
      encryptedBase64: bytesToBase64(bytes),
      keyPairId: vaultKeySelect.value || undefined,
      teamId: filesUploadTeam.value || undefined,
    });
    setStatus(filesStatus, `Uploaded "${f.name}" (VLTQ validated).`, "success");
    await Promise.all([refreshFiles(), refreshAudit()]);
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Upload failed.", "error");
  }
};

// MFA self-service management
totpSetupBtn.onclick = async () => {
  totpSetupBtn.disabled = true;
  try {
    const res = await blocksClient.mfa.totp.setup();
    totpSetupOutput.hidden = false;
    totpSetupOutput.textContent = JSON.stringify(res, null, 2);
    setStatus(mfaStatus, "Add the secret/URI above to your authenticator app, then verify the 6-digit code.", "info");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "TOTP setup failed.", "error");
  } finally {
    totpSetupBtn.disabled = false;
  }
};

totpVerifyBtn.onclick = async () => {
  const code = totpVerifyCode.value.trim();
  if (!code) {
    setStatus(mfaStatus, "Enter the 6-digit code from your authenticator app.", "warning");
    return;
  }
  totpVerifyBtn.disabled = true;
  try {
    await blocksClient.mfa.totp.verifySetup({ code });
    totpVerifyCode.value = "";
    totpSetupOutput.hidden = true;
    totpSetupOutput.textContent = "";
    setStatus(mfaStatus, "TOTP MFA enrolled and active.", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "TOTP verification failed.", "error");
  } finally {
    totpVerifyBtn.disabled = false;
  }
};

mfaUseTotpBtn.onclick = async () => {
  try {
    await blocksClient.mfa.setMethod({ mfaType: 1 });
    setStatus(mfaStatus, "Active MFA method switched to Authenticator App (TOTP).", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "Could not switch to TOTP.", "error");
  }
};

mfaUseEmailBtn.onclick = async () => {
  try {
    await blocksClient.mfa.setMethod({ mfaType: 2 });
    setStatus(mfaStatus, "Active MFA method switched to Email OTP.", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "Could not switch to Email OTP.", "error");
  }
};

backupCountBtn.onclick = async () => {
  try {
    const res = await blocksClient.mfa.backupCodes.list();
    setStatus(backupStatus, `Remaining unused backup codes: ${String(res.remaining ?? 0)}.`, "info");
  } catch (err) {
    setStatus(backupStatus, err instanceof Error ? err.message : "Could not check backup codes.", "error");
  }
};

backupGenBtn.onclick = async () => {
  if (!window.confirm("Generate fresh backup codes? Any previous unused codes will be invalidated.")) return;
  try {
    const res = await blocksClient.mfa.backupCodes.generate();
    backupCodesOutput.hidden = false;
    backupCodesOutput.textContent = JSON.stringify(res, null, 2);
    setStatus(backupStatus, "Save these backup codes securely offline. They will not be shown again.", "warning");
  } catch (err) {
    setStatus(backupStatus, err instanceof Error ? err.message : "Could not generate backup codes.", "error");
  }
};

let idleListenersBound = false;
const scheduleIdleClear = () => {
  if (idleClearTimer !== null) window.clearTimeout(idleClearTimer);
  idleClearTimer = window.setTimeout(() => {
    if (!appView.hidden) {
      clearSensitiveWorkspaceState();
      setStatus(statusEl, "Cleared sensitive inputs after 15 minutes of inactivity.", "info");
    }
  }, 15 * 60_000);
};

async function bootstrap(): Promise<void> {
  updateSaltCount();
  const pendingShare = capturePendingMagicLinkFromUrl();
  if (!window.isSecureContext) {
    setStatus(loginStatus, "Open Mr. Vault over HTTPS (required for hosted SSO cookies).", "error");
    ssoLoginBtn.disabled = true;
    return;
  }

  if (pendingShare && !isOidcCallbackUrl()) {
    setStatus(
      loginStatus,
      "Magic link detected. Sign in with SELISE Blocks SSO using the recipient email to inspect and claim it.",
      "info"
    );
  }

  let cameFromCallback = false;
  let callbackGotBearerToken = false;
  if (isOidcCallbackUrl()) {
    cameFromCallback = true;
    setStatus(loginStatus, "Completing SELISE Blocks sign-in…", "info");
    try {
      const cb = await completeHostedLoginCallback();
      callbackGotBearerToken = cb.gotBearerToken;
    } catch (err) {
      ssoLoginBtn.disabled = false;
      setStatus(loginStatus, err instanceof Error ? err.message : "SSO callback failed.", "error");
      return;
    }
  }

  const session = await resolveCurrentSession();
  if (!session) {
    loginView.hidden = false;
    appView.hidden = true;
    ssoLoginBtn.disabled = false;
    loginSubmitBtn.disabled = false;
    void loginCaptcha.ensureReady();
    const urlAction = parseAuthUrlAction();
    if (urlAction.mode === "activate") {
      toggleAuthBox("activate");
      if (urlAction.code) activateCode.value = urlAction.code;
      setStatus(loginStatus, "Complete account activation below.", "info");
    } else if (urlAction.mode === "reset-password") {
      toggleAuthBox("recover");
      if (urlAction.code) resetCode.value = urlAction.code;
      setStatus(loginStatus, "Set your new password below.", "info");
    }
    void Promise.all([fetchLoginOptions(), fetchCaptchaConfig()]).then(([opts, captchaCfg]) => {
      const labels = opts
        .map((o) => String(o.name || o.provider || o.type || "").trim())
        .filter(Boolean);
      const captchaNote =
        captchaCfg?.provider === "hcaptcha" && captchaCfg.key
          ? "hCaptcha enabled on hosted login and Create Account."
          : captchaCfg?.provider === "bcaptcha"
            ? "Login CAPTCHA: bcaptcha (adaptive on failed attempts; switch to hCaptcha in Blocks Portal for always-visible login & signup CAPTCHA)."
            : captchaCfg?.provider
              ? `Login CAPTCHA provider: ${captchaCfg.provider}.`
              : "";
      const methodsPart = labels.length
        ? `Available Blocks auth methods: ${[...new Set(labels)].join(", ")}.`
        : "";
      loginOptionsHint.textContent = [methodsPart, captchaNote].filter(Boolean).join(" ");
    });
    if (cameFromCallback) {
      const reason = callbackGotBearerToken
        ? "IAM returned a token, but loading your user profile failed."
        : "IAM returned no bearer token or active session cookie. Check that third-party/site cookies aren't blocked for slsblx.com.";
      setStatus(
        loginStatus,
        `Sign-in completed at IAM, but no active session could be established. ${reason} Click Sign in again to retry.`,
        "error"
      );
    } else if (!isOidcConfigured()) {
      setStatus(
        loginStatus,
        "OIDC client not yet registered for Mr. Vault (see docs/DEPLOYMENT.md Step 2). Set window.__MR_VAULT_BLOCKS_CONFIG__.oidcClientId after provisioning.",
        "warning"
      );
    }
    return;
  }

  currentSession = session;
  signedInUser.textContent = session.displayName;
  tabSuper.hidden = !isSuperAdmin(session);
  loginView.hidden = true;
  appView.hidden = false;
  renderUserGuide();
  activateTab("tab-crypto");
  let wokeNoticeShown = false;
  const wakingApi = createVaultFunctionsApi((msg) => {
    wokeNoticeShown = true;
    setStatus(statusEl, msg, "info");
  });
  try {
    const mfaInfo = await wakingApi.mfaStatus();
    mfaStepUpEnabled = mfaInfo.stepUpEnabled !== false;
    if (wokeNoticeShown) setStatus(statusEl, "");
  } catch (err) {
    mfaStepUpEnabled = true;
    const msg = err instanceof Error ? err.message : "Could not check MFA status.";
    setStatus(statusEl, `Backend notice: ${msg}`, "warning");
  }
  if (!idleListenersBound) {
    idleListenersBound = true;
    for (const evt of ["pointerdown", "keydown"] as const) {
      window.addEventListener(evt, scheduleIdleClear, { passive: true });
    }
  }
  scheduleIdleClear();

  await Promise.all([
    refreshOrgsAndUsers(),
    refreshTeams(),
    refreshKeys(),
    refreshFiles(),
    refreshEntries(),
    refreshShares(),
    refreshAudit(),
    refreshSuperUsers(),
  ]);

  const queuedShareToken = sessionStorage.getItem(PENDING_SHARE_STORAGE_KEY);
  if (queuedShareToken) {
    sessionStorage.removeItem(PENDING_SHARE_STORAGE_KEY);
    claimMagicInput.value = queuedShareToken;
    segShares.open = true;
    activateTab("tab-storage");
    await inspectMagicShare(queuedShareToken);
  }
}

void bootstrap();
