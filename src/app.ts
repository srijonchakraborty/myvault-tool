// Thin zero-crypto Mr. Vault browser client wired exclusively to @seliseblocks/client.
// All encryption, decryption, salt generation, PQC keypair operations, envelope sealing,
// private file downloads, and MFA step-up verification execute on SELISE Blocks Functions.
import {
  createVaultFunctionsApi,
  type AuditLogItem,
  type EntrySummary,
  type KeyPairSummary,
  type MfaPurpose,
  type VaultFileSummary,
} from "./lib/blocks/api.js";
import {
  completeHostedLoginCallback,
  isOidcCallbackUrl,
  isOidcConfigured,
  resolveCurrentSession,
  signOut,
  startHostedLogin,
} from "./lib/blocks/auth.js";
import { blocksClient } from "./lib/blocks/client.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const MAX_FILE_BYTES = 5 * 1024 * 1024;
type StatusTone = "info" | "success" | "warning" | "error";

// Views
const loginView = $("login-view");
const appView = $("app-view");
const ssoLoginBtn = $<HTMLButtonElement>("sso-login-btn");
const loginStatus = $("login-status");
const signedInUser = $("signed-in-user");
const logoutBtn = $<HTMLButtonElement>("logout-btn");

// Tabs
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));
const keysTabCount = $("keys-tab-count");
const storageTabCount = $("storage-tab-count");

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
let cachedEntriesCount = 0;
let cachedFilesCount = 0;

let activeChallengeId = "";
let mfaStepUpEnabled = true;
let pendingMfaResolve: ((token: string | null) => void) | null = null;
let pendingMfaContext: { purpose: MfaPurpose; resourceId: string; description: string } | null = null;

function setStatus(el: HTMLElement, message: string, tone: StatusTone = "info"): void {
  el.textContent = message;
  if (message) el.dataset.tone = tone;
  else delete el.dataset.tone;
}

const api = createVaultFunctionsApi((msg) => setStatus(statusEl, msg, "info"));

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
    const idx = tabButtons.indexOf(btn);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      activateTab(tabButtons[(idx + 1) % tabButtons.length].id, true);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      activateTab(tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length].id, true);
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
    const tag = kp.status === "revoked" ? " [revoked]" : kp.hasPassphraseLayer ? " [passphrase]" : "";
    opt.textContent = `${kp.label} (${kp.keyFingerprint.slice(0, 10)}…)${tag}`;
    vaultKeySelect.appendChild(opt);
  }
  if (prev && items.some((k) => k.id === prev)) {
    vaultKeySelect.value = prev;
  }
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

    const expBtn = document.createElement("button");
    expBtn.type = "button";
    expBtn.className = "small";
    expBtn.textContent = "Export .zip (MFA)";
    expBtn.onclick = () => void handleExportKey(kp);

    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger small";
    revokeBtn.textContent = kp.status === "revoked" ? "Revoked" : "Revoke";
    revokeBtn.disabled = kp.status === "revoked";
    revokeBtn.onclick = () => void handleRevokeKey(kp);

    actions.append(pubBtn, expBtn, revokeBtn);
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

async function handleExportKey(kp: KeyPairSummary): Promise<void> {
  const token = await requestMfaStepUp(
    "key_export",
    kp.id,
    `Export keypair "${kp.label}" (.zip containing private key).`
  );
  if (token === null) return;
  const passphrase = kp.hasPassphraseLayer ? vaultKeyPassphrase.value || window.prompt("Enter key-protection passphrase:") || "" : undefined;
  setStatus(keysStatus, "Exporting sealed keypair…", "info");
  try {
    const res = await api.exportKeyPair({ keyPairId: kp.id, stepUpToken: token, passphrase });
    downloadBlob(base64ToBytes(res.zipBase64), res.fileName, res.contentType);
    setStatus(keysStatus, `Exported "${res.fileName}" after MFA verification.`, "success");
    await refreshAudit();
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Export failed.", "error");
  }
}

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
    title.textContent = f.originalFileName;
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

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.onclick = () => void handleDeleteFile(f);

    actions.append(dlBtn, decBtnItem, delBtn);
    li.append(meta, actions);
    filesList.appendChild(li);
  }
}

async function refreshFiles(): Promise<void> {
  try {
    const res = await api.listFiles(filesSearch.value);
    if (!filesSearch.value.trim()) {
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
    title.textContent = e.label;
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

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.onclick = () => void handleDeleteEntry(e);

    actions.append(loadBtn, decEntryBtn, delBtn);
    li.append(meta, actions);
    entriesList.appendChild(li);
  }
}

async function refreshEntries(): Promise<void> {
  try {
    const res = await api.listEntries(entriesSearch.value);
    if (!entriesSearch.value.trim()) {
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
      item.resourceType,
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
    const res = await api.listAudit();
    renderAudit(res.items);
    setStatus(auditStatus, `${res.items.length} audit event(s).`, "info");
  } catch (err) {
    setStatus(auditStatus, err instanceof Error ? err.message : "Could not load audit trail.", "error");
  }
}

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
  await signOut();
  appView.hidden = true;
  loginView.hidden = false;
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
  passwordInput.value = "";
  saltInput.value = "";
  inputText.value = "";
  outputText.value = "";
  fileInput.value = "";
  saveLabelInput.value = "";
  vaultKeyPassphrase.value = "";
  externalPubFile.value = "";
  externalKeyFile.value = "";
  loadedExternalPubJson = "";
  loadedExternalKeyJson = "";
  copyOutputBtn.disabled = true;
  setDecryptTarget(null);
  updateSaltCount();
  setStatus(statusEl, "");
};

copyOutputBtn.onclick = async () => {
  if (!outputText.value) return;
  await navigator.clipboard.writeText(outputText.value);
  setStatus(statusEl, "Result copied.", "success");
};

keyGenForm.onsubmit = async (e) => {
  e.preventDefault();
  keyGenBtn.disabled = true;
  setStatus(keysStatus, "Generating & sealing X-Wing keypair on backend…", "info");
  try {
    const res = await api.generateKeyPair({
      label: keyLabelInput.value.trim(),
      passphrase: keyPassphraseInput.value || undefined,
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
auditRefreshBtn.onclick = () => void refreshAudit();
filesSearch.oninput = () => void refreshFiles();
entriesSearch.oninput = () => void refreshEntries();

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

async function bootstrap(): Promise<void> {
  updateSaltCount();
  if (!window.isSecureContext) {
    setStatus(loginStatus, "Open Mr. Vault over HTTPS (required for hosted SSO cookies).", "error");
    ssoLoginBtn.disabled = true;
    return;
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

  signedInUser.textContent = session.displayName;
  loginView.hidden = true;
  appView.hidden = false;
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
    setStatus(statusEl, err instanceof Error ? `Backend notice: ${err.message}` : "Could not check MFA status.", "warning");
  }
  await Promise.all([refreshKeys(), refreshFiles(), refreshEntries(), refreshAudit()]);
}

void bootstrap();
