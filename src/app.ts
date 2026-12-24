import { ApiError, VaultApi, type DbInfo, type SavedSummary } from "./api.js";
import {
  SALT_LENGTH,
  type Bytes,
  fromBase64,
  generateSalt,
  toBase64,
  validateSalt,
} from "./crypto.js";
import {
  decryptVltQ,
  encryptVltQ,
  generatePqcKeyPair,
  isVltQ,
  parsePublicKeyJson,
  parseSecretKeyJson,
  serializePublicKey,
  serializeSecretKey,
} from "./pqc.js";
import { createZip } from "./zip.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

// Views
const loginView = $("login-view");
const changePwView = $("change-pw-view");
const appView = $("app-view");

// Login elements
const loginForm = $<HTMLFormElement>("login-form");
const loginUsername = $<HTMLInputElement>("login-username");
const loginPassword = $<HTMLInputElement>("login-password");
const loginSubmit = $<HTMLButtonElement>("login-submit");
const loginStatus = $("login-status");

// Forced password change elements
const forcePwForm = $<HTMLFormElement>("force-pw-form");
const forceCurrentPw = $<HTMLInputElement>("force-current-pw");
const forceNewPw = $<HTMLInputElement>("force-new-pw");
const forceConfirmPw = $<HTMLInputElement>("force-confirm-pw");
const forcePwSubmit = $<HTMLButtonElement>("force-pw-submit");
const forcePwStatus = $("force-pw-status");
const forceLogoutBtn = $<HTMLButtonElement>("force-logout");

// Session header elements
const signedInUser = $("signed-in-user");
const logoutBtn = $<HTMLButtonElement>("logout");

// Vault elements
const password = $<HTMLInputElement>("password");
const saltInput = $<HTMLInputElement>("salt");
const saltCount = $("salt-count");
const genSaltBtn = $<HTMLButtonElement>("gen-salt");
const genPqcKeysBtn = $<HTMLButtonElement>("gen-pqc-keys");
const pqcPubFile = $<HTMLInputElement>("pqc-pub-file");
const pqcKeyFile = $<HTMLInputElement>("pqc-key-file");
const pqcPubBadge = $("pqc-pub-badge");
const pqcKeyBadge = $("pqc-key-badge");
const pqcStatus = $("pqc-status");
const input = $<HTMLTextAreaElement>("input");
const output = $<HTMLTextAreaElement>("output");
const copyOutputBtn = $<HTMLButtonElement>("copy-output");
const file = $<HTMLInputElement>("file");
const labelInput = $<HTMLInputElement>("label");
const saveBtn = $<HTMLButtonElement>("save");
const status = $("status");
const searchInput = $<HTMLInputElement>("search");
const refreshBtn = $<HTMLButtonElement>("refresh");
const dbStatus = $("db-status");
const savedList = $<HTMLUListElement>("saved-list");
const savedTabCount = $("saved-tab-count");
const segWorkspace = document.getElementById("seg-workspace") as HTMLDetailsElement;
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));
const buttons = [$<HTMLButtonElement>("enc"), $<HTMLButtonElement>("dec")];

// Settings elements
const dbLocation = $("db-location");
const dbSize = $("db-size");
const dbPathControls = $("db-path-controls");
const dbPathForm = $<HTMLFormElement>("db-path-form");
const dbPathInput = $<HTMLInputElement>("db-path-input");
const dbCopyCurrent = $<HTMLInputElement>("db-copy-current");
const dbPathApplyBtn = $<HTMLButtonElement>("db-path-apply");
const exportDbBtn = $<HTMLButtonElement>("export-db");
const importDbBtn = $<HTMLButtonElement>("import-db");
const importDbFile = $<HTMLInputElement>("import-db-file");
const settingsStatus = $("settings-status");

const settingsPwForm = $<HTMLFormElement>("settings-pw-form");
const settingsCurrentPw = $<HTMLInputElement>("settings-current-pw");
const settingsNewPw = $<HTMLInputElement>("settings-new-pw");
const settingsConfirmPw = $<HTMLInputElement>("settings-confirm-pw");
const settingsPwSubmit = $<HTMLButtonElement>("settings-pw-submit");
const settingsPwStatus = $("settings-pw-status");

const MAX_FILE = 100 * 1024 * 1024;
const MIN_LOGIN_PW = 12;

let lastEncryptedPayload: string | null = null;
let pqcPublicKey: Bytes | null = null;
let pqcSecretKey: Bytes | null = null;
let searchTimer: number | undefined;

const api = new VaultApi(() => {
  showLogin("Your session expired. Sign in again.");
});

type StatusTone = "info" | "success" | "warning" | "error";

function activateTab(tabId: string, focusTab = false) {
  for (const btn of tabButtons) {
    const active = btn.id === tabId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
    if (active && focusTab) btn.focus();
  }
  for (const panel of tabPanels) {
    const controlledBy = panel.getAttribute("aria-labelledby");
    panel.hidden = controlledBy !== tabId;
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

function setStatus(el: HTMLElement, message: string, tone: StatusTone = "info") {
  el.textContent = message;
  if (message) {
    el.dataset.tone = tone;
  } else {
    delete el.dataset.tone;
  }
}

function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
  saltCount.dataset.ready = saltInput.value.length === SALT_LENGTH ? "true" : "false";
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function download(data: BlobPart, name: string, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function updatePqcStatus(message?: string, tone: StatusTone = "info") {
  pqcPubBadge.dataset.loaded = pqcPublicKey ? "true" : "false";
  pqcPubBadge.textContent = pqcPublicKey ? "Public key ready" : "Public key missing";
  pqcKeyBadge.dataset.loaded = pqcSecretKey ? "true" : "false";
  pqcKeyBadge.textContent = pqcSecretKey ? "Private key ready" : "Private key missing";
  if (message) {
    setStatus(pqcStatus, message, tone);
    return;
  }
  const bothMissing = !pqcPublicKey && !pqcSecretKey;
  const bothReady = Boolean(pqcPublicKey && pqcSecretKey);
  const autoTone: StatusTone = bothReady ? "success" : bothMissing ? "warning" : "info";
  const pubState = pqcPublicKey ? "Public key loaded" : "No public key";
  const keyState = pqcSecretKey ? "Private key loaded" : "No private key";
  setStatus(pqcStatus, `${pubState} · ${keyState}. Keys stay strictly on this device and are never stored in SQLite.`, autoTone);
}

function clearVaultFields() {
  password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
  pqcPubFile.value = pqcKeyFile.value = "";
  pqcPublicKey = null;
  pqcSecretKey = null;
  lastEncryptedPayload = null;
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  updateSaltCount();
  updatePqcStatus("Keys stay strictly on this device and are never sent to the server or saved in SQLite.", "info");
  setStatus(status, "");
}

function showLogin(message = "", tone: StatusTone = "warning") {
  loginView.hidden = false;
  changePwView.hidden = true;
  appView.hidden = true;
  loginPassword.value = "";
  forceCurrentPw.value = forceNewPw.value = forceConfirmPw.value = "";
  clearVaultFields();
  savedList.replaceChildren();
  setStatus(loginStatus, message, tone);
  if (!loginUsername.value) loginUsername.focus();
  else loginPassword.focus();
}

function showForcePasswordChange(username: string) {
  loginView.hidden = true;
  changePwView.hidden = false;
  appView.hidden = true;
  signedInUser.textContent = username;
  forceCurrentPw.value = forceNewPw.value = forceConfirmPw.value = "";
  setStatus(forcePwStatus, "Temporary password active. Set a new password before continuing.", "warning");
  forceCurrentPw.focus();
}

function applyDbInfo(info: DbInfo) {
  dbLocation.textContent = info.dbPath;
  if (info.fileSizeBytes === null) {
    const count = info.recordCount ?? 0;
    dbSize.textContent = count === 1 ? "1 record" : `${count} records`;
  } else {
    dbSize.textContent = info.exists ? formatBytes(info.fileSizeBytes) : "New file";
  }
  const canChange = info.canChangePath !== false;
  dbPathControls.hidden = !canChange;
  dbPathInput.required = canChange;
  if (canChange) {
    dbPathInput.value = info.dbPath;
  }
}

async function showApp(username: string) {
  loginView.hidden = true;
  changePwView.hidden = true;
  appView.hidden = false;
  signedInUser.textContent = username;
  setStatus(settingsStatus, "");
  setStatus(settingsPwStatus, "");
  activateTab("tab-crypto");
  await Promise.all([loadSettings(), refreshSavedList()]);
}

function handleApiError(err: unknown, target: HTMLElement) {
  if (err instanceof ApiError && err.code === "password_change_required") {
    showForcePasswordChange(signedInUser.textContent || "admin");
    return;
  }
  setStatus(target, err instanceof Error ? err.message : "Request failed.", "error");
}

async function loadSettings() {
  try {
    const info = await api.getSettings();
    applyDbInfo(info);
  } catch (err) {
    dbLocation.textContent = "Unavailable";
    handleApiError(err, settingsStatus);
  }
}

function renderSavedList(items: SavedSummary[]) {
  savedList.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement("li");
    empty.className = "saved-empty";
    empty.textContent = searchInput.value.trim()
      ? "No saved encryptions match that label."
      : "No saved encryptions yet.";
    savedList.appendChild(empty);
    return;
  }

  for (const item of items) {
    const li = document.createElement("li");
    li.className = "saved-item";

    const meta = document.createElement("div");
    meta.className = "saved-meta";

    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = item.label;

    const time = document.createElement("time");
    time.className = "saved-date";
    time.dateTime = item.encrypted_at;
    time.title = item.encrypted_at;
    time.textContent = `Encrypted ${formatDate(item.encrypted_at)}`;

    meta.append(title, time);

    const actions = document.createElement("div");
    actions.className = "saved-actions";

    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className = "small";
    loadBtn.textContent = "Load";
    loadBtn.onclick = () => void loadRecord(item.id);

    const deleteBtn = document.createElement("button");
    deleteBtn.type = "button";
    deleteBtn.className = "danger small";
    deleteBtn.textContent = "Delete";
    deleteBtn.onclick = () => void deleteRecord(item);

    actions.append(loadBtn, deleteBtn);
    li.append(meta, actions);
    savedList.appendChild(li);
  }
}

async function refreshSavedList() {
  try {
    const items = await api.list(searchInput.value);
    renderSavedList(items);
    if (!searchInput.value.trim()) {
      savedTabCount.textContent = String(items.length);
    }
    setStatus(
      dbStatus,
      items.length === 1 ? "1 saved encryption." : `${items.length} saved encryptions.`,
      "info"
    );
  } catch (err) {
    savedList.replaceChildren();
    handleApiError(err, dbStatus);
  }
}

async function loadRecord(id: number) {
  try {
    const record = await api.get(id);
    file.value = "";
    input.value = record.encryption;
    output.value = "";
    copyOutputBtn.disabled = true;
    lastEncryptedPayload = null;
    saveBtn.disabled = true;
    let isWrapped = false;
    try {
      isWrapped = isVltQ(fromBase64(record.encryption));
    } catch {
      isWrapped = false;
    }
    if (isWrapped) {
      setStatus(
        status,
        `Loaded "${record.label}" (${formatDate(record.encrypted_at)}, VLTQ). Load your PQC private key, enter password and 12-char salt, then click Decrypt.`,
        pqcSecretKey ? "info" : "warning"
      );
      setStatus(dbStatus, `Loaded "${record.label}".`, "success");
    } else {
      setStatus(
        status,
        `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). This entry is not VLTQ; only VLTQ decryption is allowed.`,
        "warning"
      );
      setStatus(dbStatus, `Loaded "${record.label}" (legacy format — cannot decrypt under VLTQ-only mode).`, "warning");
    }
    segWorkspace.open = true;
    activateTab("tab-crypto");
    if (!password.value) password.focus();
    else if (!saltInput.value) saltInput.focus();
  } catch (err) {
    handleApiError(err, dbStatus);
  }
}

async function deleteRecord(item: SavedSummary) {
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  setStatus(dbStatus, "Deleting…", "info");
  try {
    await api.remove(item.id);
    await Promise.all([refreshSavedList(), loadSettings()]);
    setStatus(dbStatus, `Deleted "${item.label}".`, "success");
  } catch (err) {
    handleApiError(err, dbStatus);
  }
}

async function saveToDb() {
  if (!lastEncryptedPayload) {
    setStatus(status, "Encrypt text first before saving to SQLite.", "warning");
    return;
  }
  const label = labelInput.value.trim();
  if (!label) {
    setStatus(status, "Enter a label before saving to SQLite.", "warning");
    labelInput.focus();
    return;
  }
  saveBtn.disabled = true;
  setStatus(status, "Saving…", "info");
  try {
    const created = await api.create(label, lastEncryptedPayload);
    lastEncryptedPayload = null;
    setStatus(
      status,
      `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt, password, and PQC keys were not stored.`,
      "success"
    );
    await Promise.all([refreshSavedList(), loadSettings()]);
  } catch (err) {
    saveBtn.disabled = false;
    handleApiError(err, status);
  }
}

async function run(encrypting: boolean) {
  buttons.forEach((b) => (b.disabled = true));
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  output.value = "";
  lastEncryptedPayload = null;
  setStatus(status, "Working…", "info");
  try {
    const pw = password.value;
    if (!pw) throw new Error("Enter an encryption password.");
    if (encrypting && pw.length < 12) throw new Error("Use a password of at least 12 characters.");
    const salt = saltInput.value;
    if (encrypting) {
      validateSalt(salt);
      if (!pqcPublicKey) {
        throw new Error("Load a PQC public key (.pub.json) or generate a keypair. Only VLTQ encryption is allowed.");
      }
    }

    const f = file.files?.[0];
    if (f) {
      if (f.size > MAX_FILE) throw new Error("Choose a file under 100 MB.");
      const bytes = new Uint8Array(await f.arrayBuffer());
      if (encrypting) {
        const result = await encryptVltQ(bytes, pw, salt, pqcPublicKey!);
        download(result, `${f.name}.vault`);
        setStatus(status, "Encrypted file downloaded (VLTQ; salt & PQC keys not embedded).", "success");
      } else {
        if (!isVltQ(bytes)) {
          throw new Error("Only VLTQ (post-quantum layered) encrypted files are accepted. Old formats are disabled.");
        }
        if (!pqcSecretKey) {
          throw new Error("Load your PQC private key (.key.json) to decrypt VLTQ data.");
        }
        const result = await decryptVltQ(bytes, pw, salt, pqcSecretKey);
        const name = f.name.endsWith(".vault")
          ? f.name.slice(0, -6)
          : `decrypted-${f.name}`;
        download(result, name);
        setStatus(status, "Decrypted VLTQ file downloaded.", "success");
      }
    } else {
      if (!input.value) throw new Error("Enter some text or choose a file.");
      if (encrypting) {
        const encryptedText = toBase64(
          await encryptVltQ(new TextEncoder().encode(input.value), pw, salt, pqcPublicKey!)
        );
        output.value = encryptedText;
        copyOutputBtn.disabled = false;
        lastEncryptedPayload = encryptedText;
        saveBtn.disabled = false;
        setStatus(status, "Encrypted (VLTQ; salt & PQC keys not embedded). Enter a label and click Save to DB.", "success");
      } else {
        const payload = fromBase64(input.value);
        if (!isVltQ(payload)) {
          throw new Error("Only VLTQ (post-quantum layered) encrypted data is accepted. Old formats are disabled.");
        }
        if (!pqcSecretKey) {
          throw new Error("Load your PQC private key (.key.json) to decrypt VLTQ data.");
        }
        output.value = new TextDecoder().decode(await decryptVltQ(payload, pw, salt, pqcSecretKey));
        copyOutputBtn.disabled = false;
        setStatus(status, "Decrypted (VLTQ).", "success");
      }
    }
  } catch (err) {
    setStatus(status, err instanceof Error ? err.message : "Something went wrong.", "error");
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}

async function handleSignOut() {
  try {
    await api.logout();
  } catch {
    // Clear UI state regardless of network failure.
  }
  showLogin("Signed out.", "info");
}

async function submitPasswordChange(
  currentEl: HTMLInputElement,
  newEl: HTMLInputElement,
  confirmEl: HTMLInputElement,
  submitBtn: HTMLButtonElement,
  statusEl: HTMLElement,
  isForced: boolean
) {
  const currentPassword = currentEl.value;
  const newPassword = newEl.value;
  const confirmPassword = confirmEl.value;

  if (!currentPassword) {
    setStatus(statusEl, "Enter your current password.", "error");
    currentEl.focus();
    return;
  }
  if (newPassword.length < MIN_LOGIN_PW) {
    setStatus(statusEl, `New password must be at least ${MIN_LOGIN_PW} characters.`, "error");
    newEl.focus();
    return;
  }
  if (newPassword !== confirmPassword) {
    setStatus(statusEl, "New password and confirmation do not match.", "error");
    confirmEl.focus();
    return;
  }

  submitBtn.disabled = true;
  setStatus(statusEl, "Updating password…", "info");
  try {
    const state = await api.changePassword(currentPassword, newPassword);
    currentEl.value = newEl.value = confirmEl.value = "";
    if (isForced) {
      await showApp(state.username || "admin");
    } else {
      setStatus(statusEl, "Login password updated.", "success");
    }
  } catch (err) {
    handleApiError(err, statusEl);
  } finally {
    submitBtn.disabled = false;
  }
}

loginForm.onsubmit = async (e) => {
  e.preventDefault();
  const username = loginUsername.value.trim();
  const pw = loginPassword.value;
  if (!username || !pw) {
    setStatus(loginStatus, "Enter both username and password.", "error");
    return;
  }
  loginSubmit.disabled = true;
  setStatus(loginStatus, "Signing in…", "info");
  try {
    const state = await api.login(username, pw);
    loginPassword.value = "";
    if (state.mustChangePassword) {
      showForcePasswordChange(state.username || username);
    } else {
      await showApp(state.username || username);
    }
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Sign in failed.", "error");
  } finally {
    loginSubmit.disabled = false;
  }
};

forcePwForm.onsubmit = (e) => {
  e.preventDefault();
  void submitPasswordChange(
    forceCurrentPw,
    forceNewPw,
    forceConfirmPw,
    forcePwSubmit,
    forcePwStatus,
    true
  );
};

settingsPwForm.onsubmit = (e) => {
  e.preventDefault();
  void submitPasswordChange(
    settingsCurrentPw,
    settingsNewPw,
    settingsConfirmPw,
    settingsPwSubmit,
    settingsPwStatus,
    false
  );
};

logoutBtn.onclick = () => void handleSignOut();
forceLogoutBtn.onclick = () => void handleSignOut();

buttons[0].onclick = () => void run(true);
buttons[1].onclick = () => void run(false);
saveBtn.onclick = () => void saveToDb();
copyOutputBtn.onclick = async () => {
  if (!output.value) return;
  try {
    await navigator.clipboard.writeText(output.value);
    setStatus(status, "Result copied to clipboard.", "success");
  } catch {
    output.select();
    setStatus(status, "Select and press Ctrl+C to copy the result.", "warning");
  }
};
genSaltBtn.onclick = () => {
  saltInput.value = generateSalt();
  updateSaltCount();
  saltInput.focus();
  saltInput.select();
  setStatus(status, "Generated 12-character plain-text salt. Save it safely — it is never stored.", "warning");
};
saltInput.oninput = updateSaltCount;
genPqcKeysBtn.onclick = () => {
  try {
    const kp = generatePqcKeyPair();
    const zipBytes = createZip([
      { name: "vault-pqc.pub.json", data: serializePublicKey(kp.publicKey) },
      { name: "vault-pqc.key.json", data: serializeSecretKey(kp.secretKey) },
    ]);
    download(zipBytes, "vault-pqc-keypair.zip", "application/zip");
    pqcPublicKey = kp.publicKey;
    updatePqcStatus(
      "Generated X-Wing (ML-KEM-768 + X25519) keypair and downloaded vault-pqc-keypair.zip (contains vault-pqc.pub.json + vault-pqc.key.json). Extract it and store vault-pqc.key.json safely offline!",
      "warning"
    );
  } catch (err) {
    updatePqcStatus(err instanceof Error ? err.message : "Could not generate PQC keypair.", "error");
  }
};
pqcPubFile.onchange = async () => {
  const chosen = pqcPubFile.files?.[0];
  if (!chosen) {
    pqcPublicKey = null;
    updatePqcStatus();
    return;
  }
  try {
    pqcPublicKey = parsePublicKeyJson(await chosen.text());
    updatePqcStatus(`Loaded public key "${chosen.name}". ${pqcSecretKey ? "Private key ready." : "Load private key to decrypt."}`, "success");
  } catch (err) {
    pqcPublicKey = null;
    pqcPubFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC public key file.", "error");
  }
};
pqcKeyFile.onchange = async () => {
  const chosen = pqcKeyFile.files?.[0];
  if (!chosen) {
    pqcSecretKey = null;
    updatePqcStatus();
    return;
  }
  try {
    pqcSecretKey = parseSecretKeyJson(await chosen.text());
    updatePqcStatus(`${pqcPublicKey ? "Public key ready." : "Load public key to encrypt."} Loaded private key "${chosen.name}".`, "success");
  } catch (err) {
    pqcSecretKey = null;
    pqcKeyFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC private key file.", "error");
  }
};
refreshBtn.onclick = () => void refreshSavedList();
searchInput.oninput = () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(() => void refreshSavedList(), 150);
};
$("clear").onclick = clearVaultFields;

dbPathForm.onsubmit = async (e) => {
  e.preventDefault();
  if (dbPathControls.hidden) return;
  const nextPath = dbPathInput.value.trim();
  if (!nextPath) {
    setStatus(settingsStatus, "Enter a physical SQLite file path.", "error");
    dbPathInput.focus();
    return;
  }
  dbPathApplyBtn.disabled = true;
  setStatus(settingsStatus, "Updating SQLite path…", "info");
  try {
    const info = await api.setDbPath(nextPath, dbCopyCurrent.checked);
    dbCopyCurrent.checked = false;
    applyDbInfo(info);
    await refreshSavedList();
    setStatus(settingsStatus, `Active SQLite file switched to ${info.dbPath}`, "success");
  } catch (err) {
    handleApiError(err, settingsStatus);
  } finally {
    dbPathApplyBtn.disabled = false;
  }
};

exportDbBtn.onclick = async () => {
  exportDbBtn.disabled = true;
  setStatus(settingsStatus, "Exporting…", "info");
  try {
    const { blob, fileName } = await api.exportDb();
    download(blob, fileName);
    setStatus(settingsStatus, `Exported "${fileName}".`, "success");
  } catch (err) {
    handleApiError(err, settingsStatus);
  } finally {
    exportDbBtn.disabled = false;
  }
};

importDbBtn.onclick = () => importDbFile.click();
importDbFile.onchange = async () => {
  const chosen = importDbFile.files?.[0];
  importDbFile.value = "";
  if (!chosen) return;
  importDbBtn.disabled = true;
  setStatus(settingsStatus, "Importing…", "info");
  try {
    const info = await api.importDb(chosen);
    applyDbInfo(info);
    await refreshSavedList();
    setStatus(settingsStatus, `Imported "${chosen.name}" into ${info.dbPath}`, "success");
  } catch (err) {
    handleApiError(err, settingsStatus);
  } finally {
    importDbBtn.disabled = false;
  }
};

async function bootstrap() {
  updateSaltCount();
  if (!window.isSecureContext) {
    showLogin("Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.", "error");
    loginSubmit.disabled = true;
    return;
  }
  try {
    const state = await api.me();
    if (!state.authenticated) {
      showLogin();
    } else if (state.mustChangePassword) {
      showForcePasswordChange(state.username || "admin");
    } else {
      await showApp(state.username || "admin");
    }
  } catch (err) {
    showLogin(err instanceof Error ? err.message : "Could not reach Vault backend.", "error");
  }
}

void bootstrap();
