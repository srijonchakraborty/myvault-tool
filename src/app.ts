import { ApiError, VaultApi, type DbInfo, type SavedSummary } from "./api.js";
import {
  SALT_LENGTH,
  type Bytes,
  decrypt,
  encrypt,
  fromBase64,
  generateSalt,
  isVlt1,
  toBase64,
  validateSalt,
} from "./crypto.js";
import {
  generatePqcKeyPair,
  isVltQ,
  parsePublicKeyJson,
  parseSecretKeyJson,
  serializePublicKey,
  serializeSecretKey,
  unwrapWithPqc,
  wrapWithPqc,
} from "./pqc.js";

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
const usePqc = $<HTMLInputElement>("use-pqc");
const genPqcKeysBtn = $<HTMLButtonElement>("gen-pqc-keys");
const pqcPubFile = $<HTMLInputElement>("pqc-pub-file");
const pqcKeyFile = $<HTMLInputElement>("pqc-key-file");
const pqcStatus = $("pqc-status");
const input = $<HTMLTextAreaElement>("input");
const output = $<HTMLTextAreaElement>("output");
const file = $<HTMLInputElement>("file");
const labelInput = $<HTMLInputElement>("label");
const saveBtn = $<HTMLButtonElement>("save");
const status = $("status");
const searchInput = $<HTMLInputElement>("search");
const refreshBtn = $<HTMLButtonElement>("refresh");
const dbStatus = $("db-status");
const savedList = $<HTMLUListElement>("saved-list");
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

function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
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

function download(data: BlobPart, name: string) {
  const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function updatePqcStatus(message?: string) {
  if (message) {
    pqcStatus.textContent = message;
    return;
  }
  const pubState = pqcPublicKey ? "Public key loaded" : "No public key";
  const keyState = pqcSecretKey ? "Private key loaded" : "No private key";
  pqcStatus.textContent = `${pubState} · ${keyState}. Keys stay on this device and are never stored in SQLite.`;
}

function clearVaultFields() {
  password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
  pqcPubFile.value = pqcKeyFile.value = "";
  pqcPublicKey = null;
  pqcSecretKey = null;
  usePqc.checked = false;
  lastEncryptedPayload = null;
  saveBtn.disabled = true;
  updateSaltCount();
  updatePqcStatus("Optional outer layer. Keys stay on this device and are never sent to the server or saved in SQLite.");
  status.textContent = "";
}

function showLogin(message = "") {
  loginView.hidden = false;
  changePwView.hidden = true;
  appView.hidden = true;
  loginPassword.value = "";
  forceCurrentPw.value = forceNewPw.value = forceConfirmPw.value = "";
  clearVaultFields();
  savedList.replaceChildren();
  loginStatus.textContent = message;
  if (!loginUsername.value) loginUsername.focus();
  else loginPassword.focus();
}

function showForcePasswordChange(username: string) {
  loginView.hidden = true;
  changePwView.hidden = false;
  appView.hidden = true;
  signedInUser.textContent = username;
  forceCurrentPw.value = forceNewPw.value = forceConfirmPw.value = "";
  forcePwStatus.textContent = "";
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
  settingsStatus.textContent = "";
  settingsPwStatus.textContent = "";
  await Promise.all([loadSettings(), refreshSavedList()]);
}

function handleApiError(err: unknown, target: HTMLElement) {
  if (err instanceof ApiError && err.code === "password_change_required") {
    showForcePasswordChange(signedInUser.textContent || "admin");
    return;
  }
  target.textContent = err instanceof Error ? err.message : "Request failed.";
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
    dbStatus.textContent = items.length === 1 ? "1 saved encryption." : `${items.length} saved encryptions.`;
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
    lastEncryptedPayload = null;
    saveBtn.disabled = true;
    let isWrapped = false;
    try {
      isWrapped = isVltQ(fromBase64(record.encryption));
    } catch {
      isWrapped = false;
    }
    status.textContent = isWrapped
      ? `Loaded "${record.label}" (${formatDate(record.encrypted_at)}, VLTQ). Load your PQC private key, enter password and 12-char salt, then click Decrypt.`
      : `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). Enter encryption password and 12-char salt, then click Decrypt.`;
    dbStatus.textContent = `Loaded "${record.label}".`;
    if (!password.value) password.focus();
    else if (!saltInput.value) saltInput.focus();
  } catch (err) {
    handleApiError(err, dbStatus);
  }
}

async function deleteRecord(item: SavedSummary) {
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  dbStatus.textContent = "Deleting…";
  try {
    await api.remove(item.id);
    await Promise.all([refreshSavedList(), loadSettings()]);
    dbStatus.textContent = `Deleted "${item.label}".`;
  } catch (err) {
    handleApiError(err, dbStatus);
  }
}

async function saveToDb() {
  if (!lastEncryptedPayload) {
    status.textContent = "Encrypt text first before saving to SQLite.";
    return;
  }
  const label = labelInput.value.trim();
  if (!label) {
    status.textContent = "Enter a label before saving to SQLite.";
    labelInput.focus();
    return;
  }
  saveBtn.disabled = true;
  status.textContent = "Saving…";
  try {
    const created = await api.create(label, lastEncryptedPayload);
    lastEncryptedPayload = null;
    status.textContent = `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt, password, and PQC keys were not stored.`;
    await Promise.all([refreshSavedList(), loadSettings()]);
  } catch (err) {
    saveBtn.disabled = false;
    handleApiError(err, status);
  }
}

async function run(encrypting: boolean) {
  buttons.forEach((b) => (b.disabled = true));
  saveBtn.disabled = true;
  output.value = "";
  lastEncryptedPayload = null;
  status.textContent = "Working…";
  try {
    const pw = password.value;
    if (!pw) throw new Error("Enter an encryption password.");
    if (encrypting && pw.length < 12) throw new Error("Use a password of at least 12 characters.");
    const salt = saltInput.value;
    if (encrypting) validateSalt(salt);
    if (encrypting && usePqc.checked && !pqcPublicKey) {
      throw new Error("Load a PQC public key (.pub.json) or generate a keypair to wrap with VLTQ.");
    }

    const f = file.files?.[0];
    if (f) {
      if (f.size > MAX_FILE) throw new Error("Choose a file under 100 MB.");
      const bytes = new Uint8Array(await f.arrayBuffer());
      if (encrypting) {
        // Keep exact VLT2 encryption, then optionally wrap its output in hybrid PQC (VLTQ).
        let result = await encrypt(bytes, pw, salt);
        const wrapped = usePqc.checked && pqcPublicKey !== null;
        if (wrapped && pqcPublicKey) {
          result = await wrapWithPqc(result, pqcPublicKey);
        }
        download(result, `${f.name}.vault`);
        status.textContent = wrapped
          ? "Encrypted file downloaded (VLTQ wrapping VLT2; salt & PQC keys not embedded)."
          : "Encrypted file downloaded (VLT2, salt not embedded).";
      } else {
        const wrapped = isVltQ(bytes);
        let inner = bytes;
        if (wrapped) {
          if (!pqcSecretKey) {
            throw new Error("This file is wrapped with VLTQ. Load your PQC private key (.key.json) first.");
          }
          inner = await unwrapWithPqc(bytes, pqcSecretKey);
        }
        const legacy = !wrapped && isVlt1(inner);
        const result = await decrypt(inner, pw, salt);
        const name = f.name.endsWith(".vault")
          ? f.name.slice(0, -6)
          : `decrypted-${f.name}`;
        download(result, name);
        status.textContent = wrapped
          ? "Decrypted VLTQ → VLT2 file downloaded."
          : legacy
            ? "Decrypted legacy VLT1 file."
            : "Decrypted file downloaded.";
      }
    } else {
      if (!input.value) throw new Error("Enter some text or choose a file.");
      if (encrypting) {
        // Keep exact VLT2 encryption, then optionally wrap its output in hybrid PQC (VLTQ).
        let result = await encrypt(new TextEncoder().encode(input.value), pw, salt);
        const wrapped = usePqc.checked && pqcPublicKey !== null;
        if (wrapped && pqcPublicKey) {
          result = await wrapWithPqc(result, pqcPublicKey);
        }
        const encryptedText = toBase64(result);
        output.value = encryptedText;
        lastEncryptedPayload = encryptedText;
        saveBtn.disabled = false;
        status.textContent = wrapped
          ? "Encrypted (VLTQ wrapping VLT2; salt & PQC keys not embedded). Enter a label and click Save to DB."
          : "Encrypted (VLT2, salt not embedded). Enter a label and click Save to DB to store it.";
      } else {
        const payload = fromBase64(input.value);
        const wrapped = isVltQ(payload);
        let inner = payload;
        if (wrapped) {
          if (!pqcSecretKey) {
            throw new Error("This data is wrapped with VLTQ. Load your PQC private key (.key.json) first.");
          }
          inner = await unwrapWithPqc(payload, pqcSecretKey);
        }
        const legacy = !wrapped && isVlt1(inner);
        output.value = new TextDecoder().decode(await decrypt(inner, pw, salt));
        status.textContent = wrapped
          ? "Decrypted (VLTQ → VLT2)."
          : legacy
            ? "Decrypted (legacy VLT1 payload — cannot be stored in SQLite)."
            : "Decrypted.";
      }
    }
  } catch (err) {
    status.textContent = err instanceof Error ? err.message : "Something went wrong.";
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
  showLogin("Signed out.");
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
    statusEl.textContent = "Enter your current password.";
    currentEl.focus();
    return;
  }
  if (newPassword.length < MIN_LOGIN_PW) {
    statusEl.textContent = `New password must be at least ${MIN_LOGIN_PW} characters.`;
    newEl.focus();
    return;
  }
  if (newPassword !== confirmPassword) {
    statusEl.textContent = "New password and confirmation do not match.";
    confirmEl.focus();
    return;
  }

  submitBtn.disabled = true;
  statusEl.textContent = "Updating password…";
  try {
    const state = await api.changePassword(currentPassword, newPassword);
    currentEl.value = newEl.value = confirmEl.value = "";
    if (isForced) {
      await showApp(state.username || "admin");
    } else {
      statusEl.textContent = "Login password updated.";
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
    loginStatus.textContent = "Enter both username and password.";
    return;
  }
  loginSubmit.disabled = true;
  loginStatus.textContent = "Signing in…";
  try {
    const state = await api.login(username, pw);
    loginPassword.value = "";
    if (state.mustChangePassword) {
      showForcePasswordChange(state.username || username);
    } else {
      await showApp(state.username || username);
    }
  } catch (err) {
    loginStatus.textContent = err instanceof Error ? err.message : "Sign in failed.";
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
genSaltBtn.onclick = () => {
  saltInput.value = generateSalt();
  updateSaltCount();
  saltInput.focus();
  saltInput.select();
  status.textContent = "Generated 12-character plain-text salt. Save it safely — it is never stored.";
};
saltInput.oninput = updateSaltCount;
genPqcKeysBtn.onclick = () => {
  try {
    const kp = generatePqcKeyPair();
    download(serializePublicKey(kp.publicKey), "vault-pqc.pub.json");
    window.setTimeout(() => download(serializeSecretKey(kp.secretKey), "vault-pqc.key.json"), 250);
    pqcPublicKey = kp.publicKey;
    usePqc.checked = true;
    updatePqcStatus("Generated X-Wing (ML-KEM-768 + X25519) keypair and downloaded vault-pqc.pub.json + vault-pqc.key.json. Store the private key safely offline!");
  } catch (err) {
    updatePqcStatus(err instanceof Error ? err.message : "Could not generate PQC keypair.");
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
    usePqc.checked = true;
    updatePqcStatus(`Loaded public key "${chosen.name}". ${pqcSecretKey ? "Private key loaded." : "No private key loaded."}`);
  } catch (err) {
    pqcPublicKey = null;
    pqcPubFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC public key file.");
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
    updatePqcStatus(`${pqcPublicKey ? "Public key loaded." : "No public key loaded."} Loaded private key "${chosen.name}".`);
  } catch (err) {
    pqcSecretKey = null;
    pqcKeyFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC private key file.");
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
    settingsStatus.textContent = "Enter a physical SQLite file path.";
    dbPathInput.focus();
    return;
  }
  dbPathApplyBtn.disabled = true;
  settingsStatus.textContent = "Updating SQLite path…";
  try {
    const info = await api.setDbPath(nextPath, dbCopyCurrent.checked);
    dbCopyCurrent.checked = false;
    applyDbInfo(info);
    await refreshSavedList();
    settingsStatus.textContent = `Active SQLite file switched to ${info.dbPath}`;
  } catch (err) {
    handleApiError(err, settingsStatus);
  } finally {
    dbPathApplyBtn.disabled = false;
  }
};

exportDbBtn.onclick = async () => {
  exportDbBtn.disabled = true;
  settingsStatus.textContent = "Exporting…";
  try {
    const { blob, fileName } = await api.exportDb();
    download(blob, fileName);
    settingsStatus.textContent = `Exported "${fileName}".`;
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
  settingsStatus.textContent = "Importing…";
  try {
    const info = await api.importDb(chosen);
    applyDbInfo(info);
    await refreshSavedList();
    settingsStatus.textContent = `Imported "${chosen.name}" into ${info.dbPath}`;
  } catch (err) {
    handleApiError(err, settingsStatus);
  } finally {
    importDbBtn.disabled = false;
  }
};

async function bootstrap() {
  updateSaltCount();
  if (!window.isSecureContext) {
    showLogin("Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.");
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
    showLogin(err instanceof Error ? err.message : "Could not reach Vault backend.");
  }
}

void bootstrap();
