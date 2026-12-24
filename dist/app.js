import { ApiError, VaultApi } from "./api.js";
import { SALT_LENGTH, decrypt, encrypt, fromBase64, generateSalt, isVlt1, toBase64, validateSalt, } from "./crypto.js";
const $ = (id) => document.getElementById(id);
// Views
const loginView = $("login-view");
const changePwView = $("change-pw-view");
const appView = $("app-view");
// Login elements
const loginForm = $("login-form");
const loginUsername = $("login-username");
const loginPassword = $("login-password");
const loginSubmit = $("login-submit");
const loginStatus = $("login-status");
// Forced password change elements
const forcePwForm = $("force-pw-form");
const forceCurrentPw = $("force-current-pw");
const forceNewPw = $("force-new-pw");
const forceConfirmPw = $("force-confirm-pw");
const forcePwSubmit = $("force-pw-submit");
const forcePwStatus = $("force-pw-status");
const forceLogoutBtn = $("force-logout");
// Session header elements
const signedInUser = $("signed-in-user");
const logoutBtn = $("logout");
// Vault elements
const password = $("password");
const saltInput = $("salt");
const saltCount = $("salt-count");
const genSaltBtn = $("gen-salt");
const input = $("input");
const output = $("output");
const file = $("file");
const labelInput = $("label");
const saveBtn = $("save");
const status = $("status");
const searchInput = $("search");
const refreshBtn = $("refresh");
const dbStatus = $("db-status");
const savedList = $("saved-list");
const buttons = [$("enc"), $("dec")];
// Settings elements
const dbLocation = $("db-location");
const dbSize = $("db-size");
const dbPathControls = $("db-path-controls");
const dbPathForm = $("db-path-form");
const dbPathInput = $("db-path-input");
const dbCopyCurrent = $("db-copy-current");
const dbPathApplyBtn = $("db-path-apply");
const exportDbBtn = $("export-db");
const importDbBtn = $("import-db");
const importDbFile = $("import-db-file");
const settingsStatus = $("settings-status");
const settingsPwForm = $("settings-pw-form");
const settingsCurrentPw = $("settings-current-pw");
const settingsNewPw = $("settings-new-pw");
const settingsConfirmPw = $("settings-confirm-pw");
const settingsPwSubmit = $("settings-pw-submit");
const settingsPwStatus = $("settings-pw-status");
const MAX_FILE = 100 * 1024 * 1024;
const MIN_LOGIN_PW = 12;
let lastEncryptedVlt2 = null;
let searchTimer;
const api = new VaultApi(() => {
    showLogin("Your session expired. Sign in again.");
});
function updateSaltCount() {
    saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
}
function formatDate(iso) {
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}
function formatBytes(bytes) {
    if (bytes < 1024)
        return `${bytes} B`;
    if (bytes < 1024 * 1024)
        return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
function download(data, name) {
    const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function clearVaultFields() {
    password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
    lastEncryptedVlt2 = null;
    saveBtn.disabled = true;
    updateSaltCount();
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
    if (!loginUsername.value)
        loginUsername.focus();
    else
        loginPassword.focus();
}
function showForcePasswordChange(username) {
    loginView.hidden = true;
    changePwView.hidden = false;
    appView.hidden = true;
    signedInUser.textContent = username;
    forceCurrentPw.value = forceNewPw.value = forceConfirmPw.value = "";
    forcePwStatus.textContent = "";
    forceCurrentPw.focus();
}
function applyDbInfo(info) {
    dbLocation.textContent = info.dbPath;
    if (info.fileSizeBytes === null) {
        const count = info.recordCount ?? 0;
        dbSize.textContent = count === 1 ? "1 record" : `${count} records`;
    }
    else {
        dbSize.textContent = info.exists ? formatBytes(info.fileSizeBytes) : "New file";
    }
    const canChange = info.canChangePath !== false;
    dbPathControls.hidden = !canChange;
    dbPathInput.required = canChange;
    if (canChange) {
        dbPathInput.value = info.dbPath;
    }
}
async function showApp(username) {
    loginView.hidden = true;
    changePwView.hidden = true;
    appView.hidden = false;
    signedInUser.textContent = username;
    settingsStatus.textContent = "";
    settingsPwStatus.textContent = "";
    await Promise.all([loadSettings(), refreshSavedList()]);
}
function handleApiError(err, target) {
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
    }
    catch (err) {
        dbLocation.textContent = "Unavailable";
        handleApiError(err, settingsStatus);
    }
}
function renderSavedList(items) {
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
    }
    catch (err) {
        savedList.replaceChildren();
        handleApiError(err, dbStatus);
    }
}
async function loadRecord(id) {
    try {
        const record = await api.get(id);
        file.value = "";
        input.value = record.encryption;
        output.value = "";
        lastEncryptedVlt2 = null;
        saveBtn.disabled = true;
        status.textContent = `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). Enter encryption password and 12-char salt, then click Decrypt.`;
        dbStatus.textContent = `Loaded "${record.label}".`;
        if (!password.value)
            password.focus();
        else if (!saltInput.value)
            saltInput.focus();
    }
    catch (err) {
        handleApiError(err, dbStatus);
    }
}
async function deleteRecord(item) {
    if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`))
        return;
    dbStatus.textContent = "Deleting…";
    try {
        await api.remove(item.id);
        await Promise.all([refreshSavedList(), loadSettings()]);
        dbStatus.textContent = `Deleted "${item.label}".`;
    }
    catch (err) {
        handleApiError(err, dbStatus);
    }
}
async function saveToDb() {
    if (!lastEncryptedVlt2) {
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
        const created = await api.create(label, lastEncryptedVlt2);
        lastEncryptedVlt2 = null;
        status.textContent = `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt and encryption password were not stored.`;
        await Promise.all([refreshSavedList(), loadSettings()]);
    }
    catch (err) {
        saveBtn.disabled = false;
        handleApiError(err, status);
    }
}
async function run(encrypting) {
    buttons.forEach((b) => (b.disabled = true));
    saveBtn.disabled = true;
    output.value = "";
    lastEncryptedVlt2 = null;
    status.textContent = "Working…";
    try {
        const pw = password.value;
        if (!pw)
            throw new Error("Enter an encryption password.");
        if (encrypting && pw.length < 12)
            throw new Error("Use a password of at least 12 characters.");
        const salt = saltInput.value;
        if (encrypting)
            validateSalt(salt);
        const f = file.files?.[0];
        if (f) {
            if (f.size > MAX_FILE)
                throw new Error("Choose a file under 100 MB.");
            const bytes = new Uint8Array(await f.arrayBuffer());
            const legacy = !encrypting && isVlt1(bytes);
            const result = encrypting ? await encrypt(bytes, pw, salt) : await decrypt(bytes, pw, salt);
            const name = encrypting
                ? `${f.name}.vault`
                : f.name.endsWith(".vault")
                    ? f.name.slice(0, -6)
                    : `decrypted-${f.name}`;
            download(result, name);
            status.textContent = encrypting
                ? "Encrypted file downloaded (VLT2, salt not embedded)."
                : legacy
                    ? "Decrypted legacy VLT1 file."
                    : "Decrypted file downloaded.";
        }
        else {
            if (!input.value)
                throw new Error("Enter some text or choose a file.");
            if (encrypting) {
                const encryptedText = toBase64(await encrypt(new TextEncoder().encode(input.value), pw, salt));
                output.value = encryptedText;
                lastEncryptedVlt2 = encryptedText;
                saveBtn.disabled = false;
                status.textContent = "Encrypted (VLT2, salt not embedded). Enter a label and click Save to DB to store it.";
            }
            else {
                const payload = fromBase64(input.value);
                const legacy = isVlt1(payload);
                output.value = new TextDecoder().decode(await decrypt(payload, pw, salt));
                status.textContent = legacy
                    ? "Decrypted (legacy VLT1 payload — cannot be stored in SQLite)."
                    : "Decrypted.";
            }
        }
    }
    catch (err) {
        status.textContent = err instanceof Error ? err.message : "Something went wrong.";
    }
    finally {
        buttons.forEach((b) => (b.disabled = false));
    }
}
async function handleSignOut() {
    try {
        await api.logout();
    }
    catch {
        // Clear UI state regardless of network failure.
    }
    showLogin("Signed out.");
}
async function submitPasswordChange(currentEl, newEl, confirmEl, submitBtn, statusEl, isForced) {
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
        }
        else {
            statusEl.textContent = "Login password updated.";
        }
    }
    catch (err) {
        handleApiError(err, statusEl);
    }
    finally {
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
        }
        else {
            await showApp(state.username || username);
        }
    }
    catch (err) {
        loginStatus.textContent = err instanceof Error ? err.message : "Sign in failed.";
    }
    finally {
        loginSubmit.disabled = false;
    }
};
forcePwForm.onsubmit = (e) => {
    e.preventDefault();
    void submitPasswordChange(forceCurrentPw, forceNewPw, forceConfirmPw, forcePwSubmit, forcePwStatus, true);
};
settingsPwForm.onsubmit = (e) => {
    e.preventDefault();
    void submitPasswordChange(settingsCurrentPw, settingsNewPw, settingsConfirmPw, settingsPwSubmit, settingsPwStatus, false);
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
refreshBtn.onclick = () => void refreshSavedList();
searchInput.oninput = () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => void refreshSavedList(), 150);
};
$("clear").onclick = clearVaultFields;
dbPathForm.onsubmit = async (e) => {
    e.preventDefault();
    if (dbPathControls.hidden)
        return;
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
    }
    catch (err) {
        handleApiError(err, settingsStatus);
    }
    finally {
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
    }
    catch (err) {
        handleApiError(err, settingsStatus);
    }
    finally {
        exportDbBtn.disabled = false;
    }
};
importDbBtn.onclick = () => importDbFile.click();
importDbFile.onchange = async () => {
    const chosen = importDbFile.files?.[0];
    importDbFile.value = "";
    if (!chosen)
        return;
    importDbBtn.disabled = true;
    settingsStatus.textContent = "Importing…";
    try {
        const info = await api.importDb(chosen);
        applyDbInfo(info);
        await refreshSavedList();
        settingsStatus.textContent = `Imported "${chosen.name}" into ${info.dbPath}`;
    }
    catch (err) {
        handleApiError(err, settingsStatus);
    }
    finally {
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
        }
        else if (state.mustChangePassword) {
            showForcePasswordChange(state.username || "admin");
        }
        else {
            await showApp(state.username || "admin");
        }
    }
    catch (err) {
        showLogin(err instanceof Error ? err.message : "Could not reach Vault backend.");
    }
}
void bootstrap();
