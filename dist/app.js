import { SALT_LENGTH, decrypt, encrypt, fromBase64, generateSalt, isVlt1, toBase64, validateSalt, } from "./crypto.js";
import { VaultStorage } from "./storage.js";
const $ = (id) => document.getElementById(id);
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
const settingsDetails = document.querySelector("details.settings");
const dbLocation = $("db-location");
const dbPathHint = $("db-path-hint");
const reconnectDbBtn = $("reconnect-db");
const openDbFileBtn = $("open-db-file");
const linkNewDbBtn = $("link-new-db");
const exportDbBtn = $("export-db");
const importDbBtn = $("import-db");
const importDbFile = $("import-db-file");
const useBrowserDbBtn = $("use-browser-db");
const settingsStatus = $("settings-status");
const buttons = [$("enc"), $("dec")];
const dbButtons = [reconnectDbBtn, openDbFileBtn, linkNewDbBtn, exportDbBtn, importDbBtn, useBrowserDbBtn];
const MAX_FILE = 100 * 1024 * 1024;
const storage = new VaultStorage();
let lastEncryptedVlt2 = null;
let searchTimer;
let storageReady = false;
function updateSaltCount() {
    saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
}
function formatDate(iso) {
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}
function download(data, name) {
    const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function isAbortError(e) {
    return e instanceof DOMException && e.name === "AbortError";
}
function applyStorageState(state) {
    if (state.mode === "file" && state.fileName) {
        dbLocation.textContent = state.needsReconnect
            ? `Linked file (reconnect needed): ${state.fileName}`
            : `Linked file: ${state.fileName}`;
    }
    else {
        dbLocation.textContent = "Browser storage (IndexedDB)";
    }
    reconnectDbBtn.hidden = !state.needsReconnect;
    useBrowserDbBtn.disabled = state.mode === "browser" && !state.needsReconnect;
    openDbFileBtn.hidden = !state.supportsFilePicker;
    linkNewDbBtn.hidden = !state.supportsFilePicker;
    exportDbBtn.disabled = state.needsReconnect;
    dbPathHint.textContent = state.supportsFilePicker
        ? "SQLite runs locally in your browser (WASM). Open or save a linked .db/.sqlite/.sqlite3 file on disk, or use Export/Import."
        : "SQLite runs locally in your browser (WASM). Your browser does not support direct file linking; use Export .db and Import .db.";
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
        loadBtn.onclick = () => loadRecord(item.id);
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
function refreshSavedList() {
    if (!storageReady)
        return;
    const state = storage.getState();
    if (state.needsReconnect && state.fileName) {
        savedList.replaceChildren();
        dbStatus.textContent = `Open Settings and click "Reconnect file" to load "${state.fileName}".`;
        settingsDetails.open = true;
        return;
    }
    try {
        const items = storage.list(searchInput.value);
        renderSavedList(items);
        dbStatus.textContent = items.length === 1 ? "1 saved encryption." : `${items.length} saved encryptions.`;
    }
    catch (e) {
        savedList.replaceChildren();
        dbStatus.textContent = e instanceof Error ? e.message : "Database unavailable.";
    }
}
function loadRecord(id) {
    try {
        const record = storage.get(id);
        if (!record)
            throw new Error("Encryption not found.");
        file.value = "";
        input.value = record.encryption;
        output.value = "";
        lastEncryptedVlt2 = null;
        saveBtn.disabled = true;
        status.textContent = `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). Enter password and 12-char salt, then click Decrypt.`;
        dbStatus.textContent = `Loaded "${record.label}".`;
        if (!password.value)
            password.focus();
        else if (!saltInput.value)
            saltInput.focus();
    }
    catch (e) {
        dbStatus.textContent = e instanceof Error ? e.message : "Could not load encryption.";
    }
}
async function deleteRecord(item) {
    if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`))
        return;
    dbStatus.textContent = "Deleting…";
    try {
        const deleted = await storage.remove(item.id);
        if (!deleted)
            throw new Error("Encryption not found.");
        refreshSavedList();
        dbStatus.textContent = `Deleted "${item.label}".`;
    }
    catch (e) {
        dbStatus.textContent = e instanceof Error ? e.message : "Could not delete encryption.";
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
        // Store only label, salt-free VLT2 ciphertext, and encryption date.
        const created = await storage.create(label, lastEncryptedVlt2);
        lastEncryptedVlt2 = null;
        status.textContent = `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt and password were not stored.`;
        refreshSavedList();
    }
    catch (e) {
        saveBtn.disabled = false;
        status.textContent = e instanceof Error ? e.message : "Could not save encryption.";
    }
}
async function runDbAction(action, successMessage) {
    dbButtons.forEach(b => (b.disabled = true));
    settingsStatus.textContent = "Working…";
    try {
        const state = await action();
        applyStorageState(state);
        refreshSavedList();
        settingsStatus.textContent = successMessage(state);
    }
    catch (e) {
        settingsStatus.textContent = isAbortError(e)
            ? "Cancelled."
            : e instanceof Error ? e.message : "Could not update SQLite storage.";
        applyStorageState(storage.getState());
    }
    finally {
        const state = storage.getState();
        dbButtons.forEach(b => (b.disabled = false));
        useBrowserDbBtn.disabled = state.mode === "browser" && !state.needsReconnect;
        exportDbBtn.disabled = state.needsReconnect;
    }
}
async function initDb() {
    dbStatus.textContent = "Loading SQLite…";
    try {
        const state = await storage.init();
        storageReady = true;
        applyStorageState(state);
        refreshSavedList();
    }
    catch (e) {
        dbLocation.textContent = "Unavailable";
        dbStatus.textContent = e instanceof Error ? e.message : "Could not initialize SQLite.";
        settingsStatus.textContent = dbStatus.textContent;
    }
}
async function run(encrypting) {
    buttons.forEach(b => (b.disabled = true));
    saveBtn.disabled = true;
    output.value = "";
    lastEncryptedVlt2 = null;
    status.textContent = "Working…";
    try {
        const pw = password.value;
        if (!pw)
            throw new Error("Enter a password.");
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
            const name = encrypting ? `${f.name}.vault`
                : f.name.endsWith(".vault") ? f.name.slice(0, -6) : `decrypted-${f.name}`;
            download(result, name);
            status.textContent = encrypting
                ? "Encrypted file downloaded (VLT2, salt not embedded)."
                : legacy ? "Decrypted legacy VLT1 file." : "Decrypted file downloaded.";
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
    catch (e) {
        status.textContent = e instanceof Error ? e.message : "Something went wrong.";
    }
    finally {
        buttons.forEach(b => (b.disabled = false));
    }
}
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
refreshBtn.onclick = refreshSavedList;
searchInput.oninput = () => {
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(refreshSavedList, 150);
};
reconnectDbBtn.onclick = () => void runDbAction(() => storage.reconnectLinkedFile(), s => `Connected to "${s.fileName}".`);
openDbFileBtn.onclick = () => void runDbAction(() => storage.openDiskFile(), s => `Linked SQLite file "${s.fileName}".`);
linkNewDbBtn.onclick = () => void runDbAction(() => storage.saveAndLinkDiskFile(), s => `Saved and linked SQLite file "${s.fileName}".`);
exportDbBtn.onclick = () => {
    try {
        const bytes = storage.exportBytes();
        const name = storage.getState().fileName || "vault.db";
        download(bytes, name);
        settingsStatus.textContent = `Exported "${name}".`;
    }
    catch (e) {
        settingsStatus.textContent = e instanceof Error ? e.message : "Could not export database.";
    }
};
importDbBtn.onclick = () => importDbFile.click();
importDbFile.onchange = () => {
    const chosen = importDbFile.files?.[0];
    importDbFile.value = "";
    if (!chosen)
        return;
    void runDbAction(() => storage.importFileIntoBrowser(chosen), () => `Imported "${chosen.name}" into browser storage.`);
};
useBrowserDbBtn.onclick = () => void runDbAction(() => storage.useBrowserStorage(), () => "Switched to browser storage (IndexedDB).");
$("clear").onclick = () => {
    password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
    lastEncryptedVlt2 = null;
    saveBtn.disabled = true;
    updateSaltCount();
    status.textContent = "";
};
updateSaltCount();
if (!window.isSecureContext) {
    status.textContent = "Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.";
    buttons.forEach(b => (b.disabled = true));
    dbButtons.forEach(b => (b.disabled = true));
    dbLocation.textContent = "Unavailable (HTTPS required)";
}
else {
    void initDb();
}
