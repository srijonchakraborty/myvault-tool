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
import type { SavedSummary } from "./db.js";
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
import { VaultStorage, type StorageState } from "./storage.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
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
const settingsDetails = document.querySelector("details.settings") as HTMLDetailsElement;
const dbLocation = $("db-location");
const dbPathHint = $("db-path-hint");
const reconnectDbBtn = $<HTMLButtonElement>("reconnect-db");
const openDbFileBtn = $<HTMLButtonElement>("open-db-file");
const linkNewDbBtn = $<HTMLButtonElement>("link-new-db");
const exportDbBtn = $<HTMLButtonElement>("export-db");
const importDbBtn = $<HTMLButtonElement>("import-db");
const importDbFile = $<HTMLInputElement>("import-db-file");
const useBrowserDbBtn = $<HTMLButtonElement>("use-browser-db");
const settingsStatus = $("settings-status");
const buttons = [$<HTMLButtonElement>("enc"), $<HTMLButtonElement>("dec")];
const dbButtons = [reconnectDbBtn, openDbFileBtn, linkNewDbBtn, exportDbBtn, importDbBtn, useBrowserDbBtn];
const MAX_FILE = 100 * 1024 * 1024;

const storage = new VaultStorage();
let lastEncryptedPayload: string | null = null;
let pqcPublicKey: Bytes | null = null;
let pqcSecretKey: Bytes | null = null;
let searchTimer: number | undefined;
let storageReady = false;

function updatePqcStatus(message?: string) {
  if (message) {
    pqcStatus.textContent = message;
    return;
  }
  const pubState = pqcPublicKey ? "Public key loaded" : "No public key";
  const keyState = pqcSecretKey ? "Private key loaded" : "No private key";
  pqcStatus.textContent = `${pubState} · ${keyState}. Keys stay on this device and are never stored in SQLite.`;
}

function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function download(data: BlobPart, name: string) {
  const url = URL.createObjectURL(new Blob([data], { type: "application/octet-stream" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function isAbortError(e: unknown): boolean {
  return e instanceof DOMException && e.name === "AbortError";
}

function applyStorageState(state: StorageState) {
  if (state.mode === "file" && state.fileName) {
    dbLocation.textContent = state.needsReconnect
      ? `Linked file (reconnect needed): ${state.fileName}`
      : `Linked file: ${state.fileName}`;
  } else {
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
  if (!storageReady) return;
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
  } catch (e) {
    savedList.replaceChildren();
    dbStatus.textContent = e instanceof Error ? e.message : "Database unavailable.";
  }
}

function loadRecord(id: number) {
  try {
    const record = storage.get(id);
    if (!record) throw new Error("Encryption not found.");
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
      : `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). Enter password and 12-char salt, then click Decrypt.`;
    dbStatus.textContent = `Loaded "${record.label}".`;
    if (!password.value) password.focus();
    else if (!saltInput.value) saltInput.focus();
  } catch (e) {
    dbStatus.textContent = e instanceof Error ? e.message : "Could not load encryption.";
  }
}

async function deleteRecord(item: SavedSummary) {
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  dbStatus.textContent = "Deleting…";
  try {
    const deleted = await storage.remove(item.id);
    if (!deleted) throw new Error("Encryption not found.");
    refreshSavedList();
    dbStatus.textContent = `Deleted "${item.label}".`;
  } catch (e) {
    dbStatus.textContent = e instanceof Error ? e.message : "Could not delete encryption.";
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
    // Store only label, salt-free VLT2/VLTQ ciphertext, and encryption date.
    const created = await storage.create(label, lastEncryptedPayload);
    lastEncryptedPayload = null;
    status.textContent = `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt, password, and PQC keys were not stored.`;
    refreshSavedList();
  } catch (e) {
    saveBtn.disabled = false;
    status.textContent = e instanceof Error ? e.message : "Could not save encryption.";
  }
}

async function runDbAction(action: () => Promise<StorageState>, successMessage: (state: StorageState) => string) {
  dbButtons.forEach(b => (b.disabled = true));
  settingsStatus.textContent = "Working…";
  try {
    const state = await action();
    applyStorageState(state);
    refreshSavedList();
    settingsStatus.textContent = successMessage(state);
  } catch (e) {
    settingsStatus.textContent = isAbortError(e)
      ? "Cancelled."
      : e instanceof Error ? e.message : "Could not update SQLite storage.";
    applyStorageState(storage.getState());
  } finally {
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
  } catch (e) {
    dbLocation.textContent = "Unavailable";
    dbStatus.textContent = e instanceof Error ? e.message : "Could not initialize SQLite.";
    settingsStatus.textContent = dbStatus.textContent;
  }
}

async function run(encrypting: boolean) {
  buttons.forEach(b => (b.disabled = true));
  saveBtn.disabled = true;
  output.value = "";
  lastEncryptedPayload = null;
  status.textContent = "Working…";
  try {
    const pw = password.value;
    if (!pw) throw new Error("Enter a password.");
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
        const name = f.name.endsWith(".vault") ? f.name.slice(0, -6) : `decrypted-${f.name}`;
        download(result, name);
        status.textContent = wrapped
          ? "Decrypted VLTQ → VLT2 file downloaded."
          : legacy ? "Decrypted legacy VLT1 file." : "Decrypted file downloaded.";
      }
    } else {
      if (!input.value) throw new Error("Enter some text or choose a file.");
      if (encrypting) {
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
  } catch (e) {
    status.textContent = e instanceof Error ? e.message : "Something went wrong.";
  } finally {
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
refreshBtn.onclick = refreshSavedList;
searchInput.oninput = () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(refreshSavedList, 150);
};
reconnectDbBtn.onclick = () =>
  void runDbAction(
    () => storage.reconnectLinkedFile(),
    s => `Connected to "${s.fileName}".`
  );
openDbFileBtn.onclick = () =>
  void runDbAction(
    () => storage.openDiskFile(),
    s => `Linked SQLite file "${s.fileName}".`
  );
linkNewDbBtn.onclick = () =>
  void runDbAction(
    () => storage.saveAndLinkDiskFile(),
    s => `Saved and linked SQLite file "${s.fileName}".`
  );
exportDbBtn.onclick = () => {
  try {
    const bytes = storage.exportBytes();
    const name = storage.getState().fileName || "vault.db";
    download(bytes, name);
    settingsStatus.textContent = `Exported "${name}".`;
  } catch (e) {
    settingsStatus.textContent = e instanceof Error ? e.message : "Could not export database.";
  }
};
importDbBtn.onclick = () => importDbFile.click();
importDbFile.onchange = () => {
  const chosen = importDbFile.files?.[0];
  importDbFile.value = "";
  if (!chosen) return;
  void runDbAction(
    () => storage.importFileIntoBrowser(chosen),
    () => `Imported "${chosen.name}" into browser storage.`
  );
};
useBrowserDbBtn.onclick = () =>
  void runDbAction(
    () => storage.useBrowserStorage(),
    () => "Switched to browser storage (IndexedDB)."
  );

$("clear").onclick = () => {
  password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
  pqcPubFile.value = pqcKeyFile.value = "";
  pqcPublicKey = null;
  pqcSecretKey = null;
  usePqc.checked = false;
  lastEncryptedPayload = null;
  saveBtn.disabled = true;
  updateSaltCount();
  updatePqcStatus("Optional outer layer. Keys stay on this device and are never stored in SQLite.");
  status.textContent = "";
};

updateSaltCount();

if (!window.isSecureContext) {
  status.textContent = "Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.";
  buttons.forEach(b => (b.disabled = true));
  dbButtons.forEach(b => (b.disabled = true));
  dbLocation.textContent = "Unavailable (HTTPS required)";
} else {
  void initDb();
}
