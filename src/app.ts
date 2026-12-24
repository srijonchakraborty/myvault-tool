import {
  SALT_LENGTH,
  type Bytes,
  fromBase64,
  generateSalt,
  toBase64,
  validateSalt,
} from "./crypto.js";
import type { SavedSummary } from "./db.js";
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
import { VaultStorage, type StorageState } from "./storage.js";
import { createZip } from "./zip.js";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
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
const settingsDetails = document.getElementById("seg-storage") as HTMLDetailsElement;
const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
const tabPanels = Array.from(document.querySelectorAll<HTMLElement>('[role="tabpanel"]'));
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

function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
  saltCount.dataset.ready = saltInput.value.length === SALT_LENGTH ? "true" : "false";
}

function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function download(data: BlobPart, name: string, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([data], { type }));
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
    savedTabCount.textContent = "!";
    setStatus(dbStatus, `Open Settings and click "Reconnect file" to load "${state.fileName}".`, "warning");
    settingsDetails.open = true;
    activateTab("tab-settings");
    return;
  }
  try {
    const items = storage.list(searchInput.value);
    renderSavedList(items);
    if (!searchInput.value.trim()) {
      savedTabCount.textContent = String(items.length);
    }
    setStatus(
      dbStatus,
      items.length === 1 ? "1 saved encryption." : `${items.length} saved encryptions.`,
      "info"
    );
  } catch (e) {
    savedList.replaceChildren();
    setStatus(dbStatus, e instanceof Error ? e.message : "Database unavailable.", "error");
  }
}

function loadRecord(id: number) {
  try {
    const record = storage.get(id);
    if (!record) throw new Error("Encryption not found.");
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
  } catch (e) {
    setStatus(dbStatus, e instanceof Error ? e.message : "Could not load encryption.", "error");
  }
}

async function deleteRecord(item: SavedSummary) {
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  setStatus(dbStatus, "Deleting…", "info");
  try {
    const deleted = await storage.remove(item.id);
    if (!deleted) throw new Error("Encryption not found.");
    refreshSavedList();
    setStatus(dbStatus, `Deleted "${item.label}".`, "success");
  } catch (e) {
    setStatus(dbStatus, e instanceof Error ? e.message : "Could not delete encryption.", "error");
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
    // Store only label, salt-free VLTQ ciphertext, and encryption date.
    const created = await storage.create(label, lastEncryptedPayload);
    lastEncryptedPayload = null;
    setStatus(
      status,
      `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt, password, and PQC keys were not stored.`,
      "success"
    );
    refreshSavedList();
  } catch (e) {
    saveBtn.disabled = false;
    setStatus(status, e instanceof Error ? e.message : "Could not save encryption.", "error");
  }
}

async function runDbAction(action: () => Promise<StorageState>, successMessage: (state: StorageState) => string) {
  dbButtons.forEach(b => (b.disabled = true));
  setStatus(settingsStatus, "Working…", "info");
  try {
    const state = await action();
    applyStorageState(state);
    refreshSavedList();
    setStatus(settingsStatus, successMessage(state), "success");
  } catch (e) {
    if (isAbortError(e)) {
      setStatus(settingsStatus, "Cancelled.", "info");
    } else {
      setStatus(settingsStatus, e instanceof Error ? e.message : "Could not update SQLite storage.", "error");
    }
    applyStorageState(storage.getState());
  } finally {
    const state = storage.getState();
    dbButtons.forEach(b => (b.disabled = false));
    useBrowserDbBtn.disabled = state.mode === "browser" && !state.needsReconnect;
    exportDbBtn.disabled = state.needsReconnect;
  }
}

async function initDb() {
  setStatus(dbStatus, "Loading SQLite…", "info");
  try {
    const state = await storage.init();
    storageReady = true;
    applyStorageState(state);
    refreshSavedList();
  } catch (e) {
    const msg = e instanceof Error ? e.message : "Could not initialize SQLite.";
    dbLocation.textContent = "Unavailable";
    setStatus(dbStatus, msg, "error");
    setStatus(settingsStatus, msg, "error");
  }
}

async function run(encrypting: boolean) {
  buttons.forEach(b => (b.disabled = true));
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  output.value = "";
  lastEncryptedPayload = null;
  setStatus(status, "Working…", "info");
  try {
    const pw = password.value;
    if (!pw) throw new Error("Enter a password.");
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
        const name = f.name.endsWith(".vault") ? f.name.slice(0, -6) : `decrypted-${f.name}`;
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
  } catch (e) {
    setStatus(status, e instanceof Error ? e.message : "Something went wrong.", "error");
  } finally {
    buttons.forEach(b => (b.disabled = false));
  }
}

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
    setStatus(settingsStatus, `Exported "${name}".`, "success");
  } catch (e) {
    setStatus(settingsStatus, e instanceof Error ? e.message : "Could not export database.", "error");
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
  lastEncryptedPayload = null;
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  updateSaltCount();
  updatePqcStatus("Keys stay strictly on this device and are never stored in SQLite.", "info");
  setStatus(status, "");
};

updateSaltCount();

if (!window.isSecureContext) {
  setStatus(status, "Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.", "error");
  buttons.forEach(b => (b.disabled = true));
  dbButtons.forEach(b => (b.disabled = true));
  dbLocation.textContent = "Unavailable (HTTPS required)";
} else {
  void initDb();
}
