import { VaultDb } from "./db.js";
const IDB_NAME = "vault-sqlite-v1";
const IDB_STORE = "state";
const KEY_DEFAULT_DB = "default-db";
const KEY_LINKED_HANDLE = "linked-handle";
const SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
const PICKER_TYPES = [
    {
        description: "SQLite database",
        accept: { "application/vnd.sqlite3": [".db", ".sqlite", ".sqlite3"] },
    },
];
function openIdb() {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open(IDB_NAME, 1);
        req.onupgradeneeded = () => {
            if (!req.result.objectStoreNames.contains(IDB_STORE)) {
                req.result.createObjectStore(IDB_STORE);
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error ?? new Error("Could not open browser storage."));
    });
}
async function idbGet(key) {
    const idb = await openIdb();
    try {
        return await new Promise((resolve, reject) => {
            const tx = idb.transaction(IDB_STORE, "readonly");
            const req = tx.objectStore(IDB_STORE).get(key);
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error ?? new Error("Could not read browser storage."));
        });
    }
    finally {
        idb.close();
    }
}
async function idbSet(key, value) {
    const idb = await openIdb();
    try {
        await new Promise((resolve, reject) => {
            const tx = idb.transaction(IDB_STORE, "readwrite");
            tx.objectStore(IDB_STORE).put(value, key);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error ?? new Error("Could not write browser storage."));
        });
    }
    finally {
        idb.close();
    }
}
async function idbDelete(key) {
    const idb = await openIdb();
    try {
        await new Promise((resolve, reject) => {
            const tx = idb.transaction(IDB_STORE, "readwrite");
            tx.objectStore(IDB_STORE).delete(key);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error ?? new Error("Could not update browser storage."));
        });
    }
    finally {
        idb.close();
    }
}
function assertSqliteExtension(fileName) {
    if (!SQLITE_EXT_RE.test(fileName)) {
        throw new Error("SQLite file name must end with .db, .sqlite, or .sqlite3.");
    }
}
async function writeDiskFile(handle, bytes) {
    const permission = await handle.queryPermission({ mode: "readwrite" });
    if (permission !== "granted") {
        const requested = await handle.requestPermission({ mode: "readwrite" });
        if (requested !== "granted") {
            throw new Error(`Write permission denied for "${handle.name}".`);
        }
    }
    const writable = await handle.createWritable();
    await writable.write(bytes);
    await writable.close();
}
export function supportsFilePicker() {
    return (typeof window.showOpenFilePicker === "function" &&
        typeof window.showSaveFilePicker === "function");
}
export class VaultStorage {
    sql = null;
    db = null;
    mode = "browser";
    handle = null;
    needsReconnect = false;
    async ensureSql() {
        if (this.sql)
            return this.sql;
        if (typeof window.initSqlJs !== "function") {
            throw new Error("SQLite engine failed to load (vendor/sql-wasm-browser.js).");
        }
        this.sql = await window.initSqlJs({
            locateFile: () => "vendor/sql-wasm-browser.wasm",
        });
        return this.sql;
    }
    getState() {
        return {
            mode: this.mode,
            fileName: this.handle ? this.handle.name : null,
            needsReconnect: this.needsReconnect,
            supportsFilePicker: supportsFilePicker(),
        };
    }
    async init() {
        const SQL = await this.ensureSql();
        const savedHandle = await idbGet(KEY_LINKED_HANDLE).catch(() => undefined);
        if (savedHandle) {
            this.handle = savedHandle;
            this.mode = "file";
            try {
                const perm = await savedHandle.queryPermission({ mode: "read" });
                if (perm === "granted") {
                    await this.openFromHandle(SQL, savedHandle);
                    this.needsReconnect = false;
                    return this.getState();
                }
            }
            catch {
                // Fall through to reconnect state so user can re-authorize or switch back.
            }
            this.needsReconnect = true;
            return this.getState();
        }
        const storedBytes = await idbGet(KEY_DEFAULT_DB);
        this.db = new VaultDb(SQL, storedBytes);
        this.mode = "browser";
        this.handle = null;
        this.needsReconnect = false;
        return this.getState();
    }
    async openFromHandle(SQL, handle) {
        assertSqliteExtension(handle.name);
        const file = await handle.getFile();
        const bytes = new Uint8Array(await file.arrayBuffer());
        const nextDb = new VaultDb(SQL, bytes);
        const prevDb = this.db;
        this.db = nextDb;
        prevDb?.close();
    }
    requireDb() {
        if (this.needsReconnect && this.handle) {
            throw new Error(`Click "Reconnect file" to reopen "${this.handle.name}".`);
        }
        if (!this.db) {
            throw new Error("SQLite database is not ready yet.");
        }
        return this.db;
    }
    async persist(bytes) {
        if (this.mode === "file" && this.handle) {
            await writeDiskFile(this.handle, bytes);
        }
        else {
            await idbSet(KEY_DEFAULT_DB, bytes);
        }
    }
    list(query = "") {
        return this.requireDb().list(query);
    }
    get(id) {
        return this.requireDb().get(id);
    }
    async create(label, encryption) {
        const db = this.requireDb();
        const prevBytes = db.exportBytes();
        const record = db.create(label, encryption);
        try {
            await this.persist(db.exportBytes());
        }
        catch (e) {
            const SQL = await this.ensureSql();
            db.close();
            this.db = new VaultDb(SQL, prevBytes);
            throw e;
        }
        return record;
    }
    async remove(id) {
        const db = this.requireDb();
        const prevBytes = db.exportBytes();
        const deleted = db.remove(id);
        if (!deleted)
            return false;
        try {
            await this.persist(db.exportBytes());
        }
        catch (e) {
            const SQL = await this.ensureSql();
            db.close();
            this.db = new VaultDb(SQL, prevBytes);
            throw e;
        }
        return true;
    }
    exportBytes() {
        return this.requireDb().exportBytes();
    }
    async reconnectLinkedFile() {
        if (!this.handle)
            throw new Error("No linked SQLite file to reconnect.");
        const SQL = await this.ensureSql();
        const perm = await this.handle.requestPermission({ mode: "readwrite" });
        if (perm !== "granted") {
            throw new Error(`Permission denied for "${this.handle.name}".`);
        }
        await this.openFromHandle(SQL, this.handle);
        this.mode = "file";
        this.needsReconnect = false;
        return this.getState();
    }
    async openDiskFile() {
        if (!window.showOpenFilePicker) {
            throw new Error("Your browser does not support linking local files. Use Import .db instead.");
        }
        const [handle] = await window.showOpenFilePicker({
            multiple: false,
            excludeAcceptAllOption: true,
            types: PICKER_TYPES,
        });
        const SQL = await this.ensureSql();
        assertSqliteExtension(handle.name);
        const file = await handle.getFile();
        const bytes = new Uint8Array(await file.arrayBuffer());
        const nextDb = new VaultDb(SQL, bytes); // Validates header and schema before switching.
        await idbSet(KEY_LINKED_HANDLE, handle);
        const prevDb = this.db;
        this.db = nextDb;
        this.handle = handle;
        this.mode = "file";
        this.needsReconnect = false;
        prevDb?.close();
        return this.getState();
    }
    async saveAndLinkDiskFile() {
        if (!window.showSaveFilePicker) {
            throw new Error("Your browser does not support linking local files. Use Export .db instead.");
        }
        const db = this.requireDb();
        const handle = await window.showSaveFilePicker({
            suggestedName: this.handle?.name || "vault.db",
            excludeAcceptAllOption: true,
            types: PICKER_TYPES,
        });
        assertSqliteExtension(handle.name);
        const bytes = db.exportBytes();
        await writeDiskFile(handle, bytes);
        await idbSet(KEY_LINKED_HANDLE, handle);
        this.handle = handle;
        this.mode = "file";
        this.needsReconnect = false;
        return this.getState();
    }
    async importFileIntoBrowser(file) {
        assertSqliteExtension(file.name);
        const SQL = await this.ensureSql();
        const bytes = new Uint8Array(await file.arrayBuffer());
        const nextDb = new VaultDb(SQL, bytes); // Validates header and schema first.
        await idbSet(KEY_DEFAULT_DB, nextDb.exportBytes());
        await idbDelete(KEY_LINKED_HANDLE);
        const prevDb = this.db;
        this.db = nextDb;
        this.handle = null;
        this.mode = "browser";
        this.needsReconnect = false;
        prevDb?.close();
        return this.getState();
    }
    async useBrowserStorage() {
        const SQL = await this.ensureSql();
        const storedBytes = await idbGet(KEY_DEFAULT_DB);
        const nextDb = new VaultDb(SQL, storedBytes);
        await idbDelete(KEY_LINKED_HANDLE);
        const prevDb = this.db;
        this.db = nextDb;
        this.handle = null;
        this.mode = "browser";
        this.needsReconnect = false;
        prevDb?.close();
        return this.getState();
    }
}
