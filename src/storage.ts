import type { Bytes } from "./crypto.js";
import { VaultDb, type SavedRecord, type SavedSummary, type SqlJsStatic } from "./db.js";

type PermissionMode = "read" | "readwrite";
type PermissionResult = "granted" | "denied" | "prompt";

interface WritableStreamLike {
  write(data: Bytes): Promise<void>;
  close(): Promise<void>;
}

interface DiskFileHandle {
  readonly name: string;
  getFile(): Promise<File>;
  createWritable(): Promise<WritableStreamLike>;
  queryPermission(descriptor?: { mode?: PermissionMode }): Promise<PermissionResult>;
  requestPermission(descriptor?: { mode?: PermissionMode }): Promise<PermissionResult>;
}

interface PickerAccept {
  description: string;
  accept: Record<string, string[]>;
}

type SqlJsInit = (config?: { locateFile?: (file: string) => string }) => Promise<SqlJsStatic>;

declare global {
  interface Window {
    initSqlJs?: SqlJsInit;
    showOpenFilePicker?: (options?: {
      multiple?: boolean;
      excludeAcceptAllOption?: boolean;
      types?: PickerAccept[];
    }) => Promise<DiskFileHandle[]>;
    showSaveFilePicker?: (options?: {
      suggestedName?: string;
      excludeAcceptAllOption?: boolean;
      types?: PickerAccept[];
    }) => Promise<DiskFileHandle>;
  }
}

export interface StorageState {
  mode: "browser" | "file";
  fileName: string | null;
  needsReconnect: boolean;
  supportsFilePicker: boolean;
}

const IDB_NAME = "vault-sqlite-v1";
const IDB_STORE = "state";
const KEY_DEFAULT_DB = "default-db";
const KEY_LINKED_HANDLE = "linked-handle";
const SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
const PICKER_TYPES: PickerAccept[] = [
  {
    description: "SQLite database",
    accept: { "application/vnd.sqlite3": [".db", ".sqlite", ".sqlite3"] },
  },
];

function openIdb(): Promise<IDBDatabase> {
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

async function idbGet<T>(key: string): Promise<T | undefined> {
  const idb = await openIdb();
  try {
    return await new Promise<T | undefined>((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result as T | undefined);
      req.onerror = () => reject(req.error ?? new Error("Could not read browser storage."));
    });
  } finally {
    idb.close();
  }
}

async function idbSet(key: string, value: unknown): Promise<void> {
  const idb = await openIdb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not write browser storage."));
    });
  } finally {
    idb.close();
  }
}

async function idbDelete(key: string): Promise<void> {
  const idb = await openIdb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not update browser storage."));
    });
  } finally {
    idb.close();
  }
}

function assertSqliteExtension(fileName: string): void {
  if (!SQLITE_EXT_RE.test(fileName)) {
    throw new Error("SQLite file name must end with .db, .sqlite, or .sqlite3.");
  }
}

async function writeDiskFile(handle: DiskFileHandle, bytes: Bytes): Promise<void> {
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

export function supportsFilePicker(): boolean {
  return (
    typeof window.showOpenFilePicker === "function" &&
    typeof window.showSaveFilePicker === "function"
  );
}

export class VaultStorage {
  private sql: SqlJsStatic | null = null;
  private db: VaultDb | null = null;
  private mode: "browser" | "file" = "browser";
  private handle: DiskFileHandle | null = null;
  private needsReconnect = false;

  private async ensureSql(): Promise<SqlJsStatic> {
    if (this.sql) return this.sql;
    if (typeof window.initSqlJs !== "function") {
      throw new Error("SQLite engine failed to load (vendor/sql-wasm-browser.js).");
    }
    this.sql = await window.initSqlJs({
      locateFile: () => "vendor/sql-wasm-browser.wasm",
    });
    return this.sql;
  }

  getState(): StorageState {
    return {
      mode: this.mode,
      fileName: this.handle ? this.handle.name : null,
      needsReconnect: this.needsReconnect,
      supportsFilePicker: supportsFilePicker(),
    };
  }

  async init(): Promise<StorageState> {
    const SQL = await this.ensureSql();
    const savedHandle = await idbGet<DiskFileHandle>(KEY_LINKED_HANDLE).catch(() => undefined);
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
      } catch {
        // Fall through to reconnect state so user can re-authorize or switch back.
      }
      this.needsReconnect = true;
      return this.getState();
    }

    const storedBytes = await idbGet<Uint8Array>(KEY_DEFAULT_DB);
    this.db = new VaultDb(SQL, storedBytes);
    this.mode = "browser";
    this.handle = null;
    this.needsReconnect = false;
    return this.getState();
  }

  private async openFromHandle(SQL: SqlJsStatic, handle: DiskFileHandle): Promise<void> {
    assertSqliteExtension(handle.name);
    const file = await handle.getFile();
    const bytes = new Uint8Array(await file.arrayBuffer());
    const nextDb = new VaultDb(SQL, bytes);
    const prevDb = this.db;
    this.db = nextDb;
    prevDb?.close();
  }

  private requireDb(): VaultDb {
    if (this.needsReconnect && this.handle) {
      throw new Error(`Click "Reconnect file" to reopen "${this.handle.name}".`);
    }
    if (!this.db) {
      throw new Error("SQLite database is not ready yet.");
    }
    return this.db;
  }

  private async persist(bytes: Bytes): Promise<void> {
    if (this.mode === "file" && this.handle) {
      await writeDiskFile(this.handle, bytes);
    } else {
      await idbSet(KEY_DEFAULT_DB, bytes);
    }
  }

  list(query = ""): SavedSummary[] {
    return this.requireDb().list(query);
  }

  get(id: number): SavedRecord | undefined {
    return this.requireDb().get(id);
  }

  async create(label: string, encryption: string): Promise<SavedRecord> {
    const db = this.requireDb();
    const prevBytes = db.exportBytes();
    const record = db.create(label, encryption);
    try {
      await this.persist(db.exportBytes());
    } catch (e) {
      const SQL = await this.ensureSql();
      db.close();
      this.db = new VaultDb(SQL, prevBytes);
      throw e;
    }
    return record;
  }

  async remove(id: number): Promise<boolean> {
    const db = this.requireDb();
    const prevBytes = db.exportBytes();
    const deleted = db.remove(id);
    if (!deleted) return false;
    try {
      await this.persist(db.exportBytes());
    } catch (e) {
      const SQL = await this.ensureSql();
      db.close();
      this.db = new VaultDb(SQL, prevBytes);
      throw e;
    }
    return true;
  }

  exportBytes(): Bytes {
    return this.requireDb().exportBytes();
  }

  async reconnectLinkedFile(): Promise<StorageState> {
    if (!this.handle) throw new Error("No linked SQLite file to reconnect.");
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

  async openDiskFile(): Promise<StorageState> {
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

  async saveAndLinkDiskFile(): Promise<StorageState> {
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

  async importFileIntoBrowser(file: File): Promise<StorageState> {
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

  async useBrowserStorage(): Promise<StorageState> {
    const SQL = await this.ensureSql();
    const storedBytes = await idbGet<Uint8Array>(KEY_DEFAULT_DB);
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
