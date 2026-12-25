import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { validateDbPath } from "./config.mjs";

export const MAX_LABEL_LENGTH = 200;
const MIN_VLT2_BYTES = 4 + 12 + 16; // magic(4) + iv(12) + GCM tag(16)
const VLTQ_VERSION = 1;
const VLTQ_SUITE_XWING = 1;
const XWING_CT_LEN = 1120;
const VLTQ_HEADER_LEN = 4 + 1 + 1 + 2 + XWING_CT_LEN + 12;
const MIN_VLTQ_BYTES = VLTQ_HEADER_LEN + MIN_VLT2_BYTES + 16;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const CONTROL_CHARS_RE = /[\x00-\x1F\x7F]/;
const SQLITE_MAGIC = Buffer.from("SQLite format 3\0", "latin1");
const EXPECTED_COLUMNS = ["id", "label", "encryption", "encrypted_at"];

export function validateLabel(label) {
  if (typeof label !== "string") throw new Error("Label must be a string.");
  const trimmed = label.trim();
  if (!trimmed) throw new Error("Enter a label.");
  if (trimmed.length > MAX_LABEL_LENGTH) {
    throw new Error(`Label must be at most ${MAX_LABEL_LENGTH} characters.`);
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    throw new Error("Label must not contain control characters.");
  }
  return trimmed;
}

export function validateVlt2Payload(encryption) {
  if (typeof encryption !== "string") {
    throw new Error("Encrypted payload must be a Base64 string.");
  }
  const compact = encryption.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact)) {
    throw new Error("Encrypted payload is not valid Base64.");
  }
  const bytes = Buffer.from(compact, "base64");
  if (bytes.toString("base64") !== compact) {
    throw new Error("Encrypted payload is not valid canonical Base64.");
  }
  const magic = bytes.subarray(0, 4).toString("latin1");
  if (magic === "VLT1") {
    throw new Error("Legacy VLT1 payloads embed a salt and cannot be stored in SQLite.");
  }
  if (magic === "VLT3") {
    throw new Error("Legacy VLT3 payloads cannot be stored in the new schema.");
  }
  if (magic !== "VLT2" || bytes.length < MIN_VLT2_BYTES) {
    throw new Error("Only VLT2 salt-free encrypted payloads can be stored.");
  }
  return compact;
}

export function validateVaultPayload(encryption) {
  if (typeof encryption !== "string") {
    throw new Error("Encrypted payload must be a Base64 string.");
  }
  const compact = encryption.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact)) {
    throw new Error("Encrypted payload is not valid Base64.");
  }
  const bytes = Buffer.from(compact, "base64");
  if (bytes.toString("base64") !== compact) {
    throw new Error("Encrypted payload is not valid canonical Base64.");
  }
  const magic = bytes.subarray(0, 4).toString("latin1");
  if (magic === "VLT1") {
    throw new Error("Legacy VLT1 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  }
  if (magic === "VLT2") {
    throw new Error("Standalone VLT2 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  }
  if (magic === "VLT3") {
    throw new Error("Legacy VLT3 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  }
  if (magic === "VLTQ") {
    if (bytes.length < MIN_VLTQ_BYTES) {
      throw new Error("Truncated VLTQ post-quantum encrypted payload.");
    }
    const version = bytes[4];
    const suite = bytes[5];
    const kemCtLen = (bytes[6] << 8) | bytes[7];
    if (version !== VLTQ_VERSION || suite !== VLTQ_SUITE_XWING || kemCtLen !== XWING_CT_LEN) {
      throw new Error("Unsupported VLTQ version or cipher suite.");
    }
    return compact;
  }
  throw new Error("Only VLTQ (post-quantum layered) salt-free encrypted payloads can be stored.");
}

export function verifySqliteHeader(bytes) {
  if (bytes.length === 0) return;
  if (bytes.length < SQLITE_MAGIC.length || !SQLITE_MAGIC.equals(bytes.subarray(0, SQLITE_MAGIC.length))) {
    throw new Error("The file is not a valid SQLite 3 database.");
  }
}

function escapeLike(value) {
  return value.replace(/[\\%_]/g, "\\$&");
}

function openAndVerifyVaultDb(filePath) {
  if (fs.existsSync(filePath)) {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      throw new Error("The specified SQLite path is not a file.");
    }
    if (stat.size > 0) {
      const fd = fs.openSync(filePath, "r");
      try {
        const header = Buffer.alloc(SQLITE_MAGIC.length);
        const bytesRead = fs.readSync(fd, header, 0, SQLITE_MAGIC.length, 0);
        verifySqliteHeader(header.subarray(0, bytesRead));
      } finally {
        fs.closeSync(fd);
      }
    }
  } else {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  }

  let db;
  try {
    db = new DatabaseSync(filePath);
  } catch {
    throw new Error("Could not open the SQLite database file.");
  }

  try {
    // Use DELETE journal mode so the database is always contained in a single .db file.
    db.exec(`
      PRAGMA journal_mode = DELETE;
      CREATE TABLE IF NOT EXISTS encryptions (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        label        TEXT    NOT NULL CHECK (length(trim(label)) > 0 AND length(label) <= ${MAX_LABEL_LENGTH}),
        encryption   TEXT    NOT NULL CHECK (length(encryption) >= 44),
        encrypted_at TEXT    NOT NULL
      );
    `);
    const cols = db.prepare("PRAGMA table_info(encryptions)").all().map((r) => String(r.name));
    if (
      cols.length !== EXPECTED_COLUMNS.length ||
      EXPECTED_COLUMNS.some((col, i) => cols[i] !== col)
    ) {
      throw new Error("Existing 'encryptions' table does not match Vault's salt-free schema.");
    }
    return db;
  } catch (err) {
    db.close();
    throw err;
  }
}

export class ServerVaultDb {
  constructor(config) {
    this.config = config;
    this.dbPath = validateDbPath(config.dbPath, config.protectedPaths);
    this.db = openAndVerifyVaultDb(this.dbPath);
  }

  getInfo() {
    const exists = fs.existsSync(this.dbPath);
    const fileSizeBytes = exists ? fs.statSync(this.dbPath).size : 0;
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM encryptions").get();
    return {
      mode: "local",
      dbPath: this.dbPath,
      exists,
      fileSizeBytes,
      recordCount: Number(row?.cnt ?? 0),
      canChangePath: true,
    };
  }

  list(query = "") {
    const trimmed = typeof query === "string" ? query.trim() : "";
    const rows = trimmed
      ? this.db
          .prepare(
            "SELECT id, label, encrypted_at FROM encryptions WHERE label LIKE ? ESCAPE '\\' ORDER BY id DESC"
          )
          .all(`%${escapeLike(trimmed)}%`)
      : this.db
          .prepare("SELECT id, label, encrypted_at FROM encryptions ORDER BY id DESC")
          .all();
    return rows.map((row) => ({
      id: Number(row.id),
      label: String(row.label),
      encrypted_at: String(row.encrypted_at),
    }));
  }

  get(id) {
    const row = this.db
      .prepare("SELECT id, label, encryption, encrypted_at FROM encryptions WHERE id = ?")
      .get(id);
    if (!row) return undefined;
    return {
      id: Number(row.id),
      label: String(row.label),
      encryption: String(row.encryption),
      encrypted_at: String(row.encrypted_at),
    };
  }

  create(label, encryption) {
    const validLabel = validateLabel(label);
    const validEncryption = validateVaultPayload(encryption);
    const encryptedAt = new Date().toISOString();
    const result = this.db
      .prepare("INSERT INTO encryptions (label, encryption, encrypted_at) VALUES (?, ?, ?)")
      .run(validLabel, validEncryption, encryptedAt);
    return {
      id: Number(result.lastInsertRowid),
      label: validLabel,
      encryption: validEncryption,
      encrypted_at: encryptedAt,
    };
  }

  remove(id) {
    const result = this.db.prepare("DELETE FROM encryptions WHERE id = ?").run(id);
    return Number(result.changes) > 0;
  }

  exportBytes() {
    // Ensure all pages are flushed; with DELETE journal mode the file is self-contained.
    const tmpDir = fs.mkdtempSync(path.join(path.dirname(this.dbPath), ".vault-export-"));
    const tmpFile = path.join(tmpDir, "export.db");
    try {
      if (!/^[\w:\\/. -]+$/.test(tmpFile) || tmpFile.includes("'")) {
        throw new Error("Invalid temporary export path.");
      }
      const escaped = tmpFile.replace(/'/g, "''");
      this.db.exec(`VACUUM INTO '${escaped}'`);
      return fs.readFileSync(tmpFile);
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // ignore cleanup error
      }
    }
  }

  setDbPath(rawNewPath, { copyCurrent = false } = {}) {
    const nextPath = validateDbPath(rawNewPath, this.config.protectedPaths);
    if (nextPath.toLowerCase() === this.dbPath.toLowerCase()) {
      return this.getInfo();
    }

    fs.mkdirSync(path.dirname(nextPath), { recursive: true });
    let createdFromCopy = false;

    if (copyCurrent) {
      if (fs.existsSync(nextPath)) {
        throw new Error("Target file already exists. Uncheck 'Copy current database' to open it, or choose a new file name.");
      }
      const snapshot = this.exportBytes();
      const tmpTarget = `${nextPath}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmpTarget, snapshot);
      try {
        fs.renameSync(tmpTarget, nextPath);
        createdFromCopy = true;
      } catch (err) {
        try {
          fs.unlinkSync(tmpTarget);
        } catch {
          // ignore
        }
        throw err;
      }
    }

    let nextDb;
    try {
      nextDb = openAndVerifyVaultDb(nextPath);
    } catch (err) {
      if (createdFromCopy) {
        try {
          fs.unlinkSync(nextPath);
        } catch {
          // ignore
        }
      }
      throw err;
    }

    const prevDb = this.db;
    const prevPath = this.dbPath;
    this.db = nextDb;
    this.dbPath = nextPath;
    try {
      this.config.saveDbPath(nextPath);
    } catch (err) {
      // Roll back active handle if config cannot be persisted.
      this.db = prevDb;
      this.dbPath = prevPath;
      nextDb.close();
      throw err;
    }
    prevDb.close();
    return this.getInfo();
  }

  importBytes(rawBytes) {
    const bytes = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
    if (bytes.length === 0) {
      throw new Error("Uploaded file is empty.");
    }
    verifySqliteHeader(bytes);

    const dbDir = path.dirname(this.dbPath);
    fs.mkdirSync(dbDir, { recursive: true });
    const tmpFile = path.join(dbDir, `.vault-import-${process.pid}-${Date.now()}.db`);
    fs.writeFileSync(tmpFile, bytes);

    let probe;
    try {
      probe = openAndVerifyVaultDb(tmpFile);
      probe.close();
      probe = null;
    } catch (err) {
      try {
        probe?.close();
      } catch {
        // ignore
      }
      try {
        fs.unlinkSync(tmpFile);
      } catch {
        // ignore
      }
      throw err;
    }

    // Back up current DB before replacing it.
    let backupPath = null;
    if (fs.existsSync(this.dbPath)) {
      const backupDir = this.config.backupDir || path.join(dbDir, "backups");
      fs.mkdirSync(backupDir, { recursive: true });
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      backupPath = path.join(backupDir, `vault-pre-import-${stamp}.db`);
      fs.writeFileSync(backupPath, this.exportBytes());
    }

    const prevPath = this.dbPath;
    this.db.close();
    try {
      fs.renameSync(tmpFile, prevPath);
      this.db = openAndVerifyVaultDb(prevPath);
    } catch (err) {
      try {
        fs.unlinkSync(tmpFile);
      } catch {
        // ignore
      }
      if (backupPath && fs.existsSync(backupPath)) {
        fs.copyFileSync(backupPath, prevPath);
      }
      this.db = openAndVerifyVaultDb(prevPath);
      throw err;
    }

    return { ...this.getInfo(), backupPath };
  }

  close() {
    this.db.close();
  }
}
