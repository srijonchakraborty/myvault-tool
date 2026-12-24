import type { Bytes } from "./crypto.js";

export interface SavedSummary {
  id: number;
  label: string;
  encrypted_at: string;
}

export interface SavedRecord extends SavedSummary {
  encryption: string;
}

export interface SqlJsStatement {
  bind(params?: (string | number | null | Uint8Array)[]): boolean;
  step(): boolean;
  getAsObject(): Record<string, unknown>;
  free(): boolean;
}

export interface SqlJsDatabase {
  run(sql: string, params?: (string | number | null | Uint8Array)[]): SqlJsDatabase;
  prepare(sql: string): SqlJsStatement;
  getRowsModified(): number;
  export(): Uint8Array;
  close(): void;
}

export interface SqlJsStatic {
  Database: new (data?: ArrayLike<number> | null) => SqlJsDatabase;
}

export const MAX_LABEL_LENGTH = 200;
const MIN_VLT2_BYTES = 4 + 12 + 16; // magic(4) + iv(12) + GCM tag(16)
const VLTQ_VERSION = 1;
const VLTQ_SUITE_XWING = 1;
const XWING_CT_LEN = 1120;
const VLTQ_HEADER_LEN = 4 + 1 + 1 + 2 + XWING_CT_LEN + 12;
const MIN_VLTQ_BYTES = VLTQ_HEADER_LEN + MIN_VLT2_BYTES + 16;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const CONTROL_CHARS_RE = /[\x00-\x1F\x7F]/;
const SQLITE_MAGIC = new TextEncoder().encode("SQLite format 3\0");
const EXPECTED_COLUMNS = ["id", "label", "encryption", "encrypted_at"];

export function validateLabel(label: unknown): string {
  if (typeof label !== "string")
    throw new Error("Label must be a string.");
  const trimmed = label.trim();
  if (!trimmed)
    throw new Error("Enter a label.");
  if (trimmed.length > MAX_LABEL_LENGTH)
    throw new Error(`Label must be at most ${MAX_LABEL_LENGTH} characters.`);
  if (CONTROL_CHARS_RE.test(trimmed))
    throw new Error("Label must not contain control characters.");
  return trimmed;
}

function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function validateVlt2Payload(encryption: unknown): string {
  if (typeof encryption !== "string")
    throw new Error("Encrypted payload must be a Base64 string.");
  const compact = encryption.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact))
    throw new Error("Encrypted payload is not valid Base64.");
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(atob(compact), c => c.charCodeAt(0));
  } catch {
    throw new Error("Encrypted payload is not valid Base64.");
  }
  if (bytesToBase64(bytes) !== compact)
    throw new Error("Encrypted payload is not valid canonical Base64.");
  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic === "VLT1")
    throw new Error("Legacy VLT1 payloads embed a salt and cannot be stored in SQLite.");
  if (magic === "VLT3")
    throw new Error("Legacy VLT3 payloads cannot be stored in the new schema.");
  if (magic !== "VLT2" || bytes.length < MIN_VLT2_BYTES)
    throw new Error("Only VLT2 salt-free encrypted payloads can be stored.");
  return compact;
}

export function validateVaultPayload(encryption: unknown): string {
  if (typeof encryption !== "string")
    throw new Error("Encrypted payload must be a Base64 string.");
  const compact = encryption.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact))
    throw new Error("Encrypted payload is not valid Base64.");
  let bytes: Uint8Array;
  try {
    bytes = Uint8Array.from(atob(compact), c => c.charCodeAt(0));
  } catch {
    throw new Error("Encrypted payload is not valid Base64.");
  }
  if (bytesToBase64(bytes) !== compact)
    throw new Error("Encrypted payload is not valid canonical Base64.");
  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic === "VLT1")
    throw new Error("Legacy VLT1 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLT2")
    throw new Error("Standalone VLT2 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLT3")
    throw new Error("Legacy VLT3 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLTQ") {
    if (bytes.length < MIN_VLTQ_BYTES)
      throw new Error("Truncated VLTQ post-quantum encrypted payload.");
    const version = bytes[4];
    const suite = bytes[5];
    const kemCtLen = (bytes[6] << 8) | bytes[7];
    if (version !== VLTQ_VERSION || suite !== VLTQ_SUITE_XWING || kemCtLen !== XWING_CT_LEN)
      throw new Error("Unsupported VLTQ version or cipher suite.");
    return compact;
  }
  throw new Error("Only VLTQ (post-quantum layered) salt-free encrypted payloads can be stored.");
}

export function verifySqliteBytes(bytes: Uint8Array): void {
  if (bytes.length === 0) return;
  if (bytes.length < SQLITE_MAGIC.length || SQLITE_MAGIC.some((b, i) => bytes[i] !== b)) {
    throw new Error("The selected file is not a valid SQLite 3 database.");
  }
}

function escapeLike(value: string): string {
  return value.replace(/[\\%_]/g, "\\$&");
}

export class VaultDb {
  private readonly db: SqlJsDatabase;

  constructor(SQL: SqlJsStatic, initialBytes?: Uint8Array) {
    if (initialBytes && initialBytes.length > 0) {
      verifySqliteBytes(initialBytes);
    }
    try {
      this.db = new SQL.Database(initialBytes && initialBytes.length > 0 ? initialBytes : undefined);
    } catch {
      throw new Error("Could not open the selected SQLite database.");
    }

    try {
      // Only label, salt-free VLT2 ciphertext, and encryption date are stored.
      // Salt and password/private key are intentionally absent from the schema.
      this.db.run(`
        CREATE TABLE IF NOT EXISTS encryptions (
          id           INTEGER PRIMARY KEY AUTOINCREMENT,
          label        TEXT    NOT NULL CHECK (length(trim(label)) > 0 AND length(label) <= ${MAX_LABEL_LENGTH}),
          encryption   TEXT    NOT NULL CHECK (length(encryption) >= 44),
          encrypted_at TEXT    NOT NULL
        );
      `);
      this.verifySchema();
    } catch (e) {
      this.db.close();
      throw e;
    }
  }

  private verifySchema(): void {
    const stmt = this.db.prepare("PRAGMA table_info(encryptions)");
    const cols: string[] = [];
    try {
      while (stmt.step()) {
        const row = stmt.getAsObject();
        cols.push(String(row.name));
      }
    } finally {
      stmt.free();
    }
    if (
      cols.length !== EXPECTED_COLUMNS.length ||
      EXPECTED_COLUMNS.some((col, i) => cols[i] !== col)
    ) {
      throw new Error("Existing 'encryptions' table does not match Vault's salt-free schema.");
    }
  }

  list(query = ""): SavedSummary[] {
    const trimmed = query.trim();
    const sql = trimmed
      ? "SELECT id, label, encrypted_at FROM encryptions WHERE label LIKE ? ESCAPE '\\' ORDER BY id DESC"
      : "SELECT id, label, encrypted_at FROM encryptions ORDER BY id DESC";
    const stmt = this.db.prepare(sql);
    const out: SavedSummary[] = [];
    try {
      if (trimmed) stmt.bind([`%${escapeLike(trimmed)}%`]);
      while (stmt.step()) {
        const row = stmt.getAsObject();
        out.push({
          id: Number(row.id),
          label: String(row.label),
          encrypted_at: String(row.encrypted_at),
        });
      }
    } finally {
      stmt.free();
    }
    return out;
  }

  get(id: number): SavedRecord | undefined {
    const stmt = this.db.prepare(
      "SELECT id, label, encryption, encrypted_at FROM encryptions WHERE id = ?"
    );
    try {
      stmt.bind([id]);
      if (!stmt.step()) return undefined;
      const row = stmt.getAsObject();
      return {
        id: Number(row.id),
        label: String(row.label),
        encryption: String(row.encryption),
        encrypted_at: String(row.encrypted_at),
      };
    } finally {
      stmt.free();
    }
  }

  create(label: string, encryption: string): SavedRecord {
    const validLabel = validateLabel(label);
    const validEncryption = validateVaultPayload(encryption);
    const encryptedAt = new Date().toISOString();
    this.db.run(
      "INSERT INTO encryptions (label, encryption, encrypted_at) VALUES (?, ?, ?)",
      [validLabel, validEncryption, encryptedAt]
    );
    const stmt = this.db.prepare("SELECT last_insert_rowid() AS id");
    let id = 0;
    try {
      if (stmt.step()) id = Number(stmt.getAsObject().id);
    } finally {
      stmt.free();
    }
    return {
      id,
      label: validLabel,
      encryption: validEncryption,
      encrypted_at: encryptedAt,
    };
  }

  remove(id: number): boolean {
    this.db.run("DELETE FROM encryptions WHERE id = ?", [id]);
    return this.db.getRowsModified() > 0;
  }

  exportBytes(): Bytes {
    return new Uint8Array(this.db.export());
  }

  close(): void {
    this.db.close();
  }
}
