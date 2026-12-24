export const MAX_LABEL_LENGTH = 200;
const MIN_VLT2_BYTES = 4 + 12 + 16; // magic(4) + iv(12) + GCM tag(16)
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const CONTROL_CHARS_RE = /[\x00-\x1F\x7F]/;
const SQLITE_MAGIC = new TextEncoder().encode("SQLite format 3\0");
const EXPECTED_COLUMNS = ["id", "label", "encryption", "encrypted_at"];
export function validateLabel(label) {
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
function bytesToBase64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000)
        s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
}
export function validateVlt2Payload(encryption) {
    if (typeof encryption !== "string")
        throw new Error("Encrypted payload must be a Base64 string.");
    const compact = encryption.replace(/\s+/g, "");
    if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact))
        throw new Error("Encrypted payload is not valid Base64.");
    let bytes;
    try {
        bytes = Uint8Array.from(atob(compact), c => c.charCodeAt(0));
    }
    catch {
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
export function verifySqliteBytes(bytes) {
    if (bytes.length === 0)
        return;
    if (bytes.length < SQLITE_MAGIC.length || SQLITE_MAGIC.some((b, i) => bytes[i] !== b)) {
        throw new Error("The selected file is not a valid SQLite 3 database.");
    }
}
function escapeLike(value) {
    return value.replace(/[\\%_]/g, "\\$&");
}
export class VaultDb {
    db;
    constructor(SQL, initialBytes) {
        if (initialBytes && initialBytes.length > 0) {
            verifySqliteBytes(initialBytes);
        }
        try {
            this.db = new SQL.Database(initialBytes && initialBytes.length > 0 ? initialBytes : undefined);
        }
        catch {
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
        }
        catch (e) {
            this.db.close();
            throw e;
        }
    }
    verifySchema() {
        const stmt = this.db.prepare("PRAGMA table_info(encryptions)");
        const cols = [];
        try {
            while (stmt.step()) {
                const row = stmt.getAsObject();
                cols.push(String(row.name));
            }
        }
        finally {
            stmt.free();
        }
        if (cols.length !== EXPECTED_COLUMNS.length ||
            EXPECTED_COLUMNS.some((col, i) => cols[i] !== col)) {
            throw new Error("Existing 'encryptions' table does not match Vault's salt-free schema.");
        }
    }
    list(query = "") {
        const trimmed = query.trim();
        const sql = trimmed
            ? "SELECT id, label, encrypted_at FROM encryptions WHERE label LIKE ? ESCAPE '\\' ORDER BY id DESC"
            : "SELECT id, label, encrypted_at FROM encryptions ORDER BY id DESC";
        const stmt = this.db.prepare(sql);
        const out = [];
        try {
            if (trimmed)
                stmt.bind([`%${escapeLike(trimmed)}%`]);
            while (stmt.step()) {
                const row = stmt.getAsObject();
                out.push({
                    id: Number(row.id),
                    label: String(row.label),
                    encrypted_at: String(row.encrypted_at),
                });
            }
        }
        finally {
            stmt.free();
        }
        return out;
    }
    get(id) {
        const stmt = this.db.prepare("SELECT id, label, encryption, encrypted_at FROM encryptions WHERE id = ?");
        try {
            stmt.bind([id]);
            if (!stmt.step())
                return undefined;
            const row = stmt.getAsObject();
            return {
                id: Number(row.id),
                label: String(row.label),
                encryption: String(row.encryption),
                encrypted_at: String(row.encrypted_at),
            };
        }
        finally {
            stmt.free();
        }
    }
    create(label, encryption) {
        const validLabel = validateLabel(label);
        const validEncryption = validateVlt2Payload(encryption);
        const encryptedAt = new Date().toISOString();
        this.db.run("INSERT INTO encryptions (label, encryption, encrypted_at) VALUES (?, ?, ?)", [validLabel, validEncryption, encryptedAt]);
        const stmt = this.db.prepare("SELECT last_insert_rowid() AS id");
        let id = 0;
        try {
            if (stmt.step())
                id = Number(stmt.getAsObject().id);
        }
        finally {
            stmt.free();
        }
        return {
            id,
            label: validLabel,
            encryption: validEncryption,
            encrypted_at: encryptedAt,
        };
    }
    remove(id) {
        this.db.run("DELETE FROM encryptions WHERE id = ?", [id]);
        return this.db.getRowsModified() > 0;
    }
    exportBytes() {
        return new Uint8Array(this.db.export());
    }
    close() {
        this.db.close();
    }
}
