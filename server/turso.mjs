import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createClient } from "@libsql/client";
import {
  hashPassword,
  verifyPassword,
  validateUsername,
  validateNewPassword,
} from "./auth.mjs";
import {
  MAX_LABEL_LENGTH,
  validateLabel,
  validateVaultPayload,
  verifySqliteHeader,
} from "./db.mjs";

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 5 * 60 * 1000; // 5 minutes
const LOGIN_RATE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_RATE_MAX = 20;
const EXPECTED_COLUMNS = ["id", "label", "encryption", "encrypted_at"];
const DUMMY_HASH = `scrypt$16384$8$1$${Buffer.alloc(16, 0x42).toString("base64")}$${Buffer.alloc(64, 0x24).toString("base64")}`;

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function escapeLike(value) {
  return value.replace(/[\\%_]/g, "\\$&");
}

function sanitizeDbLabel(url) {
  if (!url) return "Turso (cloud SQLite)";
  if (url.startsWith("file:")) return "libSQL (file)";
  try {
    const parsed = new URL(url.replace(/^libsql:/i, "https:"));
    return `Turso (${parsed.hostname})`;
  } catch {
    return "Turso (cloud SQLite)";
  }
}

export class SetupRequiredError extends Error {
  constructor(message) {
    super(message);
    this.name = "SetupRequiredError";
    this.statusCode = 503;
  }
}

export class TursoVaultStore {
  constructor(options = {}) {
    const url = String(options.url || process.env.TURSO_DATABASE_URL || "").trim();
    if (!url) {
      throw new SetupRequiredError("TURSO_DATABASE_URL is not configured.");
    }
    const authToken = options.authToken ?? process.env.TURSO_AUTH_TOKEN;
    const isRemote = /^(libsql|https?|wss?):/i.test(url);
    if (isRemote && !authToken) {
      throw new SetupRequiredError("TURSO_AUTH_TOKEN is not configured.");
    }

    this.url = url;
    this.dbLabel = sanitizeDbLabel(url);
    this.initialUser = options.initialUser || process.env.VAULT_INITIAL_USER || "admin";
    this.initialPassword = options.initialPassword ?? process.env.VAULT_INITIAL_PASSWORD ?? "";
    this.sessionTtlMs = options.sessionTtlMs || SESSION_TTL_MS;
    this.now = options.now || (() => Date.now());
    this.client = createClient(authToken ? { url, authToken } : { url });
    this.initPromise = null;
  }

  async ensureInitialized() {
    if (!this.initPromise) {
      this.initPromise = this._initialize().catch((err) => {
        this.initPromise = null;
        throw err;
      });
    }
    return this.initPromise;
  }

  async _initialize() {
    await this.client.batch(
      [
        `CREATE TABLE IF NOT EXISTS encryptions (
          id           INTEGER PRIMARY KEY AUTOINCREMENT,
          label        TEXT    NOT NULL CHECK (length(trim(label)) > 0 AND length(label) <= ${MAX_LABEL_LENGTH}),
          encryption   TEXT    NOT NULL CHECK (length(encryption) >= 44),
          encrypted_at TEXT    NOT NULL
        )`,
        `CREATE TABLE IF NOT EXISTS users (
          id                   INTEGER PRIMARY KEY AUTOINCREMENT,
          username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
          password_hash        TEXT    NOT NULL,
          must_change_password INTEGER NOT NULL DEFAULT 1,
          failed_attempts      INTEGER NOT NULL DEFAULT 0,
          locked_until         INTEGER NOT NULL DEFAULT 0,
          created_at           TEXT    NOT NULL,
          updated_at           TEXT    NOT NULL
        )`,
        `CREATE TABLE IF NOT EXISTS sessions (
          token_hash TEXT    PRIMARY KEY,
          user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          csrf_token TEXT    NOT NULL,
          created_at INTEGER NOT NULL,
          expires_at INTEGER NOT NULL
        )`,
        `CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)`,
        `CREATE TABLE IF NOT EXISTS login_rate_limits (
          ip           TEXT    PRIMARY KEY,
          window_start INTEGER NOT NULL,
          attempts     INTEGER NOT NULL
        )`,
      ],
      "write"
    );

    const countRes = await this.client.execute("SELECT COUNT(*) AS cnt FROM users");
    if (Number(countRes.rows[0]?.cnt ?? 0) === 0) {
      if (!this.initialPassword) {
        throw new SetupRequiredError(
          "Set VAULT_INITIAL_PASSWORD in environment variables to seed the initial admin account."
        );
      }
      if (this.initialPassword.length > 256) {
        throw new SetupRequiredError("VAULT_INITIAL_PASSWORD must be at most 256 characters.");
      }
      const username = validateUsername(this.initialUser);
      const passwordHash = await hashPassword(this.initialPassword);
      const ts = new Date(this.now()).toISOString();
      await this.client.execute({
        sql: `INSERT OR IGNORE INTO users
              (username, password_hash, must_change_password, failed_attempts, locked_until, created_at, updated_at)
              VALUES (?, ?, 1, 0, 0, ?, ?)`,
        args: [username, passwordHash, ts, ts],
      });
    }
  }

  async checkLoginRateLimit(ip) {
    await this.ensureInitialized();
    const now = this.now();
    const key = String(ip || "unknown").slice(0, 128);
    const res = await this.client.execute({
      sql: "SELECT window_start, attempts FROM login_rate_limits WHERE ip = ?",
      args: [key],
    });
    const row = res.rows[0];
    if (!row || now - Number(row.window_start) >= LOGIN_RATE_WINDOW_MS) {
      await this.client.execute({
        sql: `INSERT INTO login_rate_limits (ip, window_start, attempts) VALUES (?, ?, 1)
              ON CONFLICT(ip) DO UPDATE SET window_start = excluded.window_start, attempts = 1`,
        args: [key, now],
      });
      return true;
    }
    const nextAttempts = Number(row.attempts) + 1;
    if (nextAttempts > LOGIN_RATE_MAX) {
      return false;
    }
    await this.client.execute({
      sql: "UPDATE login_rate_limits SET attempts = ? WHERE ip = ?",
      args: [nextAttempts, key],
    });
    return true;
  }

  async clearLoginRateLimit(ip) {
    await this.ensureInitialized();
    await this.client.execute({
      sql: "DELETE FROM login_rate_limits WHERE ip = ?",
      args: [String(ip || "unknown").slice(0, 128)],
    });
  }

  async createSession(userId) {
    const now = this.now();
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const csrfToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = now + this.sessionTtlMs;
    await this.client.batch(
      [
        { sql: "DELETE FROM sessions WHERE expires_at <= ?", args: [now] },
        {
          sql: "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
          args: [tokenHash, userId, csrfToken, now, expiresAt],
        },
      ],
      "write"
    );
    return { rawToken, csrfToken, expiresAt };
  }

  async getSession(rawToken) {
    await this.ensureInitialized();
    if (typeof rawToken !== "string" || !rawToken) return null;
    const tokenHash = sha256Hex(rawToken);
    const res = await this.client.execute({
      sql: `SELECT s.token_hash, s.csrf_token, s.expires_at,
                   u.id AS user_id, u.username, u.must_change_password
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?`,
      args: [tokenHash],
    });
    const row = res.rows[0];
    if (!row) return null;
    if (Number(row.expires_at) <= this.now()) {
      await this.client.execute({
        sql: "DELETE FROM sessions WHERE token_hash = ?",
        args: [tokenHash],
      });
      return null;
    }
    return {
      tokenHash: String(row.token_hash),
      csrfToken: String(row.csrf_token),
      userId: Number(row.user_id),
      username: String(row.username),
      mustChangePassword: Boolean(row.must_change_password),
      expiresAt: Number(row.expires_at),
    };
  }

  async deleteSession(rawToken) {
    await this.ensureInitialized();
    if (typeof rawToken !== "string" || !rawToken) return;
    await this.client.execute({
      sql: "DELETE FROM sessions WHERE token_hash = ?",
      args: [sha256Hex(rawToken)],
    });
  }

  async login(username, password) {
    await this.ensureInitialized();
    const cleanUser = typeof username === "string" ? username.trim() : "";
    const rawPassword = typeof password === "string" ? password : "";
    if (!cleanUser || !rawPassword) {
      return { ok: false, status: 400, error: "Enter both username and password." };
    }

    const res = await this.client.execute({
      sql: `SELECT id, username, password_hash, must_change_password, failed_attempts, locked_until
            FROM users WHERE username = ?`,
      args: [cleanUser],
    });
    const user = res.rows[0];
    if (!user) {
      await verifyPassword(rawPassword, DUMMY_HASH);
      return { ok: false, status: 401, error: "Invalid username or password." };
    }

    const now = this.now();
    if (Number(user.locked_until) > now) {
      const waitSeconds = Math.ceil((Number(user.locked_until) - now) / 1000);
      return {
        ok: false,
        status: 429,
        error: `Account temporarily locked after failed attempts. Try again in ${waitSeconds}s.`,
      };
    }

    const valid = await verifyPassword(rawPassword, String(user.password_hash));
    if (!valid) {
      const attempts = Number(user.failed_attempts) + 1;
      const lockedUntil = attempts >= MAX_FAILED_ATTEMPTS ? now + LOCKOUT_MS : 0;
      const nextAttempts = attempts >= MAX_FAILED_ATTEMPTS ? 0 : attempts;
      await this.client.execute({
        sql: "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        args: [nextAttempts, lockedUntil, Number(user.id)],
      });
      if (lockedUntil > 0) {
        return {
          ok: false,
          status: 429,
          error: "Too many failed attempts. Account locked for 5 minutes.",
        };
      }
      return { ok: false, status: 401, error: "Invalid username or password." };
    }

    await this.client.execute({
      sql: "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
      args: [Number(user.id)],
    });

    const session = await this.createSession(Number(user.id));
    return {
      ok: true,
      user: {
        id: Number(user.id),
        username: String(user.username),
        mustChangePassword: Boolean(user.must_change_password),
      },
      session,
    };
  }

  async changePassword(userId, currentPassword, newPassword) {
    await this.ensureInitialized();
    const res = await this.client.execute({
      sql: "SELECT id, username, password_hash FROM users WHERE id = ?",
      args: [userId],
    });
    const user = res.rows[0];
    if (!user) return { ok: false, status: 404, error: "User not found." };

    const validCurrent = await verifyPassword(
      typeof currentPassword === "string" ? currentPassword : "",
      String(user.password_hash)
    );
    if (!validCurrent) {
      return { ok: false, status: 401, error: "Current password is incorrect." };
    }

    let validNew;
    try {
      validNew = validateNewPassword(newPassword);
    } catch (e) {
      return { ok: false, status: 400, error: e instanceof Error ? e.message : "Invalid new password." };
    }

    if (validNew === currentPassword) {
      return { ok: false, status: 400, error: "New password must be different from the current password." };
    }

    const nextHash = await hashPassword(validNew);
    const ts = new Date(this.now()).toISOString();

    await this.client.batch(
      [
        {
          sql: `UPDATE users
                SET password_hash = ?, must_change_password = 0, failed_attempts = 0, locked_until = 0, updated_at = ?
                WHERE id = ?`,
          args: [nextHash, ts, userId],
        },
        { sql: "DELETE FROM sessions WHERE user_id = ?", args: [userId] },
      ],
      "write"
    );

    const session = await this.createSession(userId);
    return {
      ok: true,
      user: {
        id: Number(user.id),
        username: String(user.username),
        mustChangePassword: false,
      },
      session,
    };
  }

  async getInfo() {
    await this.ensureInitialized();
    const res = await this.client.execute("SELECT COUNT(*) AS cnt FROM encryptions");
    return {
      mode: "turso",
      dbPath: this.dbLabel,
      exists: true,
      fileSizeBytes: null,
      recordCount: Number(res.rows[0]?.cnt ?? 0),
      canChangePath: false,
    };
  }

  async list(query = "") {
    await this.ensureInitialized();
    const trimmed = typeof query === "string" ? query.trim() : "";
    const res = trimmed
      ? await this.client.execute({
          sql: "SELECT id, label, encrypted_at FROM encryptions WHERE label LIKE ? ESCAPE '\\' ORDER BY id DESC",
          args: [`%${escapeLike(trimmed)}%`],
        })
      : await this.client.execute(
          "SELECT id, label, encrypted_at FROM encryptions ORDER BY id DESC"
        );
    return res.rows.map((row) => ({
      id: Number(row.id),
      label: String(row.label),
      encrypted_at: String(row.encrypted_at),
    }));
  }

  async get(id) {
    await this.ensureInitialized();
    const res = await this.client.execute({
      sql: "SELECT id, label, encryption, encrypted_at FROM encryptions WHERE id = ?",
      args: [id],
    });
    const row = res.rows[0];
    if (!row) return undefined;
    return {
      id: Number(row.id),
      label: String(row.label),
      encryption: String(row.encryption),
      encrypted_at: String(row.encrypted_at),
    };
  }

  async create(label, encryption) {
    await this.ensureInitialized();
    const validLabel = validateLabel(label);
    const validEncryption = validateVaultPayload(encryption);
    const encryptedAt = new Date(this.now()).toISOString();
    const res = await this.client.execute({
      sql: "INSERT INTO encryptions (label, encryption, encrypted_at) VALUES (?, ?, ?)",
      args: [validLabel, validEncryption, encryptedAt],
    });
    return {
      id: Number(res.lastInsertRowid),
      label: validLabel,
      encryption: validEncryption,
      encrypted_at: encryptedAt,
    };
  }

  async remove(id) {
    await this.ensureInitialized();
    const res = await this.client.execute({
      sql: "DELETE FROM encryptions WHERE id = ?",
      args: [id],
    });
    return Number(res.rowsAffected) > 0;
  }

  async exportBytes() {
    await this.ensureInitialized();
    const res = await this.client.execute(
      "SELECT id, label, encryption, encrypted_at FROM encryptions ORDER BY id ASC"
    );
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vault-turso-export-"));
    const tmpFile = path.join(tmpDir, "vault.db");
    let db;
    try {
      db = new DatabaseSync(tmpFile);
      db.exec(`
        PRAGMA journal_mode = DELETE;
        CREATE TABLE encryptions (
          id           INTEGER PRIMARY KEY AUTOINCREMENT,
          label        TEXT    NOT NULL CHECK (length(trim(label)) > 0 AND length(label) <= ${MAX_LABEL_LENGTH}),
          encryption   TEXT    NOT NULL CHECK (length(encryption) >= 44),
          encrypted_at TEXT    NOT NULL
        );
      `);
      const insert = db.prepare(
        "INSERT INTO encryptions (id, label, encryption, encrypted_at) VALUES (?, ?, ?, ?)"
      );
      for (const row of res.rows) {
        insert.run(
          Number(row.id),
          String(row.label),
          String(row.encryption),
          String(row.encrypted_at)
        );
      }
      db.close();
      db = null;
      return fs.readFileSync(tmpFile);
    } finally {
      try {
        db?.close();
      } catch {
        // ignore
      }
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // ignore
      }
    }
  }

  async importBytes(rawBytes) {
    await this.ensureInitialized();
    const bytes = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);
    if (bytes.length === 0) {
      throw new Error("Uploaded file is empty.");
    }
    verifySqliteHeader(bytes);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vault-turso-import-"));
    const tmpFile = path.join(tmpDir, "import.db");
    let db;
    let validatedRows;
    try {
      fs.writeFileSync(tmpFile, bytes);
      try {
        db = new DatabaseSync(tmpFile);
      } catch {
        throw new Error("Could not open the uploaded SQLite database.");
      }
      const cols = db.prepare("PRAGMA table_info(encryptions)").all().map((r) => String(r.name));
      if (
        cols.length !== EXPECTED_COLUMNS.length ||
        EXPECTED_COLUMNS.some((col, i) => cols[i] !== col)
      ) {
        throw new Error("Uploaded 'encryptions' table does not match Vault's salt-free schema.");
      }
      const rows = db
        .prepare("SELECT id, label, encryption, encrypted_at FROM encryptions ORDER BY id ASC")
        .all();
      validatedRows = rows.map((row) => {
        const id = Number(row.id);
        if (!Number.isSafeInteger(id) || id <= 0) {
          throw new Error("Uploaded database contains an invalid row ID.");
        }
        const label = validateLabel(String(row.label));
        const encryption = validateVaultPayload(String(row.encryption));
        const encryptedAt = String(row.encrypted_at || "");
        if (!encryptedAt) {
          throw new Error("Uploaded database contains an empty encrypted_at value.");
        }
        return { id, label, encryption, encryptedAt };
      });
      db.close();
      db = null;
    } finally {
      try {
        db?.close();
      } catch {
        // ignore
      }
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // ignore
      }
    }

    const statements = ["DELETE FROM encryptions"];
    for (const row of validatedRows) {
      statements.push({
        sql: "INSERT INTO encryptions (id, label, encryption, encrypted_at) VALUES (?, ?, ?, ?)",
        args: [row.id, row.label, row.encryption, row.encryptedAt],
      });
    }
    await this.client.batch(statements, "write");
    return this.getInfo();
  }

  close() {
    this.client.close();
  }
}
