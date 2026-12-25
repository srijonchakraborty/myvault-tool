import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const USERNAME_RE = /^[A-Za-z0-9._-]{3,64}$/;
const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 256;
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 5 * 60 * 1000; // 5 minutes
const INITIAL_PW_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*_-+";
const INITIAL_PW_LENGTH = 20;

// Precomputed dummy scrypt hash used to keep timing consistent when username is unknown.
const DUMMY_HASH = `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${Buffer.alloc(16, 0x42).toString("base64")}$${Buffer.alloc(SCRYPT_KEYLEN, 0x24).toString("base64")}`;

function scryptAsync(password, salt, keylen, params) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, params, (err, derived) => {
      if (err) reject(err);
      else resolve(derived);
    });
  });
}

export async function hashPassword(password) {
  const normalized = password.normalize("NFC");
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(normalized, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("base64")}$${derived.toString("base64")}`;
}

export async function verifyPassword(password, storedHash) {
  if (typeof password !== "string" || typeof storedHash !== "string") return false;
  const parts = storedHash.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p) || N <= 0 || r <= 0 || p <= 0) {
    return false;
  }
  const salt = Buffer.from(parts[4], "base64");
  const expected = Buffer.from(parts[5], "base64");
  if (salt.length === 0 || expected.length === 0) return false;
  const derived = await scryptAsync(password.normalize("NFC"), salt, expected.length, { N, r, p });
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

function generateInitialPassword() {
  const limit = 256 - (256 % INITIAL_PW_ALPHABET.length);
  let out = "";
  while (out.length < INITIAL_PW_LENGTH) {
    const buf = crypto.randomBytes(INITIAL_PW_LENGTH * 2);
    for (let i = 0; i < buf.length && out.length < INITIAL_PW_LENGTH; i++) {
      if (buf[i] < limit) out += INITIAL_PW_ALPHABET[buf[i] % INITIAL_PW_ALPHABET.length];
    }
  }
  return out;
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function validateUsername(username) {
  if (typeof username !== "string") throw new Error("Enter a username.");
  const trimmed = username.trim();
  if (!USERNAME_RE.test(trimmed)) {
    throw new Error("Username must be 3-64 characters (letters, digits, '.', '_', '-').");
  }
  return trimmed;
}

export function validateNewPassword(password) {
  if (typeof password !== "string") throw new Error("Enter a new password.");
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(`New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new Error(`New password must be at most ${MAX_PASSWORD_LENGTH} characters.`);
  }
  return password;
}

export function tokensEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

export class AuthStore {
  constructor(authDbPath, options = {}) {
    this.authDbPath = authDbPath;
    this.initialPasswordFile = options.initialPasswordFile || "";
    this.sessionTtlMs = options.sessionTtlMs || SESSION_TTL_MS;
    this.now = options.now || (() => Date.now());
    fs.mkdirSync(path.dirname(authDbPath), { recursive: true });
    this.db = new DatabaseSync(authDbPath);
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS users (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,
        username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        password_hash        TEXT    NOT NULL,
        must_change_password INTEGER NOT NULL DEFAULT 1,
        failed_attempts      INTEGER NOT NULL DEFAULT 0,
        locked_until         INTEGER NOT NULL DEFAULT 0,
        created_at           TEXT    NOT NULL,
        updated_at           TEXT    NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT    PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf_token TEXT    NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
    `);
  }

  async ensureInitialAdmin(username = "admin", providedPassword = "") {
    const row = this.db.prepare("SELECT COUNT(*) AS cnt FROM users").get();
    if (Number(row.cnt) > 0) return { seeded: false, username: null, passwordFile: null };

    const validUsername = validateUsername(username);
    const hasProvided = typeof providedPassword === "string" && providedPassword.length > 0;
    const password = hasProvided ? providedPassword : generateInitialPassword();
    if (password.length > MAX_PASSWORD_LENGTH) {
      throw new Error(`Initial password must be at most ${MAX_PASSWORD_LENGTH} characters.`);
    }
    const passwordHash = await hashPassword(password);
    const ts = new Date(this.now()).toISOString();

    this.db
      .prepare(
        `INSERT INTO users (username, password_hash, must_change_password, failed_attempts, locked_until, created_at, updated_at)
         VALUES (?, ?, 1, 0, 0, ?, ?)`
      )
      .run(validUsername, passwordHash, ts, ts);

    let passwordFile = null;
    if (!hasProvided && this.initialPasswordFile) {
      fs.mkdirSync(path.dirname(this.initialPasswordFile), { recursive: true });
      fs.writeFileSync(
        this.initialPasswordFile,
        `Username: ${validUsername}\r\nInitial password: ${password}\r\n\r\nYou will be required to change this password immediately on first login.\r\nThis file is deleted automatically once the password is changed.\r\n`,
        { encoding: "utf8", mode: 0o600 }
      );
      passwordFile = this.initialPasswordFile;
    }

    return { seeded: true, username: validUsername, passwordFile };
  }

  pruneExpiredSessions() {
    this.db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(this.now());
  }

  createSession(userId) {
    this.pruneExpiredSessions();
    const rawToken = crypto.randomBytes(32).toString("base64url");
    const csrfToken = crypto.randomBytes(32).toString("base64url");
    const tokenHash = sha256Hex(rawToken);
    const now = this.now();
    const expiresAt = now + this.sessionTtlMs;
    this.db
      .prepare(
        "INSERT INTO sessions (token_hash, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
      )
      .run(tokenHash, userId, csrfToken, now, expiresAt);
    return { rawToken, csrfToken, expiresAt };
  }

  getSession(rawToken) {
    if (typeof rawToken !== "string" || !rawToken) return null;
    const tokenHash = sha256Hex(rawToken);
    const row = this.db
      .prepare(
        `SELECT s.token_hash, s.csrf_token, s.expires_at,
                u.id AS user_id, u.username, u.must_change_password
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(tokenHash);
    if (!row) return null;
    if (Number(row.expires_at) <= this.now()) {
      this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(tokenHash);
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

  deleteSession(rawToken) {
    if (typeof rawToken !== "string" || !rawToken) return;
    this.db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha256Hex(rawToken));
  }

  async login(username, password) {
    const cleanUser = typeof username === "string" ? username.trim() : "";
    const rawPassword = typeof password === "string" ? password : "";
    if (!cleanUser || !rawPassword) {
      return { ok: false, status: 400, error: "Enter both username and password." };
    }

    const user = this.db
      .prepare(
        "SELECT id, username, password_hash, must_change_password, failed_attempts, locked_until FROM users WHERE username = ?"
      )
      .get(cleanUser);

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
      this.db
        .prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?")
        .run(nextAttempts, lockedUntil, user.id);
      if (lockedUntil > 0) {
        return {
          ok: false,
          status: 429,
          error: "Too many failed attempts. Account locked for 5 minutes.",
        };
      }
      return { ok: false, status: 401, error: "Invalid username or password." };
    }

    this.db
      .prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?")
      .run(user.id);

    const session = this.createSession(Number(user.id));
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
    const user = this.db
      .prepare("SELECT id, username, password_hash FROM users WHERE id = ?")
      .get(userId);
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

    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare(
          "UPDATE users SET password_hash = ?, must_change_password = 0, failed_attempts = 0, locked_until = 0, updated_at = ? WHERE id = ?"
        )
        .run(nextHash, ts, userId);
      this.db.prepare("DELETE FROM sessions WHERE user_id = ?").run(userId);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }

    this.removeInitialPasswordFile();

    const session = this.createSession(userId);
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

  removeInitialPasswordFile() {
    if (!this.initialPasswordFile) return;
    try {
      if (fs.existsSync(this.initialPasswordFile)) {
        fs.unlinkSync(this.initialPasswordFile);
      }
    } catch {
      // Best-effort cleanup; ignore if already removed.
    }
  }

  close() {
    this.db.close();
  }
}
