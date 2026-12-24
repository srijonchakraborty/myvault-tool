import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SERVER_DIR = path.dirname(fileURLToPath(import.meta.url));
export const APP_ROOT = path.resolve(SERVER_DIR, "..");
export const DEFAULT_DATA_DIR = "C:\\ProgramData\\Vault";
export const DEFAULT_CONFIG_PATH = path.join(DEFAULT_DATA_DIR, "config.json");
export const DEFAULT_DB_PATH = path.join(DEFAULT_DATA_DIR, "vault.db");
export const DEFAULT_BASE_PATH = "/vault";
export const DEFAULT_HOST = "127.0.0.1";
export const DEFAULT_PORT = 3100;

const CONTROL_CHARS_RE = /[\x00-\x1F\x7F]/;
const SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
const WINDOWS_ABS_RE = /^[A-Za-z]:[\\/]/;
const FORBIDDEN_PREFIXES = [
  "C:\\Windows",
  "C:\\Program Files",
  "C:\\Program Files (x86)",
  "C:\\inetpub",
].map((p) => path.resolve(p).toLowerCase());

export function parseCliArgs(argv = process.argv.slice(2)) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--config" && argv[i + 1]) {
      out.configPath = argv[++i];
    } else if (arg === "--log" && argv[i + 1]) {
      out.logPath = argv[++i];
    }
  }
  return out;
}

export function normalizeBasePath(value) {
  if (typeof value !== "string" || !value.trim()) return "";
  let bp = value.trim();
  if (!bp.startsWith("/")) bp = "/" + bp;
  bp = bp.replace(/\/+$/, "");
  return bp === "/" ? "" : bp;
}

export function validateDbPath(rawPath, protectedPaths = []) {
  if (typeof rawPath !== "string") {
    throw new Error("Database path must be a string.");
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error("Enter a SQLite file path.");
  }
  if (CONTROL_CHARS_RE.test(trimmed)) {
    throw new Error("Database path must not contain control characters.");
  }
  if (trimmed.startsWith("\\\\")) {
    throw new Error("UNC and device paths are not allowed. Use a local drive path like C:\\ProgramData\\Vault\\vault.db.");
  }
  if (!WINDOWS_ABS_RE.test(trimmed)) {
    throw new Error("Database path must be an absolute local Windows path (for example, C:\\ProgramData\\Vault\\vault.db).");
  }
  if (trimmed.slice(2).includes(":")) {
    throw new Error("Database path must not contain alternate data stream syntax.");
  }
  if (!SQLITE_EXT_RE.test(trimmed)) {
    throw new Error("Database path must end with .db, .sqlite, or .sqlite3.");
  }

  const resolved = path.resolve(trimmed);
  const lower = resolved.toLowerCase();
  for (const prefix of FORBIDDEN_PREFIXES) {
    if (lower === prefix || lower.startsWith(prefix + path.sep)) {
      throw new Error(`Database path cannot be inside system directory "${prefix}".`);
    }
  }
  for (const protectedPath of protectedPaths) {
    if (protectedPath && lower === path.resolve(protectedPath).toLowerCase()) {
      throw new Error("Database path conflicts with an internal Vault configuration or auth file.");
    }
  }
  return resolved;
}

export function writeFileAtomic(targetPath, content) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tempPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tempPath, content, { encoding: typeof content === "string" ? "utf8" : undefined });
  try {
    fs.renameSync(tempPath, targetPath);
  } catch (err) {
    try {
      fs.unlinkSync(tempPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export function loadConfig(options = {}) {
  const configPath = path.resolve(
    options.configPath || process.env.VAULT_CONFIG_PATH || DEFAULT_CONFIG_PATH
  );
  let fileConfig = {};
  if (fs.existsSync(configPath)) {
    const raw = fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Invalid configuration JSON in ${configPath}.`);
    }
    fileConfig = parsed;
  }

  const dataDir = path.resolve(
    options.dataDir || process.env.VAULT_DATA_DIR || fileConfig.dataDir || path.dirname(configPath)
  );
  const authDbPath = path.resolve(
    options.authDbPath || process.env.VAULT_AUTH_DB_PATH || fileConfig.authDbPath || path.join(dataDir, "auth.db")
  );
  const initialPasswordFile = path.resolve(
    options.initialPasswordFile ||
      process.env.VAULT_INITIAL_PASSWORD_FILE ||
      fileConfig.initialPasswordFile ||
      path.join(dataDir, "initial-admin-password.txt")
  );
  const backupDir = path.resolve(
    options.backupDir || process.env.VAULT_BACKUP_DIR || fileConfig.backupDir || path.join(dataDir, "backups")
  );
  const distDir = path.resolve(
    options.distDir || process.env.VAULT_DIST_DIR || fileConfig.distDir || path.join(APP_ROOT, "dist")
  );

  const rawDbPath = options.dbPath || process.env.VAULT_DB_PATH || fileConfig.dbPath || path.join(dataDir, "vault.db");
  const protectedPaths = [configPath, authDbPath, initialPasswordFile];
  const dbPath = validateDbPath(rawDbPath, protectedPaths);

  const host = String(options.host || process.env.VAULT_HOST || fileConfig.host || DEFAULT_HOST);
  const port = Number(options.port ?? process.env.VAULT_PORT ?? fileConfig.port ?? DEFAULT_PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid port: ${port}`);
  }

  const basePath = normalizeBasePath(
    options.basePath ?? process.env.VAULT_BASE_PATH ?? fileConfig.basePath ?? DEFAULT_BASE_PATH
  );

  let cookieSecure = true;
  if (typeof options.cookieSecure === "boolean") {
    cookieSecure = options.cookieSecure;
  } else if (process.env.VAULT_COOKIE_SECURE !== undefined) {
    cookieSecure = !/^(0|false|no)$/i.test(process.env.VAULT_COOKIE_SECURE);
  } else if (typeof fileConfig.cookieSecure === "boolean") {
    cookieSecure = fileConfig.cookieSecure;
  }

  const persistConfig = options.persistConfig !== false;

  return {
    configPath,
    dataDir,
    authDbPath,
    initialPasswordFile,
    backupDir,
    distDir,
    dbPath,
    host,
    port,
    basePath,
    cookieSecure,
    protectedPaths,
    logPath: options.logPath || process.env.VAULT_LOG_PATH || fileConfig.logPath || "",
    initialUser: options.initialUser || process.env.VAULT_INITIAL_USER || "admin",
    initialPassword: options.initialPassword ?? process.env.VAULT_INITIAL_PASSWORD ?? "",
    saveDbPath(nextDbPath) {
      if (!persistConfig) return;
      let existing = {};
      if (fs.existsSync(configPath)) {
        existing = JSON.parse(fs.readFileSync(configPath, "utf8").replace(/^\uFEFF/, ""));
      }
      const updated = {
        ...existing,
        host,
        port,
        basePath,
        dataDir,
        cookieSecure,
        dbPath: nextDbPath,
      };
      writeFileAtomic(configPath, JSON.stringify(updated, null, 2) + "\n");
    },
  };
}
