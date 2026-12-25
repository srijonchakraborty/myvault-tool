import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { tokensEqual } from "./auth.mjs";

const MAX_JSON_BODY = 2 * 1024 * 1024; // 2 MB
const MAX_IMPORT_BYTES = 25 * 1024 * 1024; // 25 MB
const LOGIN_RATE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_RATE_MAX = 20;
const COOKIE_NAME = "vault_session";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const CSP_VALUE =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function setSecurityHeaders(res, isApi = false) {
  res.setHeader("Content-Security-Policy", CSP_VALUE);
  res.setHeader("Strict-Transport-Security", "max-age=31536000");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.removeHeader("X-Powered-By");
  res.setHeader("Cache-Control", isApi ? "no-store" : "no-cache");
}

function sendJson(res, status, payload) {
  setSecurityHeaders(res, true);
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Length", String(body.length));
  res.end(body);
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== "string") return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        // Ignore malformed cookie encoding.
      }
    }
  }
  return out;
}

function cookiePath(basePath) {
  return basePath ? `${basePath}/` : "/";
}

function buildSessionCookie(token, maxAgeSeconds, basePath, secure) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    `Path=${cookiePath(basePath)}`,
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let aborted = false;
    req.on("data", (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        const err = new Error("Request body is too large.");
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!aborted) resolve(Buffer.concat(chunks));
    });
    req.on("error", (err) => {
      if (!aborted) reject(err);
    });
  });
}

async function readJsonBody(req) {
  const contentType = String(req.headers["content-type"] || "");
  if (!contentType.toLowerCase().includes("application/json")) {
    const err = new Error("Content-Type must be application/json.");
    err.statusCode = 415;
    throw err;
  }
  const raw = await readBody(req, MAX_JSON_BODY);
  if (raw.length === 0) return {};
  try {
    const parsed = JSON.parse(raw.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Body must be a JSON object.");
    }
    return parsed;
  } catch {
    const err = new Error("Invalid JSON body.");
    err.statusCode = 400;
    throw err;
  }
}

function stripPort(ip) {
  const trimmed = ip.trim();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end > 0) return trimmed.slice(1, end);
  }
  const firstColon = trimmed.indexOf(":");
  if (firstColon > 0 && trimmed.indexOf(":", firstColon + 1) === -1) {
    // Single colon => IPv4:port (e.g. 127.0.0.1:54321)
    return trimmed.slice(0, firstColon);
  }
  return trimmed;
}

function getClientIp(req) {
  const remote = req.socket.remoteAddress || "unknown";
  const isLoopback = remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1";
  if (isLoopback) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) {
      const parts = xff.split(",").map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) return stripPort(parts[parts.length - 1]);
    }
  }
  return remote;
}

function checkSameOrigin(req) {
  const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (fetchSite === "cross-site") return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  const host = req.headers.host;
  if (!host) return false;
  try {
    return new URL(origin).host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

function isPositiveIntId(raw) {
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function sanitizeDownloadName(dbPath) {
  const base = path.basename(dbPath || "vault.db").replace(/[^A-Za-z0-9._-]/g, "_");
  return base || "vault.db";
}

export function createVaultServer({ config, authStore, vaultDb, log = () => {} }) {
  const loginHits = new Map();
  const basePath = config.basePath; // e.g. "/vault" or ""
  const distDir = path.resolve(config.distDir);

  function checkLoginRateLimit(ip) {
    const now = Date.now();
    if (loginHits.size > 5000) {
      for (const [key, timestamps] of loginHits) {
        const fresh = timestamps.filter((ts) => now - ts < LOGIN_RATE_WINDOW_MS);
        if (fresh.length === 0) loginHits.delete(key);
        else loginHits.set(key, fresh);
      }
    }
    const list = (loginHits.get(ip) || []).filter((ts) => now - ts < LOGIN_RATE_WINDOW_MS);
    if (list.length >= LOGIN_RATE_MAX) {
      loginHits.set(ip, list);
      return false;
    }
    list.push(now);
    loginHits.set(ip, list);
    return true;
  }

  function clearLoginRateLimit(ip) {
    loginHits.delete(ip);
  }

  function requireAuth(req, res, { allowMustChange = false, requireCsrf = false } = {}) {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[COOKIE_NAME];
    const session = authStore.getSession(rawToken);
    if (!session) {
      sendJson(res, 401, { error: "Sign in required." });
      return null;
    }
    if (requireCsrf) {
      if (!checkSameOrigin(req)) {
        sendJson(res, 403, { error: "Cross-origin request rejected." });
        return null;
      }
      const headerToken = String(req.headers["x-csrf-token"] || "");
      if (!tokensEqual(headerToken, session.csrfToken)) {
        sendJson(res, 403, { error: "Invalid or missing CSRF token." });
        return null;
      }
    }
    if (!allowMustChange && session.mustChangePassword) {
      sendJson(res, 403, {
        error: "Password change required before accessing Vault.",
        code: "password_change_required",
      });
      return null;
    }
    return { session, rawToken };
  }

  function serveStatic(req, res, relPath) {
    if (req.method !== "GET" && req.method !== "HEAD") {
      setSecurityHeaders(res, false);
      res.statusCode = 405;
      res.end("Method Not Allowed");
      return;
    }

    const cleaned = relPath === "/" || relPath === "" ? "index.html" : relPath.replace(/^\/+/, "");
    const resolved = path.resolve(distDir, cleaned);
    if (
      resolved !== distDir &&
      !resolved.startsWith(distDir + path.sep)
    ) {
      setSecurityHeaders(res, false);
      res.statusCode = 403;
      res.end("Forbidden");
      return;
    }

    const baseName = path.basename(resolved).toLowerCase();
    if (baseName === "web.config" || baseName.startsWith(".")) {
      setSecurityHeaders(res, false);
      res.statusCode = 404;
      res.end("Not Found");
      return;
    }

    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      setSecurityHeaders(res, false);
      res.statusCode = 404;
      res.end("Not Found");
      return;
    }

    const ext = path.extname(resolved).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const data = fs.readFileSync(resolved);
    setSecurityHeaders(res, false);
    res.statusCode = 200;
    res.setHeader("Content-Type", contentType);
    res.setHeader("Content-Length", String(data.length));
    if (req.method === "HEAD") res.end();
    else res.end(data);
  }

  async function handleApi(req, res, apiPath, searchParams) {
    const method = req.method || "GET";

    if (method === "GET" && apiPath === "/auth/me") {
      const cookies = parseCookies(req.headers.cookie);
      const session = authStore.getSession(cookies[COOKIE_NAME]);
      if (!session) {
        return sendJson(res, 200, { authenticated: false });
      }
      return sendJson(res, 200, {
        authenticated: true,
        username: session.username,
        mustChangePassword: session.mustChangePassword,
        csrfToken: session.csrfToken,
      });
    }

    if (method === "POST" && apiPath === "/auth/login") {
      if (!checkSameOrigin(req)) {
        return sendJson(res, 403, { error: "Cross-origin login rejected." });
      }
      const ip = getClientIp(req);
      if (!checkLoginRateLimit(ip)) {
        return sendJson(res, 429, { error: "Too many login attempts. Please wait and try again." });
      }
      const body = await readJsonBody(req);
      const result = await authStore.login(body.username, body.password);
      if (!result.ok) {
        return sendJson(res, result.status, { error: result.error });
      }
      clearLoginRateLimit(ip);
      const maxAge = Math.floor(authStore.sessionTtlMs / 1000);
      res.setHeader(
        "Set-Cookie",
        buildSessionCookie(result.session.rawToken, maxAge, basePath, config.cookieSecure)
      );
      return sendJson(res, 200, {
        authenticated: true,
        username: result.user.username,
        mustChangePassword: result.user.mustChangePassword,
        csrfToken: result.session.csrfToken,
      });
    }

    if (method === "POST" && apiPath === "/auth/logout") {
      const auth = requireAuth(req, res, { allowMustChange: true, requireCsrf: true });
      if (!auth) return;
      authStore.deleteSession(auth.rawToken);
      res.setHeader("Set-Cookie", buildSessionCookie("", 0, basePath, config.cookieSecure));
      return sendJson(res, 200, { ok: true });
    }

    if (method === "POST" && apiPath === "/auth/change-password") {
      const auth = requireAuth(req, res, { allowMustChange: true, requireCsrf: true });
      if (!auth) return;
      const body = await readJsonBody(req);
      const result = await authStore.changePassword(
        auth.session.userId,
        body.currentPassword,
        body.newPassword
      );
      if (!result.ok) {
        return sendJson(res, result.status, { error: result.error });
      }
      const maxAge = Math.floor(authStore.sessionTtlMs / 1000);
      res.setHeader(
        "Set-Cookie",
        buildSessionCookie(result.session.rawToken, maxAge, basePath, config.cookieSecure)
      );
      return sendJson(res, 200, {
        authenticated: true,
        username: result.user.username,
        mustChangePassword: false,
        csrfToken: result.session.csrfToken,
      });
    }

    if (method === "GET" && apiPath === "/settings") {
      const auth = requireAuth(req, res);
      if (!auth) return;
      return sendJson(res, 200, {
        ...vaultDb.getInfo(),
        username: auth.session.username,
      });
    }

    if (method === "PUT" && apiPath === "/settings/db-path") {
      const auth = requireAuth(req, res, { requireCsrf: true });
      if (!auth) return;
      const body = await readJsonBody(req);
      try {
        const info = vaultDb.setDbPath(body.dbPath, {
          copyCurrent: Boolean(body.copyCurrent),
        });
        log(`Database path updated to ${info.dbPath}`);
        return sendJson(res, 200, info);
      } catch (err) {
        return sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Could not update SQLite path.",
        });
      }
    }

    if (method === "GET" && apiPath === "/encryptions") {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const query = searchParams.get("q") || "";
      return sendJson(res, 200, { items: vaultDb.list(query) });
    }

    if (method === "POST" && apiPath === "/encryptions") {
      const auth = requireAuth(req, res, { requireCsrf: true });
      if (!auth) return;
      const body = await readJsonBody(req);
      try {
        const created = vaultDb.create(body.label, body.encryption);
        return sendJson(res, 201, created);
      } catch (err) {
        return sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Could not save encryption.",
        });
      }
    }

    const itemMatch = /^\/encryptions\/([^/]+)$/.exec(apiPath);
    if (itemMatch) {
      const id = isPositiveIntId(itemMatch[1]);
      if (id === null) return sendJson(res, 400, { error: "Invalid encryption ID." });

      if (method === "GET") {
        const auth = requireAuth(req, res);
        if (!auth) return;
        const record = vaultDb.get(id);
        if (!record) return sendJson(res, 404, { error: "Encryption not found." });
        return sendJson(res, 200, record);
      }

      if (method === "DELETE") {
        const auth = requireAuth(req, res, { requireCsrf: true });
        if (!auth) return;
        const deleted = vaultDb.remove(id);
        if (!deleted) return sendJson(res, 404, { error: "Encryption not found." });
        return sendJson(res, 200, { ok: true });
      }
    }

    if (method === "GET" && apiPath === "/db/export") {
      const auth = requireAuth(req, res);
      if (!auth) return;
      const bytes = vaultDb.exportBytes();
      const fileName = sanitizeDownloadName(vaultDb.getInfo().dbPath);
      setSecurityHeaders(res, true);
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/vnd.sqlite3");
      res.setHeader("Content-Disposition", `attachment; filename="${fileName}"`);
      res.setHeader("Content-Length", String(bytes.length));
      res.end(bytes);
      return;
    }

    if (method === "POST" && apiPath === "/db/import") {
      const auth = requireAuth(req, res, { requireCsrf: true });
      if (!auth) return;
      const raw = await readBody(req, MAX_IMPORT_BYTES);
      try {
        const result = vaultDb.importBytes(raw);
        log(`Imported SQLite database into ${result.dbPath}`);
        return sendJson(res, 200, {
          mode: result.mode,
          dbPath: result.dbPath,
          exists: result.exists,
          fileSizeBytes: result.fileSizeBytes,
          recordCount: result.recordCount,
          canChangePath: result.canChangePath,
        });
      } catch (err) {
        return sendJson(res, 400, {
          error: err instanceof Error ? err.message : "Could not import SQLite database.",
        });
      }
    }

    return sendJson(res, 404, { error: "API route not found." });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://localhost");
      const pathname = url.pathname;

      if (basePath && pathname === basePath) {
        setSecurityHeaders(res, false);
        res.statusCode = 301;
        res.setHeader("Location", `${basePath}/${url.search}`);
        res.end();
        return;
      }

      if (basePath && !pathname.startsWith(basePath + "/")) {
        setSecurityHeaders(res, false);
        res.statusCode = 404;
        res.end("Not Found");
        return;
      }

      const relPath = basePath ? pathname.slice(basePath.length) : pathname;
      if (relPath.startsWith("/api/")) {
        const apiPath = relPath.slice(4); // keep leading "/"
        await handleApi(req, res, apiPath, url.searchParams);
        return;
      }

      serveStatic(req, res, relPath);
    } catch (err) {
      const status = err && typeof err.statusCode === "number" ? err.statusCode : 500;
      const message = status >= 500 ? "Internal server error." : err.message || "Bad request.";
      if (status >= 500) {
        log(`ERROR: ${err instanceof Error ? err.stack || err.message : String(err)}`);
      }
      if (!res.headersSent) {
        sendJson(res, status, { error: message });
      } else {
        res.end();
      }
    }
  });

  return server;
}
