import { tokensEqual } from "../server/auth.mjs";
import { SetupRequiredError, TursoVaultStore } from "../server/turso.mjs";

export const config = {
  api: {
    bodyParser: false,
  },
};

const MAX_JSON_BODY = 2 * 1024 * 1024; // 2 MB
const MAX_IMPORT_BYTES = 4 * 1024 * 1024; // 4 MB (fits under Vercel's 4.5 MB limit)
const COOKIE_NAME = "vault_session";
const CSP_VALUE =
  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

let sharedStore = null;

function getDefaultStore() {
  if (!sharedStore) {
    sharedStore = new TursoVaultStore();
  }
  return sharedStore;
}

function setSecurityHeaders(res) {
  res.setHeader("Content-Security-Policy", CSP_VALUE);
  res.setHeader("Strict-Transport-Security", "max-age=31536000");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.removeHeader?.("X-Powered-By");
  res.setHeader("Cache-Control", "no-store");
}

function sendJson(res, status, payload) {
  setSecurityHeaders(res);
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

function buildSessionCookie(token, maxAgeSeconds, secure) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAgeSeconds}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

function readBody(req, maxBytes) {
  if (Buffer.isBuffer(req.body)) {
    if (req.body.length > maxBytes) {
      const err = new Error("Request body is too large.");
      err.statusCode = 413;
      return Promise.reject(err);
    }
    return Promise.resolve(req.body);
  }
  if (typeof req.body === "string") {
    const buf = Buffer.from(req.body, "utf8");
    if (buf.length > maxBytes) {
      const err = new Error("Request body is too large.");
      err.statusCode = 413;
      return Promise.reject(err);
    }
    return Promise.resolve(buf);
  }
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
        req.destroy?.();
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
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body) && !Array.isArray(req.body)) {
    return req.body;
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

function getClientIp(req) {
  const vercelIp = req.headers["x-vercel-forwarded-for"] || req.headers["x-real-ip"];
  if (typeof vercelIp === "string" && vercelIp.trim()) {
    return vercelIp.split(",").pop().trim().slice(0, 64);
  }
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) {
    const parts = xff.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length > 0) return parts[parts.length - 1].slice(0, 64);
  }
  return String(req.socket?.remoteAddress || "unknown").slice(0, 64);
}

function checkSameOrigin(req) {
  const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  if (fetchSite === "cross-site") return false;
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  const origin = req.headers.origin;
  const referer = req.headers.referer;
  if (!origin && !referer) return true;
  if (!host) return false;
  try {
    const sourceUrl = origin || referer;
    return new URL(sourceUrl).host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

function isPositiveIntId(raw) {
  if (!/^\d+$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function resolveApiRoute(req) {
  const url = new URL(req.url || "/", `https://${req.headers.host || "localhost"}`);
  const rewritten = url.searchParams.get("__vault_path");
  let apiPath = rewritten ? rewritten : url.pathname;
  if (!apiPath.startsWith("/")) apiPath = "/" + apiPath;
  if (apiPath.startsWith("/api/")) {
    apiPath = apiPath.slice(4); // keep leading "/"
  } else if (apiPath === "/api") {
    apiPath = "/";
  }
  url.searchParams.delete("__vault_path");
  return { apiPath, searchParams: url.searchParams };
}

export function createVercelHandler(options = {}) {
  const cookieSecure =
    typeof options.cookieSecure === "boolean"
      ? options.cookieSecure
      : !/^(0|false|no)$/i.test(process.env.VAULT_COOKIE_SECURE || "true");

  return async function handler(req, res) {
    try {
      const store = options.store || getDefaultStore();
      await store.ensureInitialized();

      const { apiPath, searchParams } = resolveApiRoute(req);
      const method = req.method || "GET";

      async function requireAuth({ allowMustChange = false, requireCsrf = false } = {}) {
        const cookies = parseCookies(req.headers.cookie);
        const rawToken = cookies[COOKIE_NAME];
        const session = await store.getSession(rawToken);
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

      if (method === "GET" && apiPath === "/auth/me") {
        const cookies = parseCookies(req.headers.cookie);
        const session = await store.getSession(cookies[COOKIE_NAME]);
        if (!session) return sendJson(res, 200, { authenticated: false });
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
        if (!(await store.checkLoginRateLimit(ip))) {
          return sendJson(res, 429, { error: "Too many login attempts. Please wait and try again." });
        }
        const body = await readJsonBody(req);
        const result = await store.login(body.username, body.password);
        if (!result.ok) {
          return sendJson(res, result.status, { error: result.error });
        }
        await store.clearLoginRateLimit(ip);
        const maxAge = Math.floor(store.sessionTtlMs / 1000);
        res.setHeader("Set-Cookie", buildSessionCookie(result.session.rawToken, maxAge, cookieSecure));
        return sendJson(res, 200, {
          authenticated: true,
          username: result.user.username,
          mustChangePassword: result.user.mustChangePassword,
          csrfToken: result.session.csrfToken,
        });
      }

      if (method === "POST" && apiPath === "/auth/logout") {
        const auth = await requireAuth({ allowMustChange: true, requireCsrf: true });
        if (!auth) return;
        await store.deleteSession(auth.rawToken);
        res.setHeader("Set-Cookie", buildSessionCookie("", 0, cookieSecure));
        return sendJson(res, 200, { ok: true });
      }

      if (method === "POST" && apiPath === "/auth/change-password") {
        const auth = await requireAuth({ allowMustChange: true, requireCsrf: true });
        if (!auth) return;
        const body = await readJsonBody(req);
        const result = await store.changePassword(
          auth.session.userId,
          body.currentPassword,
          body.newPassword
        );
        if (!result.ok) {
          return sendJson(res, result.status, { error: result.error });
        }
        const maxAge = Math.floor(store.sessionTtlMs / 1000);
        res.setHeader("Set-Cookie", buildSessionCookie(result.session.rawToken, maxAge, cookieSecure));
        return sendJson(res, 200, {
          authenticated: true,
          username: result.user.username,
          mustChangePassword: false,
          csrfToken: result.session.csrfToken,
        });
      }

      if (method === "GET" && apiPath === "/settings") {
        const auth = await requireAuth();
        if (!auth) return;
        return sendJson(res, 200, {
          ...(await store.getInfo()),
          username: auth.session.username,
        });
      }

      if (method === "PUT" && apiPath === "/settings/db-path") {
        const auth = await requireAuth({ requireCsrf: true });
        if (!auth) return;
        return sendJson(res, 400, {
          error: "Database location is managed by TURSO_DATABASE_URL on Vercel.",
        });
      }

      if (method === "GET" && apiPath === "/encryptions") {
        const auth = await requireAuth();
        if (!auth) return;
        const query = searchParams.get("q") || "";
        return sendJson(res, 200, { items: await store.list(query) });
      }

      if (method === "POST" && apiPath === "/encryptions") {
        const auth = await requireAuth({ requireCsrf: true });
        if (!auth) return;
        const body = await readJsonBody(req);
        try {
          const created = await store.create(body.label, body.encryption);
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
          const auth = await requireAuth();
          if (!auth) return;
          const record = await store.get(id);
          if (!record) return sendJson(res, 404, { error: "Encryption not found." });
          return sendJson(res, 200, record);
        }

        if (method === "DELETE") {
          const auth = await requireAuth({ requireCsrf: true });
          if (!auth) return;
          const deleted = await store.remove(id);
          if (!deleted) return sendJson(res, 404, { error: "Encryption not found." });
          return sendJson(res, 200, { ok: true });
        }
      }

      if (method === "GET" && apiPath === "/db/export") {
        const auth = await requireAuth();
        if (!auth) return;
        const bytes = await store.exportBytes();
        setSecurityHeaders(res);
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/vnd.sqlite3");
        res.setHeader("Content-Disposition", 'attachment; filename="vault.db"');
        res.setHeader("Content-Length", String(bytes.length));
        res.end(bytes);
        return;
      }

      if (method === "POST" && apiPath === "/db/import") {
        const auth = await requireAuth({ requireCsrf: true });
        if (!auth) return;
        const raw = await readBody(req, MAX_IMPORT_BYTES);
        try {
          const info = await store.importBytes(raw);
          return sendJson(res, 200, info);
        } catch (err) {
          return sendJson(res, 400, {
            error: err instanceof Error ? err.message : "Could not import SQLite database.",
          });
        }
      }

      return sendJson(res, 404, { error: "API route not found." });
    } catch (err) {
      if (err instanceof SetupRequiredError) {
        return sendJson(res, 503, { error: err.message });
      }
      const status = err && typeof err.statusCode === "number" ? err.statusCode : 500;
      const message = status >= 500 ? "Internal server error." : err.message || "Bad request.";
      if (!res.headersSent) {
        return sendJson(res, status, { error: message });
      }
      res.end();
    }
  };
}

export default createVercelHandler();
