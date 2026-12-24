export class ApiError extends Error {
    status;
    code;
    constructor(message, status, code) {
        super(message);
        this.name = "ApiError";
        this.status = status;
        this.code = code;
    }
}
export class VaultApi {
    csrfToken = null;
    onUnauthorized;
    constructor(onUnauthorized) {
        this.onUnauthorized = onUnauthorized;
    }
    setCsrf(token) {
        this.csrfToken = token || null;
    }
    async requestJson(path, options = {}) {
        const method = options.method || "GET";
        const headers = {};
        if (options.body !== undefined) {
            headers["Content-Type"] = "application/json";
        }
        if (options.csrf && this.csrfToken) {
            headers["X-CSRF-Token"] = this.csrfToken;
        }
        const res = await fetch(`api${path}`, {
            method,
            headers,
            credentials: "same-origin",
            body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
        });
        let payload = {};
        const ct = res.headers.get("content-type") || "";
        if (ct.includes("application/json")) {
            payload = (await res.json());
        }
        if (!res.ok) {
            if (res.status === 401 && options.notifyAuth !== false) {
                this.csrfToken = null;
                this.onUnauthorized?.();
            }
            const message = typeof payload.error === "string" ? payload.error : `Request failed (${res.status}).`;
            const code = typeof payload.code === "string" ? payload.code : undefined;
            throw new ApiError(message, res.status, code);
        }
        return payload;
    }
    async me() {
        const state = await this.requestJson("/auth/me", { notifyAuth: false });
        this.setCsrf(state.csrfToken);
        return state;
    }
    async login(username, password) {
        const state = await this.requestJson("/auth/login", {
            method: "POST",
            body: { username, password },
            notifyAuth: false,
        });
        this.setCsrf(state.csrfToken);
        return state;
    }
    async logout() {
        try {
            await this.requestJson("/auth/logout", {
                method: "POST",
                csrf: true,
                notifyAuth: false,
            });
        }
        finally {
            this.csrfToken = null;
        }
    }
    async changePassword(currentPassword, newPassword) {
        const state = await this.requestJson("/auth/change-password", {
            method: "POST",
            body: { currentPassword, newPassword },
            csrf: true,
            notifyAuth: false,
        });
        this.setCsrf(state.csrfToken);
        return state;
    }
    async getSettings() {
        return this.requestJson("/settings");
    }
    async setDbPath(dbPath, copyCurrent) {
        return this.requestJson("/settings/db-path", {
            method: "PUT",
            body: { dbPath, copyCurrent },
            csrf: true,
        });
    }
    async list(query = "") {
        const qs = query.trim() ? `?q=${encodeURIComponent(query.trim())}` : "";
        const res = await this.requestJson(`/encryptions${qs}`);
        return res.items;
    }
    async get(id) {
        return this.requestJson(`/encryptions/${id}`);
    }
    async create(label, encryption) {
        return this.requestJson("/encryptions", {
            method: "POST",
            body: { label, encryption },
            csrf: true,
        });
    }
    async remove(id) {
        await this.requestJson(`/encryptions/${id}`, {
            method: "DELETE",
            csrf: true,
        });
    }
    async exportDb() {
        const res = await fetch("api/db/export", {
            method: "GET",
            credentials: "same-origin",
        });
        if (!res.ok) {
            if (res.status === 401) {
                this.csrfToken = null;
                this.onUnauthorized?.();
            }
            let message = `Export failed (${res.status}).`;
            try {
                const body = (await res.json());
                if (body.error)
                    message = body.error;
            }
            catch {
                // ignore parse error
            }
            throw new ApiError(message, res.status);
        }
        const cd = res.headers.get("content-disposition") || "";
        const match = /filename="([^"]+)"/i.exec(cd);
        return { blob: await res.blob(), fileName: match ? match[1] : "vault.db" };
    }
    async importDb(file) {
        const headers = {
            "Content-Type": "application/octet-stream",
        };
        if (this.csrfToken)
            headers["X-CSRF-Token"] = this.csrfToken;
        const bytes = new Uint8Array(await file.arrayBuffer());
        const res = await fetch("api/db/import", {
            method: "POST",
            headers,
            credentials: "same-origin",
            body: bytes,
        });
        let payload = {};
        try {
            payload = (await res.json());
        }
        catch {
            // ignore
        }
        if (!res.ok) {
            if (res.status === 401) {
                this.csrfToken = null;
                this.onUnauthorized?.();
            }
            const message = typeof payload.error === "string" ? payload.error : `Import failed (${res.status}).`;
            throw new ApiError(message, res.status);
        }
        return payload;
    }
}
