export interface SavedSummary {
  id: number;
  label: string;
  encrypted_at: string;
}

export interface SavedRecord extends SavedSummary {
  encryption: string;
}

export interface AuthState {
  authenticated: boolean;
  username?: string;
  mustChangePassword?: boolean;
  csrfToken?: string;
}

export interface DbInfo {
  mode?: "local" | "turso";
  dbPath: string;
  exists: boolean;
  fileSizeBytes: number | null;
  recordCount?: number;
  canChangePath?: boolean;
  username?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export class VaultApi {
  private csrfToken: string | null = null;
  private onUnauthorized?: () => void;

  constructor(onUnauthorized?: () => void) {
    this.onUnauthorized = onUnauthorized;
  }

  private setCsrf(token?: string) {
    this.csrfToken = token || null;
  }

  private async requestJson<T>(
    path: string,
    options: { method?: string; body?: unknown; csrf?: boolean; notifyAuth?: boolean } = {}
  ): Promise<T> {
    const method = options.method || "GET";
    const headers: Record<string, string> = {};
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

    let payload: Record<string, unknown> = {};
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      payload = (await res.json()) as Record<string, unknown>;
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

    return payload as T;
  }

  async me(): Promise<AuthState> {
    const state = await this.requestJson<AuthState>("/auth/me", { notifyAuth: false });
    this.setCsrf(state.csrfToken);
    return state;
  }

  async login(username: string, password: string): Promise<AuthState> {
    const state = await this.requestJson<AuthState>("/auth/login", {
      method: "POST",
      body: { username, password },
      notifyAuth: false,
    });
    this.setCsrf(state.csrfToken);
    return state;
  }

  async logout(): Promise<void> {
    try {
      await this.requestJson("/auth/logout", {
        method: "POST",
        csrf: true,
        notifyAuth: false,
      });
    } finally {
      this.csrfToken = null;
    }
  }

  async changePassword(currentPassword: string, newPassword: string): Promise<AuthState> {
    const state = await this.requestJson<AuthState>("/auth/change-password", {
      method: "POST",
      body: { currentPassword, newPassword },
      csrf: true,
      notifyAuth: false,
    });
    this.setCsrf(state.csrfToken);
    return state;
  }

  async getSettings(): Promise<DbInfo> {
    return this.requestJson<DbInfo>("/settings");
  }

  async setDbPath(dbPath: string, copyCurrent: boolean): Promise<DbInfo> {
    return this.requestJson<DbInfo>("/settings/db-path", {
      method: "PUT",
      body: { dbPath, copyCurrent },
      csrf: true,
    });
  }

  async list(query = ""): Promise<SavedSummary[]> {
    const qs = query.trim() ? `?q=${encodeURIComponent(query.trim())}` : "";
    const res = await this.requestJson<{ items: SavedSummary[] }>(`/encryptions${qs}`);
    return res.items;
  }

  async get(id: number): Promise<SavedRecord> {
    return this.requestJson<SavedRecord>(`/encryptions/${id}`);
  }

  async create(label: string, encryption: string): Promise<SavedRecord> {
    return this.requestJson<SavedRecord>("/encryptions", {
      method: "POST",
      body: { label, encryption },
      csrf: true,
    });
  }

  async remove(id: number): Promise<void> {
    await this.requestJson(`/encryptions/${id}`, {
      method: "DELETE",
      csrf: true,
    });
  }

  async exportDb(): Promise<{ blob: Blob; fileName: string }> {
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
        const body = (await res.json()) as { error?: string };
        if (body.error) message = body.error;
      } catch {
        // ignore parse error
      }
      throw new ApiError(message, res.status);
    }
    const cd = res.headers.get("content-disposition") || "";
    const match = /filename="([^"]+)"/i.exec(cd);
    return { blob: await res.blob(), fileName: match ? match[1] : "vault.db" };
  }

  async importDb(file: File): Promise<DbInfo> {
    const headers: Record<string, string> = {
      "Content-Type": "application/octet-stream",
    };
    if (this.csrfToken) headers["X-CSRF-Token"] = this.csrfToken;

    const bytes = new Uint8Array(await file.arrayBuffer());
    const res = await fetch("api/db/import", {
      method: "POST",
      headers,
      credentials: "same-origin",
      body: bytes,
    });

    let payload: Record<string, unknown> = {};
    try {
      payload = (await res.json()) as Record<string, unknown>;
    } catch {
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
    return payload as unknown as DbInfo;
  }
}
