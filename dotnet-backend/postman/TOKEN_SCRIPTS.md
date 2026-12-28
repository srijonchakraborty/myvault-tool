# Mr. Vault — Postman Token Payload Storage & Pre-Request Scripts

Use these scripts inside Postman so every Vault endpoint call automatically captures, stores, and refreshes token payloads in `pm.environment` without editing request headers manually.

---

## 1. Collection Pre-Request Script (Auto-Refresh Expired Tokens)

Already embedded at the root of [MrVault.Api.postman_collection.json](./MrVault.Api.postman_collection.json) (`Collection -> Scripts -> Pre-request`):

```javascript
// Auto-refresh token payload into Postman environment when bearerToken is missing or expired.
const path = pm.request.url.getPath();
if (
  path.endsWith("/api/health") ||
  path.endsWith("/api/endpoints") ||
  path.endsWith("/api/auth/token") ||
  path.endsWith("/api/auth/token/status")
) {
  return;
}

const currentToken = (pm.environment.get("bearerToken") || "").trim();
const expiresAt = Number(pm.environment.get("tokenExpiresAt") || 0);
const isExpired = expiresAt > 0 && Date.now() >= expiresAt - 30000;
if (currentToken && !isExpired) return;

const baseUrl = (pm.environment.get("baseUrl") || "http://localhost:5018").replace(/\/+$/, "");
const refreshToken = (pm.environment.get("refreshToken") || "").trim();
const clientId = (pm.environment.get("clientId") || "").trim();
const clientSecret = (pm.environment.get("clientSecret") || "").trim();

let payload = null;
if (refreshToken) {
  payload = {
    grantType: "refresh_token",
    refreshToken,
    clientId: (pm.environment.get("oidcClientId") || "8db01e2d-14dc-4061-bd80-fbd844ed7d14").trim(),
    scope: "openid profile offline_access"
  };
} else if (clientId && clientSecret) {
  payload = { grantType: "client_credentials", clientId, clientSecret };
}
if (!payload) return;

pm.sendRequest(
  {
    url: `${baseUrl}/api/auth/token`,
    method: "POST",
    header: { "Content-Type": "application/json" },
    body: { mode: "raw", raw: JSON.stringify(payload) }
  },
  (err, res) => {
    if (err || !res || res.code < 200 || res.code >= 300) return;
    try {
      const raw = res.json();
      const data = raw && raw.data && typeof raw.data === "object" ? raw.data : raw;
      const acc = data.access_token || data.accessToken;
      const ref = data.refresh_token || data.refreshToken;
      const expSec = Number(data.expires_in || data.expiresIn || 0);
      if (acc) pm.environment.set("bearerToken", acc);
      if (ref) pm.environment.set("refreshToken", ref);
      if (expSec > 0) pm.environment.set("tokenExpiresAt", String(Date.now() + expSec * 1000));
    } catch (_) {}
  }
);
```

---

## 2. Postman Post-Response (`Tests`) Script — Store OAuth Token Payload

Attach to **`POST /api/auth/token`** (supports both `camelCase` and `snake_case` Blocks IAM payloads, or nested `{ data: { ... } }` responses):

```javascript
pm.test("Token response is 2xx JSON", () => {
  pm.response.to.have.status(200);
});

const raw = pm.response.json();
const data = raw && raw.data && typeof raw.data === "object" ? raw.data : raw;

const accessToken = data.access_token || data.accessToken;
const refreshToken = data.refresh_token || data.refreshToken;
const expiresIn = Number(data.expires_in || data.expiresIn || 0);
const expiresUtc = data.expiresAtUtc || data.expiresUtc;

if (accessToken) {
  pm.environment.set("bearerToken", accessToken);
}
if (refreshToken) {
  pm.environment.set("refreshToken", refreshToken);
}
if (expiresIn > 0) {
  pm.environment.set("tokenExpiresAt", String(Date.now() + expiresIn * 1000));
} else if (expiresUtc && !Number.isNaN(Date.parse(expiresUtc))) {
  pm.environment.set("tokenExpiresAt", String(Date.parse(expiresUtc)));
}
```

---

## 3. Postman Post-Response (`Tests`) Scripts — Capture Vault Resource & MFA Step-Up Payloads

| Request | Postman `Tests` Script |
|---|---|
| `POST /api/vault/salt/generate` | `const j = pm.response.json(); if (j.salt) pm.environment.set("salt", j.salt);` |
| `POST /api/vault/mfa/challenge` | `const j = pm.response.json(); if (j.challengeId) pm.environment.set("challengeId", j.challengeId);` |
| `POST /api/vault/mfa/verify` | `const j = pm.response.json(); if (j.stepUpToken) pm.environment.set("stepUpToken", j.stepUpToken);` |
| `POST /api/vault/keys/generate` | `const j = pm.response.json(); if (j.item?.id) pm.environment.set("keyPairId", j.item.id);` |
| `POST /api/vault/keys/code/request` | `const j = pm.response.json(); if (j.codeId) pm.environment.set("codeId", j.codeId);` |
| `POST /api/vault/encrypt` | `const j = pm.response.json(); if (j.entry?.id) pm.environment.set("entryId", j.entry.id);` |
| `POST /api/vault/files/upload` | `const j = pm.response.json(); if (j.item?.id) pm.environment.set("fileId", j.item.id);` |
| `POST /api/vault/share/create` | `const j = pm.response.json(); if (j.share?.shareId) pm.environment.set("shareId", j.share.shareId); if (j.magicLink) pm.environment.set("magicToken", j.magicLink);` |
| `POST /api/vault/teams/create` | `const j = pm.response.json(); if (j.team?.id) pm.environment.set("teamId", j.team.id);` |

---

## 4. PowerShell Token-Storage & Endpoint Call Script

Run [call-vault-endpoint.ps1](./call-vault-endpoint.ps1) to exchange tokens via `/api/auth/token`, write a gitignored `MrVault.Local.secret.postman_environment.json` ready to import into Postman, and invoke endpoints from your terminal:

```powershell
# 1. Start the .NET 10 proxy API:
dotnet run --project dotnet-backend/MrVault.Api --launch-profile http

# 2. Store a signed-in user refresh token + generate gitignored Postman secret environment:
./dotnet-backend/postman/call-vault-endpoint.ps1 `
  -GrantType refresh_token `
  -RefreshToken "<YOUR_REFRESH_TOKEN>" `
  -SavePostmanEnv

# 3. Call any Mr. Vault endpoint using the stored token:
./dotnet-backend/postman/call-vault-endpoint.ps1 -Route "vault/salt/generate" -BodyJson '{}'
./dotnet-backend/postman/call-vault-endpoint.ps1 -Route "vault/keys/list" -BodyJson '{"action":"list"}'
```
