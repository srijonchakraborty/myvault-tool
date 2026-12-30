// src/features/guide-content.ts
var PROCESS_FLOW_CARDS = [
  {
    id: "flow-auth-org",
    title: "1. Self Sign-Up, CAPTCHA Sign-In & Multi-Org Switching",
    summary: "Public self sign-up with Blocks IAM CAPTCHA protection, account activation, hosted OIDC PKCE login, and workspace switching.",
    steps: [
      "Open https://dxtabn-exboa.slsblx.com over HTTPS: create a new account (Create Account), activate via email (/oidc/activate), or click Sign in with SELISE Blocks SSO.",
      "Self-registered accounts start strictly with the least-privilege vault-member role (never admin or super-admin).",
      "In the app header, select an active workspace from the Workspace dropdown (calls blocksClient.auth.switchOrganization)."
    ],
    guardrail: "Never stores raw tokens in localStorage; multi-org data stays isolated per OrganizationId."
  },
  {
    id: "flow-orgs-teams",
    title: "2. Personal Organizations & Any-User Team Vaults",
    summary: "Any signed-in user can create their own Personal Organization or Team Vault, add active org teammates, and collaborate with role-gated ACLs.",
    steps: [
      "Open Orgs & Teams to create your Personal Organization (isolated IAM workspace) or invite teammates if holding vault-org-admin.",
      "Inside any active organization, any vault-member user can create a Team Vault (Private or Org-visible) and become its initial owner.",
      "Team owners add org teammates by email as owner (manage team/keys/members), editor (encrypt/upload/share), or viewer (decrypt/download/inspect)."
    ],
    guardrail: "Enforced by both backend Team ACL checks and Data Gateway Custom (accessLevel: 3) EXISTS_IN RLS policies."
  },
  {
    id: "flow-key-lifecycle",
    title: "3. Post-Quantum Keypair Lifecycle (X-Wing)",
    summary: "Generate, import, export, or revoke hybrid post-quantum keypairs without ever exposing raw private keys in browser code.",
    steps: [
      "Open Keys, choose Personal Keystore or a Team Vault (editor/owner), add an optional >=12-char key passphrase, and generate or import (.pub.json + .key.json).",
      "Backend seals private keys using a unique per-keypair wrapping key derived from VAULT_KEY_ENCRYPTION_MASTER_KEY in mr_vault_key_envelopes.",
      "Use Public .json freely for encrypting; both Download .zip (Code) and Send Keypair (Email) require a 6-digit Public & Private Key ZIP verification code emailed to your account plus MFA step-up."
    ],
    guardrail: "Private keys remain zeroized after use and never leave the backend unless exported with single-use MFA."
  },
  {
    id: "flow-encrypt-decrypt",
    title: "4. VLTQ Encryption, Storage & Decryption Flow",
    summary: "Dual-layer hybrid encryption: password-hardened inner VLT2 layer (600,000 iterations) wrapped by outer X-Wing post-quantum protection.",
    steps: [
      "In Encrypt / Decrypt, pick Personal Vault or a Team Vault target, generate a backend CSPRNG 12-char salt, and enter a >=12-char password.",
      "Choose a stored Personal/Team keypair or external .pub.json, then encrypt text (optionally saved to VaultEntry) or files up to 5 MB (stored in Private Blocks Data Storage).",
      "To decrypt stored items, open Saved & Files, click Decrypt or Load/Download (MFA), supply password + 12-char salt (+ key passphrase if set), and decrypt on backend."
    ],
    guardrail: "Legacy VLT1, standalone VLT2, and VLT3 formats are rejected; the 12-char salt is never embedded or stored."
  },
  {
    id: "flow-mfa-stepup",
    title: "5. Two-Layer & Per-Resource MFA Step-Up",
    summary: "Every sensitive read, download, export, decrypt of stored data, or magic-link share requires an atomic single-use HMAC grant.",
    steps: [
      "Enroll an Authenticator App (TOTP) or Email OTP in MFA & Security and save offline Recovery Backup Codes.",
      "When accessing protected resources, Mr. Vault requests a challenge from vault-mfa bound to (userId, purpose, resourceId).",
      "After IAM verifies the OTP/TOTP code, a 5-minute single-use stepUpToken is consumed atomically on use."
    ],
    guardrail: "Client-sent booleans are never trusted; wrong user, purpose, or replayed token fails closed with 403."
  },
  {
    id: "flow-magic-share",
    title: "6. Email Magic-Link Sharing Flow",
    summary: "Share an encrypted text entry or file with a recipient email via a time-limited, claim-limited magic link.",
    steps: [
      "Click Share (Email) on any saved entry or file (requires personal ownership or team editor/owner role + MFA step-up), choose VaultCustomLinkShare (with optional sender note) or VaultMagicShareLink, or use Send Keypair (Email) on a stored keypair after 6-digit verification code + MFA.",
      "Backend seals payloads in 384 KiB KEK-wrapped chunks, mints an HMAC magic token, and sends the selected Blocks Mail template (VaultCustomLinkShare, VaultMagicShareLink, or VaultKeyPairEmailShare).",
      "The signed-in recipient opens /share#<token>, completes MFA step-up, verifies SHA-256 integrity, and receives the VLTQ payload or sealed keypair ZIP."
    ],
    guardrail: "Magic links and emails never carry passwords, salts, plaintext, or private keys."
  },
  {
    id: "flow-audit-verify",
    title: "7. Audit Trail & Verification Flow",
    summary: "Append-only security audit logging across personal and team vaults plus automated verification gates before deployment.",
    steps: [
      "Open Audit to filter events across Personal Vault or active Team Vaults (VaultAuditLog allows read/create only; edit/delete denied).",
      "Contributors run npm run build, npm run typecheck:functions, blocks data validate --json, unit/guardrail tests, and Playwright E2E tests.",
      "Deploy verified changes in order: Data sync (if schema changed) -> Functions deploy -> Release deploy to dev."
    ],
    guardrail: "All audit reasons pass secret redaction; zero crypto and zero hardcoded secrets enforced by automated guardrails."
  }
];
var ROLE_CAPABILITY_ROWS = [
  {
    surface: "Blocks IAM",
    role: "vault-super-admin",
    capabilities: "View tenant user directory, deactivate/reactivate accounts, and permanently delete/offboard users (requires Default Org + MFA)"
  },
  {
    surface: "Blocks IAM",
    role: "vault-org-admin",
    capabilities: "View/create/manage organizations, invite/update/revoke org users, assign roles, store & email share items"
  },
  {
    surface: "Blocks IAM",
    role: "vault-member",
    capabilities: "Self sign-up default role: switch orgs, create Personal Orgs & Team Vaults, store keys/files, send Magic Links, change password"
  },
  {
    surface: "Blocks IAM",
    role: "vault-viewer",
    capabilities: "Read/download/decrypt shared team items and claim received Magic Links after MFA"
  },
  {
    surface: "Team Vault",
    role: "owner",
    capabilities: "Edit/archive team, add/remove members, change member roles, revoke/export team keys (MFA), delete team entries/files"
  },
  {
    surface: "Team Vault",
    role: "editor",
    capabilities: "Generate/import team keys, encrypt & upload entries/files to the team, create Magic-Link shares, decrypt & download"
  },
  {
    surface: "Team Vault",
    role: "viewer",
    capabilities: "Inspect team roster, decrypt/load/download existing team entries and files (with MFA + password/salt), inspect team audit log"
  }
];

// node_modules/@seliseblocks/client/dist/auth/auth-client.js
var BlocksAuthenticationClient = class {
  clientConfig;
  fetchImpl;
  constructor(clientConfig, fetchImpl = globalThis.fetch?.bind(globalThis)) {
    this.clientConfig = clientConfig;
    this.fetchImpl = fetchImpl;
    if (!this.fetchImpl)
      throw new Error("Blocks client requires fetch.");
  }
  /**
   * What: discovers tenant login options through `GET /iam/v4/auth/login-options`.
   * Why: login screens need to know which login methods the tenant supports before rendering controls.
   * How: call it before showing your login UI; it is public and still sends `x-blocks-key`.
   */
  loginOptions() {
    return this.json("/iam/v4/auth/login-options", { auth: false });
  }
  /**
   * What: executes username/password login through `POST /iam/v4/auth/login`.
   * Why: apps that own their login UI need a direct AuthController login call.
   * How: pass IAM's expected login payload; the SDK returns IAM's response as-is and does not store tokens.
   */
  login(request) {
    return this.json("/iam/v4/auth/login", {
      auth: false,
      body: request
    });
  }
  /**
   * What: starts social login through `GET /iam/v4/auth/social/initiate`.
   * Why: custom login screens may offer social providers while keeping the app in charge of UI.
   * How: provide the public browser client id and redirect URI, then follow IAM's returned social-login response.
   */
  socialInitiate(clientId, redirectUri) {
    return this.json("/iam/v4/auth/social/initiate", {
      auth: false,
      query: { clientId, redirectUri }
    });
  }
  /**
   * What: completes social login through `POST /iam/v4/auth/social/callback`.
   * Why: the app receives the provider callback but IAM owns the token/session response contract.
   * How: pass the callback payload your app received; store returned tokens in your app layer if IAM returns tokens.
   */
  socialCallback(request) {
    return this.json("/iam/v4/auth/social/callback", {
      auth: false,
      body: request
    });
  }
  /**
   * What: refreshes an AuthController token through `POST /iam/v4/auth/refresh`.
   * Why: direct AuthController sessions refresh through AuthController instead of the OIDC token endpoint.
   * How: pass the refresh payload your app owns; the SDK does not read or write token storage.
   */
  refresh(request = {}) {
    return this.json("/iam/v4/auth/refresh", {
      auth: false,
      body: request
    });
  }
  /**
   * What: switches the active organization through `POST /iam/v4/auth/switch-org`.
   * Why: multi-organization users need a new IAM response for the selected organization context.
   * How: pass `organizationId` (sent as IAM's `organization_id`). IAM reads the refresh token from the session
   * cookie, so call it from a browser session; then replace app-owned session state with the response if needed.
   */
  switchOrganization(request) {
    const { organizationId, refreshToken: _unused, ...rest } = request;
    return this.json("/iam/v4/auth/switch-org", {
      body: { ...rest, organization_id: rest.organization_id ?? organizationId }
    });
  }
  /**
   * What: reads OIDC-style current-user info through `GET /iam/v4/auth/me`.
   * Why: apps may need profile claims from AuthController, separate from full IAM `iam.me()`.
   * How: call after `accessToken` is available on `createBlocksClient`.
   */
  userInfo() {
    return this.json("/iam/v4/auth/me");
  }
  /**
   * What: logs out the current session through `POST /iam/v4/auth/logout`.
   * Why: the app can ask IAM to invalidate the current session/refresh token while clearing its own local state.
   * How: pass IAM's logout payload, commonly including `refreshToken`.
   */
  logout(request = {}) {
    return this.json("/iam/v4/auth/logout", { body: request });
  }
  /**
   * What: logs out all supported sessions through `POST /iam/v4/auth/logout-all`.
   * Why: security-sensitive apps may offer a sign-out-everywhere action.
   * How: pass IAM's logout-all payload and clear app-owned session state after success.
   */
  logoutAll(request = {}) {
    return this.json("/iam/v4/auth/logout-all", { body: request });
  }
  /**
   * What: registers a user through `POST /iam/v4/auth/signup`.
   * Why: apps may own their signup page while IAM owns account creation rules.
   * How: send IAM's signup payload and render IAM's response/errors directly.
   */
  signup(request) {
    return this.json("/iam/v4/auth/signup", { auth: false, body: request });
  }
  /**
   * What: starts account/password recovery through `POST /iam/v4/auth/recover`.
   * Why: apps need a public recovery entry point.
   * How: pass the email or recovery payload IAM expects and return IAM's response to the UI.
   */
  recover(request) {
    return this.json("/iam/v4/auth/recover", { auth: false, body: request });
  }
  /**
   * What: completes password reset through `POST /iam/v4/auth/reset-password`.
   * Why: IAM owns reset-token validation and password policy enforcement.
   * How: pass the reset payload from your reset form and show IAM's response/errors.
   */
  resetPassword(request) {
    return this.json("/iam/v4/auth/reset-password", { auth: false, body: request });
  }
  /**
   * What: changes password through `POST /iam/v4/auth/change-password`.
   * Why: authenticated users need an account-security action inside your app.
   * How: pass IAM's change-password payload after an access token is available.
   */
  changePassword(request) {
    return this.json("/iam/v4/auth/change-password", { body: request });
  }
  /**
   * What: activates an account through `POST /iam/v4/auth/activate`.
   * Why: signup or invitation flows may require an activation step.
   * How: pass the activation code/token payload IAM expects.
   */
  activate(request) {
    return this.json("/iam/v4/auth/activate", { auth: false, body: request });
  }
  /**
   * What: requests another activation message through `POST /iam/v4/auth/resend-activation`.
   * Why: users may need a new activation link/code.
   * How: pass IAM's resend payload; this call uses the active bearer token when configured.
   */
  resendActivation(request) {
    return this.json("/iam/v4/auth/resend-activation", { body: request });
  }
  /**
   * What: validates an activation payload through `POST /iam/v4/auth/validate-activation`.
   * Why: apps can check activation state before committing the final activation UI step.
   * How: pass the activation validation payload and render IAM's response.
   */
  validateActivation(request) {
    return this.json("/iam/v4/auth/validate-activation", { auth: false, body: request });
  }
  idp = {
    /**
     * What: starts the Blocks IAM IdP-controller browser/provider flow through `GET /iam/v4/idp/initiate`.
     * Why: hosted login should rely on IAM's IdP controller instead of manually constructing `oidc/authorize`.
     * How: pass optional `clientId`, `redirectUri`, or `forwardedTo`; otherwise the SDK uses `createBlocksClient().oidc` defaults and returns IAM's redirect response.
     */
    initiate: (request = {}) => {
      const oidc = this.oidcDefaults;
      return this.json("/iam/v4/idp/initiate", {
        auth: false,
        query: {
          clientId: request.clientId ?? oidc.clientId,
          forwardedTo: request.forwardedTo,
          redirectUri: request.redirectUri ?? oidc.redirectUri
        }
      });
    },
    /**
     * What: starts hosted login and redirects the browser to IAM's returned provider URL.
     * Why: browser apps often need one call that handles initiate plus navigation.
     * How: call it from a login button handler; the function throws if IAM does not return `redirect_uri`.
     */
    redirectToProvider: async (request = {}) => {
      const response = await this.idp.initiate(request);
      const redirectUri = response.redirect_uri ?? response.redirectUri;
      if (!redirectUri)
        throw new Error("Blocks IdP initiate response did not include redirect_uri.");
      window.location.assign(redirectUri);
    },
    /**
     * What: completes the Blocks IAM IdP-controller callback through `GET /iam/v4/idp/callback`.
     * Why: IAM owns the hosted callback contract and returns the auth response shape.
     * How: pass `window.location.href` or an object with `code`, `state`, and optional OIDC error fields; store the returned tokens in your app layer if IAM returns tokens.
     */
    callback: (callback) => {
      const params = typeof callback === "string" ? callbackParams(callback) : callback;
      return this.json("/iam/v4/idp/callback", {
        auth: false,
        query: {
          code: params.code,
          error: params.error,
          error_description: params.error_description,
          state: params.state
        }
      });
    },
    /**
     * What: reads public UI configuration from `GET /iam/v4/idp/oidc-ui-config`.
     * Why: hosted auth pages may need tenant login settings such as captcha or UI config before authentication.
     * How: call before rendering hosted-auth support UI; the SDK returns IAM's response body without reshaping.
     */
    uiConfig: () => this.json("/iam/v4/idp/oidc-ui-config", { auth: false })
  };
  oidc = {
    /**
     * What: refreshes an OIDC-flow token through `POST /iam/v4/oidc/token` with `grant_type=refresh_token`.
     * Why: hosted IdP login relies on IdPController for browser login, but token refresh still belongs to the OIDC token endpoint.
     * How: pass the refresh token your app owns; the SDK always sends `client_id` from the request or client OIDC config and returns IAM's token response without storing it.
     */
    refreshToken: (request = {}) => {
      const clientId = request.clientId ?? this.clientConfig.oidc?.clientId;
      if (!clientId)
        throw new Error("Blocks OIDC clientId is required for refreshToken.");
      return this.form("/iam/v4/oidc/token", {
        client_id: clientId,
        grant_type: "refresh_token",
        refresh_token: request.refreshToken,
        scope: request.scope
      });
    },
    /**
     * What: requests a machine token through `POST /iam/v4/oidc/token` with `grant_type=client_credentials`.
     * Why: backend jobs or trusted server-side adapters may need service access to Blocks APIs.
     * How: call only outside public browser code because it requires `clientSecret`.
     */
    clientCredentials: (request) => this.form("/iam/v4/oidc/token", {
      client_id: request.clientId,
      client_secret: request.clientSecret,
      grant_type: "client_credentials",
      scope: request.scope
    })
  };
  identityProviders = {
    /**
     * What: lists configured identity providers through `GET /iam/v4/auth/identity-providers`.
     * Why: admin UI can show available IdP configurations.
     * How: call with a type parameter when your app has a specific response model.
     */
    list: () => this.json("/iam/v4/auth/identity-providers"),
    /**
     * What: reads one identity provider through `GET /iam/v4/auth/identity-providers/{id}`.
     * Why: admin UI needs one record before edit/detail rendering.
     * How: pass the IdP id from IAM.
     */
    get: (id) => this.json(`/iam/v4/auth/identity-providers/${encodeURIComponent(id)}`),
    /**
     * What: creates an identity provider through `POST /iam/v4/auth/identity-providers`.
     * Why: authorized apps can configure tenant IdP options.
     * How: pass IAM's IdP payload and receive IAM's response as-is.
     */
    create: (request) => this.json("/iam/v4/auth/identity-providers", { body: request }),
    /**
     * What: updates an identity provider through `PUT /iam/v4/auth/identity-providers/{id}`.
     * Why: authorized apps can edit tenant IdP options.
     * How: pass the IdP id and IAM's update payload.
     */
    update: (id, request) => this.json(`/iam/v4/auth/identity-providers/${encodeURIComponent(id)}`, {
      body: request,
      method: "PUT"
    }),
    /**
     * What: changes identity-provider status through `PATCH /iam/v4/auth/identity-providers/{id}/status`.
     * Why: admin UI can enable or disable an IdP without editing the whole configuration.
     * How: pass the IdP id and status payload IAM expects.
     */
    updateStatus: (id, request) => this.json(`/iam/v4/auth/identity-providers/${encodeURIComponent(id)}/status`, {
      body: request,
      method: "PATCH"
    }),
    /**
     * What: deletes an identity provider through `DELETE /iam/v4/auth/identity-providers/{id}`.
     * Why: admin UI can remove tenant IdP configuration.
     * How: pass the IdP id; IAM decides whether deletion is allowed.
     */
    delete: (id) => this.json(`/iam/v4/auth/identity-providers/${encodeURIComponent(id)}`, { method: "DELETE" })
  };
  config = {
    /**
     * What: reads auth configuration through `GET /iam/v4/auth/config`.
     * Why: admin/settings UI can render current AuthController configuration.
     * How: call after an authorized token is available.
     */
    get: () => this.json("/iam/v4/auth/config"),
    /**
     * What: saves auth configuration through `POST /iam/v4/auth/config`.
     * Why: admin/settings UI can update AuthController behavior.
     * How: pass IAM's config payload and receive IAM's response as-is.
     */
    update: (request) => this.json("/iam/v4/auth/config", { body: request })
  };
  userCodes = {
    /**
     * What: lists user codes through `GET /iam/v4/auth/user-codes`.
     * Why: apps using user-code auth/admin flows can show existing generated codes.
     * How: call from an authorized surface.
     */
    list: () => this.json("/iam/v4/auth/user-codes"),
    /**
     * What: generates a user code through `POST /iam/v4/auth/user-codes`.
     * Why: apps using user-code flows need IAM to create the code.
     * How: pass IAM's generation payload.
     */
    generate: (request) => this.json("/iam/v4/auth/user-codes", { body: request })
  };
  clientCredentials = {
    /**
     * What: lists client credentials through `GET /iam/v4/auth/client-credentials`.
     * Why: authorized admin UIs can manage service credentials.
     * How: call from a trusted/authorized management surface.
     */
    list: () => this.json("/iam/v4/auth/client-credentials"),
    /**
     * What: creates or updates client credentials through `POST /iam/v4/auth/client-credentials`.
     * Why: authorized admin UIs can provision service credentials.
     * How: pass IAM's credential payload; do not expose generated secrets in public UI longer than necessary.
     */
    save: (request) => this.json("/iam/v4/auth/client-credentials", { body: request }),
    /**
     * What: deletes a client credential through `DELETE /iam/v4/auth/client-credentials/{id}`.
     * Why: authorized admin UIs can revoke service credentials.
     * How: pass the credential id from IAM.
     */
    delete: (id) => this.json(`/iam/v4/auth/client-credentials/${encodeURIComponent(id)}`, { method: "DELETE" })
  };
  /**
   * What: resolves the caller-owned bearer token configured on `createBlocksClient`.
   * Why: the SDK must not own browser sessions or token storage, but protected API calls still need the active token.
   * How: provide `accessToken` as a string or callback in client config; call this when adapters need to inspect the resolved token.
   */
  async accessToken() {
    return typeof this.clientConfig.accessToken === "function" ? await this.clientConfig.accessToken() : this.clientConfig.accessToken;
  }
  /**
   * What: validates the current session against IAM through `GET /iam/v4/auth/me`.
   * Why: a caller-owned `accessToken` may be absent by design -- IAM's hosted IdP flow sets the
   * session as a Secure, httpOnly cookie by default, so checking for a local token would report
   * "signed out" even when the browser holds a valid session cookie. IAM is the source of truth.
   * How: checks the raw response status rather than `userInfo()` -- `json()` intentionally never
   * throws on non-2xx (auth endpoints can return protocol-shaped error bodies), so a 401 there
   * would otherwise resolve as if the call had succeeded.
   */
  async isAuthenticated() {
    try {
      const response = await this.raw("/iam/v4/auth/me", { method: "GET" });
      return response.ok;
    } catch {
      return false;
    }
  }
  /**
   * What: sends a JSON Auth/IdPController request and returns the parsed response body.
   * Why: auth endpoints can return protocol-shaped errors, so this layer intentionally does not reshape non-2xx bodies.
   * How: SDK methods call this with the exact IAM route, method, query, and payload.
   */
  async json(path, options = {}) {
    const response = await this.raw(path, {
      auth: options.auth,
      body: options.body === void 0 ? void 0 : JSON.stringify(options.body),
      headers: options.body === void 0 ? void 0 : { "Content-Type": "application/json" },
      method: options.method ?? (options.body === void 0 ? "GET" : "POST"),
      query: options.query
    });
    return parseResponse(response);
  }
  /**
   * What: sends an `application/x-www-form-urlencoded` OIDC token request.
   * Why: `/iam/v4/oidc/token` follows OAuth/OIDC form-post semantics rather than JSON body semantics.
   * How: OIDC token helpers pass grant fields here; the response body is returned exactly as IAM sends it.
   */
  async form(path, form) {
    const body = new URLSearchParams();
    for (const [key, value] of Object.entries(form)) {
      if (value !== void 0)
        body.set(key, value);
    }
    const response = await this.raw(path, {
      auth: false,
      body,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      method: "POST"
    });
    return parseResponse(response);
  }
  async raw(path, options) {
    const url = buildUrl(this.clientConfig.apiUrl, path, options.query);
    const headers = new Headers(options.headers);
    headers.set("Accept", "application/json");
    headers.set("x-blocks-key", this.clientConfig.xBlocksKey);
    if (options.auth !== false) {
      const token = await this.accessToken();
      if (token)
        headers.set("Authorization", `Bearer ${token}`);
    }
    return this.fetchImpl(url, {
      body: options.body,
      // IAM's hosted IdP flow sets the session as a Secure, httpOnly cookie by default;
      // without this the browser never sends it back on subsequent Auth/IdP requests.
      credentials: "include",
      headers,
      method: options.method
    });
  }
  get oidcDefaults() {
    if (!this.clientConfig.oidc)
      throw new Error("Blocks OIDC config is required.");
    return this.clientConfig.oidc;
  }
};
function callbackParams(callbackUrl) {
  const url = new URL(callbackUrl);
  return {
    code: url.searchParams.get("code") ?? void 0,
    error: url.searchParams.get("error") ?? void 0,
    error_description: url.searchParams.get("error_description") ?? void 0,
    state: url.searchParams.get("state") ?? void 0
  };
}
function buildUrl(baseUrl, path, query) {
  const url = new URL(path.replace(/^\/+/, ""), `${baseUrl.replace(/\/+$/, "")}/`);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== void 0)
      url.searchParams.set(key, value);
  }
  return url.toString();
}
async function parseResponse(response) {
  const text = await response.text();
  const body = text ? parseJson(text) : void 0;
  return body;
}
function parseJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// node_modules/@seliseblocks/client/dist/data/data-client.js
var DATA_API = "/data/v4";
var BlocksDataClient = class {
  http;
  constructor(http) {
    this.http = http;
  }
  schemas = {
    /**
     * What: lists Data schemas through `GET /data/v4/schemas`.
     * Why: runtime apps and form builders need to discover available collections/schema metadata.
     * How: pass optional paging/filter fields; tenant routing always uses the `x-blocks-key` header, never `ProjectKey`.
     */
    list: (options = {}) => this.http.request(`${DATA_API}/schemas`, {
      query: schemaListQuery(options)
    }),
    /**
     * What: looks up one schema by name through `GET /data/v4/schemas`.
     * Why: apps often need a compact schema lookup before rendering a single collection/form.
     * How: pass the schema name; the SDK sends `SchemaName`, `PageNo=1`, and `PageSize=1`.
     */
    get: (schemaName) => this.http.request(`${DATA_API}/schemas`, {
      query: { PageNo: 1, PageSize: 1, SchemaName: schemaName }
    }),
    /**
     * What: reads schema summary/aggregation through `GET /data/v4/schemas/aggregation`.
     * Why: frontend admin/runtime dashboards may need schema list plus access-level summary in one response.
     * How: pass the same list filters as `schemas.list`; the SDK does not send `ProjectKey`.
     */
    aggregation: (options = {}) => this.http.request(`${DATA_API}/schemas/aggregation`, {
      query: schemaListQuery(options)
    }),
    /**
     * What: reads one schema definition by id through `GET /data/v4/schemas/get-by-id`.
     * Why: detail views need exact schema metadata when they already have the schema item id.
     * How: pass the schema id; the SDK sends it as the `id` query parameter.
     */
    getById: (id) => this.http.request(`${DATA_API}/schemas/get-by-id`, {
      query: { id }
    }),
    /**
     * What: reads general schema info through `GET /data/v4/schemas/info`.
     * Why: generic runtime UIs can bootstrap schema metadata without naming a single schema.
     * How: call after configuring `accessToken`; the SDK sends only auth plus `x-blocks-key`.
     */
    info: () => this.http.request(`${DATA_API}/schemas/info`),
    /**
     * What: reads detailed schema info through `GET /data/v4/schemas/info-by-name`.
     * Why: dynamic forms/tables need field-level metadata for one schema.
     * How: pass the schema name; the SDK sends it as `schemaName`.
     */
    infoByName: (schemaName) => this.http.request(`${DATA_API}/schemas/info-by-name`, {
      query: { schemaName }
    })
  };
  files = {
    /**
     * What: reads one file record through the current file download operation.
     * Why: frontend views need file metadata or a downloadable reference by file id.
     * How: pass `fileId` and optional Data file configuration/version fields.
     */
    get: (fileId, options = {}) => this.http.request(`${DATA_API}/files/get-file`, {
      query: {
        ConfigurationName: options.configurationName,
        FileId: fileId,
        Version: options.version
      }
    }),
    /**
     * What: batch-reads file metadata and download URLs.
     * Why: pages with many attachments should avoid one request per file.
     * How: pass the file-list payload exactly as Data expects; the SDK does not inject project fields.
     */
    getMany: (request) => this.http.request(`${DATA_API}/files/get-files`, {
      body: normalizeFileListRequest(request)
    }),
    /**
     * What: lists file records and metadata.
     * Why: storage browsers and attachment managers need paged file metadata before downloading content.
     * How: pass paging, sort, and filter fields; the SDK sends your request without any `projectKey`.
     */
    info: (request) => this.http.request(`${DATA_API}/files/get-files-info`, {
      body: withoutProjectKey(request)
    }),
    /**
     * What: creates file/version metadata and requests a pre-signed upload URL.
     * Why: browser apps should upload binary content through the URL issued by Blocks Data.
     * How: pass file metadata plus a parent directory id or module default.
     */
    presignedUploadUrl: (request) => this.http.request(`${DATA_API}/files/get-pre-signed-url-for-upload`, {
      body: normalizeUploadRequest(request)
    }),
    /**
     * What: uploads binary content to a pre-signed storage URL.
     * Why: the actual blob upload goes to cloud/object storage, not to the Blocks API host.
     * How: pass the `uploadUrl` returned by `presignedUploadUrl` plus a `Blob`, stream, or buffer; this call sends no `x-blocks-key` or bearer token.
     */
    uploadToUrl: (request) => {
      const headers = new Headers(request.headers);
      if (request.contentType && !headers.has("Content-Type"))
        headers.set("Content-Type", request.contentType);
      if (!headers.has("x-ms-blob-type"))
        headers.set("x-ms-blob-type", "Blockblob");
      return this.http.external(request.url, {
        body: request.body,
        headers,
        method: "PUT"
      });
    },
    /**
     * What: tells Storage the upload to the pre-signed URL finished, and returns the file's verification status.
     * Why: when `presignedUploadUrl` answers `uploadCompletionRequired: true`, the file is not usable until this is called.
     * How: after `uploadToUrl` succeeds, pass the `fileId` and `fileVersionId` from `presignedUploadUrl`; use the file only when `verificationStatus` is "Verified".
     */
    completeUpload: (request) => this.http.request(`${DATA_API}/files/complete-upload`, {
      body: request
    }),
    /**
     * What: creates a file/version and uploads its bytes to local storage.
     * Why: local-storage deployments need multipart upload through Blocks Data instead of a pre-signed cloud URL.
     * How: pass a `Blob`/`File` and metadata; the SDK builds `FormData` and does not add `projectKey`.
     */
    uploadToLocalStorage: (request) => this.http.request(`${DATA_API}/files/upload-file-to-local-storage`, {
      body: toLocalStorageFormData(request),
      headers: {}
    }),
    /**
     * What: moves a file to trash or permanently deletes it.
     * Why: storage UIs need to remove files when permissions and Data rules allow it.
     * How: pass `fileId` and an explicit `permanent` choice; false moves to trash.
     */
    delete: (request) => this.http.request(`${DATA_API}/files/delete-file`, {
      body: withoutProjectKey(request)
    }),
    /**
     * What: updates file additional properties.
     * Why: apps often need to attach searchable metadata such as agent status or business references to a file.
     * How: pass `itemId` and `additionalProperties`; the SDK forwards the request as-is except for not adding project fields.
     */
    updateAdditionalInfo: (request) => this.http.request(`${DATA_API}/files/update-file-additional-info`, {
      body: withoutProjectKey(request)
    }),
    versions: (request) => this.http.request(`${DATA_API}/files/get-file-versions`, {
      query: request
    }),
    createVersion: (request) => this.http.request(`${DATA_API}/files/create-file-version`, {
      body: request
    }),
    copy: (request) => this.http.request(`${DATA_API}/files/copy-file`, {
      body: request
    }),
    move: (request) => this.http.request(`${DATA_API}/files/move-file`, {
      body: request
    }),
    rename: (request) => this.http.request(`${DATA_API}/files/rename-file`, {
      body: request
    })
  };
  directories = {
    create: (request) => this.http.request(`${DATA_API}/directory/create-directory`, {
      body: request
    }),
    get: (directoryId) => this.http.request(`${DATA_API}/directory/get-directory`, {
      query: { directoryId }
    }),
    update: (request) => this.http.request(`${DATA_API}/directory/update-directory`, {
      body: request
    }),
    delete: (request) => this.http.request(`${DATA_API}/directory/delete-directory`, {
      body: request
    }),
    move: (request) => this.http.request(`${DATA_API}/directory/move-directory`, {
      body: request
    })
  };
  objects = {
    list: (request = {}) => this.http.request(`${DATA_API}/objects/get-objects`, {
      query: request
    }),
    search: (request) => this.http.request(`${DATA_API}/objects/search-objects`, {
      query: request
    }),
    trash: (request = {}) => this.http.request(`${DATA_API}/objects/get-trash`, {
      query: request
    }),
    shared: (request = {}) => this.http.request(`${DATA_API}/objects/get-shared-objects`, {
      query: request
    }),
    restore: (request) => this.http.request(`${DATA_API}/objects/restore-from-trash`, {
      body: request
    }),
    deleteFromTrash: (request) => this.http.request(`${DATA_API}/objects/delete-from-trash`, {
      body: request
    }),
    accessPolicies: (resourceId) => this.http.request(`${DATA_API}/objects/get-access-policies`, {
      query: { resourceId }
    }),
    grantAccess: (request) => this.http.request(`${DATA_API}/objects/grant-access`, {
      body: request
    }),
    updateAccess: (request) => this.http.request(`${DATA_API}/objects/update-access-policy`, {
      body: request
    }),
    revokeAccess: (request) => this.http.request(`${DATA_API}/objects/revoke-access-policy`, {
      body: request
    }),
    resolveAccess: (resourceId) => this.http.request(`${DATA_API}/objects/resolve-access`, {
      query: { resourceId }
    }),
    toggleInheritance: (request) => this.http.request(`${DATA_API}/objects/toggle-inheritance`, {
      body: request
    }),
    share: (request) => this.http.request(`${DATA_API}/objects/share-object`, {
      body: request
    })
  };
  validations = {
    /**
     * What: lists field validation rules through `GET /data/v4/data-validations`.
     * Why: dynamic forms can render backend validation rules for schema fields.
     * How: pass optional schema/field/paging filters; the SDK does not send `ProjectKey`.
     */
    list: (options = {}) => this.http.request(`${DATA_API}/data-validations`, {
      query: validationListQuery(options)
    }),
    /**
     * What: reads one validation rule through `GET /data/v4/data-validations/get-by-id`.
     * Why: validation detail screens need one rule by id.
     * How: pass the validation id.
     */
    getById: (id) => this.http.request(`${DATA_API}/data-validations/get-by-id`, {
      query: { id }
    }),
    /**
     * What: reads all validations for a schema through `GET /data/v4/data-validations/by-schema-id`.
     * Why: form builders and runtime renderers need the validation set for one schema.
     * How: pass the schema id.
     */
    bySchemaId: (schemaId) => this.http.request(`${DATA_API}/data-validations/by-schema-id`, {
      query: { schemaId }
    }),
    /**
     * What: reads validation for one schema field through `GET /data/v4/data-validations/by-schema-and-field`.
     * Why: field renderers can load rules lazily for a single field.
     * How: pass `schemaId` and `fieldName`.
     */
    bySchemaAndField: (options) => this.http.request(`${DATA_API}/data-validations/by-schema-and-field`, {
      query: options
    })
  };
  /**
   * What: executes a GraphQL operation through `POST /data/v4/gateway`.
   * Why: the Data Gateway runtime exposes schema-backed collections through GraphQL with tenant-aware access controls.
   * How: pass `query`, optional `variables`, optional `operationName`, and optional headers such as `x-graphql-playground`.
   */
  graphql(request) {
    return this.http.request(`${DATA_API}/gateway`, {
      body: {
        operationName: request.operationName,
        query: request.query,
        variables: request.variables
      },
      headers: request.headers
    });
  }
  utilities = {
    /**
     * What: generates a regex pattern through `POST /data/v4/regex/generate-regex`.
     * Why: schema/form builders can ask Blocks Data for a validation regex suggestion.
     * How: pass a text `description` and optional constraints; the SDK returns the generated pattern response.
     */
    generateRegex: (request) => this.http.request(`${DATA_API}/regex/generate-regex`, {
      body: request
    }),
    /**
     * What: reads mock data through `GET /data/v4/mock-data`.
     * Why: development/test UIs may need sample data exposed by Blocks Data.
     * How: call with an authorized token; this is read-only and does not mutate stored mock data.
     */
    mockData: () => this.http.request(`${DATA_API}/mock-data`)
  };
  /**
   * What: creates CRUD helpers for a Data runtime collection.
   * Why: frontend code usually works with schema names rather than hand-written GraphQL operations.
   * How: pass the exact schema name, such as `Product`; returned helpers call `/data/v4/gateway` and never add `ProjectKey`.
   */
  collection(schemaName, options = {}) {
    assertGraphqlName(schemaName, "schemaName");
    const listField = `get${schemaName}s`;
    const createField = `insert${schemaName}`;
    const updateField = `update${schemaName}`;
    const deleteField = `delete${schemaName}`;
    return {
      /**
       * What: creates a schema-backed item through `POST /data/v4/gateway`.
       * Why: forms need a direct runtime create operation.
       * How: pass the item payload; Data validates it against the active schema's insert input.
       */
      create: (payload) => this.graphql({
        operationName: createField,
        query: `mutation ${createField}($input: ${schemaName}InsertInput!) {
  ${createField}(input: $input) {
    acknowledged
    itemId
    message
    totalImpactedData
  }
}`,
        variables: { input: payload }
      }),
      /**
       * What: deletes a schema-backed item through `POST /data/v4/gateway`.
       * Why: collection UIs need a runtime delete operation when allowed by permissions/rules.
       * How: pass the item id from Data; the SDK sends a GraphQL `filter` on `ItemId`.
       */
      delete: (itemId, deleteOptions = {}) => this.graphql({
        operationName: deleteField,
        query: `mutation ${deleteField}($filter: String, $input: ${schemaName}DeleteInput!) {
  ${deleteField}(filter: $filter, input: $input) {
    acknowledged
    itemId
    message
    totalImpactedData
  }
}`,
        variables: {
          filter: itemIdFilter(itemId),
          input: { isHardDelete: deleteOptions.hardDelete ?? false }
        }
      }),
      /**
       * What: reads one schema-backed item through `POST /data/v4/gateway`.
       * Why: detail pages need one runtime record by id.
       * How: pass the item id from Data; the SDK queries `get{SchemaName}s` with an `ItemId` filter.
       */
      get: (itemId, getOptions = {}) => this.graphql({
        operationName: listField,
        query: collectionListQuery(listField, selectionFor(getOptions.fields ?? options.fields)),
        variables: {
          input: {
            filter: itemIdFilter(itemId),
            pageNo: 1,
            pageSize: 1
          }
        }
      }),
      /**
       * What: lists schema-backed items through `POST /data/v4/gateway`.
       * Why: tables, grids, and pickers need paged runtime records.
       * How: pass `pageNo`, `pageSize`, optional `filter`/`sort`, and GraphQL fields to select.
       */
      list: (listOptions) => this.graphql({
        operationName: listField,
        query: collectionListQuery(listField, selectionFor(listOptions?.fields ?? options.fields)),
        variables: {
          input: dynamicQueryInput(listOptions)
        }
      }),
      /**
       * What: updates a schema-backed item through `POST /data/v4/gateway`.
       * Why: edit forms need a runtime update operation.
       * How: pass the item id and partial payload; the SDK sends a GraphQL `filter` on `ItemId`.
       */
      update: (itemId, payload) => this.graphql({
        operationName: updateField,
        query: `mutation ${updateField}($filter: String, $input: ${schemaName}UpdateInput!) {
  ${updateField}(filter: $filter, input: $input) {
    acknowledged
    itemId
    message
    totalImpactedData
  }
}`,
        variables: {
          filter: itemIdFilter(itemId),
          input: payload
        }
      })
    };
  }
};
function normalizeFileListRequest(request) {
  const record = withoutProjectKey(request);
  if (request.fileIds && !record.FileIds)
    record.FileIds = request.fileIds;
  delete record.fileIds;
  return record;
}
function schemaListQuery(options) {
  return {
    CollectionName: options.collectionName,
    Keyword: options.keyword,
    PageNo: options.pageNo ?? 1,
    PageSize: options.pageSize ?? 100,
    SchemaName: options.schemaName,
    SchemaType: options.schemaType,
    SortBy: options.sortBy,
    SortDescending: options.sortDescending
  };
}
function validationListQuery(options) {
  return {
    FieldName: options.fieldName,
    Keyword: options.keyword,
    PageNo: options.pageNo ?? 1,
    PageSize: options.pageSize ?? 100,
    SchemaId: options.schemaId,
    SortBy: options.sortBy,
    SortDescending: options.sortDescending
  };
}
function normalizeUploadRequest(request) {
  const record = withoutProjectKey(request);
  if (request.fileName && !record.Name)
    record.Name = request.fileName;
  if (request.name && !record.Name)
    record.Name = request.name;
  if (request.itemId && !record.ItemId)
    record.ItemId = request.itemId;
  if (request.metaData && !record.MetaData)
    record.MetaData = request.metaData;
  if (request.parentDirectoryId && !record.ParentDirectoryId)
    record.ParentDirectoryId = request.parentDirectoryId;
  if (request.tags && !record.Tags)
    record.Tags = request.tags;
  if (request.accessModifier && !record.AccessModifier)
    record.AccessModifier = request.accessModifier;
  if (request.configurationName && !record.ConfigurationName)
    record.ConfigurationName = request.configurationName;
  if (request.moduleName !== void 0 && !record.ModuleName)
    record.ModuleName = request.moduleName;
  if (request.additionalProperties && !record.AdditionalProperties)
    record.AdditionalProperties = request.additionalProperties;
  delete record.fileName;
  delete record.contentType;
  delete record.name;
  delete record.itemId;
  delete record.metaData;
  delete record.parentDirectoryId;
  delete record.tags;
  delete record.accessModifier;
  delete record.configurationName;
  delete record.moduleName;
  delete record.additionalProperties;
  return record;
}
function toLocalStorageFormData(request) {
  const form = new FormData();
  appendFormValue(form, "File", request.file);
  appendFormValue(form, "Name", request.name);
  appendFormValue(form, "ItemId", request.itemId);
  appendFormValue(form, "MetaData", request.metaData);
  appendFormValue(form, "ParentDirectoryId", request.parentDirectoryId);
  appendFormValue(form, "Tags", Array.isArray(request.tags) ? request.tags.join(",") : request.tags);
  appendFormValue(form, "AccessModifier", request.accessModifier);
  appendFormValue(form, "ConfigurationName", request.configurationName);
  if (request.additionalProperties) {
    for (const [key, value] of Object.entries(request.additionalProperties)) {
      form.append(`AdditionalProperties[${key}]`, value);
    }
  }
  return form;
}
function appendFormValue(form, key, value) {
  if (value === void 0)
    return;
  form.append(key, value instanceof Blob ? value : String(value));
}
function withoutProjectKey(request) {
  const record = { ...request };
  delete record.projectKey;
  delete record.ProjectKey;
  return record;
}
function dynamicQueryInput(options) {
  return {
    filter: normalizeGraphqlJsonInput(options?.filter ?? options?.query),
    pageNo: options?.pageNo ?? 1,
    pageSize: options?.pageSize ?? 20,
    sort: normalizeGraphqlJsonInput(options?.sort)
  };
}
function collectionListQuery(fieldName, selection) {
  return `query ${fieldName}($input: DynamicQueryInput) {
  ${fieldName}(input: $input) {
    items {
${indent(selection, 6)}
    }
    totalCount
    pageNo
    pageSize
    totalPages
    hasNextPage
    hasPreviousPage
  }
}`;
}
function selectionFor(fields) {
  const selected = fields?.length ? fields : ["ItemId"];
  const unique = Array.from(/* @__PURE__ */ new Set(["ItemId", ...selected]));
  for (const field of unique)
    assertGraphqlName(field, "field");
  return unique.join("\n");
}
function itemIdFilter(itemId) {
  return JSON.stringify({ ItemId: itemId });
}
function normalizeGraphqlJsonInput(value) {
  if (value === void 0)
    return void 0;
  return typeof value === "string" ? value : JSON.stringify(value);
}
function assertGraphqlName(value, label) {
  if (!/^[_A-Za-z][_0-9A-Za-z]*$/.test(value)) {
    throw new Error(`Invalid Blocks Data GraphQL ${label}: ${value}`);
  }
}
function indent(value, spaces) {
  const pad = " ".repeat(spaces);
  return value.split("\n").map((line) => `${pad}${line}`).join("\n");
}

// node_modules/@seliseblocks/client/dist/http/errors.js
var BlocksApiError = class extends Error {
  status;
  statusText;
  body;
  constructor(status, statusText, body) {
    super(buildMessage(status, statusText, body));
    this.status = status;
    this.statusText = statusText;
    this.body = body;
    this.name = "BlocksApiError";
  }
};
function buildMessage(status, statusText, body) {
  if (typeof body === "object" && body) {
    const record = body;
    const message = record.message ?? record.detail ?? record.error_description ?? record.error;
    if (typeof message === "string" && message)
      return `Blocks API ${status} ${statusText}: ${message}`;
    const details = describeErrors(record.errors ?? record.Errors);
    const title = typeof record.title === "string" ? record.title : "";
    if (details)
      return `Blocks API ${status} ${statusText}: ${details}`;
    if (title)
      return `Blocks API ${status} ${statusText}: ${title}`;
  }
  if (typeof body === "string" && body)
    return `Blocks API ${status} ${statusText}: ${body}`;
  return `Blocks API ${status} ${statusText}`;
}
var MAX_ERROR_ENTRIES = 5;
function describeErrors(errors) {
  if (typeof errors !== "object" || !errors || Array.isArray(errors))
    return "";
  const parts = [];
  for (const [field, value] of Object.entries(errors)) {
    const texts = (Array.isArray(value) ? value : [value]).filter((text) => typeof text === "string" && text.length > 0);
    if (texts.length === 0)
      continue;
    parts.push(field ? `${field}: ${texts.join(", ")}` : texts.join(", "));
    if (parts.length === MAX_ERROR_ENTRIES)
      break;
  }
  return parts.join("; ");
}

// node_modules/@seliseblocks/client/dist/http/http-client.js
var BlocksHttpClient = class {
  config;
  auth;
  fetchImpl;
  constructor(config, auth, fetchImpl = globalThis.fetch?.bind(globalThis)) {
    this.config = config;
    this.auth = auth;
    this.fetchImpl = fetchImpl;
    if (!this.fetchImpl)
      throw new Error("Blocks client requires fetch.");
  }
  async request(path, options = {}) {
    const response = await this.send(path, { ...options, headers: withJsonAccept(options.headers) });
    const body = await parseBody(response);
    if (!response.ok)
      throw new BlocksApiError(response.status, response.statusText, body);
    return body;
  }
  /**
   * What: sends a Blocks API request and returns the raw `Response`, unread.
   * Why: some answers carry meaning in the status and headers rather than only the
   * body -- a function invocation's 202 vs. its synchronous answer, `Retry-After`,
   * a streamed body -- which `request` reduces to parsed JSON.
   * How: same credentials, `x-blocks-key`, same-origin guard and one-shot
   * `onUnauthorized` retry as `request`; never throws on a non-2xx status. `Accept`
   * is left to the caller's headers.
   */
  async send(path, options = {}) {
    const url = buildUrl2(this.config.apiUrl, path, options.query);
    const rawBody = isBodyInit(options.body) ? options.body : void 0;
    const attempt = async (accessTokenOverride) => {
      const headers = new Headers(options.headers);
      headers.set("x-blocks-key", this.config.xBlocksKey);
      if (options.body !== void 0 && !rawBody && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      if (options.auth !== false) {
        const token = accessTokenOverride ?? options.accessToken ?? await this.auth.accessToken();
        if (token)
          headers.set("Authorization", `Bearer ${token}`);
      }
      return this.fetchImpl(url, {
        body: rawBody ?? (options.body === void 0 ? void 0 : JSON.stringify(options.body)),
        // IAM's hosted IdP flow sets the session as a Secure, httpOnly cookie by default;
        // without this the browser never sends it back on subsequent Blocks API calls.
        credentials: "include",
        headers,
        method: options.method ?? (options.body === void 0 ? "GET" : "POST"),
        signal: options.signal
      });
    };
    let response = await attempt();
    if (response.status === 401 && options.auth !== false && options.accessToken === void 0 && this.config.onUnauthorized) {
      const freshToken = await this.config.onUnauthorized();
      if (freshToken)
        response = await attempt(freshToken);
    }
    return response;
  }
  async external(url, options = {}) {
    const response = await this.fetchImpl(url, {
      body: options.body,
      headers: options.headers,
      method: options.method ?? "GET"
    });
    const body = await parseBody(response);
    if (!response.ok)
      throw new BlocksApiError(response.status, response.statusText, body);
    return body;
  }
};
function sameOriginOnly(path, baseUrl) {
  const target = new URL(path);
  const base = new URL(`${baseUrl}/`);
  if (target.origin !== base.origin) {
    throw new Error(`Refusing to send Blocks credentials to ${target.origin}: it is not the configured apiUrl (${base.origin}). Use blocks.http.external(url) for third-party URLs such as a pre-signed storage upload.`);
  }
  return target;
}
function withJsonAccept(headers) {
  const merged = new Headers(headers);
  merged.set("Accept", "application/json");
  return merged;
}
function isBodyInit(value) {
  return typeof Blob !== "undefined" && value instanceof Blob || typeof FormData !== "undefined" && value instanceof FormData || typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams || typeof ReadableStream !== "undefined" && value instanceof ReadableStream || value instanceof ArrayBuffer || ArrayBuffer.isView(value);
}
function buildUrl2(baseUrl, path, query) {
  const url = /^https?:\/\//i.test(path) ? sameOriginOnly(path, baseUrl) : new URL(path.replace(/^\/+/, ""), `${baseUrl}/`);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value === void 0)
      continue;
    if (Array.isArray(value)) {
      for (const item of value)
        url.searchParams.append(key, String(item));
    } else {
      url.searchParams.set(key, String(value));
    }
  }
  return url.toString();
}
async function parseBody(response) {
  if (response.status === 204)
    return void 0;
  const text = await response.text();
  if (!text)
    return void 0;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

// node_modules/@seliseblocks/client/dist/iam/iam-client.js
var BlocksIAMClient = class {
  http;
  constructor(http) {
    this.http = http;
  }
  /**
   * Current authenticated IAM account from `GET /iam/v4/iam/me`.
   * Use this for app profile bootstrapping because it returns the Blocks user record,
   * roles, permissions, and active organization context according to the access token.
   */
  me() {
    return this.http.request("/iam/v4/iam/me");
  }
  /**
   * Updates the current authenticated user's IAM profile through `POST /iam/v4/iam/me`.
   * The backend resolves the user id from the token; callers must not send another user's id.
   */
  updateMe(request) {
    return this.http.request("/iam/v4/iam/me", { body: request });
  }
  users = {
    /**
     * What: creates a user through `POST /iam/v4/iam/users/create`.
     * Why: authorized admin UIs need to invite/provision users in the active tenant/organization.
     * How: pass IAM's create-user payload; caller permissions determine whether the API accepts it.
     */
    create: (request) => this.http.request("/iam/v4/iam/users/create", { body: request }),
    /**
     * What: updates a user through `POST /iam/v4/iam/users/{id}`.
     * Why: authorized admin UIs need to edit IAM profile fields.
     * How: pass the user id in the route and IAM's update payload in the body.
     */
    update: (id, request) => this.http.request(`/iam/v4/iam/users/${encodeURIComponent(id)}`, { body: request }),
    /**
     * What: deactivates a user through `POST /iam/v4/iam/users/deactivate`.
     * Why: admin UIs need to remove access without deleting the user record.
     * How: pass IAM's deactivate payload for the target user.
     */
    deactivate: (request) => this.http.request("/iam/v4/iam/users/deactivate", { body: request }),
    /**
     * What: activates a user through `POST /iam/v4/iam/users/activate`.
     * Why: admin UIs need to restore access for a previously inactive account.
     * How: pass `userId` and a non-empty `reason` -- IAM requires the reason (deactivate does
     * not take one) and answers 400 without it.
     */
    activate: (request) => this.http.request("/iam/v4/iam/users/activate", { body: request }),
    /**
     * What: queries users through `POST /iam/v4/iam/users`.
     * Why: IAM uses a POST-read contract for paging/filtering user lists.
     * How: pass `pageNo`, `pageSize`, search/filter fields, or the exact IAM list payload your UI needs.
     */
    list: (request = {}) => this.http.request("/iam/v4/iam/users", { body: request }),
    /**
     * What: reads one user through `GET /iam/v4/iam/users/{id}`.
     * Why: user detail screens need one IAM user record, optionally for a specific organization context.
     * How: pass the user id and optional `organizationId`.
     */
    get: (id, options = {}) => this.http.request(`/iam/v4/iam/users/${encodeURIComponent(id)}`, {
      query: { organizationId: options.organizationId }
    }),
    /**
     * What: updates user access through `POST /iam/v4/iam/users/access`.
     * Why: admin UIs need to grant or change roles/permissions for a user.
     * How: pass IAM's access payload; the active token and tenant header define allowed scope.
     */
    updateAccess: (request) => this.http.request("/iam/v4/iam/users/access", { body: request }),
    /**
     * What: revokes user access through `POST /iam/v4/iam/users/revoke-access`.
     * Why: admin UIs need to remove roles/permissions or organization access.
     * How: pass IAM's revoke-access payload.
     */
    revokeAccess: (request) => this.http.request("/iam/v4/iam/users/revoke-access", { body: request }),
    /**
     * What: checks email availability through `POST /iam/v4/iam/email/available`.
     * Why: signup and invite forms can validate duplicate email state before submit.
     * How: pass `{ email }` as a signed-in user whose role has `blocks-iam::iam::email-available` -- IAM
     * protects it since 2026-10-14 (it was public, and it reveals whether an address is registered), so a
     * pre-login signup form cannot call it. The address travels in the body; IAM deprecated the GET form.
     */
    emailAvailable: (query) => this.http.request("/iam/v4/iam/email/available", {
      body: { email: query.email ?? query.Email }
    }),
    /**
     * What: checks whether a user exists through `POST /iam/v4/iam/users/exists`.
     * Why: account and invite flows may need an existence check by email.
     * How: pass the email string; it is sent in the body (IAM deprecated the GET form).
     */
    exists: (email) => this.http.request("/iam/v4/iam/users/exists", { body: { email } })
  };
  permissions = {
    /**
     * What: creates a permission through `POST /iam/v4/iam/permissions/create`.
     * Why: authorized admin tooling may manage custom IAM permission definitions.
     * How: pass IAM's create-permission payload.
     */
    create: (request) => this.http.request("/iam/v4/iam/permissions/create", { body: request }),
    /**
     * What: updates a permission through `POST /iam/v4/iam/permissions/{id}`.
     * Why: admin tooling may need to edit permission metadata.
     * How: pass the permission id and IAM's update payload.
     */
    update: (id, request) => this.http.request(`/iam/v4/iam/permissions/${encodeURIComponent(id)}`, { body: request }),
    /**
     * What: queries permissions through `POST /iam/v4/iam/permissions`.
     * Why: IAM uses a POST-read contract for permission paging/filtering.
     * How: pass `pageNo`, `pageSize`, search/filter fields, or IAM's exact list payload.
     */
    list: (request = {}) => this.http.request("/iam/v4/iam/permissions", { body: request }),
    /**
     * What: groups permissions by severity through `GET /iam/v4/iam/permissions/by-severity`.
     * Why: role/access UIs often display permissions grouped by risk or category.
     * How: call after an authorized token is available.
     */
    bySeverity: () => this.http.request("/iam/v4/iam/permissions/by-severity"),
    /**
     * What: reads one permission through `GET /iam/v4/iam/permissions/{id}`.
     * Why: admin detail/edit screens need one permission record.
     * How: pass the permission id from IAM.
     */
    get: (id) => this.http.request(`/iam/v4/iam/permissions/${encodeURIComponent(id)}`)
  };
  roles = {
    /**
     * What: creates a role through `POST /iam/v4/iam/roles/create`.
     * Why: admin UIs need to define permission bundles users can be assigned to.
     * How: pass IAM's create-role payload.
     */
    create: (request) => this.http.request("/iam/v4/iam/roles/create", { body: request }),
    /**
     * What: updates a role through `POST /iam/v4/iam/roles/update`.
     * Why: admin UIs need to edit role names, metadata, or other IAM-supported fields.
     * How: pass IAM's role update payload.
     */
    update: (request) => this.http.request("/iam/v4/iam/roles/update", { body: request }),
    /**
     * What: queries roles through `POST /iam/v4/iam/roles`.
     * Why: IAM uses a POST-read contract for role paging/filtering.
     * How: pass `pageNo`, `pageSize`, search/filter fields, or IAM's exact list payload.
     */
    list: (request = {}) => this.http.request("/iam/v4/iam/roles", { body: request }),
    /**
     * What: reads one role through `GET /iam/v4/iam/roles/{id}`.
     * Why: role detail/edit screens need one IAM role record.
     * How: pass the role id from IAM.
     */
    get: (id) => this.http.request(`/iam/v4/iam/roles/${encodeURIComponent(id)}`),
    /**
     * What: assigns permissions to a role through `POST /iam/v4/iam/roles/assign-permissions`.
     * Why: role editors need to attach or replace permission sets.
     * How: pass IAM's assign-permissions payload.
     */
    assignPermissions: (request) => this.http.request("/iam/v4/iam/roles/assign-permissions", { body: request }),
    /**
     * What: lists assignable roles through `GET /iam/v4/iam/roles/assignable`.
     * Why: user-access UIs should only show roles the current user can assign.
     * How: call after an authorized token is available.
     */
    assignable: () => this.http.request("/iam/v4/iam/roles/assignable")
  };
  resources = {
    /**
     * What: lists resource groups through `GET /iam/v4/iam/resource-groups`.
     * Why: permission screens need resource grouping metadata for navigation and display.
     * How: call after an authorized token is available.
     */
    groups: () => this.http.request("/iam/v4/iam/resource-groups"),
    /**
     * What: lists feature/resource flags through `GET /iam/v4/iam/resource/features`.
     * Why: frontends use this to feature-gate UI based on current roles and permissions.
     * How: pass optional query fields supported by IAM; the active token defines the user context.
     */
    features: (query = {}) => this.http.request("/iam/v4/iam/resource/features", { query })
  };
  organizations = {
    /**
     * What: creates an organization through `POST /iam/v4/iam/organizations/create`.
     * Why: authorized admin UIs may need tenant organization management.
     * How: pass IAM's create-organization payload.
     */
    create: (request) => this.http.request("/iam/v4/iam/organizations/create", { body: request }),
    /**
     * What: updates an organization through `POST /iam/v4/iam/organizations/{id}`.
     * Why: organization settings screens need to edit metadata/config.
     * How: pass the organization id and IAM's update payload.
     */
    update: (id, request) => this.http.request(`/iam/v4/iam/organizations/${encodeURIComponent(id)}`, { body: request }),
    /**
     * What: lists organizations through `GET /iam/v4/iam/organizations`.
     * Why: admin UIs need organization browsing and selection.
     * How: pass IAM's query fields -- `Page` (from 0), `PageSize`, `Filter.Search`, `Filter.IsDisabled`,
     * `Filter.ParentOrganizationId`, `Filter.Ids` (an array). IAM refuses any `Filter.*` field unless
     * `Filter.Search` is a non-empty term; to filter without a search, filter the returned list instead.
     */
    list: (query = {}) => this.http.request("/iam/v4/iam/organizations", { query }),
    /**
     * What: reads one organization through `GET /iam/v4/iam/organizations/{id}`.
     * Why: organization detail screens need one organization record.
     * How: pass the organization id from IAM.
     */
    get: (id) => this.http.request(`/iam/v4/iam/organizations/${encodeURIComponent(id)}`),
    /**
     * What: lists current-user organizations through `GET /iam/v4/iam/organizations/my`.
     * Why: apps need available organizations for org switchers and context selectors.
     * How: call with the current user's access token.
     */
    my: () => this.http.request("/iam/v4/iam/organizations/my"),
    /**
     * What: reads organization configuration through `GET /iam/v4/iam/organizations/config`.
     * Why: settings screens need the active organization's current configuration.
     * How: call with an authorized token in the desired organization context.
     */
    getConfig: () => this.http.request("/iam/v4/iam/organizations/config"),
    /**
     * What: saves organization configuration through `POST /iam/v4/iam/organizations/config`.
     * Why: settings screens need to persist organization-level behavior.
     * How: pass IAM's organization config payload.
     */
    saveConfig: (request) => this.http.request("/iam/v4/iam/organizations/config", { body: request })
  };
  signupSettings = {
    /**
     * What: reads signup settings through `GET /iam/v4/iam/signup-settings`.
     * Why: public signup screens need tenant policy before a user is authenticated.
     * How: call without an access token; the SDK still sends `x-blocks-key`.
     */
    get: () => this.http.request("/iam/v4/iam/signup-settings", { auth: false }),
    /**
     * What: saves signup settings through `POST /iam/v4/iam/signup-settings`.
     * Why: admin/settings screens need to configure signup policy.
     * How: pass IAM's signup-settings payload with an authorized token.
     */
    save: (request) => this.http.request("/iam/v4/iam/signup-settings", { body: request })
  };
};

// node_modules/@seliseblocks/client/dist/localization/localization-client.js
var LOCALIZATION_API = "/localization/v4";
var BlocksLocalizationClient = class {
  http;
  dictionaries = /* @__PURE__ */ new Map();
  activeLanguage = "";
  constructor(http) {
    this.http = http;
  }
  /**
   * What: lists available languages through `GET /localization/v4/Language/Gets`.
   * Why: apps need tenant-supported cultures for language pickers and startup locale selection.
   * How: call without an access token; the SDK still sends `x-blocks-key`.
   */
  languages() {
    return this.http.request(`${LOCALIZATION_API}/Language/Gets`, {
      auth: false
    });
  }
  /**
   * What: lists available localization modules through `GET /localization/v4/Module/Gets`.
   * Why: apps can discover which translation bundles exist for the tenant.
   * How: call without an access token; the SDK still sends `x-blocks-key`.
   */
  modules() {
    return this.http.request(`${LOCALIZATION_API}/Module/Gets`, {
      auth: false
    });
  }
  /**
   * What: loads one module dictionary through `GET /localization/v4/Key/GetUilmFile`.
   * Why: framework-neutral apps need raw translation dictionaries without adopting a specific i18n library.
   * How: pass `moduleName` and `language`; the SDK normalizes string values and caches the dictionary in this client instance.
   */
  async translations(moduleName, language) {
    const result = await this.http.request(`${LOCALIZATION_API}/Key/GetUilmFile`, {
      auth: false,
      query: { Language: language, ModuleName: moduleName }
    });
    const dictionary = normalizeDictionary(result);
    this.dictionaries.set(cacheKey(language, moduleName), dictionary);
    this.activeLanguage = language;
    return dictionary;
  }
  /**
   * What: lists languages resolved for the active Blocks tenant through `GET /localization/v4/Language/GetLanguagesForCurrentTenant`.
   * Why: multi-tenant apps should show the languages actually enabled for the tenant behind the current `x-blocks-key`.
   * How: call during app startup or settings screen load; the SDK sends `x-blocks-key` and the caller access token when configured.
   */
  languagesForCurrentTenant() {
    return this.http.request(`${LOCALIZATION_API}/Language/GetLanguagesForCurrentTenant`);
  }
  /**
   * What: lists localization modules resolved for the active Blocks tenant through `GET /localization/v4/Module/GetModulesForCurrentTenant`.
   * Why: apps can discover tenant-scoped bundles such as `common`, `dashboard`, or feature modules before loading translations.
   * How: call with the configured client; the tenant is selected by `x-blocks-key`, not by a `ProjectKey` query/body value.
   */
  modulesForCurrentTenant() {
    return this.http.request(`${LOCALIZATION_API}/Module/GetModulesForCurrentTenant`);
  }
  /**
   * What: loads the authorized cloud UILM dictionary through `GET /localization/v4/Key/GetCloudUilmFile`.
   * Why: signed-in app surfaces can load protected tenant dictionaries while keeping session/token ownership in the caller app.
   * How: pass `moduleName` and `language`; the SDK sends the caller access token when configured, normalizes string values, and caches the result for `t()`.
   */
  async cloudTranslations(moduleName, language) {
    const result = await this.http.request(`${LOCALIZATION_API}/Key/GetCloudUilmFile`, {
      query: { Language: language, ModuleName: moduleName }
    });
    const dictionary = normalizeDictionary(result);
    this.dictionaries.set(cacheKey(language, moduleName), dictionary);
    this.activeLanguage = language;
    return dictionary;
  }
  /**
   * What: retrieves exact localization key records through `POST /localization/v4/Key/GetsByKeyNames`.
   * Why: apps sometimes need key metadata or selected translations without downloading a whole module dictionary.
   * How: pass `keyNames` and optional `moduleId`; the SDK posts the body as-is except it removes any accidental `ProjectKey`/`projectKey`.
   */
  keysByNames(request) {
    return this.http.request(`${LOCALIZATION_API}/Key/GetsByKeyNames`, {
      body: withoutProjectKey2(request),
      method: "POST"
    });
  }
  /**
   * What: loads multiple module dictionaries and merges them.
   * Why: most apps need several translation modules during startup.
   * How: pass a language and module list; later modules overwrite earlier keys if the same key appears twice.
   */
  async load(language, modules) {
    const dictionaries = await Promise.all(modules.map((moduleName) => this.translations(moduleName, language)));
    return Object.assign({}, ...dictionaries);
  }
  /**
   * What: loads multiple authorized cloud UILM dictionaries and merges them.
   * Why: signed-in runtime areas can hydrate all protected translation modules needed for a screen in one app-level call.
   * How: pass a language and module list; later modules overwrite earlier keys if the same key appears twice.
   */
  async loadCloud(language, modules) {
    const dictionaries = await Promise.all(modules.map((moduleName) => this.cloudTranslations(moduleName, language)));
    return Object.assign({}, ...dictionaries);
  }
  /**
   * What: resolves a translated string from dictionaries already loaded by `translations()` or `load()`.
   * Why: simple apps can read labels without adding a framework-specific localization package.
   * How: pass a key, optional fallback, and optional `language`/`moduleName`; missing keys return fallback or the key.
   */
  t(key, fallback, options = {}) {
    const language = options.language ?? this.activeLanguage;
    if (options.moduleName) {
      return this.dictionaries.get(cacheKey(language, options.moduleName))?.[key] ?? fallback ?? key;
    }
    for (const [dictionaryKey, dictionary] of this.dictionaries) {
      if (language && !dictionaryKey.startsWith(`${language}:`))
        continue;
      const value = dictionary[key];
      if (value)
        return value;
    }
    return fallback ?? key;
  }
};
function normalizeDictionary(value) {
  if (typeof value === "object" && value) {
    const record = value;
    if (typeof record.data === "object" && record.data)
      return stringifyValues(record.data);
    return stringifyValues(record);
  }
  return {};
}
function stringifyValues(record) {
  const result = {};
  for (const [key, value] of Object.entries(record)) {
    if (typeof value === "string")
      result[key] = value;
  }
  return result;
}
function cacheKey(language, moduleName) {
  return `${language}:${moduleName}`;
}
function withoutProjectKey2(value) {
  const clone = { ...value };
  delete clone.ProjectKey;
  delete clone.projectKey;
  return clone;
}

// node_modules/@seliseblocks/client/dist/logic/route.js
function trimSlashes(value) {
  let start = 0;
  let end = value.length;
  while (start < end && value[start] === "/")
    start++;
  while (end > start && value[end - 1] === "/")
    end--;
  return value.slice(start, end);
}

// node_modules/@seliseblocks/client/dist/logic/functions-client.js
var FUNCTION_API = "/api/fn";
var BlocksFunctionError = class extends BlocksApiError {
  code;
  fix;
  requestId;
  /** Seconds the platform asked to wait (`Retry-After`, on 429/503), when it said. */
  retryAfterSeconds;
  /**
   * True when the same call may work later without a change: 429 (rate limit), 502/503 (starting after sleep,
   * busy, unavailable) and 504 (`FN_TIMEOUT`). False for a 503 that needs someone to act first (`FN_TENANT_PAUSED`,
   * `FN_FUNCTION_PAUSED`, `FN_PROJECT_NOT_READY`): waiting does not help. A function that is not idempotent should not be called again blindly.
   */
  retryable;
  constructor(status, statusText, body, retryAfterSeconds) {
    super(status, statusText, body);
    this.name = "BlocksFunctionError";
    this.code = body.code;
    this.fix = body.fix;
    this.requestId = body.requestId;
    if (retryAfterSeconds !== void 0)
      this.retryAfterSeconds = retryAfterSeconds;
    this.retryable = RETRYABLE_STATUS.has(status) && !NEEDS_ACTION_CODES.has(body.code);
  }
};
var RETRYABLE_STATUS = /* @__PURE__ */ new Set([429, 502, 503, 504]);
var NEEDS_ACTION_CODES = /* @__PURE__ */ new Set(["FN_TENANT_PAUSED", "FN_FUNCTION_PAUSED", "FN_PROJECT_NOT_READY"]);
function retryAfterOf(headers) {
  const raw = headers.get("retry-after")?.trim();
  if (!raw)
    return void 0;
  if (/^\d+$/.test(raw))
    return Number(raw);
  const at = /[a-z]/i.test(raw) ? Date.parse(raw) : Number.NaN;
  return Number.isNaN(at) ? void 0 : Math.max(0, Math.ceil((at - Date.now()) / 1e3));
}
var BlocksFunctionsClient = class {
  http;
  apiUrl;
  constructor(http, apiUrl) {
    this.http = http;
    this.apiUrl = apiUrl;
  }
  /**
   * What: the absolute public URL of a function (optionally with a sub-path).
   * Why: third parties (webhooks, other backends) call the function directly and need its address.
   * How: `target` is a function id, or a custom route path the function declares (`orders/42`).
   * Callers send this project's `x-blocks-key`, plus a Blocks bearer token unless the function is public.
   */
  url(target, path) {
    return `${this.apiUrl}${routeOf(target, path)}`;
  }
  /**
   * What: calls a function and returns its answer (status, headers, body).
   * Why: functions answer synchronously, and some callers need the status or a header, not just the value.
   * How: `target` is a function id or a declared custom route path. A non-2xx answer with the platform's
   * error body `{ code, message, fix, requestId }` throws `BlocksFunctionError`; any other non-2xx
   * (a status the function chose itself, a gateway page) throws `BlocksApiError`.
   */
  async invoke(target, options = {}) {
    const response = await this.invokeRaw(target, options);
    const body = await parseBody(response);
    if (!response.ok)
      throw errorOf(response, body);
    const requestId = response.headers.get("x-request-id") ?? void 0;
    return { status: response.status, headers: response.headers, body, ...requestId ? { requestId } : {} };
  }
  /**
   * What: calls a function and returns the unread `Response`.
   * Why: a streaming function (an `async function*` handler) sends its pieces as they come; reading
   * them needs the body stream, which `invoke` buffers.
   * How: same request as `invoke`. Pass `headers: { Accept: "text/event-stream" }` for Server-Sent
   * Events; otherwise the pieces arrive as chunked text. Never throws on a non-2xx status -- check `response.ok`.
   */
  invokeRaw(target, options = {}) {
    const headers = new Headers(options.headers);
    if (!headers.has("Accept"))
      headers.set("Accept", "application/json");
    return this.http.send(routeOf(target, options.path), {
      auth: options.auth,
      body: options.body,
      headers,
      method: options.method ?? "POST",
      query: options.query,
      signal: options.signal
    });
  }
  /**
   * What: calls a function and returns its value.
   * Why: most callers want the handler's return value, not the transport details.
   * How: the answer's body, parsed. Errors throw as in `invoke` (`BlocksFunctionError` for the
   * `{ code, message, fix, requestId }` body).
   */
  async call(target, options = {}) {
    return (await this.invoke(target, options)).body;
  }
};
function errorOf(response, body) {
  if (isErrorBody(body))
    return new BlocksFunctionError(response.status, response.statusText, body, retryAfterOf(response.headers));
  return new BlocksApiError(response.status, response.statusText, body);
}
function isErrorBody(body) {
  if (typeof body !== "object" || body === null)
    return false;
  const record = body;
  return typeof record.code === "string" && typeof record.message === "string" && typeof record.requestId === "string" && typeof record.fix === "string";
}
function routeOf(target, path) {
  const root = trimSlashes(target ?? "");
  if (!root)
    throw new Error("A function id or route path is required.");
  const suffix = trimSlashes(path ?? "");
  const joined = suffix ? `${root}/${suffix}` : root;
  return `${FUNCTION_API}/${joined.split("/").map(encodeURIComponent).join("/")}`;
}

// node_modules/@seliseblocks/client/dist/logic/proxy-client.js
var PROXY_GATEWAY_API = "/logic/v4/proxy/gateway";
var BlocksProxyClient = class {
  http;
  apiUrl;
  constructor(http, apiUrl) {
    this.http = http;
    this.apiUrl = apiUrl;
  }
  /**
   * What: the absolute gateway URL of a proxy route.
   * Why: other backends and tools call the proxy directly.
   * How: callers send this project's `x-blocks-key`, plus a Blocks bearer token unless the proxy is Public.
   */
  url(slug, path) {
    return `${this.apiUrl}${routeOf2(slug, path)}`;
  }
  /**
   * What: calls the upstream through the proxy and returns the parsed response body.
   * Why: app code reaches a third-party API without holding its URL or keys.
   * How: `method` (default GET) must be one the proxy allows and `path` must match a declared route.
   * Non-2xx -- the upstream's own errors, and gateway refusals with `PROXY_GATEWAY_<OUTCOME>` codes
   * (401 no/invalid token, 403 access rules or undeclared route, 404 unknown or disabled proxy, 405
   * method not allowed, 413 body over 1 MB, 422 body not mergeable, 429 rate limit with
   * `Retry-After`, 502/503/504 upstream failure/unavailable/timeout) -- throws `BlocksApiError`.
   */
  request(slug, options = {}) {
    return this.http.request(routeOf2(slug, options.path), {
      auth: options.auth,
      body: options.body,
      headers: options.headers,
      method: options.method ?? "GET",
      query: options.query,
      signal: options.signal
    });
  }
  /**
   * What: the same call, returning the unread `Response`.
   * Why: for non-JSON upstream bodies (files, streams) or when headers such as `Retry-After` matter.
   * How: never throws on a non-2xx status -- check `response.ok`.
   */
  requestRaw(slug, options = {}) {
    return this.http.send(routeOf2(slug, options.path), {
      auth: options.auth,
      body: options.body,
      headers: options.headers,
      method: options.method ?? "GET",
      query: options.query,
      signal: options.signal
    });
  }
};
function routeOf2(slug, path) {
  if (!slug)
    throw new Error("A proxy slug is required.");
  const suffix = trimSlashes(path ?? "");
  const root = `${PROXY_GATEWAY_API}/${encodeURIComponent(slug)}`;
  return suffix ? `${root}/${suffix}` : root;
}

// node_modules/@seliseblocks/client/dist/logic/logic-client.js
var BlocksLogicClient = class {
  functions;
  proxy;
  constructor(http, apiUrl) {
    this.functions = new BlocksFunctionsClient(http, apiUrl);
    this.proxy = new BlocksProxyClient(http, apiUrl);
  }
};

// node_modules/@seliseblocks/client/dist/mail/mail-client.js
var MAIL_API = "/logic/v4/Mail";
var BlocksMailClient = class {
  http;
  constructor(http) {
    this.http = http;
  }
  /**
   * What: sends an email through `POST /logic/v4/Mail/Send` using the tenant's default mail configuration.
   * Why: app code needs to trigger transactional email (welcome, password reset, alerts) without managing SMTP directly.
   * How: pass recipients plus `purpose`/`language` to select the right template, and `subjectDataContext`/`bodyDataContext` for placeholder values.
   */
  send(request) {
    return this.http.request(`${MAIL_API}/Send`, { body: request });
  }
  /**
   * What: sends an email through `POST /logic/v4/Mail/SendToAny`.
   * Why: some sends need a provider-routing hint the default `send` doesn't take, such as marking a test send.
   * How: same fields as `send`, plus `isTestMail`.
   */
  sendToAny(request) {
    return this.http.request(`${MAIL_API}/SendToAny`, { body: request });
  }
};

// node_modules/@seliseblocks/client/dist/mfa/mfa-client.js
var MFA_API = "/iam/v4/mfa";
var BlocksMfaClient = class {
  http;
  constructor(http) {
    this.http = http;
  }
  /**
   * What: reads the tenant's current MFA policy through `GET /iam/v4/mfa/config`.
   * Why: consumer apps can check whether MFA is enabled/required before prompting enrollment.
   * How: call with an authorized token; the SDK returns IAM's policy shape as-is.
   */
  config() {
    return this.http.request(`${MFA_API}/config`);
  }
  /**
   * What: saves the tenant's MFA policy through `POST /iam/v4/mfa/config`.
   * Why: tenant admin/settings screens need to turn MFA on/off, require it for specific roles,
   * or configure backup codes -- this is not a user self-service action.
   * How: pass IAM's full config payload with an authorized, sufficiently-privileged token.
   */
  saveConfig(request) {
    return this.http.request(`${MFA_API}/config`, { body: request });
  }
  totp = {
    /**
     * What: starts TOTP enrollment through `POST /iam/v4/mfa/totp/setup`.
     * Why: authenticator-app enrollment needs a secret/QR payload from IAM before the user can scan it.
     * How: call for the signed-in user, then render IAM's returned secret/QR data in your enrollment UI.
     */
    setup: () => this.http.request(`${MFA_API}/totp/setup`, { method: "POST" }),
    /**
     * What: confirms TOTP enrollment through `POST /iam/v4/mfa/totp/verify-setup`.
     * Why: IAM must confirm the user's authenticator app is correctly configured before enabling TOTP.
     * How: pass the 6-digit `code` the user typed from their authenticator app.
     */
    verifySetup: (request) => this.http.request(`${MFA_API}/totp/verify-setup`, { body: request })
  };
  /**
   * What: sends an OTP challenge through `POST /iam/v4/mfa/generate`.
   * Why: email/SMS-based MFA needs IAM to issue and deliver a one-time code before verification.
   * How: pass the target `mfaType`; IAM returns an `mfaId` to pass to `verify`/`resend`.
   */
  generate(request) {
    return this.http.request(`${MFA_API}/generate`, { body: request });
  }
  /**
   * What: resends a pending OTP through `POST /iam/v4/mfa/resend`.
   * Why: users may not receive the first code (SMS delay, spam filtering) and need a retry.
   * How: pass the `mfaId` returned from `generate`.
   */
  resend(request) {
    return this.http.request(`${MFA_API}/resend`, { body: request });
  }
  /**
   * What: verifies an OTP or step-up challenge through `POST /iam/v4/mfa/verify`.
   * Why: login and sensitive in-app actions need this to confirm the code the user entered.
   * How: pass `mfaId`, `verificationCode`, and `authType`; set `isFromTokenCall` when verifying as part of a token/login exchange rather than a standalone check.
   */
  verify(request) {
    return this.http.request(`${MFA_API}/verify`, { body: request });
  }
  /**
   * What: sets the signed-in user's active MFA method through `PUT /iam/v4/mfa/method`.
   * Why: users who have enrolled more than one method need to switch which one is active.
   * How: pass the `mfaType` to activate; enroll it first (e.g. via `totp.setup`/`verifySetup`) if it isn't already.
     * Careful: IAM only branches on TOTP (1) and Email (2) here -- every other value falls through to its
     * disable path and turns the user's MFA off. Use `disable()` when that is the intent.
   */
  setMethod(request) {
    return this.http.request(`${MFA_API}/method`, {
      body: request,
      method: "PUT"
    });
  }
  /**
   * What: disables MFA for the signed-in user through `POST /iam/v4/mfa/disable`.
   * Why: users need a self-service way to turn MFA off when the tenant's policy allows opt-out.
   * How: call with an authorized token; IAM enforces whether opt-out is permitted for this tenant/role.
   */
  disable() {
    return this.http.request(`${MFA_API}/disable`, { method: "POST" });
  }
  backupCodes = {
    /**
     * What: lists the signed-in user's backup codes through `GET /iam/v4/mfa/backup-codes`.
     * Why: account-security screens need to show how many unused recovery codes remain.
     * How: call with an authorized token.
     */
    list: () => this.http.request(`${MFA_API}/backup-codes`),
    /**
     * What: generates a fresh set of backup codes through `POST /iam/v4/mfa/backup-codes/generate`.
     * Why: users need recovery codes for when their primary MFA method is unavailable.
     * How: call once TOTP/OTP is enrolled; treat the response as sensitive and show it to the user only once.
     */
    generate: () => this.http.request(`${MFA_API}/backup-codes/generate`, { method: "POST" }),
    /**
     * What: consumes one backup code through `POST /iam/v4/mfa/backup-codes/use`.
     * Why: lets a user complete login/step-up when their primary MFA method is unavailable.
     * How: pass the signed-in `userId` and the backup `code` the user entered; each code is single-use.
     */
    use: (request) => this.http.request(`${MFA_API}/backup-codes/use`, { body: request })
  };
};

// node_modules/@seliseblocks/client/dist/notifier/notifier-client.js
var NOTIFIER_API = "/logic/v4/Notifier";
var BlocksNotifierClient = class {
  http;
  constructor(http) {
    this.http = http;
  }
  /**
   * What: pushes a notification through `POST /logic/v4/Notifier/Notify`.
   * Why: app code needs to notify specific users/roles, or everyone subscribed to a filter, in real time with an offline/persisted fallback.
   * How: name a `configurationName` from the tenant's notification configurations, target with at least one of
   * `userIds`/`roles`/`organizationIds`/`subscriptionFilters`, and pass `denormalizedPayload`; set
   * `saveDenormalizedPayloadAsAnObject` if it is a JSON string clients should receive parsed. `connectionId`,
   * `responseKey` and `responseValue` -- required strings server-side -- are filled with defaults when omitted.
   * Call it as a signed-in user whose role has `blocks-logic::notifier::send`: since 2026-10-24 blocks-logic
   * refuses a send (401) that has neither that permission nor the services' internal sender secret.
   */
  notify(request) {
    const body = { connectionId: "server", responseKey: "notification", responseValue: "notification", ...request };
    return this.http.request(`${NOTIFIER_API}/Notify`, { body });
  }
  /**
   * What: reads unread notifications matching a subscription filter through `GET /logic/v4/Notifier/GetUnreadNotificationsBySubscriptionFilter`.
   * Why: clients that subscribe by filter (rather than by user id) need to catch up on what they missed while offline.
   * How: pass `userId` and the same `subscriptionFilterData` shape used with `notify`. Swagger documents this endpoint
   * as GET with a JSON body, which the Fetch spec forbids -- the SDK sends the same fields as a flattened query string instead.
   */
  getUnreadNotificationsBySubscriptionFilter(request) {
    return this.http.request(`${NOTIFIER_API}/GetUnreadNotificationsBySubscriptionFilter`, {
      query: {
        OrderBy: request.orderBy,
        "SubscriptionFilterData.ActionName": request.subscriptionFilterData?.actionName,
        "SubscriptionFilterData.Context": request.subscriptionFilterData?.context,
        "SubscriptionFilterData.Value": request.subscriptionFilterData?.value,
        UserId: request.userId
      }
    });
  }
  /**
   * What: lists the signed-in user's notifications through `GET /logic/v4/Notifier/GetNotifications`.
   * Why: notification-inbox UIs need paged, sortable, filterable access plus unread/total counts.
   * How: pass paging/sort/filter options; omit them for the API's defaults.
   */
  getNotifications(options = {}) {
    return this.http.request(`${NOTIFIER_API}/GetNotifications`, {
      query: {
        Filter: options.filter,
        IsUnreadOnly: options.isUnreadOnly,
        Page: options.page,
        PageSize: options.pageSize,
        "Sort.IsDescending": options.sortDescending,
        "Sort.Property": options.sortBy
      }
    });
  }
  /**
   * What: marks every notification read through `POST /logic/v4/Notifier/MarkAllNotificationAsRead`.
   * Why: inbox UIs offer a bulk "mark all as read" action.
   * How: call with an authorized token for the signed-in user.
   */
  markAllNotificationAsRead() {
    return this.http.request(`${NOTIFIER_API}/MarkAllNotificationAsRead`, { method: "POST" });
  }
  /**
   * What: marks one notification read through `POST /logic/v4/Notifier/MarkNotificationAsRead`.
   * Why: inbox UIs mark individual notifications read as the user views them.
   * How: pass the notification's `id`.
   */
  markNotificationAsRead(request) {
    return this.http.request(`${NOTIFIER_API}/MarkNotificationAsRead`, { body: request });
  }
};

// node_modules/@seliseblocks/client/dist/client.js
function createBlocksClient(config) {
  const normalized = normalizeConfig(config);
  const auth = new BlocksAuthenticationClient(normalized, config.fetch);
  const http = new BlocksHttpClient(normalized, auth, config.fetch);
  const { accessToken: _accessToken, onUnauthorized: _onUnauthorized, ...publicConfig } = normalized;
  return {
    auth,
    config: publicConfig,
    data: new BlocksDataClient(http),
    http,
    iam: new BlocksIAMClient(http),
    localization: new BlocksLocalizationClient(http),
    logic: new BlocksLogicClient(http, normalized.apiUrl),
    mail: new BlocksMailClient(http),
    mfa: new BlocksMfaClient(http),
    notifier: new BlocksNotifierClient(http)
  };
}
function normalizeConfig(config) {
  if (!config.apiUrl)
    throw new Error("Blocks client requires apiUrl.");
  if (!config.xBlocksKey)
    throw new Error("Blocks client requires xBlocksKey.");
  return {
    accessToken: config.accessToken,
    apiUrl: trimTrailingSlash(config.apiUrl),
    appDomain: config.appDomain,
    onUnauthorized: config.onUnauthorized,
    oidc: config.oidc ? {
      ...config.oidc,
      redirectUri: config.oidc.redirectUri ?? browserRedirectUri(),
      scope: config.oidc.scope ?? "openid profile"
    } : void 0,
    xBlocksKey: config.xBlocksKey
  };
}
function browserRedirectUri() {
  if (typeof window === "undefined") {
    throw new Error("OIDC redirectUri is required outside a browser.");
  }
  return `${window.location.origin}/login/callback`;
}
function trimTrailingSlash(value) {
  return value.replace(/\/+$/, "");
}

// src/lib/blocks/config.ts
var runtimeOverride = typeof window !== "undefined" ? window.__MR_VAULT_BLOCKS_CONFIG__ ?? {} : {};
function validateAllowedOrigin(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    const host = parsed.hostname.toLowerCase();
    const isTrustedHost = host.endsWith(".slsblx.com") || host.endsWith(".seliseblocks.com") || host === "localhost" || host === "127.0.0.1";
    if (!isTrustedHost) return "";
    if (parsed.protocol === "https:") return parsed.origin;
    if (parsed.protocol === "http:" && (host === "localhost" || host === "127.0.0.1")) {
      return parsed.origin;
    }
    return "";
  } catch {
    return "";
  }
}
function validateRedirectPath(raw) {
  if (typeof raw !== "string") return "/login/callback";
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("@")) {
    return "/login/callback";
  }
  return trimmed;
}
function resolveApiUrl() {
  const overrideApi = validateAllowedOrigin(runtimeOverride.apiUrl);
  if (overrideApi) return overrideApi;
  if (typeof window !== "undefined") {
    const host = window.location.hostname.toLowerCase();
    if (host.endsWith(".slsblx.com")) {
      return "https://blocksapi.slsblx.com";
    }
  }
  return "https://blocksapi.slsblx.com";
}
var blocksConfig = {
  apiUrl: resolveApiUrl(),
  functionsApiUrl: validateAllowedOrigin(runtimeOverride.functionsApiUrl) || "https://os.seliseblocks.com",
  xBlocksKey: runtimeOverride.xBlocksKey || "D3624fe80c197453893d2dbc478e8e76d",
  appDomain: validateAllowedOrigin(runtimeOverride.appDomain) || (typeof window !== "undefined" ? window.location.origin : "https://dxtabn-exboa.slsblx.com"),
  oidcUrl: validateAllowedOrigin(runtimeOverride.oidcUrl) || "https://iam.seliseblocks.com",
  oidcClientId: runtimeOverride.oidcClientId || "8db01e2d-14dc-4061-bd80-fbd844ed7d14",
  oidcScope: runtimeOverride.oidcScope || "openid profile offline_access",
  redirectPath: validateRedirectPath(runtimeOverride.redirectPath)
};
function getRedirectUri() {
  return `${blocksConfig.appDomain.replace(/\/+$/, "")}${blocksConfig.redirectPath}`;
}

// src/lib/blocks/client.ts
var inMemoryAccessToken;
var inMemoryRefreshToken;
var accessTokenExpiresAtMs = 0;
var refreshInFlight = null;
function parseJwtExpMs(token) {
  const parts = token.split(".");
  if (parts.length !== 3) return 0;
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
    const payload = JSON.parse(atob(padded));
    return typeof payload.exp === "number" ? payload.exp * 1e3 : 0;
  } catch {
    return 0;
  }
}
function setInMemoryTokens(params) {
  inMemoryAccessToken = params.accessToken || void 0;
  if (params.refreshToken !== void 0) {
    inMemoryRefreshToken = params.refreshToken || void 0;
  }
  if (inMemoryAccessToken) {
    const jwtExp = parseJwtExpMs(inMemoryAccessToken);
    if (jwtExp > 0) {
      accessTokenExpiresAtMs = jwtExp;
    } else if (typeof params.expiresInSeconds === "number" && params.expiresInSeconds > 0) {
      accessTokenExpiresAtMs = Date.now() + params.expiresInSeconds * 1e3;
    } else {
      accessTokenExpiresAtMs = Date.now() + 14 * 60 * 1e3;
    }
  } else {
    accessTokenExpiresAtMs = 0;
  }
}
function clearInMemoryTokens() {
  inMemoryAccessToken = void 0;
  inMemoryRefreshToken = void 0;
  accessTokenExpiresAtMs = 0;
}
function getInMemoryAccessToken() {
  return inMemoryAccessToken;
}
function getInMemoryRefreshToken() {
  return inMemoryRefreshToken;
}
function readTokenField(obj, snake, camel) {
  if (!obj || typeof obj !== "object") return void 0;
  const rec = obj;
  const direct = rec[snake] ?? rec[camel];
  if (typeof direct === "string" && direct.trim()) return direct.trim();
  if (rec.data && typeof rec.data === "object") {
    const nested = rec.data[snake] ?? rec.data[camel];
    if (typeof nested === "string" && nested.trim()) return nested.trim();
  }
  return void 0;
}
function readNumberField(obj, snake, camel) {
  if (!obj || typeof obj !== "object") return void 0;
  const rec = obj;
  const direct = rec[snake] ?? rec[camel];
  if (typeof direct === "number" && Number.isFinite(direct)) return direct;
  if (rec.data && typeof rec.data === "object") {
    const nested = rec.data[snake] ?? rec.data[camel];
    if (typeof nested === "number" && Number.isFinite(nested)) return nested;
  }
  return void 0;
}
function captureTokensFromAuthResponse(res) {
  const accessToken = readTokenField(res, "access_token", "accessToken");
  const refreshToken = readTokenField(res, "refresh_token", "refreshToken");
  const expiresInSeconds = readNumberField(res, "expires_in", "expiresIn");
  if (accessToken || refreshToken) {
    setInMemoryTokens({
      accessToken: accessToken ?? inMemoryAccessToken,
      refreshToken: refreshToken ?? inMemoryRefreshToken,
      expiresInSeconds
    });
    return Boolean(accessToken);
  }
  return false;
}
var blocksClient = createBlocksClient({
  accessToken: () => getValidAccessToken(),
  apiUrl: blocksConfig.apiUrl,
  appDomain: blocksConfig.appDomain,
  oidc: {
    clientId: blocksConfig.oidcClientId,
    redirectUri: getRedirectUri(),
    scope: blocksConfig.oidcScope,
    url: blocksConfig.oidcUrl
  },
  xBlocksKey: blocksConfig.xBlocksKey
});
var functionsClient = createBlocksClient({
  accessToken: () => getValidAccessToken(),
  apiUrl: blocksConfig.functionsApiUrl,
  appDomain: blocksConfig.appDomain,
  xBlocksKey: blocksConfig.xBlocksKey
});
async function getValidAccessToken() {
  if (inMemoryAccessToken && (accessTokenExpiresAtMs === 0 || Date.now() < accessTokenExpiresAtMs - 3e4)) {
    return inMemoryAccessToken;
  }
  if (refreshInFlight) {
    return refreshInFlight;
  }
  refreshInFlight = (async () => {
    try {
      if (inMemoryRefreshToken) {
        const res = await blocksClient.auth.oidc.refreshToken({
          refreshToken: inMemoryRefreshToken
        });
        if (captureTokensFromAuthResponse(res)) {
          return inMemoryAccessToken;
        }
      }
      if (inMemoryAccessToken === void 0) {
        const res = await blocksClient.auth.refresh({});
        if (captureTokensFromAuthResponse(res)) {
          return inMemoryAccessToken;
        }
      }
    } catch {
    } finally {
      refreshInFlight = null;
    }
    return inMemoryAccessToken;
  })();
  return refreshInFlight;
}

// src/lib/blocks/api.ts
var MfaRequiredError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "MfaRequiredError";
  }
};
function isTransientNetworkError(err) {
  if (!(err instanceof TypeError)) return false;
  return /networkerror|failed to fetch|fetch failed|load failed|network request failed/i.test(err.message);
}
function isRetryableGatewayError(err) {
  return err instanceof BlocksApiError && !(err instanceof BlocksFunctionError) && (err.status === 502 || err.status === 503 || err.status === 504);
}
async function callFn(target, body, options = {}) {
  const backoffMs = [1500, 2500, 4e3, 5e3, 6e3, 8e3, 8e3, 8e3, 1e4, 1e4];
  const maxAttempts = backoffMs.length + 1;
  const maxWakeWindowMs = 9e4;
  const startedAt = Date.now();
  let retried = false;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await functionsClient.logic.functions.call(target, {
        method: "POST",
        body
      });
    } catch (err) {
      const withinBudget = attempt < maxAttempts && Date.now() - startedAt < maxWakeWindowMs;
      if (err instanceof BlocksFunctionError) {
        if (err.code === "MFA_STEP_UP_REQUIRED") {
          throw new MfaRequiredError(err.message);
        }
        const canRetryFn = err.code === "FN_WAKING" || options.retryNetwork && err.retryable && err.status !== 429;
        if (canRetryFn && withinBudget) {
          retried = true;
          options.onWaking?.(`Waking Vault backend (free-plan cold start can take ~50s)\u2026 retry ${attempt}/${maxAttempts - 1}.`);
          const delayMs = Math.max(backoffMs[attempt - 1] ?? 6e3, (err.retryAfterSeconds ?? 0) * 1e3);
          await new Promise((resolve) => setTimeout(resolve, delayMs));
          continue;
        }
      } else if (options.retryNetwork && (isTransientNetworkError(err) || isRetryableGatewayError(err)) && withinBudget) {
        retried = true;
        options.onWaking?.(`Connecting to Vault backend (waking from idle, ~50s typical)\u2026 retry ${attempt}/${maxAttempts - 1}.`);
        await new Promise((resolve) => setTimeout(resolve, backoffMs[attempt - 1] ?? 6e3));
        continue;
      }
      if (isTransientNetworkError(err)) {
        throw new Error(
          retried ? "Could not reach the Vault backend (os.seliseblocks.com) after retrying. The Function pod may still be waking up, or a network/firewall/browser extension may be blocking os.seliseblocks.com." : "Could not reach the Vault backend (os.seliseblocks.com). This action was not automatically retried to avoid duplicate changes; wait a moment if the Function pod is waking up and try again."
        );
      }
      throw err;
    }
  }
  throw new Error("Vault backend did not respond in time.");
}
function createVaultFunctionsApi(onWaking) {
  const readOpts = { onWaking, retryNetwork: true };
  const writeOpts = { onWaking, retryNetwork: false };
  return {
    generateSalt() {
      return callFn("vault/salt/generate", {}, readOpts);
    },
    mfaStatus() {
      return callFn("vault/mfa/status", { action: "status" }, readOpts);
    },
    requestMfaChallenge(params) {
      return callFn("vault/mfa/challenge", { action: "challenge", ...params }, writeOpts);
    },
    verifyMfaChallenge(params) {
      return callFn("vault/mfa/verify", { action: "verify", ...params }, writeOpts);
    },
    listKeys(teamId = "") {
      return callFn("vault/keys/list", { action: "list", teamId }, readOpts);
    },
    generateKeyPair(params) {
      return callFn("vault/keys/generate", { action: "generate", ...params }, writeOpts);
    },
    importKeyPair(params) {
      return callFn("vault/keys/import", { action: "import", ...params }, writeOpts);
    },
    revokeKeyPair(keyPairId) {
      return callFn("vault/keys/revoke", { action: "revoke", keyPairId }, writeOpts);
    },
    requestKeyVerificationCode(params) {
      return callFn("vault/keys/code/request", { action: "request-code", ...params }, writeOpts);
    },
    exportKeyPair(params) {
      return callFn("vault/keys/export", { action: "export", ...params }, readOpts);
    },
    sendKeyPairByEmail(params) {
      return callFn("vault/keys/send-email", { action: "send-email", ...params }, writeOpts);
    },
    encrypt(params) {
      return callFn("vault/encrypt", params, params.saveToStorage ? writeOpts : readOpts);
    },
    decrypt(params) {
      return callFn("vault/decrypt", params, readOpts);
    },
    listEntries(query = "", teamId = "") {
      return callFn("vault/entries/list", { action: "list", query, teamId }, readOpts);
    },
    getEntry(entryId, stepUpToken) {
      return callFn("vault/entries/get", { action: "get", entryId, stepUpToken }, readOpts);
    },
    deleteEntry(entryId) {
      return callFn("vault/entries/delete", { action: "delete", entryId }, writeOpts);
    },
    listFiles(query = "", teamId = "") {
      return callFn("vault/files/list", { action: "list", query, teamId }, readOpts);
    },
    uploadEncryptedFile(params) {
      return callFn("vault/files/upload", { action: "upload", ...params }, writeOpts);
    },
    downloadFile(vaultFileId, stepUpToken) {
      return callFn("vault/files/download", { action: "download", vaultFileId, stepUpToken }, readOpts);
    },
    deleteFile(vaultFileId) {
      return callFn("vault/files/delete", { action: "delete", vaultFileId }, writeOpts);
    },
    listAudit(teamId = "") {
      return callFn("vault/audit/list", { teamId }, readOpts);
    },
    listTeams() {
      return callFn("vault/teams/list", { action: "list" }, readOpts);
    },
    getTeam(teamId) {
      return callFn("vault/teams/get", { action: "get", teamId }, readOpts);
    },
    createTeam(params) {
      return callFn("vault/teams/create", { action: "create", ...params }, writeOpts);
    },
    updateTeam(params) {
      return callFn("vault/teams/update", { action: "update", ...params }, writeOpts);
    },
    archiveTeam(teamId) {
      return callFn("vault/teams/archive", { action: "archive", teamId }, writeOpts);
    },
    addTeamMember(params) {
      return callFn("vault/teams/members/add", { action: "members/add", ...params }, writeOpts);
    },
    updateTeamMemberRole(params) {
      return callFn("vault/teams/members/role", { action: "members/role", ...params }, writeOpts);
    },
    removeTeamMember(params) {
      return callFn("vault/teams/members/remove", { action: "members/remove", ...params }, writeOpts);
    },
    listTeamDirectory(search = "") {
      return callFn("vault/teams/directory", { action: "directory", search }, readOpts);
    },
    createShare(params) {
      return callFn("vault/share/create", { action: "create", ...params }, writeOpts);
    },
    listShares() {
      return callFn("vault/share/list", { action: "list" }, readOpts);
    },
    inspectShare(magicToken) {
      return callFn("vault/share/inspect", { action: "inspect", magicToken }, readOpts);
    },
    claimShare(magicToken, stepUpToken) {
      return callFn("vault/share/claim", { action: "claim", magicToken, stepUpToken }, writeOpts);
    },
    revokeShare(shareId) {
      return callFn("vault/share/revoke", { action: "revoke", shareId }, writeOpts);
    },
    listSuperUsers(search = "") {
      return callFn("vault/super/users/list", { action: "users/list", search }, readOpts);
    },
    deactivateSuperUser(params) {
      return callFn("vault/super/users/deactivate", { action: "users/deactivate", ...params }, writeOpts);
    },
    activateSuperUser(params) {
      return callFn("vault/super/users/activate", { action: "users/activate", ...params }, writeOpts);
    },
    deleteSuperUser(params) {
      return callFn("vault/super/users/delete", { action: "users/delete", ...params }, writeOpts);
    }
  };
}

// src/lib/blocks/auth.ts
function isOidcCallbackUrl() {
  const params = new URLSearchParams(window.location.search);
  const onCallbackPath = window.location.pathname.endsWith(blocksConfig.redirectPath);
  return onCallbackPath || params.has("code") && params.has("state");
}
function isOidcConfigured() {
  return Boolean(blocksConfig.oidcClientId.trim());
}
async function startHostedLogin() {
  if (!isOidcConfigured()) {
    throw new Error("OIDC client ID is not configured.");
  }
  await blocksClient.auth.idp.redirectToProvider({
    clientId: blocksConfig.oidcClientId,
    redirectUri: getRedirectUri()
  });
}
async function completeHostedLoginCallback() {
  const params = new URLSearchParams(window.location.search);
  const urlErr = params.get("error_description") || params.get("error");
  if (urlErr) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO login failed: ${urlErr}`);
  }
  const res = await blocksClient.auth.idp.callback(window.location.href);
  const raw = res;
  if (typeof raw === "string" && raw.trim()) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO callback returned an unexpected response: ${raw.slice(0, 200)}`);
  }
  const errObj = raw && typeof raw === "object" ? raw : {};
  const nestedData = errObj.data && typeof errObj.data === "object" ? errObj.data : void 0;
  const errMsg = typeof errObj.error_description === "string" && errObj.error_description || typeof errObj.error === "string" && errObj.error || typeof nestedData?.error_description === "string" && nestedData.error_description || typeof nestedData?.error === "string" && nestedData.error || errObj.isSuccess === false && typeof errObj.message === "string" && errObj.message || "";
  if (errMsg) {
    window.history.replaceState({}, document.title, "/");
    throw new Error(`SSO callback rejected: ${errMsg}`);
  }
  const gotBearerToken = captureTokensFromAuthResponse(res);
  window.history.replaceState({}, document.title, "/");
  return { gotBearerToken };
}
function decodeJwtPayload(token) {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}
function extractRoles(value) {
  if (Array.isArray(value)) return value.map(String);
  if (value && typeof value === "object") {
    return Object.values(value).flatMap((v) => Array.isArray(v) ? v.map(String) : []);
  }
  return [];
}
function extractOrgFromTokenOrRecord(rec) {
  const jwt = decodeJwtPayload(getInMemoryAccessToken());
  const candidates = [
    rec.organizationId,
    rec.OrganizationId,
    jwt?.organization_id,
    jwt?.organizationId,
    jwt?.org_id,
    jwt?.org
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) {
      return c.trim();
    }
  }
  return "default";
}
function userFromIamRecord(me) {
  if (!me || typeof me !== "object") return null;
  const envelope = me;
  const rec = envelope.data && typeof envelope.data === "object" ? envelope.data : envelope;
  const userId = String(rec.itemId ?? rec.userId ?? rec.id ?? "").trim();
  const email = String(rec.email ?? "").trim();
  const fullName = [rec.firstName, rec.lastName].filter((part) => typeof part === "string" && part.trim().length > 0).map((part) => part.trim()).join(" ");
  const displayName = String(
    typeof rec.displayName === "string" && rec.displayName.trim() || fullName || typeof rec.userName === "string" && rec.userName.trim() || typeof rec.name === "string" && rec.name.trim() || email || "Vault user"
  );
  const organizationId = extractOrgFromTokenOrRecord(rec);
  const roles = extractRoles(rec.roles);
  if (!userId && !email) return null;
  return { userId, displayName, email, organizationId, roles };
}
async function resolveCurrentSession() {
  await getValidAccessToken();
  const hasToken = Boolean(getInMemoryAccessToken());
  const authenticated = hasToken ? true : await blocksClient.auth.isAuthenticated();
  if (!authenticated) {
    clearInMemoryTokens();
    return null;
  }
  try {
    const me = await blocksClient.iam.me();
    const parsed = userFromIamRecord(me);
    if (parsed) return parsed;
  } catch {
  }
  try {
    const info = await blocksClient.auth.userInfo();
    const userId = String(info.sub ?? "").trim();
    const email = String(info.email ?? "").trim();
    if (!userId && !email) {
      clearInMemoryTokens();
      return null;
    }
    return {
      userId,
      displayName: String(
        typeof info.name === "string" && info.name.trim() || email || "Vault user"
      ),
      email,
      organizationId: extractOrgFromTokenOrRecord(info),
      roles: []
    };
  } catch {
    clearInMemoryTokens();
    return null;
  }
}
function mapOrganization(raw) {
  const rec = raw;
  const id = String(rec.itemId ?? rec.organizationId ?? rec.id ?? "default").trim() || "default";
  return {
    id,
    name: String(rec.name ?? rec.displayName ?? (id === "default" ? "Default Organization" : id)),
    description: String(rec.description ?? ""),
    isDefault: id === "default" || Boolean(rec.isDefault),
    isEnabled: rec.isEnabled !== false
  };
}
async function fetchMyOrganizations() {
  try {
    const res = await blocksClient.iam.organizations.my();
    const rawList = Array.isArray(res?.organizations) ? res.organizations : [];
    const mapped = rawList.map(mapOrganization);
    if (!mapped.some((o) => o.id === "default")) {
      return [
        { id: "default", name: "Default Organization", description: "Primary workspace", isDefault: true, isEnabled: true },
        ...mapped
      ];
    }
    return mapped;
  } catch {
    return [
      { id: "default", name: "Default Organization", description: "Primary workspace", isDefault: true, isEnabled: true }
    ];
  }
}
async function switchActiveOrganization(organizationId) {
  const res = await blocksClient.auth.switchOrganization({ organizationId });
  captureTokensFromAuthResponse(res);
  return resolveCurrentSession();
}
async function listTenantOrganizations(search = "") {
  try {
    const query = { Page: 0, PageSize: 50 };
    if (search.trim()) {
      query["Filter.Search"] = search.trim();
    }
    const res = await blocksClient.iam.organizations.list(query);
    const rec = res;
    const rawList = Array.isArray(rec.organizations) ? rec.organizations : Array.isArray(rec.data) ? rec.data : [];
    return {
      items: rawList.map(mapOrganization),
      available: true
    };
  } catch (err) {
    return {
      items: [],
      available: false,
      error: err instanceof Error ? err.message : "Could not list tenant organizations."
    };
  }
}
async function fetchOrganizationPolicy() {
  try {
    const cfg = await blocksClient.iam.organizations.getConfig();
    return {
      isMultiOrgEnabled: Boolean(cfg.isMultiOrgEnabled),
      allowOrgCreationFromPortal: Boolean(cfg.allowOrgCreationFromPortal),
      allowOrgCreationFromCloud: Boolean(cfg.allowOrgCreationFromCloud),
      allowOrgCreationFromSignup: Boolean(cfg.allowOrgCreationFromSignup),
      isOrgNameUniquenessEnabled: Boolean(cfg.isOrgNameUniquenessEnabled)
    };
  } catch {
    return null;
  }
}
async function createTenantOrganization(params) {
  return await blocksClient.iam.organizations.create({
    name: params.name,
    description: params.description || "",
    email: params.email || void 0
  });
}
async function listAssignableOrgRoles() {
  try {
    const res = await blocksClient.iam.roles.assignable();
    const rec = res;
    const rows = Array.isArray(rec.data) ? rec.data : [];
    return rows.map((r) => ({
      name: String(r.name || r.slug || ""),
      slug: String(r.slug || "")
    })).filter((r) => Boolean(r.slug));
  } catch {
    return [];
  }
}
var ALLOWED_ORG_ROLE_SLUGS = /* @__PURE__ */ new Set(["vault-org-admin", "vault-member", "vault-viewer"]);
function sanitizeOrgRolesInput(roles) {
  const clean = roles.map((r) => r.trim()).filter((r) => ALLOWED_ORG_ROLE_SLUGS.has(r));
  if (clean.length === 0) {
    throw new Error("Role must be one of vault-org-admin, vault-member, or vault-viewer.");
  }
  return clean;
}
async function inviteOrgUser(params) {
  const roles = sanitizeOrgRolesInput(params.roles);
  return await blocksClient.iam.users.create({
    email: params.email,
    userName: params.email,
    firstName: params.firstName || void 0,
    lastName: params.lastName || void 0,
    organizationId: params.organizationId || void 0,
    roles
  });
}
async function updateOrgUserRoles(params) {
  const roles = sanitizeOrgRolesInput(params.roles);
  return await blocksClient.iam.users.updateAccess({
    userId: params.userId,
    organizationId: params.organizationId || void 0,
    roles
  });
}
async function revokeOrgUserMembership(params) {
  return await blocksClient.iam.users.revokeAccess({
    userId: params.userId,
    organizationId: params.organizationId || void 0
  });
}
function isSuperAdmin(session) {
  return Boolean(session?.roles.includes("vault-super-admin"));
}
function parseAuthUrlAction() {
  const path = window.location.pathname.toLowerCase();
  const params = new URLSearchParams(window.location.search);
  const code = (params.get("code") || params.get("token") || "").trim();
  if (path.endsWith("/oidc/activate") || path.endsWith("/activate")) {
    return { mode: "activate", code };
  }
  if (path.endsWith("/resetpassword") || path.endsWith("/reset-password")) {
    return { mode: "reset-password", code };
  }
  return { mode: null, code };
}
async function fetchCaptchaConfig() {
  try {
    const res = await blocksClient.auth.idp.uiConfig();
    const raw = res?.captcha;
    if (!raw || typeof raw !== "object") return null;
    const rec = raw;
    const provider = String(rec.provider ?? "").trim().toLowerCase();
    const key = String(rec.key ?? "").trim();
    const generator = String(rec.generator ?? "").trim();
    if (!provider) return null;
    return { provider, key, generator };
  } catch {
    return null;
  }
}
async function fetchLoginOptions() {
  try {
    const res = await blocksClient.auth.loginOptions();
    if (Array.isArray(res)) return res;
    if (res && typeof res === "object") {
      const rec = res;
      const signIn = rec.signIn && typeof rec.signIn === "object" ? rec.signIn : {};
      const oidc = signIn.oidc && typeof signIn.oidc === "object" ? signIn.oidc : {};
      const embedded = signIn.embedded && typeof signIn.embedded === "object" ? signIn.embedded : {};
      const items = [];
      if (oidc.password) items.push({ name: "Blocks SSO", provider: "oidc" });
      if (oidc.social || embedded.social) items.push({ name: "Social SSO", provider: "social" });
      if (embedded.password) items.push({ name: "Email & Password", provider: "password" });
      return items;
    }
    return [];
  } catch {
    return [];
  }
}
function extractAuthErrorText(res) {
  if (typeof res === "string" && res.trim()) return res.trim();
  if (!res || typeof res !== "object") return "";
  const obj = res;
  const nestedData = obj.data && typeof obj.data === "object" ? obj.data : void 0;
  const errDesc = typeof obj.error_description === "string" && obj.error_description || typeof nestedData?.error_description === "string" && nestedData.error_description || "";
  const errCode = typeof obj.error === "string" && obj.error || typeof nestedData?.error === "string" && nestedData.error || "";
  if (errDesc || errCode) {
    return errDesc && errCode ? `${errDesc} (${errCode})` : errDesc || errCode;
  }
  const errorsObj = obj.errors ?? nestedData?.errors;
  if (Array.isArray(errorsObj) && errorsObj.length > 0) {
    return errorsObj.map(String).filter(Boolean).join(" ");
  }
  if (errorsObj && typeof errorsObj === "object") {
    const msgs = Object.values(errorsObj).flatMap((v) => Array.isArray(v) ? v.map(String) : [String(v || "")]).map((s) => s.trim()).filter(Boolean);
    if (msgs.length > 0) return msgs.join(" ");
  }
  if (obj.isSuccess === false) {
    return typeof obj.message === "string" && obj.message.trim() ? obj.message.trim() : "Request was rejected by SELISE Blocks IAM.";
  }
  return "";
}
async function signInWithPassword(params) {
  const code = params.captchaCode?.trim() || void 0;
  const res = await blocksClient.auth.login({
    username: params.email,
    password: params.password,
    // AuthController /iam/v4/auth/login validates `captcha_code` (snake_case), while SDK types declare `captchaCode`.
    ...code ? { captcha_code: code, captchaCode: code } : {}
  });
  const errMsg = extractAuthErrorText(res);
  if (errMsg || res?.captcha_required === true) {
    throw new Error(errMsg || "Sign-in was rejected by SELISE Blocks IAM.");
  }
  if (res?.mfaRequired === true || res?.requiresMfa === true || typeof res?.mfaId === "string") {
    throw new Error("MFA verification is required for this account. Use 'Sign in with SELISE Blocks SSO' to complete sign-in.");
  }
  captureTokensFromAuthResponse(res);
  return res;
}
async function signUpAccount(params) {
  const captchaCode = params.captchaCode?.trim() || void 0;
  return await blocksClient.auth.signup({
    email: params.email,
    userName: params.email,
    firstName: params.firstName,
    lastName: params.lastName,
    password: params.password,
    phoneNumber: params.phoneNumber || void 0,
    captchaCode
  });
}
async function validateActivationCode(code) {
  return await blocksClient.auth.validateActivation({ code });
}
async function activateAccount(params) {
  return await blocksClient.auth.activate({
    code: params.code,
    password: params.password,
    firstName: params.firstName || void 0,
    lastName: params.lastName || void 0
  });
}
async function resendActivationEmail(email) {
  return await blocksClient.auth.resendActivation({ email });
}
async function recoverAccount(email) {
  return await blocksClient.auth.recover({ email });
}
async function resetAccountPassword(params) {
  return await blocksClient.auth.resetPassword({
    code: params.code,
    password: params.password
  });
}
async function signOut() {
  try {
    const refreshToken = getInMemoryRefreshToken();
    await blocksClient.auth.logout(refreshToken ? { refreshToken } : {});
  } catch {
  } finally {
    clearInMemoryTokens();
  }
}

// src/app.ts
var $ = (id) => document.getElementById(id);
var MAX_FILE_BYTES = 5 * 1024 * 1024;
var loginView = $("login-view");
var appView = $("app-view");
var loginForm = $("login-form");
var loginEmail = $("login-email");
var loginPassword = $("login-password");
var loginCaptchaWidget = $("login-captcha-widget");
var loginCaptchaHint = $("login-captcha-hint");
var loginSubmitBtn = $("login-submit-btn");
var ssoLoginBtn = $("sso-login-btn");
var authModeSignupBtn = $("auth-mode-signup-btn");
var authModeActivateBtn = $("auth-mode-activate-btn");
var authModeRecoverBtn = $("auth-mode-recover-btn");
var loginOptionsHint = $("login-options-hint");
var loginStatus = $("login-status");
var authSignupBox = $("auth-signup-box");
var signupForm = $("signup-form");
var signupFirstName = $("signup-first-name");
var signupLastName = $("signup-last-name");
var signupEmail = $("signup-email");
var signupPassword = $("signup-password");
var signupPasswordConfirm = $("signup-password-confirm");
var signupCaptchaWidget = $("signup-captcha-widget");
var signupCaptchaHint = $("signup-captcha-hint");
var signupSubmitBtn = $("signup-submit-btn");
var authActivateBox = $("auth-activate-box");
var activateForm = $("activate-form");
var activateCode = $("activate-code");
var activateFirstName = $("activate-first-name");
var activateLastName = $("activate-last-name");
var activatePassword = $("activate-password");
var activatePasswordConfirm = $("activate-password-confirm");
var activateSubmitBtn = $("activate-submit-btn");
var resendActivationEmailInput = $("resend-activation-email");
var resendActivationBtn = $("resend-activation-btn");
var authRecoverBox = $("auth-recover-box");
var recoverForm = $("recover-form");
var recoverEmail = $("recover-email");
var recoverSubmitBtn = $("recover-submit-btn");
var resetPasswordForm = $("reset-password-form");
var resetCode = $("reset-code");
var resetPasswordInput = $("reset-password");
var resetPasswordConfirm = $("reset-password-confirm");
var resetSubmitBtn = $("reset-submit-btn");
var signedInUser = $("signed-in-user");
var orgSwitcher = $("org-switcher");
var activeOrgPill = $("active-org-pill");
var logoutBtn = $("logout-btn");
var tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
var tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
var keysTabCount = $("keys-tab-count");
var storageTabCount = $("storage-tab-count");
var teamsTabCount = $("teams-tab-count");
var tabSuper = $("tab-super");
var superTabCount = $("super-tab-count");
var vaultScopeSelect = $("vault-scope-select");
var keysTeamSelect = $("keys-team-select");
var storageTeamFilter = $("storage-team-filter");
var filesUploadTeam = $("files-upload-team");
var auditTeamFilter = $("audit-team-filter");
var passwordInput = $("password");
var saltInput = $("salt");
var saltCount = $("salt-count");
var genSaltBtn = $("gen-salt-btn");
var vaultKeySelect = $("vault-key-select");
var vaultKeyPassphrase = $("vault-key-passphrase");
var externalPubFile = $("external-pub-file");
var externalKeyFile = $("external-key-file");
var pqcStatus = $("pqc-status");
var activeTargetBanner = $("active-target-banner");
var inputText = $("input");
var fileInput = $("file");
var saveLabelInput = $("save-label");
var saveFileStorage = $("save-file-storage");
var encBtn = $("enc-btn");
var decBtn = $("dec-btn");
var clearBtn = $("clear-btn");
var statusEl = $("status");
var outputText = $("output");
var copyOutputBtn = $("copy-output-btn");
var segWorkspace = document.getElementById("seg-workspace");
var keyGenForm = $("key-gen-form");
var keyLabelInput = $("key-label");
var keyPassphraseInput = $("key-passphrase");
var keyGenBtn = $("key-gen-btn");
var importPubFile = $("import-pub-file");
var importKeyFile = $("import-key-file");
var keyImportBtn = $("key-import-btn");
var keysRefreshBtn = $("keys-refresh-btn");
var keysStatus = $("keys-status");
var keysList = $("keys-list");
var filesSearch = $("files-search");
var filesUploadTrigger = $("files-upload-trigger");
var filesUploadInput = $("files-upload-input");
var filesRefreshBtn = $("files-refresh-btn");
var filesStatus = $("files-status");
var filesList = $("files-list");
var entriesSearch = $("entries-search");
var entriesRefreshBtn = $("entries-refresh-btn");
var entriesStatus = $("entries-status");
var entriesList = $("entries-list");
var segShares = document.getElementById("seg-shares");
var claimMagicInput = $("claim-magic-input");
var claimInspectBtn = $("claim-inspect-btn");
var claimPreviewBox = $("claim-preview-box");
var claimPreviewSummary = $("claim-preview-summary");
var claimNowBtn = $("claim-now-btn");
var claimStatus = $("claim-status");
var sharesRefreshBtn = $("shares-refresh-btn");
var sharesStatus = $("shares-status");
var sharesList = $("shares-list");
var shareModal = document.getElementById("share-modal");
var shareModalDesc = $("share-modal-desc");
var shareRecipientEmail = $("share-recipient-email");
var shareTtlHours = $("share-ttl-hours");
var shareMaxUses = $("share-max-uses");
var shareTemplatePurpose = $("share-template-purpose");
var shareCustomNote = $("share-custom-note");
var shareSendEmail = $("share-send-email");
var shareModalStatus = $("share-modal-status");
var shareResultBox = $("share-result-box");
var shareLinkOutput = $("share-link-output");
var shareCopyBtn = $("share-copy-btn");
var shareCreateBtn = $("share-create-btn");
var shareCloseBtn = $("share-close-btn");
var keyCodeModal = document.getElementById("key-code-modal");
var keyCodeModalDesc = $("key-code-modal-desc");
var keyCodePassphraseRow = $("key-code-passphrase-row");
var keyCodePassphrase = $("key-code-passphrase");
var keyCodeResendBtn = $("key-code-resend-btn");
var keyCodeInput = $("key-code-input");
var keyCodeStatus = $("key-code-status");
var keyCodeConfirmBtn = $("key-code-confirm-btn");
var keyCodeCancelBtn = $("key-code-cancel-btn");
var keySendModal = document.getElementById("key-send-modal");
var keySendModalDesc = $("key-send-modal-desc");
var keySendRecipient = $("key-send-recipient");
var keySendTtlHours = $("key-send-ttl-hours");
var keySendMaxUses = $("key-send-max-uses");
var keySendPassphraseRow = $("key-send-passphrase-row");
var keySendPassphrase = $("key-send-passphrase");
var keySendRequestCodeBtn = $("key-send-request-code-btn");
var keySendVerifyBox = $("key-send-verify-box");
var keySendCodeInput = $("key-send-code-input");
var keySendConfirmBtn = $("key-send-confirm-btn");
var keySendStatus = $("key-send-status");
var keySendResultBox = $("key-send-result-box");
var keySendLinkOutput = $("key-send-link-output");
var keySendCopyBtn = $("key-send-copy-btn");
var keySendCloseBtn = $("key-send-close-btn");
var totpSetupBtn = $("totp-setup-btn");
var mfaUseTotpBtn = $("mfa-use-totp-btn");
var mfaUseEmailBtn = $("mfa-use-email-btn");
var totpSetupOutput = $("totp-setup-output");
var totpVerifyCode = $("totp-verify-code");
var totpVerifyBtn = $("totp-verify-btn");
var mfaStatus = $("mfa-status");
var backupCountBtn = $("backup-count-btn");
var backupGenBtn = $("backup-gen-btn");
var backupCodesOutput = $("backup-codes-output");
var backupStatus = $("backup-status");
var auditRefreshBtn = $("audit-refresh-btn");
var auditStatus = $("audit-status");
var auditTbody = $("audit-tbody");
var orgCurrentLabel = $("org-current-label");
var orgMyRoles = $("org-my-roles");
var orgPolicySummary = $("org-policy-summary");
var orgsRefreshBtn = $("orgs-refresh-btn");
var orgsStatus = $("orgs-status");
var orgCreateForm = $("org-create-form");
var orgNameInput = $("org-name-input");
var orgDescInput = $("org-desc-input");
var orgCreateBtn = $("org-create-btn");
var orgsList = $("orgs-list");
var orgInviteForm = $("org-invite-form");
var orgInviteEmail = $("org-invite-email");
var orgInviteRole = $("org-invite-role");
var orgInviteFirst = $("org-invite-first");
var orgInviteLast = $("org-invite-last");
var orgInviteBtn = $("org-invite-btn");
var orgUsersList = $("org-users-list");
var teamCreateForm = $("team-create-form");
var teamNameInput = $("team-name-input");
var teamVisibilitySelect = $("team-visibility-select");
var teamDescInput = $("team-desc-input");
var teamCreateBtn = $("team-create-btn");
var teamsRefreshBtn = $("teams-refresh-btn");
var teamsStatus = $("teams-status");
var teamsList = $("teams-list");
var teamDetailBox = $("team-detail-box");
var teamDetailTitle = $("team-detail-title");
var teamDetailMeta = $("team-detail-meta");
var teamArchiveBtn = $("team-archive-btn");
var teamAddMemberForm = $("team-add-member-form");
var teamMemberEmail = $("team-member-email");
var teamMemberRole = $("team-member-role");
var teamAddMemberBtn = $("team-add-member-btn");
var orgDirectoryDatalist = $("org-directory-datalist");
var teamDetailStatus = $("team-detail-status");
var teamMembersList = $("team-members-list");
var guideFlowsContainer = $("guide-flows-container");
var guideRolesTbody = $("guide-roles-tbody");
var superSearchForm = $("super-search-form");
var superSearchInput = $("super-search-input");
var superRefreshBtn = $("super-refresh-btn");
var superReasonInput = $("super-reason-input");
var superStatus = $("super-status");
var superUsersList = $("super-users-list");
var mfaModal = document.getElementById("mfa-modal");
var mfaModalDesc = $("mfa-modal-desc");
var mfaModalMethod = $("mfa-modal-method");
var mfaSendBtn = $("mfa-send-btn");
var mfaModalCode = $("mfa-modal-code");
var mfaModalStatus = $("mfa-modal-status");
var mfaConfirmBtn = $("mfa-confirm-btn");
var mfaCancelBtn = $("mfa-cancel-btn");
var loadedExternalPubJson = "";
var loadedExternalKeyJson = "";
var selectedDecryptTarget = null;
var cachedKeys = [];
var cachedTeams = [];
var currentSession = null;
var selectedTeamId = "";
var cachedEntriesCount = 0;
var cachedFilesCount = 0;
var activeChallengeId = "";
var mfaStepUpEnabled = true;
var pendingMfaResolve = null;
var pendingMfaContext = null;
var pendingShareTarget = null;
var inspectedShareMeta = null;
var activeKeyCodeTarget = null;
var activeKeyCodeRequestId = "";
var activeKeySendTarget = null;
var activeKeySendCodeId = "";
var clipboardClearTimer = null;
var idleClearTimer = null;
var PENDING_SHARE_STORAGE_KEY = "mr_vault_pending_share";
function setStatus(el, message, tone = "info") {
  el.textContent = message;
  if (message) el.dataset.tone = tone;
  else delete el.dataset.tone;
}
function resolveWakingStatusEl() {
  if (mfaModal.open) return mfaModalStatus;
  if (keyCodeModal.open) return keyCodeStatus;
  if (keySendModal.open) return keySendStatus;
  if (shareModal.open) return shareModalStatus;
  return statusEl;
}
var api = createVaultFunctionsApi((msg) => setStatus(resolveWakingStatusEl(), msg, "info"));
function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 32768) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 32768));
  }
  return btoa(binary);
}
function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function downloadBlob(data, fileName, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: fileName });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1e3);
}
async function copySensitiveText(text) {
  await navigator.clipboard.writeText(text);
  if (clipboardClearTimer !== null) {
    window.clearTimeout(clipboardClearTimer);
  }
  clipboardClearTimer = window.setTimeout(() => {
    clipboardClearTimer = null;
    if (document.hasFocus() && navigator.clipboard?.writeText) {
      void navigator.clipboard.writeText("").catch(() => {
      });
    }
  }, 45e3);
}
function clearSensitiveWorkspaceState() {
  passwordInput.value = "";
  saltInput.value = "";
  inputText.value = "";
  outputText.value = "";
  fileInput.value = "";
  saveLabelInput.value = "";
  vaultKeyPassphrase.value = "";
  externalPubFile.value = "";
  externalKeyFile.value = "";
  keyPassphraseInput.value = "";
  loadedExternalPubJson = "";
  loadedExternalKeyJson = "";
  claimMagicInput.value = "";
  claimPreviewBox.hidden = true;
  inspectedShareMeta = null;
  backupCodesOutput.textContent = "";
  backupCodesOutput.hidden = true;
  totpSetupOutput.textContent = "";
  totpSetupOutput.hidden = true;
  copyOutputBtn.disabled = true;
  setDecryptTarget(null);
  updateSaltCount();
}
function formatDate(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}
function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/12`;
  saltCount.dataset.ready = saltInput.value.length === 12 ? "true" : "false";
}
function updateStorageCount() {
  storageTabCount.textContent = String(cachedEntriesCount + cachedFilesCount);
}
function activateTab(tabId, focus = false) {
  for (const btn of tabButtons) {
    const active = btn.id === tabId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
    if (active && focus) btn.focus();
  }
  for (const panel of tabPanels) {
    panel.hidden = panel.getAttribute("aria-labelledby") !== tabId;
  }
}
for (const btn of tabButtons) {
  btn.onclick = () => activateTab(btn.id);
  btn.onkeydown = (e) => {
    const visibleTabs = tabButtons.filter((b) => !b.hidden);
    const idx = visibleTabs.indexOf(btn);
    if (idx < 0 || visibleTabs.length === 0) return;
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      e.preventDefault();
      activateTab(visibleTabs[(idx + 1) % visibleTabs.length].id, true);
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      e.preventDefault();
      activateTab(visibleTabs[(idx - 1 + visibleTabs.length) % visibleTabs.length].id, true);
    }
  };
}
function setDecryptTarget(target) {
  selectedDecryptTarget = target;
  if (!target) {
    activeTargetBanner.hidden = true;
    activeTargetBanner.textContent = "";
    return;
  }
  activeTargetBanner.hidden = false;
  setStatus(
    activeTargetBanner,
    `Selected stored ${target.type}: "${target.label}". Enter password & 12-char salt, then click Decrypt (MFA step-up required).`,
    "warning"
  );
}
function requestMfaStepUp(purpose, resourceId, description) {
  if (!mfaStepUpEnabled) {
    return Promise.resolve("");
  }
  return new Promise((resolve) => {
    pendingMfaResolve = resolve;
    pendingMfaContext = { purpose, resourceId, description };
    activeChallengeId = "";
    mfaModalDesc.textContent = description;
    mfaModalCode.value = "";
    mfaConfirmBtn.disabled = true;
    setStatus(mfaModalStatus, "Choose Email OTP or TOTP and send a challenge.", "info");
    mfaModal.showModal();
  });
}
function closeMfaModal(token) {
  if (mfaModal.open) mfaModal.close();
  const resolver = pendingMfaResolve;
  pendingMfaResolve = null;
  pendingMfaContext = null;
  activeChallengeId = "";
  resolver?.(token);
}
mfaSendBtn.onclick = async () => {
  if (!pendingMfaContext) return;
  mfaSendBtn.disabled = true;
  setStatus(mfaModalStatus, "Requesting server-verified MFA challenge\u2026", "info");
  try {
    const res = await api.requestMfaChallenge({
      purpose: pendingMfaContext.purpose,
      resourceId: pendingMfaContext.resourceId,
      mfaType: Number(mfaModalMethod.value)
    });
    activeChallengeId = res.challengeId;
    mfaConfirmBtn.disabled = false;
    setStatus(
      mfaModalStatus,
      `Challenge issued (expires ${formatDate(res.expiresAt)}). Enter your verification code.`,
      "success"
    );
    mfaModalCode.focus();
  } catch (err) {
    setStatus(mfaModalStatus, err instanceof Error ? err.message : "Could not send MFA challenge.", "error");
  } finally {
    mfaSendBtn.disabled = false;
  }
};
mfaConfirmBtn.onclick = async () => {
  if (!activeChallengeId) return;
  const code = mfaModalCode.value.trim();
  if (!code) {
    setStatus(mfaModalStatus, "Enter the MFA verification code.", "error");
    return;
  }
  mfaConfirmBtn.disabled = true;
  setStatus(mfaModalStatus, "Verifying code with Blocks IAM\u2026", "info");
  try {
    const res = await api.verifyMfaChallenge({
      challengeId: activeChallengeId,
      verificationCode: code
    });
    closeMfaModal(res.stepUpToken);
  } catch (err) {
    mfaConfirmBtn.disabled = false;
    setStatus(mfaModalStatus, err instanceof Error ? err.message : "MFA verification failed.", "error");
  }
};
mfaCancelBtn.onclick = () => closeMfaModal(null);
function renderKeySelect(items) {
  const prev = vaultKeySelect.value;
  vaultKeySelect.replaceChildren();
  const extOpt = document.createElement("option");
  extOpt.value = "";
  extOpt.textContent = "Use external key file instead\u2026";
  vaultKeySelect.appendChild(extOpt);
  for (const kp of items) {
    const opt = document.createElement("option");
    opt.value = kp.id;
    const scopeTag = kp.teamName ? ` [${kp.teamName}]` : "";
    const tag = kp.status === "revoked" ? " [revoked]" : kp.hasPassphraseLayer ? " [passphrase]" : "";
    opt.textContent = `${kp.label} (${kp.keyFingerprint.slice(0, 10)}\u2026)${scopeTag}${tag}`;
    vaultKeySelect.appendChild(opt);
  }
  if (prev && items.some((k) => k.id === prev)) {
    vaultKeySelect.value = prev;
  }
}
function appendScopePill(parent, teamName, role) {
  const pill = document.createElement("span");
  pill.className = "mini-pill";
  if (teamName) {
    pill.dataset.tone = "ok";
    pill.textContent = role ? `Team: ${teamName} (${role})` : `Team: ${teamName}`;
  } else {
    pill.textContent = "Personal";
  }
  parent.appendChild(pill);
}
function renderKeysList(items) {
  keysList.replaceChildren();
  keysTabCount.textContent = String(items.length);
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No PQC keypairs stored yet. Generate or import one above.";
    keysList.appendChild(li);
    return;
  }
  for (const kp of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${kp.label} `;
    const statusPill = document.createElement("span");
    statusPill.className = "mini-pill";
    statusPill.dataset.tone = kp.status === "active" ? "ok" : "warn";
    statusPill.textContent = kp.status;
    title.appendChild(statusPill);
    appendScopePill(title, kp.teamName, kp.teamName ? kp.myRole : void 0);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `FP ${kp.keyFingerprint.slice(0, 16)}\u2026 \xB7 ${kp.suite} \xB7 ${kp.hasPassphraseLayer ? "Passphrase + KEK" : "Server KEK"}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const pubBtn = document.createElement("button");
    pubBtn.type = "button";
    pubBtn.className = "plain small";
    pubBtn.textContent = "Public .json";
    pubBtn.onclick = () => downloadBlob(kp.publicKeyJson, `${kp.label.replace(/[^A-Za-z0-9._-]/g, "_")}.pub.json`, "application/json");
    const canAdminKey = !kp.teamId || kp.myRole === "owner";
    const expBtn = document.createElement("button");
    expBtn.type = "button";
    expBtn.className = "small";
    expBtn.textContent = "Download .zip (Code)";
    expBtn.disabled = !canAdminKey;
    expBtn.onclick = () => void openKeyCodeModal(kp);
    const emailBtn = document.createElement("button");
    emailBtn.type = "button";
    emailBtn.className = "plain small";
    emailBtn.textContent = "Send Keypair (Email)";
    emailBtn.disabled = !canAdminKey || kp.status === "revoked";
    emailBtn.onclick = () => openKeySendModal(kp);
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger small";
    revokeBtn.textContent = kp.status === "revoked" ? "Revoked" : "Revoke";
    revokeBtn.disabled = kp.status === "revoked" || !canAdminKey;
    revokeBtn.onclick = () => void handleRevokeKey(kp);
    actions.append(pubBtn, expBtn, emailBtn, revokeBtn);
    li.append(meta, actions);
    keysList.appendChild(li);
  }
}
async function refreshKeys() {
  try {
    const res = await api.listKeys();
    cachedKeys = res.items;
    renderKeySelect(res.items);
    renderKeysList(res.items);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Could not load keypairs.", "error");
  }
}
async function issueDownloadVerificationCode(kp) {
  keyCodeResendBtn.disabled = true;
  keyCodeConfirmBtn.disabled = true;
  setStatus(keyCodeStatus, "Emailing Public & Private Key ZIP verification code\u2026", "info");
  try {
    const res = await api.requestKeyVerificationCode({
      keyPairId: kp.id,
      operation: "download_zip"
    });
    activeKeyCodeRequestId = res.codeId;
    keyCodeConfirmBtn.disabled = false;
    setStatus(
      keyCodeStatus,
      `Verification code sent for "Public & Private Key ZIP Download" (expires ${formatDate(res.expiresAt)}).`,
      "success"
    );
  } catch (err) {
    setStatus(keyCodeStatus, err instanceof Error ? err.message : "Could not send verification code.", "error");
  } finally {
    keyCodeResendBtn.disabled = false;
  }
}
async function openKeyCodeModal(kp) {
  activeKeyCodeTarget = kp;
  activeKeyCodeRequestId = "";
  keyCodeModalDesc.textContent = `Keypair "${kp.label}" \xB7 Purpose: Public & Private Keypair ZIP Download (FP ${kp.keyFingerprint.slice(0, 14)}\u2026).`;
  keyCodePassphraseRow.hidden = !kp.hasPassphraseLayer;
  keyCodePassphrase.value = kp.hasPassphraseLayer ? vaultKeyPassphrase.value : "";
  keyCodeInput.value = "";
  keyCodeConfirmBtn.disabled = true;
  keyCodeModal.showModal();
  await issueDownloadVerificationCode(kp);
  keyCodeInput.focus();
}
keyCodeResendBtn.onclick = async () => {
  if (!activeKeyCodeTarget) return;
  await issueDownloadVerificationCode(activeKeyCodeTarget);
};
keyCodeCancelBtn.onclick = () => {
  if (keyCodeModal.open) keyCodeModal.close();
  activeKeyCodeTarget = null;
  activeKeyCodeRequestId = "";
  keyCodePassphrase.value = "";
  keyCodeInput.value = "";
};
keyCodeConfirmBtn.onclick = async () => {
  if (!activeKeyCodeTarget || !activeKeyCodeRequestId) return;
  const kp = activeKeyCodeTarget;
  const code = keyCodeInput.value.trim();
  if (!/^\d{6,8}$/.test(code)) {
    setStatus(keyCodeStatus, "Enter the 6-digit verification code sent to your email.", "error");
    return;
  }
  let stepUpToken = "";
  if (mfaStepUpEnabled) {
    if (keyCodeModal.open) keyCodeModal.close();
    const token = await requestMfaStepUp(
      "key_export",
      kp.id,
      `Export keypair "${kp.label}" (.zip containing private key).`
    );
    keyCodeModal.showModal();
    if (token === null) return;
    stepUpToken = token;
  }
  keyCodeConfirmBtn.disabled = true;
  setStatus(keyCodeStatus, "Verifying code & sealing keypair ZIP\u2026", "info");
  try {
    const passphrase = kp.hasPassphraseLayer ? keyCodePassphrase.value : void 0;
    const res = await api.exportKeyPair({
      keyPairId: kp.id,
      codeId: activeKeyCodeRequestId,
      verificationCode: code,
      stepUpToken: stepUpToken || void 0,
      passphrase
    });
    downloadBlob(base64ToBytes(res.zipBase64), res.fileName, res.contentType);
    if (keyCodeModal.open) keyCodeModal.close();
    activeKeyCodeTarget = null;
    activeKeyCodeRequestId = "";
    keyCodePassphrase.value = "";
    keyCodeInput.value = "";
    setStatus(keysStatus, `Downloaded "${res.fileName}" after Public & Private Key ZIP code verification.`, "success");
    await refreshAudit();
  } catch (err) {
    keyCodeConfirmBtn.disabled = false;
    setStatus(keyCodeStatus, err instanceof Error ? err.message : "Keypair ZIP download failed.", "error");
  }
};
function openKeySendModal(kp) {
  activeKeySendTarget = kp;
  activeKeySendCodeId = "";
  keySendModalDesc.textContent = `Deliver "${kp.label}" (vault-pqc.pub.json + vault-pqc.key.json ZIP) to an authorized recipient email.`;
  keySendRecipient.value = "";
  keySendTtlHours.value = "24";
  keySendMaxUses.value = "1";
  keySendPassphraseRow.hidden = !kp.hasPassphraseLayer;
  keySendPassphrase.value = kp.hasPassphraseLayer ? vaultKeyPassphrase.value : "";
  keySendCodeInput.value = "";
  keySendVerifyBox.hidden = true;
  keySendResultBox.hidden = true;
  keySendLinkOutput.value = "";
  keySendConfirmBtn.disabled = false;
  setStatus(keySendStatus, "");
  keySendModal.showModal();
  keySendRecipient.focus();
}
keySendCloseBtn.onclick = () => {
  if (keySendModal.open) keySendModal.close();
  activeKeySendTarget = null;
  activeKeySendCodeId = "";
  keySendPassphrase.value = "";
  keySendCodeInput.value = "";
};
keySendCopyBtn.onclick = async () => {
  if (!keySendLinkOutput.value) return;
  await copySensitiveText(keySendLinkOutput.value);
  setStatus(keySendStatus, "Keypair claim link copied to clipboard (auto-clears in 45s).", "success");
};
keySendRequestCodeBtn.onclick = async () => {
  if (!activeKeySendTarget) return;
  const recipientEmail = keySendRecipient.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(keySendStatus, "Enter a valid recipient email address first.", "error");
    return;
  }
  keySendRequestCodeBtn.disabled = true;
  setStatus(keySendStatus, "Sending Public & Private Key ZIP verification code to your email\u2026", "info");
  try {
    const res = await api.requestKeyVerificationCode({
      keyPairId: activeKeySendTarget.id,
      operation: "send_zip_email",
      recipientEmail
    });
    activeKeySendCodeId = res.codeId;
    keySendVerifyBox.hidden = false;
    keySendConfirmBtn.disabled = false;
    setStatus(
      keySendStatus,
      `Verification code sent to your account email for sending "${activeKeySendTarget.label}" to ${recipientEmail}.`,
      "success"
    );
    keySendCodeInput.focus();
  } catch (err) {
    setStatus(keySendStatus, err instanceof Error ? err.message : "Could not send verification code.", "error");
  } finally {
    keySendRequestCodeBtn.disabled = false;
  }
};
keySendConfirmBtn.onclick = async () => {
  if (!activeKeySendTarget || !activeKeySendCodeId) return;
  const kp = activeKeySendTarget;
  const recipientEmail = keySendRecipient.value.trim();
  const code = keySendCodeInput.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(keySendStatus, "Enter a valid recipient email address.", "error");
    return;
  }
  if (!/^\d{6,8}$/.test(code)) {
    setStatus(keySendStatus, "Enter the 6-digit verification code sent to your email.", "error");
    return;
  }
  let stepUpToken = "";
  if (mfaStepUpEnabled) {
    if (keySendModal.open) keySendModal.close();
    const token = await requestMfaStepUp(
      "key_export",
      kp.id,
      `Send keypair "${kp.label}" ZIP to ${recipientEmail}.`
    );
    keySendModal.showModal();
    if (token === null) return;
    stepUpToken = token;
  }
  keySendConfirmBtn.disabled = true;
  setStatus(keySendStatus, "Verifying code & emailing sealed keypair ZIP link\u2026", "info");
  try {
    const passphrase = kp.hasPassphraseLayer ? keySendPassphrase.value : void 0;
    const res = await api.sendKeyPairByEmail({
      keyPairId: kp.id,
      recipientEmail,
      expiresInHours: Number(keySendTtlHours.value),
      maxUses: Number(keySendMaxUses.value),
      codeId: activeKeySendCodeId,
      verificationCode: code,
      passphrase,
      stepUpToken: stepUpToken || void 0
    });
    keySendLinkOutput.value = res.magicLink;
    keySendResultBox.hidden = false;
    setStatus(
      keySendStatus,
      res.emailSent ? `Public & Private Keypair ZIP emailed to ${res.share.recipientEmail} (expires ${formatDate(res.share.expiresAt)}).` : `Keypair claim link created, but email failed (${res.emailWarning || "Blocks Mail unavailable"}). Copy the link below manually.`,
      res.emailSent ? "success" : "warning"
    );
    await Promise.all([refreshShares(), refreshAudit()]);
  } catch (err) {
    keySendConfirmBtn.disabled = false;
    setStatus(keySendStatus, err instanceof Error ? err.message : "Could not send keypair ZIP.", "error");
  }
};
async function handleRevokeKey(kp) {
  if (!window.confirm(`Revoke "${kp.label}"? It will remain available for MFA-gated decryption of old data, but blocked for new encryptions.`)) return;
  try {
    await api.revokeKeyPair(kp.id);
    setStatus(keysStatus, `Revoked "${kp.label}".`, "warning");
    await Promise.all([refreshKeys(), refreshAudit()]);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Could not revoke keypair.", "error");
  }
}
function renderFilesList(items) {
  filesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No encrypted files stored in Blocks Data Storage yet.";
    filesList.appendChild(li);
    return;
  }
  for (const f of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${f.originalFileName} `;
    appendScopePill(title, f.teamName, f.teamName ? f.myRole : void 0);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${formatBytes(f.encryptedSizeBytes)} VLTQ \xB7 SHA-256 ${f.sha256.slice(0, 12)}\u2026 \xB7 ${formatDate(f.uploadedAt)}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const dlBtn = document.createElement("button");
    dlBtn.type = "button";
    dlBtn.className = "small";
    dlBtn.textContent = "Download (MFA)";
    dlBtn.onclick = () => void handleDownloadFile(f);
    const decBtnItem = document.createElement("button");
    decBtnItem.type = "button";
    decBtnItem.className = "plain small";
    decBtnItem.textContent = "Decrypt";
    decBtnItem.onclick = () => {
      setDecryptTarget({ type: "file", id: f.id, label: f.originalFileName });
      if (f.keyPairId) vaultKeySelect.value = f.keyPairId;
      segWorkspace.open = true;
      activateTab("tab-crypto");
      passwordInput.focus();
    };
    const canWriteOrShare = !f.teamId || f.myRole === "owner" || f.myRole === "editor";
    const canDelete = !f.teamId || f.myRole === "owner";
    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "plain small";
    shareBtn.textContent = "Share (Email)";
    shareBtn.disabled = !canWriteOrShare;
    shareBtn.onclick = () => openShareModal({ resourceType: "file", resourceId: f.id, label: f.originalFileName });
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.disabled = !canDelete;
    delBtn.onclick = () => void handleDeleteFile(f);
    actions.append(dlBtn, decBtnItem, shareBtn, delBtn);
    li.append(meta, actions);
    filesList.appendChild(li);
  }
}
async function refreshFiles() {
  try {
    const teamFilter = storageTeamFilter.value;
    const res = await api.listFiles(filesSearch.value, teamFilter);
    if (!filesSearch.value.trim() && !teamFilter) {
      cachedFilesCount = res.items.length;
      updateStorageCount();
    }
    renderFilesList(res.items);
    setStatus(filesStatus, `${res.items.length} encrypted file(s) in Private Blocks Data Storage.`, "info");
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Could not list files.", "error");
  }
}
async function handleDownloadFile(f) {
  const token = await requestMfaStepUp(
    "file_download",
    f.id,
    `Download encrypted file "${f.originalFileName}" from private Blocks Data Storage.`
  );
  if (token === null) return;
  setStatus(filesStatus, "Verifying access and integrity hash\u2026", "info");
  try {
    const res = await api.downloadFile(f.id, token);
    downloadBlob(base64ToBytes(res.encryptedBase64), res.fileName, res.contentType);
    setStatus(filesStatus, `Downloaded "${res.fileName}" (SHA-256 verified).`, "success");
    await refreshAudit();
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Download failed.", "error");
  }
}
async function handleDeleteFile(f) {
  if (!window.confirm(`Delete "${f.originalFileName}" from Private Blocks Data Storage?`)) return;
  try {
    await api.deleteFile(f.id);
    setStatus(filesStatus, `Deleted "${f.originalFileName}".`, "success");
    await Promise.all([refreshFiles(), refreshAudit()]);
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Delete failed.", "error");
  }
}
function renderEntriesList(items) {
  entriesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No saved VLTQ text entries yet.";
    entriesList.appendChild(li);
    return;
  }
  for (const e of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${e.label} `;
    appendScopePill(title, e.teamName, e.teamName ? e.myRole : void 0);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${e.format} \xB7 ${formatDate(e.encryptedAt)}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className = "small";
    loadBtn.textContent = "Load (MFA)";
    loadBtn.onclick = () => void handleLoadEntry(e);
    const decEntryBtn = document.createElement("button");
    decEntryBtn.type = "button";
    decEntryBtn.className = "plain small";
    decEntryBtn.textContent = "Decrypt";
    decEntryBtn.onclick = () => {
      setDecryptTarget({ type: "entry", id: e.id, label: e.label });
      if (e.keyPairId) vaultKeySelect.value = e.keyPairId;
      segWorkspace.open = true;
      activateTab("tab-crypto");
      passwordInput.focus();
    };
    const canWriteOrShare = !e.teamId || e.myRole === "owner" || e.myRole === "editor";
    const canDelete = !e.teamId || e.myRole === "owner";
    const shareBtn = document.createElement("button");
    shareBtn.type = "button";
    shareBtn.className = "plain small";
    shareBtn.textContent = "Share (Email)";
    shareBtn.disabled = !canWriteOrShare;
    shareBtn.onclick = () => openShareModal({ resourceType: "entry", resourceId: e.id, label: e.label });
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "danger small";
    delBtn.textContent = "Delete";
    delBtn.disabled = !canDelete;
    delBtn.onclick = () => void handleDeleteEntry(e);
    actions.append(loadBtn, decEntryBtn, shareBtn, delBtn);
    li.append(meta, actions);
    entriesList.appendChild(li);
  }
}
async function refreshEntries() {
  try {
    const teamFilter = storageTeamFilter.value;
    const res = await api.listEntries(entriesSearch.value, teamFilter);
    if (!entriesSearch.value.trim() && !teamFilter) {
      cachedEntriesCount = res.items.length;
      updateStorageCount();
    }
    renderEntriesList(res.items);
    setStatus(entriesStatus, `${res.items.length} saved VLTQ entry(s).`, "info");
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Could not load entries.", "error");
  }
}
async function handleLoadEntry(entry) {
  const token = await requestMfaStepUp(
    "entry_access",
    entry.id,
    `Fetch ciphertext for saved entry "${entry.label}".`
  );
  if (token === null) return;
  try {
    const res = await api.getEntry(entry.id, token);
    inputText.value = res.item.encryption;
    if (res.item.keyPairId) vaultKeySelect.value = res.item.keyPairId;
    setDecryptTarget(null);
    segWorkspace.open = true;
    activateTab("tab-crypto");
    setStatus(statusEl, `Loaded "${entry.label}" after MFA verification.`, "success");
    await refreshAudit();
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Could not load entry.", "error");
  }
}
async function handleDeleteEntry(entry) {
  if (!window.confirm(`Delete saved entry "${entry.label}"?`)) return;
  try {
    await api.deleteEntry(entry.id);
    setStatus(entriesStatus, `Deleted "${entry.label}".`, "success");
    await Promise.all([refreshEntries(), refreshAudit()]);
  } catch (err) {
    setStatus(entriesStatus, err instanceof Error ? err.message : "Delete failed.", "error");
  }
}
function openShareModal(target) {
  pendingShareTarget = target;
  shareModalDesc.textContent = `Share ${target.resourceType === "file" ? "private encrypted file" : "saved VLTQ entry"} "${target.label}" via email magic link.`;
  shareRecipientEmail.value = "";
  shareTtlHours.value = "24";
  shareMaxUses.value = "1";
  shareTemplatePurpose.value = "VaultCustomLinkShare";
  shareCustomNote.value = "";
  shareSendEmail.checked = true;
  shareResultBox.hidden = true;
  shareLinkOutput.value = "";
  shareCreateBtn.disabled = false;
  setStatus(shareModalStatus, "");
  shareModal.showModal();
  shareRecipientEmail.focus();
}
shareCloseBtn.onclick = () => {
  if (shareModal.open) shareModal.close();
  pendingShareTarget = null;
};
shareCopyBtn.onclick = async () => {
  if (!shareLinkOutput.value) return;
  await copySensitiveText(shareLinkOutput.value);
  setStatus(shareModalStatus, "One-time magic link copied to clipboard (auto-clears in 45s).", "success");
};
shareCreateBtn.onclick = async () => {
  if (!pendingShareTarget) return;
  const recipientEmail = shareRecipientEmail.value.trim();
  if (!recipientEmail || !recipientEmail.includes("@")) {
    setStatus(shareModalStatus, "Enter a valid recipient email address.", "error");
    return;
  }
  const target = pendingShareTarget;
  shareCreateBtn.disabled = true;
  try {
    const stepUpToken = await requestMfaStepUp(
      "share_create",
      target.resourceId,
      `Create email magic link for ${target.resourceType} "${target.label}" -> ${recipientEmail}.`
    );
    if (stepUpToken === null) {
      shareCreateBtn.disabled = false;
      return;
    }
    setStatus(shareModalStatus, "Sealing share payload and sending magic link\u2026", "info");
    const res = await api.createShare({
      resourceType: target.resourceType,
      resourceId: target.resourceId,
      recipientEmail,
      expiresInHours: Number(shareTtlHours.value),
      maxUses: Number(shareMaxUses.value),
      sendEmail: shareSendEmail.checked,
      templatePurpose: shareTemplatePurpose.value === "VaultMagicShareLink" ? "VaultMagicShareLink" : "VaultCustomLinkShare",
      customNote: shareCustomNote.value.trim() || void 0,
      stepUpToken: stepUpToken || void 0
    });
    shareLinkOutput.value = res.magicLink;
    shareResultBox.hidden = false;
    if (res.emailSent) {
      setStatus(
        shareModalStatus,
        `Magic link emailed to ${res.share.recipientEmail} (expires ${formatDate(res.share.expiresAt)}). Share decryption password & 12-char salt out-of-band.`,
        "success"
      );
    } else if (shareSendEmail.checked) {
      setStatus(
        shareModalStatus,
        `Share created, but email delivery failed (${res.emailWarning || "Blocks Mail unavailable"}). Copy and send the magic link below manually.`,
        "warning"
      );
    } else {
      setStatus(shareModalStatus, "Magic link created (email skipped). Copy and send the link below.", "success");
    }
    await Promise.all([refreshShares(), refreshAudit()]);
  } catch (err) {
    shareCreateBtn.disabled = false;
    setStatus(shareModalStatus, err instanceof Error ? err.message : "Could not create magic link.", "error");
  }
};
function renderSharesList(items) {
  sharesList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No sent magic links yet. Use 'Share (Email)' on any saved entry or encrypted file.";
    sharesList.appendChild(li);
    return;
  }
  for (const s of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${s.resourceLabel} \u2192 ${s.recipientEmail} `;
    const pill = document.createElement("span");
    pill.className = "mini-pill";
    pill.dataset.tone = s.status === "active" ? "ok" : s.status === "revoked" ? "err" : "warn";
    pill.textContent = s.status;
    title.appendChild(pill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${s.resourceType.toUpperCase()} \xB7 Claims ${s.usesCount}/${s.maxUses} \xB7 Expires ${formatDate(s.expiresAt)}${s.emailSent ? " \xB7 Emailed" : ""}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const revokeBtn = document.createElement("button");
    revokeBtn.type = "button";
    revokeBtn.className = "danger small";
    revokeBtn.textContent = s.status === "revoked" ? "Revoked" : "Revoke";
    revokeBtn.disabled = s.status === "revoked";
    revokeBtn.onclick = () => void handleRevokeShare(s);
    actions.appendChild(revokeBtn);
    li.append(meta, actions);
    sharesList.appendChild(li);
  }
}
async function refreshShares(preserveStatus = false) {
  try {
    const res = await api.listShares();
    renderSharesList(res.items);
    if (!preserveStatus) {
      setStatus(sharesStatus, `${res.items.length} sent magic link(s).`, "info");
    }
  } catch (err) {
    setStatus(sharesStatus, err instanceof Error ? err.message : "Could not load sent shares.", "error");
  }
}
async function handleRevokeShare(s) {
  if (!window.confirm(`Revoke magic link for "${s.resourceLabel}" sent to ${s.recipientEmail}? Sealed share chunks will be deleted immediately.`)) return;
  try {
    await api.revokeShare(s.shareId);
    setStatus(sharesStatus, `Revoked magic link for "${s.resourceLabel}".`, "warning");
    await Promise.all([refreshShares(true), refreshAudit()]);
  } catch (err) {
    setStatus(sharesStatus, err instanceof Error ? err.message : "Could not revoke share.", "error");
  }
}
async function inspectMagicShare(rawToken) {
  const token = rawToken.trim();
  if (!token) {
    setStatus(claimStatus, "Paste a magic link URL or token first.", "warning");
    return;
  }
  claimInspectBtn.disabled = true;
  claimPreviewBox.hidden = true;
  inspectedShareMeta = null;
  setStatus(claimStatus, "Inspecting magic link on SELISE Blocks backend\u2026", "info");
  try {
    const res = await api.inspectShare(token);
    const s = res.share;
    inspectedShareMeta = s;
    const resourceKindLabel = s.resourceType === "keypair" ? "Public & Private Keypair ZIP" : s.resourceType === "file" ? "Encrypted File" : "Encrypted Text";
    claimPreviewSummary.textContent = `${resourceKindLabel}: "${s.resourceLabel}" \xB7 From: ${s.senderDisplayName} \xB7 Recipient: ${s.recipientEmail} \xB7 Remaining claims: ${s.remainingUses}/${s.maxUses} \xB7 Status: ${s.status} \xB7 Expires: ${formatDate(s.expiresAt)}`;
    claimPreviewBox.hidden = false;
    claimNowBtn.disabled = s.status !== "active";
    setStatus(
      claimStatus,
      s.status === "active" ? "Recipient verified. Click 'Claim & Load / Download (MFA)' to retrieve the VLTQ payload." : `This magic link is ${s.status} and cannot be claimed.`,
      s.status === "active" ? "success" : "warning"
    );
  } catch (err) {
    setStatus(claimStatus, err instanceof Error ? err.message : "Could not inspect magic link.", "error");
  } finally {
    claimInspectBtn.disabled = false;
  }
}
async function claimMagicShare() {
  const rawToken = claimMagicInput.value.trim();
  if (!rawToken) return;
  if (!inspectedShareMeta) {
    await inspectMagicShare(rawToken);
    if (!inspectedShareMeta) return;
  }
  const meta = inspectedShareMeta;
  claimNowBtn.disabled = true;
  try {
    const stepUpToken = await requestMfaStepUp(
      "share_claim",
      meta.shareId,
      `Claim shared ${meta.resourceType} "${meta.resourceLabel}" from ${meta.senderDisplayName}.`
    );
    if (stepUpToken === null) {
      claimNowBtn.disabled = meta.status !== "active";
      return;
    }
    setStatus(claimStatus, "Verifying MFA and unsealing VLTQ payload\u2026", "info");
    const res = await api.claimShare(rawToken, stepUpToken || void 0);
    if (res.mode === "keypair" && res.zipBase64) {
      downloadBlob(
        base64ToBytes(res.zipBase64),
        res.fileName || `${res.resourceLabel || "vault-pqc"}-keypair.zip`,
        "application/zip"
      );
      setStatus(
        claimStatus,
        `Downloaded shared Public & Private Keypair ZIP "${res.fileName}" (remaining claims: ${res.remainingUses}). Extract and store vault-pqc.key.json securely.`,
        "success"
      );
    } else if (res.mode === "file" && res.encryptedBase64) {
      downloadBlob(
        base64ToBytes(res.encryptedBase64),
        res.fileName || `${res.resourceLabel || "shared"}.vault`,
        "application/octet-stream"
      );
      setStatus(
        claimStatus,
        `Downloaded shared VLTQ file "${res.fileName}" (remaining claims: ${res.remainingUses}). Decrypt it in Encrypt / Decrypt using the out-of-band password, 12-char salt, and matching PQC private key.`,
        "success"
      );
    } else if (res.ciphertextBase64) {
      inputText.value = res.ciphertextBase64;
      setDecryptTarget(null);
      segWorkspace.open = true;
      activateTab("tab-crypto");
      setStatus(
        statusEl,
        `Claimed shared VLTQ entry "${res.resourceLabel}" (remaining claims: ${res.remainingUses}). Enter the out-of-band password, 12-char salt, and matching PQC private key, then click Decrypt (BE).`,
        "success"
      );
      setStatus(claimStatus, `Claimed "${res.resourceLabel}" and loaded into Encrypt / Decrypt.`, "success");
    }
    claimPreviewBox.hidden = true;
    inspectedShareMeta = null;
    await refreshAudit();
  } catch (err) {
    claimNowBtn.disabled = false;
    setStatus(claimStatus, err instanceof Error ? err.message : "Could not claim magic link.", "error");
  }
}
function capturePendingMagicLinkFromUrl() {
  try {
    const url = new URL(window.location.href);
    if (url.pathname === "/login/callback") return null;
    const rawHash = url.hash.replace(/^#(?:share=)?/i, "").trim();
    const looksLikeToken = /^[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$/.test(rawHash);
    const token = url.pathname.startsWith("/share") || looksLikeToken ? rawHash : "";
    if (token) {
      sessionStorage.setItem(PENDING_SHARE_STORAGE_KEY, token);
      window.history.replaceState({}, document.title, "/");
      return token;
    }
    return sessionStorage.getItem(PENDING_SHARE_STORAGE_KEY);
  } catch {
    return null;
  }
}
function renderAudit(items) {
  auditTbody.replaceChildren();
  if (items.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "hint";
    td.textContent = "No audit events yet.";
    tr.appendChild(td);
    auditTbody.appendChild(tr);
    return;
  }
  for (const item of items) {
    const tr = document.createElement("tr");
    const cols = [
      formatDate(item.occurredAt),
      item.action,
      item.outcome,
      item.teamName ? `${item.resourceType} [${item.teamName}]` : item.resourceType,
      item.mfaVerified ? "Verified" : "\u2014",
      item.reason || ""
    ];
    cols.forEach((val, idx) => {
      const td = document.createElement("td");
      if (idx === 2) {
        const pill = document.createElement("span");
        pill.className = "mini-pill";
        pill.dataset.tone = val === "success" ? "ok" : val === "denied" ? "warn" : "err";
        pill.textContent = val;
        td.appendChild(pill);
      } else {
        td.textContent = val;
      }
      tr.appendChild(td);
    });
    auditTbody.appendChild(tr);
  }
}
async function refreshAudit() {
  try {
    const res = await api.listAudit(auditTeamFilter.value);
    renderAudit(res.items);
    setStatus(auditStatus, `${res.items.length} audit event(s).`, "info");
  } catch (err) {
    setStatus(auditStatus, err instanceof Error ? err.message : "Could not load audit trail.", "error");
  }
}
function populateTeamSelect(selectEl, teams, opts) {
  const prev = selectEl.value;
  selectEl.replaceChildren();
  const baseOpt = document.createElement("option");
  baseOpt.value = "";
  baseOpt.textContent = opts.defaultLabel;
  selectEl.appendChild(baseOpt);
  if (opts.includePersonalFilter) {
    const pOpt = document.createElement("option");
    pOpt.value = "__personal__";
    pOpt.textContent = "Personal Vault only";
    selectEl.appendChild(pOpt);
  }
  for (const t of teams) {
    if (opts.minWriteRole && t.myRole === "viewer") continue;
    const opt = document.createElement("option");
    opt.value = t.id;
    opt.textContent = `Team: ${t.name} (${t.myRole})`;
    selectEl.appendChild(opt);
  }
  if (prev && Array.from(selectEl.options).some((o) => o.value === prev)) {
    selectEl.value = prev;
  }
}
function renderTeamScopeDropdowns(teams) {
  teamsTabCount.textContent = String(teams.length);
  populateTeamSelect(vaultScopeSelect, teams, {
    defaultLabel: "Personal Vault (owner-only)",
    minWriteRole: true
  });
  populateTeamSelect(keysTeamSelect, teams, {
    defaultLabel: "Personal Keystore (owner-only)",
    minWriteRole: true
  });
  populateTeamSelect(filesUploadTeam, teams, {
    defaultLabel: "Upload to Personal Vault",
    minWriteRole: true
  });
  populateTeamSelect(storageTeamFilter, teams, {
    defaultLabel: "All personal + team vaults",
    includePersonalFilter: true
  });
  populateTeamSelect(auditTeamFilter, teams, {
    defaultLabel: "All org + team events"
  });
}
function renderOrgsList(items, activeOrgId) {
  orgsList.replaceChildren();
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "Only the active default organization is visible.";
    orgsList.appendChild(li);
    return;
  }
  for (const org of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${org.name} `;
    if (org.id === activeOrgId) {
      const pill = document.createElement("span");
      pill.className = "mini-pill";
      pill.dataset.tone = "ok";
      pill.textContent = "active";
      title.appendChild(pill);
    }
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${org.id}${org.description ? ` \xB7 ${org.description}` : ""}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const switchBtn = document.createElement("button");
    switchBtn.type = "button";
    switchBtn.className = "plain small";
    switchBtn.textContent = org.id === activeOrgId ? "Current" : "Switch Workspace";
    switchBtn.disabled = org.id === activeOrgId;
    switchBtn.onclick = () => void handleSwitchOrganization(org.id);
    actions.appendChild(switchBtn);
    li.append(meta, actions);
    orgsList.appendChild(li);
  }
}
function renderOrgDirectoryUsers(users, orgId) {
  orgUsersList.replaceChildren();
  orgDirectoryDatalist.replaceChildren();
  for (const u of users) {
    if (u.email) {
      const opt = document.createElement("option");
      opt.value = u.email;
      opt.textContent = `${u.displayName} (${u.roles.join(", ") || "member"})`;
      orgDirectoryDatalist.appendChild(opt);
    }
  }
  if (users.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "Org-wide user directory is restricted to vault-org-admin; personal & team vaults remain active for your role.";
    orgUsersList.appendChild(li);
    return;
  }
  for (const u of users) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${u.displayName || u.email} `;
    const statePill = document.createElement("span");
    statePill.className = "mini-pill";
    statePill.dataset.tone = u.active ? "ok" : "warn";
    statePill.textContent = u.accountState || (u.active ? "Active" : "Pending");
    title.appendChild(statePill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${u.email} \xB7 Roles: ${u.roles.length > 0 ? u.roles.join(", ") : "none"}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const roleSelect = document.createElement("select");
    roleSelect.className = "member-role-select";
    for (const slug of ["vault-org-admin", "vault-member", "vault-viewer"]) {
      const opt = document.createElement("option");
      opt.value = slug;
      opt.textContent = slug;
      roleSelect.appendChild(opt);
    }
    if (u.roles[0]) roleSelect.value = u.roles[0];
    const applyBtn = document.createElement("button");
    applyBtn.type = "button";
    applyBtn.className = "plain small";
    applyBtn.textContent = "Set Role";
    applyBtn.onclick = async () => {
      const nextRole = roleSelect.value;
      if (!window.confirm(`Assign role "${nextRole}" to ${u.email} in organization "${orgId}"?`)) return;
      try {
        await updateOrgUserRoles({
          userId: u.userId,
          organizationId: orgId === "default" ? void 0 : orgId,
          roles: [nextRole]
        });
        setStatus(orgsStatus, `Updated ${u.email} role to ${nextRole}.`, "success");
        await refreshOrgsAndUsers();
      } catch (err) {
        setStatus(orgsStatus, err instanceof Error ? err.message : "Could not update user role.", "error");
      }
    };
    const removeBtn = document.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "danger small";
    removeBtn.textContent = "Remove";
    removeBtn.disabled = orgId === "default" || u.userId === currentSession?.userId;
    removeBtn.onclick = async () => {
      if (!window.confirm(`Remove ${u.email} from organization "${orgId}"?`)) return;
      try {
        await revokeOrgUserMembership({ userId: u.userId, organizationId: orgId });
        setStatus(orgsStatus, `Removed ${u.email} from ${orgId}.`, "warning");
        await refreshOrgsAndUsers();
      } catch (err) {
        setStatus(orgsStatus, err instanceof Error ? err.message : "Could not remove user from org.", "error");
      }
    };
    actions.append(roleSelect, applyBtn, removeBtn);
    li.append(meta, actions);
    orgUsersList.appendChild(li);
  }
}
async function refreshOrgSwitcher() {
  const orgs = await fetchMyOrganizations();
  const activeOrgId = currentSession?.organizationId || "default";
  orgSwitcher.replaceChildren();
  for (const o of orgs) {
    const opt = document.createElement("option");
    opt.value = o.id;
    opt.textContent = o.name;
    orgSwitcher.appendChild(opt);
  }
  if (!Array.from(orgSwitcher.options).some((o) => o.value === activeOrgId)) {
    const activeOpt = document.createElement("option");
    activeOpt.value = activeOrgId;
    activeOpt.textContent = activeOrgId;
    orgSwitcher.appendChild(activeOpt);
  }
  orgSwitcher.value = activeOrgId;
  activeOrgPill.textContent = orgs.find((o) => o.id === activeOrgId)?.name || activeOrgId;
  orgCurrentLabel.textContent = `${activeOrgPill.textContent} (${activeOrgId})`;
  orgMyRoles.textContent = currentSession?.roles.length ? currentSession.roles.join(", ") : "none";
}
async function refreshOrgsAndUsers() {
  const activeOrgId = currentSession?.organizationId || "default";
  await refreshOrgSwitcher();
  try {
    const [policy, myOrgs, allOrgsRes, assignable, dir] = await Promise.all([
      fetchOrganizationPolicy(),
      fetchMyOrganizations(),
      listTenantOrganizations(),
      listAssignableOrgRoles(),
      api.listTeamDirectory()
    ]);
    if (policy) {
      orgPolicySummary.textContent = `Multi-Org: ${policy.isMultiOrgEnabled ? "Enabled" : "Disabled"} \xB7 Portal Org Creation: ${policy.allowOrgCreationFromPortal ? "Allowed" : "Off"} \xB7 In-App/Cloud Creation: ${policy.allowOrgCreationFromCloud ? "Allowed" : "Portal/Admin"} \xB7 Assignable Roles: ${assignable.map((r) => r.slug).join(", ") || "standard"}`;
    } else {
      orgPolicySummary.textContent = `Active org: ${activeOrgId}. Assignable roles: ${assignable.map((r) => r.slug).join(", ") || "use Blocks Portal for tenant policy"}.`;
    }
    const merged = allOrgsRes.available && allOrgsRes.items.length > 0 ? allOrgsRes.items : myOrgs;
    renderOrgsList(merged, activeOrgId);
    renderOrgDirectoryUsers(dir.users, activeOrgId);
  } catch (err) {
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not load organization metadata.", "error");
  }
}
async function handleSwitchOrganization(organizationId) {
  if (!organizationId || organizationId === currentSession?.organizationId) return;
  setStatus(orgsStatus, `Switching workspace to "${organizationId}"\u2026`, "info");
  try {
    const updated = await switchActiveOrganization(organizationId);
    if (updated) {
      currentSession = updated;
      signedInUser.textContent = updated.displayName;
    }
    selectedTeamId = "";
    teamDetailBox.hidden = true;
    clearSensitiveWorkspaceState();
    await Promise.all([
      refreshOrgsAndUsers(),
      refreshTeams(),
      refreshKeys(),
      refreshFiles(),
      refreshEntries(),
      refreshShares(),
      refreshAudit(),
      refreshSuperUsers()
    ]);
    setStatus(orgsStatus, `Switched active workspace to "${organizationId}".`, "success");
  } catch (err) {
    orgSwitcher.value = currentSession?.organizationId || "default";
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not switch organization.", "error");
  }
}
function renderTeamsList(teams) {
  teamsList.replaceChildren();
  if (teams.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No Team Vaults yet in this organization. Create one above to collaborate securely.";
    teamsList.appendChild(li);
    return;
  }
  for (const t of teams) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${t.name} `;
    const rolePill = document.createElement("span");
    rolePill.className = "mini-pill";
    rolePill.dataset.tone = t.myRole === "owner" ? "ok" : "warn";
    rolePill.textContent = t.myRole;
    title.appendChild(rolePill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${t.memberCount} member(s) \xB7 ${t.visibility} \xB7 org ${t.orgId}${t.description ? ` \xB7 ${t.description}` : ""}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = selectedTeamId === t.id ? "small" : "plain small";
    openBtn.textContent = selectedTeamId === t.id ? "Inspecting" : "Members & Settings";
    openBtn.onclick = () => void openTeamDetail(t.id);
    actions.appendChild(openBtn);
    li.append(meta, actions);
    teamsList.appendChild(li);
  }
}
function renderTeamMembers(team, members) {
  teamMembersList.replaceChildren();
  const isOwner = team.myRole === "owner";
  teamAddMemberForm.hidden = !isOwner;
  teamArchiveBtn.hidden = !isOwner;
  if (members.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No active team members.";
    teamMembersList.appendChild(li);
    return;
  }
  for (const m of members) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${m.displayName || m.email || m.userId} `;
    const pill = document.createElement("span");
    pill.className = "mini-pill";
    pill.dataset.tone = m.role === "owner" ? "ok" : "warn";
    pill.textContent = m.role;
    title.appendChild(pill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${m.email || m.userId} \xB7 joined ${formatDate(m.joinedAt)}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    if (isOwner) {
      const roleSelect = document.createElement("select");
      roleSelect.className = "member-role-select";
      for (const r of ["owner", "editor", "viewer"]) {
        const opt = document.createElement("option");
        opt.value = r;
        opt.textContent = r;
        roleSelect.appendChild(opt);
      }
      roleSelect.value = m.role;
      roleSelect.onchange = async () => {
        try {
          const updated = await api.updateTeamMemberRole({
            teamId: team.id,
            userId: m.userId,
            role: roleSelect.value
          });
          setStatus(teamDetailStatus, `Updated role for ${m.email || m.userId} to ${roleSelect.value}.`, "success");
          renderTeamMembers(updated.team, updated.members);
          await Promise.all([refreshTeams(), refreshAudit()]);
        } catch (err) {
          roleSelect.value = m.role;
          setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not update role.", "error");
        }
      };
      actions.appendChild(roleSelect);
    }
    const canRemove = isOwner || m.userId === currentSession?.userId;
    if (canRemove) {
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "danger small";
      rmBtn.textContent = m.userId === currentSession?.userId ? "Leave" : "Remove";
      rmBtn.onclick = async () => {
        if (!window.confirm(`${rmBtn.textContent} "${m.email || m.displayName}" from team "${team.name}"?`)) return;
        try {
          const res = await api.removeTeamMember({ teamId: team.id, userId: m.userId });
          setStatus(teamDetailStatus, `Updated membership for "${team.name}".`, "warning");
          if (m.userId === currentSession?.userId) {
            selectedTeamId = "";
            teamDetailBox.hidden = true;
          } else {
            renderTeamMembers(res.team, res.members);
          }
          await Promise.all([refreshTeams(), refreshKeys(), refreshFiles(), refreshEntries(), refreshAudit()]);
        } catch (err) {
          setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not remove member.", "error");
        }
      };
      actions.appendChild(rmBtn);
    }
    li.append(meta, actions);
    teamMembersList.appendChild(li);
  }
}
async function openTeamDetail(teamId) {
  selectedTeamId = teamId;
  renderTeamsList(cachedTeams);
  teamDetailBox.hidden = false;
  setStatus(teamDetailStatus, "Loading team roster\u2026", "info");
  try {
    const res = await api.getTeam(teamId);
    teamDetailTitle.textContent = res.team.name;
    teamDetailMeta.textContent = `Slug: ${res.team.slug} \xB7 Org: ${res.team.orgId} \xB7 Visibility: ${res.team.visibility} \xB7 Your role: ${res.team.myRole}`;
    renderTeamMembers(res.team, res.members);
    setStatus(teamDetailStatus, `${res.members.length} active member(s).`, "info");
  } catch (err) {
    setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not load team details.", "error");
  }
}
async function refreshTeams(preserveStatus = false) {
  try {
    const res = await api.listTeams();
    cachedTeams = res.teams;
    renderTeamScopeDropdowns(res.teams);
    renderTeamsList(res.teams);
    if (!preserveStatus) {
      setStatus(teamsStatus, `${res.teams.length} active team(s) in organization "${res.orgId}".`, "info");
    }
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not load teams.", "error");
  }
}
function renderUserGuide() {
  guideFlowsContainer.replaceChildren();
  for (const flow of PROCESS_FLOW_CARDS) {
    const card = document.createElement("article");
    card.className = "guide-card";
    const h3 = document.createElement("h3");
    h3.textContent = flow.title;
    const summary = document.createElement("p");
    summary.className = "hint";
    summary.textContent = flow.summary;
    const ol = document.createElement("ol");
    ol.className = "guide-steps";
    for (const stepText of flow.steps) {
      const li = document.createElement("li");
      li.textContent = stepText;
      ol.appendChild(li);
    }
    const guardrail = document.createElement("p");
    guardrail.className = "guide-guardrail";
    guardrail.textContent = `Security guardrail: ${flow.guardrail}`;
    card.append(h3, summary, ol, guardrail);
    guideFlowsContainer.appendChild(card);
  }
  guideRolesTbody.replaceChildren();
  for (const row of ROLE_CAPABILITY_ROWS) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    td1.textContent = row.surface;
    const td2 = document.createElement("td");
    const code = document.createElement("code");
    code.textContent = row.role;
    td2.appendChild(code);
    const td3 = document.createElement("td");
    td3.textContent = row.capabilities;
    tr.append(td1, td2, td3);
    guideRolesTbody.appendChild(tr);
  }
}
async function refreshSuperUsers(preserveStatus = false) {
  const allowed = isSuperAdmin(currentSession);
  tabSuper.hidden = !allowed;
  if (!allowed) {
    superUsersList.replaceChildren();
    superTabCount.textContent = "0";
    if (document.getElementById("tab-super")?.getAttribute("aria-selected") === "true") {
      activateTab("tab-crypto");
    }
    return;
  }
  if (!preserveStatus) setStatus(superStatus, "Loading tenant user directory\u2026", "info");
  try {
    const res = await api.listSuperUsers(superSearchInput.value.trim());
    superTabCount.textContent = String(res.users.length);
    renderSuperUsers(res.users);
    if (!preserveStatus) setStatus(superStatus, `Loaded ${res.users.length} user record(s).`, "info");
  } catch (err) {
    setStatus(superStatus, err instanceof Error ? err.message : "Could not load users.", "error");
  }
}
function renderSuperUsers(users) {
  superUsersList.replaceChildren();
  if (users.length === 0) {
    const li = document.createElement("li");
    li.className = "saved-empty";
    li.textContent = "No matching user accounts found.";
    superUsersList.appendChild(li);
    return;
  }
  for (const u of users) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = `${u.displayName || u.email || u.userId} `;
    const statePill = document.createElement("span");
    statePill.className = "mini-pill";
    statePill.dataset.tone = u.active ? "ok" : "warn";
    statePill.textContent = u.blockStatus === "deleted" ? "Deleted" : u.active ? "Active" : "Inactive";
    title.appendChild(statePill);
    const sub = document.createElement("time");
    sub.className = "saved-date";
    sub.textContent = `${u.email || u.userId} \xB7 Roles: ${u.roles.join(", ") || "none"} \xB7 Orgs: ${u.organizations.join(", ") || "none"}${u.blockReason ? ` \xB7 Note: ${u.blockReason}` : ""}`;
    meta.append(title, sub);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const isSelf = u.userId === currentSession?.userId;
    if (u.blockStatus !== "deleted" && !isSelf) {
      if (u.active) {
        const deactBtn = document.createElement("button");
        deactBtn.type = "button";
        deactBtn.className = "plain small";
        deactBtn.textContent = "Deactivate";
        deactBtn.onclick = async () => {
          if (!window.confirm(`Deactivate ${u.email || u.userId} across all organizations immediately?`)) return;
          try {
            const stepUpToken = await requestMfaStepUp(
              "super_user_admin",
              u.userId,
              `Verify MFA to deactivate ${u.email || u.userId}`
            );
            if (stepUpToken === null) return;
            await api.deactivateSuperUser({
              userId: u.userId,
              reason: superReasonInput.value.trim() || "Deactivated by Super Admin",
              stepUpToken: stepUpToken || void 0
            });
            setStatus(superStatus, `Deactivated ${u.email || u.userId}.`, "warning");
            await Promise.all([refreshSuperUsers(true), refreshAudit()]);
          } catch (err) {
            setStatus(superStatus, err instanceof Error ? err.message : "Could not deactivate user.", "error");
          }
        };
        actions.appendChild(deactBtn);
      } else {
        const actBtn = document.createElement("button");
        actBtn.type = "button";
        actBtn.className = "plain small";
        actBtn.textContent = "Activate";
        actBtn.onclick = async () => {
          const reason = superReasonInput.value.trim() || "Reactivated by Super Admin";
          if (!window.confirm(`Reactivate ${u.email || u.userId} with reason "${reason}"?`)) return;
          try {
            const stepUpToken = await requestMfaStepUp(
              "super_user_admin",
              u.userId,
              `Verify MFA to reactivate ${u.email || u.userId}`
            );
            if (stepUpToken === null) return;
            await api.activateSuperUser({
              userId: u.userId,
              reason,
              stepUpToken: stepUpToken || void 0
            });
            setStatus(superStatus, `Reactivated ${u.email || u.userId}.`, "success");
            await Promise.all([refreshSuperUsers(true), refreshAudit()]);
          } catch (err) {
            setStatus(superStatus, err instanceof Error ? err.message : "Could not activate user.", "error");
          }
        };
        actions.appendChild(actBtn);
      }
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "danger small";
      delBtn.textContent = "Delete / Offboard";
      delBtn.onclick = async () => {
        if (!window.confirm(
          `Permanently remove & offboard ${u.email || u.userId}? This revokes all sessions, org memberships, team ACLs, shares, and personal key envelopes.`
        )) {
          return;
        }
        try {
          const stepUpToken = await requestMfaStepUp(
            "super_user_admin",
            u.userId,
            `Verify MFA to permanently offboard ${u.email || u.userId}`
          );
          if (stepUpToken === null) return;
          const res = await api.deleteSuperUser({
            userId: u.userId,
            reason: superReasonInput.value.trim() || "Removed and offboarded by Super Admin",
            stepUpToken: stepUpToken || void 0
          });
          setStatus(
            superStatus,
            `Offboarded ${u.email || u.userId} (teams cleaned: ${res.cleanedTeams}, shares revoked: ${res.revokedShares}, envelopes purged: ${res.purgedKeyEnvelopes}).`,
            "warning"
          );
          await Promise.all([refreshSuperUsers(true), refreshTeams(true), refreshAudit()]);
        } catch (err) {
          setStatus(superStatus, err instanceof Error ? err.message : "Could not delete user.", "error");
        }
      };
      actions.appendChild(delBtn);
    }
    li.append(meta, actions);
    superUsersList.appendChild(li);
  }
}
var HCAPTCHA_SCRIPT_URL = "https://js.hcaptcha.com/1/api.js?render=explicit";
var hcaptchaScriptPromise = null;
var cachedCaptchaConfigPromise = null;
function getHCaptchaApi() {
  const api2 = window.hcaptcha;
  return api2 && typeof api2.render === "function" ? api2 : null;
}
function loadHCaptchaScript() {
  if (getHCaptchaApi()) return Promise.resolve();
  if (hcaptchaScriptPromise) return hcaptchaScriptPromise;
  hcaptchaScriptPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[src="${HCAPTCHA_SCRIPT_URL}"]`);
    if (existing) {
      if (getHCaptchaApi()) {
        resolve();
        return;
      }
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener("error", () => {
        hcaptchaScriptPromise = null;
        reject(new Error("Could not load hCaptcha script."));
      }, { once: true });
      return;
    }
    const script = document.createElement("script");
    script.src = HCAPTCHA_SCRIPT_URL;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve();
    script.onerror = () => {
      script.remove();
      hcaptchaScriptPromise = null;
      reject(new Error("Could not load hCaptcha script. Check network or content blockers."));
    };
    document.head.appendChild(script);
  });
  return hcaptchaScriptPromise;
}
function getSharedCaptchaConfig() {
  if (!cachedCaptchaConfigPromise) {
    cachedCaptchaConfigPromise = fetchCaptchaConfig().catch(() => null);
  }
  return cachedCaptchaConfigPromise;
}
function createHCaptchaController(widgetEl, hintEl, readyMessage) {
  let config = null;
  let widgetId = null;
  let token = "";
  let required = false;
  let setupPromise = null;
  function reset() {
    token = "";
    const hcap = getHCaptchaApi();
    if (hcap && widgetId !== null) {
      try {
        hcap.reset(widgetId);
      } catch {
      }
    }
  }
  async function ensureReady(forceRefresh = false) {
    if (!forceRefresh && widgetId !== null && required) return;
    if (setupPromise) return setupPromise;
    if (forceRefresh) cachedCaptchaConfigPromise = null;
    setupPromise = (async () => {
      hintEl.textContent = "Loading CAPTCHA verification\u2026";
      const cfg = await getSharedCaptchaConfig();
      config = cfg;
      if (cfg?.provider === "hcaptcha" && cfg.key) {
        required = true;
        await loadHCaptchaScript();
        const hcap = getHCaptchaApi();
        if (!hcap) {
          throw new Error("hCaptcha script loaded without exposing window.hcaptcha.");
        }
        if (widgetId === null) {
          widgetEl.textContent = "";
          widgetId = hcap.render(widgetEl, {
            sitekey: cfg.key,
            callback: (tok) => {
              token = tok;
            },
            "expired-callback": () => {
              token = "";
            },
            "error-callback": () => {
              token = "";
              hintEl.textContent = "hCaptcha failed to verify. Please retry the challenge.";
            }
          });
        }
        hintEl.textContent = readyMessage;
        return;
      }
      required = false;
      widgetEl.textContent = "";
      widgetId = null;
      if (cfg?.provider === "bcaptcha") {
        hintEl.textContent = "hCaptcha is not active yet in SELISE Blocks IAM (current login provider: bcaptcha, which only triggers after failed login attempts).";
      } else if (cfg) {
        hintEl.textContent = cfg.key ? `Active CAPTCHA provider in Blocks IAM is ${cfg.provider}; switch to hcaptcha in Blocks Portal to render the hCaptcha widget.` : `Active CAPTCHA provider (${cfg.provider}) has no site key configured yet.`;
      } else {
        hintEl.textContent = "Could not load CAPTCHA settings from SELISE Blocks IAM.";
      }
    })().catch((err) => {
      hintEl.textContent = err instanceof Error ? err.message : "Could not initialize hCaptcha widget.";
    }).finally(() => {
      setupPromise = null;
    });
    return setupPromise;
  }
  function readToken() {
    const hcap = getHCaptchaApi();
    const resolved = token || (hcap && widgetId !== null ? hcap.getResponse(widgetId) : "");
    return { required, token: resolved, hasConfig: Boolean(config) };
  }
  return { ensureReady, reset, readToken };
}
var loginCaptcha = createHCaptchaController(
  loginCaptchaWidget,
  loginCaptchaHint,
  "Complete the hCaptcha check to sign in."
);
var signupCaptcha = createHCaptchaController(
  signupCaptchaWidget,
  signupCaptchaHint,
  "Complete the hCaptcha check to create your account."
);
function formatAuthCaptchaError(raw, fallback) {
  const msg = raw instanceof Error ? raw.message : String(raw || fallback);
  if (/captcha_required|captcha_enabled/i.test(msg)) {
    return "CAPTCHA verification is required. Complete hCaptcha and try again.";
  }
  if (/captcha_invalid/i.test(msg)) {
    return "CAPTCHA verification failed or expired. Complete a fresh hCaptcha challenge and try again.";
  }
  return msg;
}
function toggleAuthBox(mode) {
  authSignupBox.hidden = mode !== "signup";
  authActivateBox.hidden = mode !== "activate";
  authRecoverBox.hidden = mode !== "recover";
  if (mode === "signup") {
    void signupCaptcha.ensureReady();
  }
}
authModeSignupBtn.onclick = () => toggleAuthBox(authSignupBox.hidden ? "signup" : null);
authModeActivateBtn.onclick = () => toggleAuthBox(authActivateBox.hidden ? "activate" : null);
authModeRecoverBtn.onclick = () => toggleAuthBox(authRecoverBox.hidden ? "recover" : null);
loginForm.onsubmit = async (e) => {
  e.preventDefault();
  const state = loginCaptcha.readToken();
  if (!state.hasConfig) {
    await loginCaptcha.ensureReady();
  }
  const latest = loginCaptcha.readToken();
  if (latest.required && !latest.token) {
    setStatus(loginStatus, "Please complete the hCaptcha verification first.", "error");
    return;
  }
  loginSubmitBtn.disabled = true;
  ssoLoginBtn.disabled = true;
  setStatus(loginStatus, "Signing in\u2026", "info");
  try {
    await signInWithPassword({
      email: loginEmail.value.trim(),
      password: loginPassword.value,
      captchaCode: latest.token || void 0
    });
    loginForm.reset();
    setStatus(loginStatus, "");
    await bootstrap();
  } catch (err) {
    const msg = formatAuthCaptchaError(err, "Sign-in failed.");
    setStatus(loginStatus, msg, "error");
    if (/captcha/i.test(msg) && !latest.required) {
      void loginCaptcha.ensureReady(true);
    }
  } finally {
    loginPassword.value = "";
    loginCaptcha.reset();
    loginSubmitBtn.disabled = false;
    ssoLoginBtn.disabled = false;
  }
};
signupForm.onsubmit = async (e) => {
  e.preventDefault();
  if (signupPassword.value !== signupPasswordConfirm.value) {
    setStatus(loginStatus, "Passwords do not match.", "error");
    return;
  }
  if (!signupCaptcha.readToken().hasConfig) {
    await signupCaptcha.ensureReady();
  }
  const latest = signupCaptcha.readToken();
  if (latest.required && !latest.token) {
    setStatus(loginStatus, "Please complete the hCaptcha verification first.", "error");
    return;
  }
  signupSubmitBtn.disabled = true;
  setStatus(loginStatus, "Creating your Mr. Vault account\u2026", "info");
  try {
    const createdEmail = signupEmail.value.trim();
    const res = await signUpAccount({
      email: createdEmail,
      password: signupPassword.value,
      firstName: signupFirstName.value.trim(),
      lastName: signupLastName.value.trim(),
      captchaCode: latest.token || void 0
    });
    const resErr = extractAuthErrorText(res) || typeof res.error_description === "string" && res.error_description || (res.isSuccess === false ? "Sign-up was rejected by SELISE Blocks IAM." : "");
    if (resErr) {
      throw new Error(resErr);
    }
    signupForm.reset();
    resendActivationEmailInput.value = createdEmail;
    toggleAuthBox("activate");
    setStatus(
      loginStatus,
      `Account created for ${createdEmail}. Check your email to activate your account, then sign in.`,
      "success"
    );
  } catch (err) {
    setStatus(loginStatus, formatAuthCaptchaError(err, "Sign-up failed."), "error");
  } finally {
    signupPassword.value = "";
    signupPasswordConfirm.value = "";
    signupCaptcha.reset();
    signupSubmitBtn.disabled = false;
  }
};
activateForm.onsubmit = async (e) => {
  e.preventDefault();
  if (activatePassword.value !== activatePasswordConfirm.value) {
    setStatus(loginStatus, "Passwords do not match.", "error");
    return;
  }
  activateSubmitBtn.disabled = true;
  setStatus(loginStatus, "Validating activation code\u2026", "info");
  try {
    const code = activateCode.value.trim();
    const validRes = await validateActivationCode(code);
    if (validRes.valid === false || validRes.isValid === false) {
      throw new Error("Activation link/code is invalid or expired. Request a new activation email below.");
    }
    await activateAccount({
      code,
      password: activatePassword.value,
      firstName: activateFirstName.value.trim() || void 0,
      lastName: activateLastName.value.trim() || void 0
    });
    activateForm.reset();
    toggleAuthBox(null);
    window.history.replaceState({}, document.title, "/");
    setStatus(loginStatus, "Account activated! Click Sign in with SELISE Blocks SSO to continue.", "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Activation failed.", "error");
  } finally {
    activateSubmitBtn.disabled = false;
  }
};
resendActivationBtn.onclick = async () => {
  const email = resendActivationEmailInput.value.trim();
  if (!email) {
    setStatus(loginStatus, "Enter your email address to resend the activation link.", "warning");
    return;
  }
  resendActivationBtn.disabled = true;
  try {
    await resendActivationEmail(email);
    setStatus(loginStatus, `Sent a fresh activation email to ${email}.`, "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Could not resend activation email.", "error");
  } finally {
    resendActivationBtn.disabled = false;
  }
};
recoverForm.onsubmit = async (e) => {
  e.preventDefault();
  const email = recoverEmail.value.trim();
  if (!email) return;
  recoverSubmitBtn.disabled = true;
  setStatus(loginStatus, `Sending password recovery email to ${email}\u2026`, "info");
  try {
    await recoverAccount(email);
    setStatus(loginStatus, `If ${email} is registered, a password reset link/code has been emailed.`, "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Recovery request failed.", "error");
  } finally {
    recoverSubmitBtn.disabled = false;
  }
};
resetPasswordForm.onsubmit = async (e) => {
  e.preventDefault();
  if (resetPasswordInput.value !== resetPasswordConfirm.value) {
    setStatus(loginStatus, "New passwords do not match.", "error");
    return;
  }
  resetSubmitBtn.disabled = true;
  setStatus(loginStatus, "Updating password\u2026", "info");
  try {
    await resetAccountPassword({
      code: resetCode.value.trim(),
      password: resetPasswordInput.value
    });
    resetPasswordForm.reset();
    toggleAuthBox(null);
    window.history.replaceState({}, document.title, "/");
    setStatus(loginStatus, "Password updated. Sign in with SELISE Blocks SSO.", "success");
  } catch (err) {
    setStatus(loginStatus, err instanceof Error ? err.message : "Password reset failed.", "error");
  } finally {
    resetSubmitBtn.disabled = false;
  }
};
superSearchForm.onsubmit = (e) => {
  e.preventDefault();
  void refreshSuperUsers();
};
ssoLoginBtn.onclick = async () => {
  ssoLoginBtn.disabled = true;
  setStatus(loginStatus, "Redirecting to SELISE Blocks hosted login\u2026", "info");
  try {
    await startHostedLogin();
  } catch (err) {
    ssoLoginBtn.disabled = false;
    setStatus(loginStatus, err instanceof Error ? err.message : "Login redirect failed.", "error");
  }
};
logoutBtn.onclick = async () => {
  clearSensitiveWorkspaceState();
  sessionStorage.removeItem(PENDING_SHARE_STORAGE_KEY);
  await signOut();
  appView.hidden = true;
  loginView.hidden = false;
  loginCaptcha.reset();
  void loginCaptcha.ensureReady();
  setStatus(loginStatus, "Signed out.", "info");
};
saltInput.oninput = updateSaltCount;
genSaltBtn.onclick = async () => {
  genSaltBtn.disabled = true;
  try {
    const res = await api.generateSalt();
    saltInput.value = res.salt;
    updateSaltCount();
    setStatus(statusEl, "Generated 12-char salt on backend CSPRNG. Save it offline \u2014 never stored.", "warning");
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Could not generate salt.", "error");
  } finally {
    genSaltBtn.disabled = false;
  }
};
externalPubFile.onchange = async () => {
  const f = externalPubFile.files?.[0];
  loadedExternalPubJson = f ? await f.text() : "";
  setStatus(pqcStatus, f ? `Loaded external public key "${f.name}".` : "External public key cleared.", "info");
};
externalKeyFile.onchange = async () => {
  const f = externalKeyFile.files?.[0];
  loadedExternalKeyJson = f ? await f.text() : "";
  setStatus(pqcStatus, f ? `Loaded external private key "${f.name}".` : "External private key cleared.", "info");
};
encBtn.onclick = async () => {
  encBtn.disabled = true;
  decBtn.disabled = true;
  copyOutputBtn.disabled = true;
  outputText.value = "";
  setStatus(statusEl, "Encrypting on SELISE Blocks backend\u2026", "info");
  try {
    const chosenFile = fileInput.files?.[0];
    const keyPairId = vaultKeySelect.value || void 0;
    const selectedTeamScope = vaultScopeSelect.value || void 0;
    if (chosenFile) {
      if (chosenFile.size > MAX_FILE_BYTES) {
        throw new Error(`Choose a file under ${MAX_FILE_BYTES / (1024 * 1024)} MB.`);
      }
      const bytes = new Uint8Array(await chosenFile.arrayBuffer());
      const res = await api.encrypt({
        fileBase64: bytesToBase64(bytes),
        fileName: chosenFile.name,
        mimeType: chosenFile.type || "application/octet-stream",
        saveToStorage: saveFileStorage.checked,
        password: passwordInput.value,
        salt: saltInput.value,
        keyPairId,
        publicKeyJson: keyPairId ? void 0 : loadedExternalPubJson,
        teamId: selectedTeamScope
      });
      if (res.saved) {
        setStatus(statusEl, "Encrypted file stored in Private Blocks Data Storage (VLTQ). MFA required to download.", "success");
        await Promise.all([refreshFiles(), refreshAudit()]);
      } else {
        downloadBlob(base64ToBytes(String(res.encryptedBase64)), String(res.fileName));
        setStatus(statusEl, "Encrypted .vault file downloaded (not saved in storage).", "success");
      }
    } else {
      const res = await api.encrypt({
        plaintext: inputText.value,
        saveLabel: saveLabelInput.value.trim() || void 0,
        password: passwordInput.value,
        salt: saltInput.value,
        keyPairId,
        publicKeyJson: keyPairId ? void 0 : loadedExternalPubJson,
        teamId: selectedTeamScope
      });
      outputText.value = String(res.ciphertextBase64 || "");
      copyOutputBtn.disabled = !outputText.value;
      if (res.saved) {
        setStatus(statusEl, `Encrypted (VLTQ) and saved entry "${saveLabelInput.value.trim()}".`, "success");
        saveLabelInput.value = "";
        await Promise.all([refreshEntries(), refreshAudit()]);
      } else {
        setStatus(statusEl, "Encrypted on backend (VLTQ). Salt & password were not stored.", "success");
      }
    }
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Encryption failed.", "error");
  } finally {
    encBtn.disabled = false;
    decBtn.disabled = false;
  }
};
decBtn.onclick = async () => {
  encBtn.disabled = true;
  decBtn.disabled = true;
  copyOutputBtn.disabled = true;
  outputText.value = "";
  try {
    const keyPairId = vaultKeySelect.value || void 0;
    const chosenFile = fileInput.files?.[0];
    const target = selectedDecryptTarget;
    let stepUpToken;
    if (target) {
      const token = await requestMfaStepUp(
        "vault_decrypt",
        target.id,
        `Decrypt stored ${target.type} "${target.label}".`
      );
      if (token === null) return;
      stepUpToken = token || void 0;
    } else if (keyPairId && !loadedExternalKeyJson) {
      const kp = cachedKeys.find((k) => k.id === keyPairId);
      const token = await requestMfaStepUp(
        "vault_decrypt",
        keyPairId,
        `Decrypt using Vault-stored private key "${kp?.label || keyPairId}".`
      );
      if (token === null) return;
      stepUpToken = token || void 0;
    }
    setStatus(statusEl, "Decrypting on SELISE Blocks backend\u2026", "info");
    const res = await api.decrypt({
      vaultFileId: target?.type === "file" ? target.id : void 0,
      entryId: target?.type === "entry" ? target.id : void 0,
      fileBase64: !target && chosenFile ? bytesToBase64(new Uint8Array(await chosenFile.arrayBuffer())) : void 0,
      fileName: !target && chosenFile ? chosenFile.name : void 0,
      ciphertextBase64: !target && !chosenFile ? inputText.value : void 0,
      keyPairId: keyPairId && !loadedExternalKeyJson ? keyPairId : void 0,
      secretKeyJson: !keyPairId || loadedExternalKeyJson ? loadedExternalKeyJson || void 0 : void 0,
      passphrase: vaultKeyPassphrase.value || void 0,
      stepUpToken,
      password: passwordInput.value,
      salt: saltInput.value
    });
    if (res.mode === "file") {
      downloadBlob(
        base64ToBytes(String(res.fileBase64)),
        String(res.fileName || "decrypted-file"),
        String(res.mimeType || "application/octet-stream")
      );
      setStatus(statusEl, `Decrypted "${String(res.fileName)}" downloaded.`, "success");
    } else {
      outputText.value = String(res.plaintext || "");
      copyOutputBtn.disabled = !outputText.value;
      setStatus(statusEl, "Decrypted on backend (VLTQ).", "success");
    }
    setDecryptTarget(null);
    await refreshAudit();
  } catch (err) {
    setStatus(statusEl, err instanceof Error ? err.message : "Decryption failed.", "error");
  } finally {
    encBtn.disabled = false;
    decBtn.disabled = false;
  }
};
clearBtn.onclick = () => {
  clearSensitiveWorkspaceState();
  setStatus(statusEl, "");
};
copyOutputBtn.onclick = async () => {
  if (!outputText.value) return;
  await copySensitiveText(outputText.value);
  setStatus(statusEl, "Result copied to clipboard (auto-clears in 45s).", "success");
};
keyGenForm.onsubmit = async (e) => {
  e.preventDefault();
  keyGenBtn.disabled = true;
  setStatus(keysStatus, "Generating & sealing X-Wing keypair on backend\u2026", "info");
  try {
    const res = await api.generateKeyPair({
      label: keyLabelInput.value.trim(),
      passphrase: keyPassphraseInput.value || void 0,
      teamId: keysTeamSelect.value || void 0
    });
    keyLabelInput.value = "";
    keyPassphraseInput.value = "";
    setStatus(keysStatus, `Sealed "${res.item.label}" (FP ${res.item.keyFingerprint.slice(0, 12)}\u2026). Private key never left backend unencrypted.`, "success");
    await Promise.all([refreshKeys(), refreshAudit()]);
    vaultKeySelect.value = res.item.id;
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Key generation failed.", "error");
  } finally {
    keyGenBtn.disabled = false;
  }
};
keyImportBtn.onclick = async () => {
  const pubFile = importPubFile.files?.[0];
  const keyFile = importKeyFile.files?.[0];
  const label = keyLabelInput.value.trim();
  if (!label || !pubFile || !keyFile) {
    setStatus(keysStatus, "Enter a label and choose both .pub.json and .key.json files.", "warning");
    return;
  }
  keyImportBtn.disabled = true;
  setStatus(keysStatus, "Verifying & sealing keypair on backend\u2026", "info");
  try {
    const res = await api.importKeyPair({
      label,
      publicKeyJson: await pubFile.text(),
      secretKeyJson: await keyFile.text(),
      passphrase: keyPassphraseInput.value || void 0,
      teamId: keysTeamSelect.value || void 0
    });
    importPubFile.value = "";
    importKeyFile.value = "";
    keyLabelInput.value = "";
    keyPassphraseInput.value = "";
    setStatus(keysStatus, `Imported & sealed "${res.item.label}".`, "success");
    await Promise.all([refreshKeys(), refreshAudit()]);
  } catch (err) {
    setStatus(keysStatus, err instanceof Error ? err.message : "Key import failed.", "error");
  } finally {
    keyImportBtn.disabled = false;
  }
};
keysRefreshBtn.onclick = () => void refreshKeys();
filesRefreshBtn.onclick = () => void refreshFiles();
entriesRefreshBtn.onclick = () => void refreshEntries();
sharesRefreshBtn.onclick = () => void refreshShares();
auditRefreshBtn.onclick = () => void refreshAudit();
orgsRefreshBtn.onclick = () => void refreshOrgsAndUsers();
teamsRefreshBtn.onclick = () => void refreshTeams();
filesSearch.oninput = () => void refreshFiles();
entriesSearch.oninput = () => void refreshEntries();
storageTeamFilter.onchange = () => void Promise.all([refreshFiles(), refreshEntries()]);
auditTeamFilter.onchange = () => void refreshAudit();
orgSwitcher.onchange = () => void handleSwitchOrganization(orgSwitcher.value);
claimInspectBtn.onclick = () => void inspectMagicShare(claimMagicInput.value);
claimNowBtn.onclick = () => void claimMagicShare();
orgCreateForm.onsubmit = async (e) => {
  e.preventDefault();
  const name = orgNameInput.value.trim();
  if (!name) return;
  if (!window.confirm(`Create new Blocks organization "${name}"?`)) return;
  orgCreateBtn.disabled = true;
  setStatus(orgsStatus, `Creating organization "${name}"\u2026`, "info");
  try {
    const created = await createTenantOrganization({ name, description: orgDescInput.value.trim() || void 0 });
    const createdObj = created.data && typeof created.data === "object" ? created.data : created;
    const createdOrgId = String(createdObj.itemId || createdObj.organizationId || createdObj.id || "").trim();
    orgNameInput.value = "";
    orgDescInput.value = "";
    setStatus(
      orgsStatus,
      `Organization "${name}" created. Refreshing workspaces\u2026`,
      "success"
    );
    await refreshOrgsAndUsers();
    if (createdOrgId && window.confirm(`Switch active workspace into your newly created organization "${name}" now?`)) {
      await handleSwitchOrganization(createdOrgId);
    }
  } catch (err) {
    setStatus(
      orgsStatus,
      err instanceof Error ? `${err.message} (If cloud org creation is off, create organizations from the SELISE Blocks Portal or CLI.)` : "Could not create organization.",
      "error"
    );
  } finally {
    orgCreateBtn.disabled = false;
  }
};
orgInviteForm.onsubmit = async (e) => {
  e.preventDefault();
  const email = orgInviteEmail.value.trim();
  const role = orgInviteRole.value || "vault-member";
  const activeOrgId = currentSession?.organizationId || "default";
  if (!email) return;
  if (!window.confirm(`Invite / add "${email}" with role "${role}" in organization "${activeOrgId}"?`)) return;
  orgInviteBtn.disabled = true;
  setStatus(orgsStatus, `Inviting ${email}\u2026`, "info");
  try {
    await inviteOrgUser({
      email,
      firstName: orgInviteFirst.value.trim() || void 0,
      lastName: orgInviteLast.value.trim() || void 0,
      organizationId: activeOrgId === "default" ? void 0 : activeOrgId,
      roles: [role]
    });
    orgInviteEmail.value = "";
    orgInviteFirst.value = "";
    orgInviteLast.value = "";
    setStatus(orgsStatus, `Invited ${email} with role "${role}".`, "success");
    await refreshOrgsAndUsers();
  } catch (err) {
    setStatus(orgsStatus, err instanceof Error ? err.message : "Could not invite user.", "error");
  } finally {
    orgInviteBtn.disabled = false;
  }
};
teamCreateForm.onsubmit = async (e) => {
  e.preventDefault();
  const name = teamNameInput.value.trim();
  if (!name) return;
  teamCreateBtn.disabled = true;
  setStatus(teamsStatus, `Creating team vault "${name}"\u2026`, "info");
  try {
    const res = await api.createTeam({
      name,
      description: teamDescInput.value.trim() || void 0,
      visibility: teamVisibilitySelect.value === "org" ? "org" : "private"
    });
    teamNameInput.value = "";
    teamDescInput.value = "";
    setStatus(teamsStatus, `Created team "${res.team.name}". You are team owner.`, "success");
    await Promise.all([refreshTeams(true), refreshAudit()]);
    await openTeamDetail(res.team.id);
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not create team.", "error");
  } finally {
    teamCreateBtn.disabled = false;
  }
};
teamAddMemberForm.onsubmit = async (e) => {
  e.preventDefault();
  if (!selectedTeamId) return;
  const email = teamMemberEmail.value.trim();
  if (!email) return;
  teamAddMemberBtn.disabled = true;
  setStatus(teamDetailStatus, `Adding ${email} to team\u2026`, "info");
  try {
    const res = await api.addTeamMember({
      teamId: selectedTeamId,
      email,
      role: teamMemberRole.value || "editor"
    });
    teamMemberEmail.value = "";
    setStatus(teamDetailStatus, `Added ${email} as ${teamMemberRole.value}.`, "success");
    renderTeamMembers(res.team, res.members);
    await Promise.all([refreshTeams(), refreshAudit()]);
  } catch (err) {
    setStatus(teamDetailStatus, err instanceof Error ? err.message : "Could not add team member.", "error");
  } finally {
    teamAddMemberBtn.disabled = false;
  }
};
teamArchiveBtn.onclick = async () => {
  if (!selectedTeamId) return;
  if (!window.confirm("Archive this Team Vault? Existing members will lose team workspace access.")) return;
  try {
    await api.archiveTeam(selectedTeamId);
    selectedTeamId = "";
    teamDetailBox.hidden = true;
    setStatus(teamsStatus, "Team archived.", "warning");
    await Promise.all([refreshTeams(true), refreshKeys(), refreshFiles(), refreshEntries(), refreshAudit()]);
  } catch (err) {
    setStatus(teamsStatus, err instanceof Error ? err.message : "Could not archive team.", "error");
  }
};
filesUploadTrigger.onclick = () => filesUploadInput.click();
filesUploadInput.onchange = async () => {
  const f = filesUploadInput.files?.[0];
  filesUploadInput.value = "";
  if (!f) return;
  if (f.size > MAX_FILE_BYTES + 16384) {
    setStatus(filesStatus, "Encrypted file exceeds maximum storage limit.", "error");
    return;
  }
  setStatus(filesStatus, "Uploading encrypted .vault file to Private Blocks Data Storage\u2026", "info");
  try {
    const bytes = new Uint8Array(await f.arrayBuffer());
    await api.uploadEncryptedFile({
      fileName: f.name,
      mimeType: "application/octet-stream",
      sizeBytes: bytes.byteLength,
      encryptedBase64: bytesToBase64(bytes),
      keyPairId: vaultKeySelect.value || void 0,
      teamId: filesUploadTeam.value || void 0
    });
    setStatus(filesStatus, `Uploaded "${f.name}" (VLTQ validated).`, "success");
    await Promise.all([refreshFiles(), refreshAudit()]);
  } catch (err) {
    setStatus(filesStatus, err instanceof Error ? err.message : "Upload failed.", "error");
  }
};
totpSetupBtn.onclick = async () => {
  totpSetupBtn.disabled = true;
  try {
    const res = await blocksClient.mfa.totp.setup();
    totpSetupOutput.hidden = false;
    totpSetupOutput.textContent = JSON.stringify(res, null, 2);
    setStatus(mfaStatus, "Add the secret/URI above to your authenticator app, then verify the 6-digit code.", "info");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "TOTP setup failed.", "error");
  } finally {
    totpSetupBtn.disabled = false;
  }
};
totpVerifyBtn.onclick = async () => {
  const code = totpVerifyCode.value.trim();
  if (!code) {
    setStatus(mfaStatus, "Enter the 6-digit code from your authenticator app.", "warning");
    return;
  }
  totpVerifyBtn.disabled = true;
  try {
    await blocksClient.mfa.totp.verifySetup({ code });
    totpVerifyCode.value = "";
    totpSetupOutput.hidden = true;
    totpSetupOutput.textContent = "";
    setStatus(mfaStatus, "TOTP MFA enrolled and active.", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "TOTP verification failed.", "error");
  } finally {
    totpVerifyBtn.disabled = false;
  }
};
mfaUseTotpBtn.onclick = async () => {
  try {
    await blocksClient.mfa.setMethod({ mfaType: 1 });
    setStatus(mfaStatus, "Active MFA method switched to Authenticator App (TOTP).", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "Could not switch to TOTP.", "error");
  }
};
mfaUseEmailBtn.onclick = async () => {
  try {
    await blocksClient.mfa.setMethod({ mfaType: 2 });
    setStatus(mfaStatus, "Active MFA method switched to Email OTP.", "success");
  } catch (err) {
    setStatus(mfaStatus, err instanceof Error ? err.message : "Could not switch to Email OTP.", "error");
  }
};
backupCountBtn.onclick = async () => {
  try {
    const res = await blocksClient.mfa.backupCodes.list();
    setStatus(backupStatus, `Remaining unused backup codes: ${String(res.remaining ?? 0)}.`, "info");
  } catch (err) {
    setStatus(backupStatus, err instanceof Error ? err.message : "Could not check backup codes.", "error");
  }
};
backupGenBtn.onclick = async () => {
  if (!window.confirm("Generate fresh backup codes? Any previous unused codes will be invalidated.")) return;
  try {
    const res = await blocksClient.mfa.backupCodes.generate();
    backupCodesOutput.hidden = false;
    backupCodesOutput.textContent = JSON.stringify(res, null, 2);
    setStatus(backupStatus, "Save these backup codes securely offline. They will not be shown again.", "warning");
  } catch (err) {
    setStatus(backupStatus, err instanceof Error ? err.message : "Could not generate backup codes.", "error");
  }
};
var idleListenersBound = false;
var scheduleIdleClear = () => {
  if (idleClearTimer !== null) window.clearTimeout(idleClearTimer);
  idleClearTimer = window.setTimeout(() => {
    if (!appView.hidden) {
      clearSensitiveWorkspaceState();
      setStatus(statusEl, "Cleared sensitive inputs after 15 minutes of inactivity.", "info");
    }
  }, 15 * 6e4);
};
async function bootstrap() {
  updateSaltCount();
  const pendingShare = capturePendingMagicLinkFromUrl();
  if (!window.isSecureContext) {
    setStatus(loginStatus, "Open Mr. Vault over HTTPS (required for hosted SSO cookies).", "error");
    ssoLoginBtn.disabled = true;
    return;
  }
  if (pendingShare && !isOidcCallbackUrl()) {
    setStatus(
      loginStatus,
      "Magic link detected. Sign in with SELISE Blocks SSO using the recipient email to inspect and claim it.",
      "info"
    );
  }
  let cameFromCallback = false;
  let callbackGotBearerToken = false;
  if (isOidcCallbackUrl()) {
    cameFromCallback = true;
    setStatus(loginStatus, "Completing SELISE Blocks sign-in\u2026", "info");
    try {
      const cb = await completeHostedLoginCallback();
      callbackGotBearerToken = cb.gotBearerToken;
    } catch (err) {
      ssoLoginBtn.disabled = false;
      setStatus(loginStatus, err instanceof Error ? err.message : "SSO callback failed.", "error");
      return;
    }
  }
  const session = await resolveCurrentSession();
  if (!session) {
    loginView.hidden = false;
    appView.hidden = true;
    ssoLoginBtn.disabled = false;
    loginSubmitBtn.disabled = false;
    void loginCaptcha.ensureReady();
    const urlAction = parseAuthUrlAction();
    if (urlAction.mode === "activate") {
      toggleAuthBox("activate");
      if (urlAction.code) activateCode.value = urlAction.code;
      setStatus(loginStatus, "Complete account activation below.", "info");
    } else if (urlAction.mode === "reset-password") {
      toggleAuthBox("recover");
      if (urlAction.code) resetCode.value = urlAction.code;
      setStatus(loginStatus, "Set your new password below.", "info");
    }
    void Promise.all([fetchLoginOptions(), fetchCaptchaConfig()]).then(([opts, captchaCfg]) => {
      const labels = opts.map((o) => String(o.name || o.provider || o.type || "").trim()).filter(Boolean);
      const captchaNote = captchaCfg?.provider === "hcaptcha" && captchaCfg.key ? "hCaptcha enabled on hosted login and Create Account." : captchaCfg?.provider === "bcaptcha" ? "Login CAPTCHA: bcaptcha (adaptive on failed attempts; switch to hCaptcha in Blocks Portal for always-visible login & signup CAPTCHA)." : captchaCfg?.provider ? `Login CAPTCHA provider: ${captchaCfg.provider}.` : "";
      const methodsPart = labels.length ? `Available Blocks auth methods: ${[...new Set(labels)].join(", ")}.` : "";
      loginOptionsHint.textContent = [methodsPart, captchaNote].filter(Boolean).join(" ");
    });
    if (cameFromCallback) {
      const reason = callbackGotBearerToken ? "IAM returned a token, but loading your user profile failed." : "IAM returned no bearer token or active session cookie. Check that third-party/site cookies aren't blocked for slsblx.com.";
      setStatus(
        loginStatus,
        `Sign-in completed at IAM, but no active session could be established. ${reason} Click Sign in again to retry.`,
        "error"
      );
    } else if (!isOidcConfigured()) {
      setStatus(
        loginStatus,
        "OIDC client not yet registered for Mr. Vault (see docs/DEPLOYMENT.md Step 2). Set window.__MR_VAULT_BLOCKS_CONFIG__.oidcClientId after provisioning.",
        "warning"
      );
    }
    return;
  }
  currentSession = session;
  signedInUser.textContent = session.displayName;
  tabSuper.hidden = !isSuperAdmin(session);
  loginView.hidden = true;
  appView.hidden = false;
  renderUserGuide();
  activateTab("tab-crypto");
  let wokeNoticeShown = false;
  const wakingApi = createVaultFunctionsApi((msg) => {
    wokeNoticeShown = true;
    setStatus(statusEl, msg, "info");
  });
  try {
    const mfaInfo = await wakingApi.mfaStatus();
    mfaStepUpEnabled = mfaInfo.stepUpEnabled !== false;
    if (wokeNoticeShown) setStatus(statusEl, "");
  } catch (err) {
    mfaStepUpEnabled = true;
    const msg = err instanceof Error ? err.message : "Could not check MFA status.";
    setStatus(statusEl, `Backend notice: ${msg}`, "warning");
  }
  if (!idleListenersBound) {
    idleListenersBound = true;
    for (const evt of ["pointerdown", "keydown"]) {
      window.addEventListener(evt, scheduleIdleClear, { passive: true });
    }
  }
  scheduleIdleClear();
  await Promise.all([
    refreshOrgsAndUsers(),
    refreshTeams(),
    refreshKeys(),
    refreshFiles(),
    refreshEntries(),
    refreshShares(),
    refreshAudit(),
    refreshSuperUsers()
  ]);
  const queuedShareToken = sessionStorage.getItem(PENDING_SHARE_STORAGE_KEY);
  if (queuedShareToken) {
    sessionStorage.removeItem(PENDING_SHARE_STORAGE_KEY);
    claimMagicInput.value = queuedShareToken;
    segShares.open = true;
    activateTab("tab-storage");
    await inspectMagicShare(queuedShareToken);
  }
}
void bootstrap();
