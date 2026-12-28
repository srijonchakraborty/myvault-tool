using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MrVault.Api.Options;
using MrVault.Api.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<BlocksOptions>(builder.Configuration.GetSection(BlocksOptions.SectionName));

builder.Services.AddHttpClient(BlocksTokenProvider.HttpClientName, client =>
{
    client.Timeout = TimeSpan.FromSeconds(30);
});
builder.Services.AddSingleton<BlocksTokenProvider>();

builder.Services.AddHttpClient<BlocksFunctionsClient>((sp, client) =>
{
    var opts = sp.GetRequiredService<IOptions<BlocksOptions>>().Value;
    var timeoutSeconds = Math.Clamp(opts.RequestTimeoutSeconds, 10, 120);
    client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
});

var app = builder.Build();

app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Cache-Control"] = "no-store, max-age=0";
    context.Response.Headers["Pragma"] = "no-cache";
    await next();
});

app.MapGet("/api/health", (IOptions<BlocksOptions> options) =>
{
    var opts = options.Value;
    return Results.Ok(new
    {
        ok = true,
        service = "MrVault.Api",
        blocksTenantId = opts.TenantId,
        functionsApiUrl = opts.FunctionsApiUrl,
        m2mConfigured = opts.HasClientCredentials,
    });
});

// Safe token status (never returns raw access tokens or secrets).
app.MapGet("/api/auth/token/status", (BlocksTokenProvider tokenProvider) =>
    Results.Ok(tokenProvider.GetStatus()));

// OAuth 2.0 token call against SELISE Blocks IAM (client_credentials or refresh_token).
app.MapPost("/api/auth/token", async (
    HttpRequest request,
    BlocksTokenProvider tokenProvider,
    IOptions<BlocksOptions> options,
    IHostEnvironment env,
    CancellationToken cancellationToken) =>
{
    var body = await ReadJsonObjectAsync(request, cancellationToken);
    if (body is null)
    {
        return Results.BadRequest(new { code = "INVALID_JSON", message = "Request body must be a valid JSON object." });
    }

    var opts = options.Value;
    var grantType = ReadString(body.RootElement, "grantType")
        ?? ReadString(body.RootElement, "grant_type")
        ?? "client_credentials";

    if (string.Equals(grantType, "refresh_token", StringComparison.OrdinalIgnoreCase))
    {
        var refreshToken = ReadString(body.RootElement, "refreshToken")
            ?? ReadString(body.RootElement, "refresh_token");
        if (string.IsNullOrWhiteSpace(refreshToken))
        {
            return Results.BadRequest(new { code = "MISSING_REFRESH_TOKEN", message = "Provide refreshToken for grantType=refresh_token." });
        }
        var clientId = ReadString(body.RootElement, "clientId")
            ?? ReadString(body.RootElement, "client_id")
            ?? opts.OidcClientId;
        var scope = ReadString(body.RootElement, "scope") ?? "openid profile offline_access";
        var result = await tokenProvider.ExchangeTokenAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = clientId,
                ["refresh_token"] = refreshToken,
                ["scope"] = scope,
            },
            cancellationToken);
        return Results.Content(result.Body, result.ContentType, Encoding.UTF8, result.StatusCode);
    }

    if (!string.Equals(grantType, "client_credentials", StringComparison.OrdinalIgnoreCase))
    {
        return Results.BadRequest(new
        {
            code = "UNSUPPORTED_GRANT_TYPE",
            message = "Supported grantType values are client_credentials and refresh_token.",
        });
    }

    var reqClientId = ReadString(body.RootElement, "clientId") ?? ReadString(body.RootElement, "client_id");
    var reqClientSecret = ReadString(body.RootElement, "clientSecret") ?? ReadString(body.RootElement, "client_secret");
    var reqScope = ReadString(body.RootElement, "scope") ?? opts.Scope;

    if (!string.IsNullOrWhiteSpace(reqClientId) && !string.IsNullOrWhiteSpace(reqClientSecret))
    {
        var result = await tokenProvider.ExchangeTokenAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = reqClientId,
                ["client_secret"] = reqClientSecret,
                ["scope"] = reqScope,
            },
            cancellationToken);
        return Results.Content(result.Body, result.ContentType, Encoding.UTF8, result.StatusCode);
    }

    if (!tokenProvider.IsConfigured)
    {
        return Results.Json(new
        {
            code = "M2M_NOT_CONFIGURED",
            message = "Blocks:ClientId and Blocks:ClientSecret are not configured.",
            fix = "Configure them via dotnet user-secrets / environment variables, or send clientId and clientSecret in the request body.",
        }, statusCode: StatusCodes.Status400BadRequest);
    }

    var forceRefresh = body.RootElement.TryGetProperty("forceRefresh", out var fr) && fr.ValueKind == JsonValueKind.True;
    try
    {
        var token = await tokenProvider.GetAccessTokenAsync(cancellationToken, forceRefresh);
        var status = tokenProvider.GetStatus();
        var remoteIp = request.HttpContext.Connection.RemoteIpAddress;
        var allowTokenEcho = env.IsDevelopment() && remoteIp is not null && IPAddress.IsLoopback(remoteIp);

        if (allowTokenEcho)
        {
            return Results.Ok(new
            {
                ok = true,
                grantType = "client_credentials",
                tokenType = "Bearer",
                expiresAtUtc = status.ExpiresAtUtc,
                accessToken = token,
            });
        }

        return Results.Ok(new
        {
            ok = true,
            grantType = "client_credentials",
            tokenType = "Bearer",
            expiresAtUtc = status.ExpiresAtUtc,
            m2mConfigured = status.M2mConfigured,
        });
    }
    catch (HttpRequestException ex)
    {
        var code = ex.StatusCode.HasValue ? (int)ex.StatusCode.Value : StatusCodes.Status502BadGateway;
        return Results.Json(new
        {
            code = "TOKEN_EXCHANGE_FAILED",
            message = ex.Message,
        }, statusCode: code);
    }
    catch (InvalidOperationException ex)
    {
        return Results.Json(new
        {
            code = "TOKEN_RESPONSE_INVALID",
            message = ex.Message,
        }, statusCode: StatusCodes.Status502BadGateway);
    }
});

// End-to-end check: uses forwarded Bearer token or cached server M2M token to call vault/mfa/status.
app.MapPost("/api/auth/token/test", async (
    HttpRequest request,
    BlocksFunctionsClient client,
    CancellationToken cancellationToken) =>
{
    var bearerToken = ExtractBearerToken(request);
    try
    {
        var result = await client.InvokePostAsync(
            "vault/mfa/status",
            """{"action":"status"}""",
            bearerToken,
            isIdempotentRead: true,
            cancellationToken);
        if (!string.IsNullOrWhiteSpace(result.RequestId))
        {
            request.HttpContext.Response.Headers["x-blocks-request-id"] = result.RequestId;
        }
        return Results.Content(result.Body, result.ContentType, Encoding.UTF8, result.StatusCode);
    }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException)
    {
        return Results.Json(new
        {
            code = "TOKEN_TEST_FAILED",
            message = ex.Message,
        }, statusCode: StatusCodes.Status502BadGateway);
    }
});

// Endpoint catalog & allow-listed Mr. Vault Blocks Function proxy routes.
var vaultRoutes = new VaultProxyRoute[]
{
    // Salt & MFA Step-Up
    new("/api/vault/salt/generate", "vault/salt/generate", true, "{}"),
    new("/api/vault/mfa/status", "vault/mfa/status", true, """{"action":"status"}"""),
    new("/api/vault/mfa/challenge", "vault/mfa/challenge", false, "{}"),
    new("/api/vault/mfa/verify", "vault/mfa/verify", false, "{}"),

    // PQC Keystore (X-Wing)
    new("/api/vault/keys/list", "vault/keys/list", true, """{"action":"list"}"""),
    new("/api/vault/keys/generate", "vault/keys/generate", false, "{}"),
    new("/api/vault/keys/import", "vault/keys/import", false, "{}"),
    new("/api/vault/keys/revoke", "vault/keys/revoke", false, "{}"),
    new("/api/vault/keys/export", "vault/keys/export", false, "{}"),
    new("/api/vault/keys/code/request", "vault/keys/code/request", false, "{}"),
    new("/api/vault/keys/send-email", "vault/keys/send-email", false, "{}"),

    // VLTQ Encrypt & Decrypt
    new("/api/vault/encrypt", "vault/encrypt", false, "{}"),
    new("/api/vault/decrypt", "vault/decrypt", false, "{}"),

    // Saved Entries & Private Files
    new("/api/vault/entries/list", "vault/entries/list", true, """{"action":"list"}"""),
    new("/api/vault/entries/get", "vault/entries/get", false, "{}"),
    new("/api/vault/entries/delete", "vault/entries/delete", false, "{}"),
    new("/api/vault/files/list", "vault/files/list", true, """{"action":"list"}"""),
    new("/api/vault/files/upload", "vault/files/upload", false, "{}"),
    new("/api/vault/files/download", "vault/files/download", false, "{}"),
    new("/api/vault/files/delete", "vault/files/delete", false, "{}"),

    // Email Magic-Link Sharing
    new("/api/vault/share/list", "vault/share/list", true, """{"action":"list"}"""),
    new("/api/vault/share/inspect", "vault/share/inspect", true, "{}"),
    new("/api/vault/share/create", "vault/share/create", false, "{}"),
    new("/api/vault/share/claim", "vault/share/claim", false, "{}"),
    new("/api/vault/share/revoke", "vault/share/revoke", false, "{}"),

    // Teams Management
    new("/api/vault/teams/list", "vault/teams/list", true, """{"action":"list"}"""),
    new("/api/vault/teams/get", "vault/teams/get", true, "{}"),
    new("/api/vault/teams/directory", "vault/teams/directory", true, """{"action":"directory"}"""),
    new("/api/vault/teams/create", "vault/teams/create", false, "{}"),
    new("/api/vault/teams/update", "vault/teams/update", false, "{}"),
    new("/api/vault/teams/archive", "vault/teams/archive", false, "{}"),
    new("/api/vault/teams/members/add", "vault/teams/members/add", false, "{}"),
    new("/api/vault/teams/members/role", "vault/teams/members/role", false, "{}"),
    new("/api/vault/teams/members/remove", "vault/teams/members/remove", false, "{}"),

    // Super-Admin Governance (vault-super-admin + Default Org + MFA)
    new("/api/vault/super/users/list", "vault/super/users/list", true, """{"action":"users/list"}"""),
    new("/api/vault/super/users/deactivate", "vault/super/users/deactivate", false, "{}"),
    new("/api/vault/super/users/activate", "vault/super/users/activate", false, "{}"),
    new("/api/vault/super/users/delete", "vault/super/users/delete", false, "{}"),

    // Audit Trail
    new("/api/vault/audit/list", "vault/audit/list", true, "{}"),
};

app.MapGet("/api/endpoints", () => Results.Ok(new
{
    service = "MrVault.Api",
    totalEndpoints = vaultRoutes.Length + 5,
    systemRoutes = new[]
    {
        new { method = "GET", path = "/api/health", description = "Service & Blocks configuration status" },
        new { method = "GET", path = "/api/endpoints", description = "Catalog of all Postman-ready endpoints" },
        new { method = "GET", path = "/api/auth/token/status", description = "Cached M2M token metadata" },
        new { method = "POST", path = "/api/auth/token", description = "OAuth 2.0 client_credentials or refresh_token exchange" },
        new { method = "POST", path = "/api/auth/token/test", description = "End-to-end token test against vault/mfa/status" },
    },
    vaultRoutes = vaultRoutes.Select(r => new
    {
        method = "POST",
        path = r.LocalPath,
        blocksFunctionRoute = r.BlocksRoute,
        idempotentReadRetries = r.IsIdempotentRead,
    }),
}));

foreach (var route in vaultRoutes)
{
    MapVaultRoute(app, route.LocalPath, route.BlocksRoute, route.IsIdempotentRead, route.DefaultBody);
}

app.Run();

static void MapVaultRoute(
    WebApplication app,
    string localPath,
    string blocksRoute,
    bool isIdempotentRead,
    string defaultBody)
{
    app.MapPost(localPath, async (
        HttpRequest request,
        BlocksFunctionsClient client,
        CancellationToken cancellationToken) =>
    {
        var rawBody = await ReadJsonBodyOrDefaultAsync(request, defaultBody, cancellationToken);
        if (rawBody is null)
        {
            return Results.BadRequest(new
            {
                code = "INVALID_JSON",
                message = "Request body must be a valid JSON object.",
            });
        }

        var bearerToken = ExtractBearerToken(request);
        try
        {
            var result = await client.InvokePostAsync(blocksRoute, rawBody, bearerToken, isIdempotentRead, cancellationToken);
            if (!string.IsNullOrWhiteSpace(result.RequestId))
            {
                request.HttpContext.Response.Headers["x-blocks-request-id"] = result.RequestId;
            }
            return Results.Content(result.Body, result.ContentType, Encoding.UTF8, result.StatusCode);
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException)
        {
            return Results.Json(new
            {
                code = "FN_PROXY_ERROR",
                message = ex.Message,
            }, statusCode: StatusCodes.Status502BadGateway);
        }
    });
}

static string? ExtractBearerToken(HttpRequest request)
{
    if (!request.Headers.TryGetValue("Authorization", out var headerValues)) return null;
    var header = headerValues.ToString().Trim();
    if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
    var token = header["Bearer ".Length..].Trim();
    return string.IsNullOrWhiteSpace(token) ? null : token;
}

static string? ReadString(JsonElement obj, string name)
{
    if (!obj.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String) return null;
    var val = prop.GetString()?.Trim();
    return string.IsNullOrEmpty(val) ? null : val;
}

static async Task<JsonDocument?> ReadJsonObjectAsync(HttpRequest request, CancellationToken cancellationToken)
{
    if (request.ContentLength == 0) return JsonDocument.Parse("{}");
    using var reader = new StreamReader(request.Body, Encoding.UTF8);
    var text = await reader.ReadToEndAsync(cancellationToken);
    if (string.IsNullOrWhiteSpace(text)) return JsonDocument.Parse("{}");
    try
    {
        var doc = JsonDocument.Parse(text);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            doc.Dispose();
            return null;
        }
        return doc;
    }
    catch (JsonException)
    {
        return null;
    }
}

static async Task<string?> ReadJsonBodyOrDefaultAsync(
    HttpRequest request,
    string defaultBody,
    CancellationToken cancellationToken)
{
    if (request.ContentLength == 0) return defaultBody;
    using var reader = new StreamReader(request.Body, Encoding.UTF8);
    var text = await reader.ReadToEndAsync(cancellationToken);
    if (string.IsNullOrWhiteSpace(text)) return defaultBody;
    try
    {
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.ValueKind == JsonValueKind.Object ? text : null;
    }
    catch (JsonException)
    {
        return null;
    }
}

internal sealed record VaultProxyRoute(
    string LocalPath,
    string BlocksRoute,
    bool IsIdempotentRead,
    string DefaultBody);
