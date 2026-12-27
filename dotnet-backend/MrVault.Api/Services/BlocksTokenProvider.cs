using System.Text.Json;
using Microsoft.Extensions.Options;
using MrVault.Api.Options;

namespace MrVault.Api.Services;

public sealed record BlocksTokenExchangeResult(
    int StatusCode,
    string ContentType,
    string Body);

public sealed record BlocksTokenStatus(
    bool M2mConfigured,
    bool HasCachedToken,
    DateTimeOffset? ExpiresAtUtc,
    string TokenEndpointUrl,
    string OidcClientId);

/// <summary>
/// Obtains and caches OAuth 2.0 tokens from SELISE Blocks IAM.
/// Server M2M credentials must come from dotnet user-secrets or environment variables — never commit them.
/// </summary>
public sealed class BlocksTokenProvider(
    IHttpClientFactory httpClientFactory,
    IOptions<BlocksOptions> options) : IDisposable
{
    public const string HttpClientName = "BlocksToken";
    private readonly BlocksOptions _options = options.Value;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private string? _cachedToken;
    private DateTimeOffset _expiresAt = DateTimeOffset.MinValue;

    public bool IsConfigured => _options.HasClientCredentials;

    public BlocksTokenStatus GetStatus()
    {
        var hasValid = _cachedToken is not null && DateTimeOffset.UtcNow < _expiresAt;
        return new BlocksTokenStatus(
            IsConfigured,
            hasValid,
            hasValid ? _expiresAt : null,
            _options.TokenEndpointUrl,
            _options.OidcClientId);
    }

    public async Task<BlocksTokenExchangeResult> ExchangeTokenAsync(
        IReadOnlyDictionary<string, string> formFields,
        CancellationToken cancellationToken)
    {
        var endpoint = _options.GetValidatedTokenEndpointUri();
        var tenantQuery = $"tenant_id={Uri.EscapeDataString(_options.TenantId)}";
        var separator = string.IsNullOrEmpty(endpoint.Query) ? "?" : "&";
        var tokenUrl = new Uri($"{endpoint}{separator}{tenantQuery}");

        using var request = new HttpRequestMessage(HttpMethod.Post, tokenUrl)
        {
            Content = new FormUrlEncodedContent(formFields),
        };
        request.Headers.TryAddWithoutValidation("x-blocks-key", _options.TenantId);

        var httpClient = httpClientFactory.CreateClient(HttpClientName);
        using var response = await httpClient.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        var contentType = response.Content.Headers.ContentType?.ToString() ?? "application/json";
        return new BlocksTokenExchangeResult((int)response.StatusCode, contentType, body);
    }

    public async Task<string> GetAccessTokenAsync(CancellationToken cancellationToken, bool forceRefresh = false)
    {
        if (!IsConfigured)
        {
            throw new InvalidOperationException(
                "No user Bearer token was provided and Blocks M2M client credentials are not configured. " +
                "Pass Authorization: Bearer <token> or configure Blocks:ClientId and Blocks:ClientSecret via dotnet user-secrets / environment variables.");
        }

        if (!forceRefresh && _cachedToken is not null && DateTimeOffset.UtcNow < _expiresAt)
        {
            return _cachedToken;
        }

        await _lock.WaitAsync(cancellationToken);
        try
        {
            if (!forceRefresh && _cachedToken is not null && DateTimeOffset.UtcNow < _expiresAt)
            {
                return _cachedToken;
            }

            var exchange = await ExchangeTokenAsync(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["client_id"] = _options.ClientId,
                    ["client_secret"] = _options.ClientSecret,
                    ["scope"] = _options.Scope,
                },
                cancellationToken);

            if (exchange.StatusCode < 200 || exchange.StatusCode >= 300)
            {
                throw new HttpRequestException(
                    $"Blocks token endpoint rejected client_credentials request (HTTP {exchange.StatusCode}).",
                    null,
                    (System.Net.HttpStatusCode)exchange.StatusCode);
            }

            using var doc = JsonDocument.Parse(exchange.Body);
            var root = doc.RootElement;
            var payload = root.TryGetProperty("data", out var dataProp) && dataProp.ValueKind == JsonValueKind.Object
                ? dataProp
                : root;

            var accessToken = ReadStringProperty(payload, "access_token")
                ?? ReadStringProperty(payload, "accessToken");
            if (string.IsNullOrWhiteSpace(accessToken))
            {
                throw new InvalidOperationException("Blocks token response did not include access_token or accessToken.");
            }

            var expiresAt = DateTimeOffset.UtcNow.AddSeconds(270);
            var expiresIn = ReadIntProperty(payload, "expires_in") ?? ReadIntProperty(payload, "expiresIn");
            if (expiresIn is > 60)
            {
                expiresAt = DateTimeOffset.UtcNow.AddSeconds(expiresIn.Value - 30);
            }
            else if (ReadStringProperty(payload, "expiresUtc") is { } expiresUtcRaw &&
                     DateTimeOffset.TryParse(expiresUtcRaw, out var parsedUtc))
            {
                expiresAt = parsedUtc.AddSeconds(-30);
            }

            _cachedToken = accessToken;
            _expiresAt = expiresAt;
            return _cachedToken;
        }
        finally
        {
            _lock.Release();
        }
    }

    private static string? ReadStringProperty(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()?.Trim()
            : null;

    private static int? ReadIntProperty(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.Number && prop.TryGetInt32(out var val)
            ? val
            : null;

    public void Dispose() => _lock.Dispose();
}
