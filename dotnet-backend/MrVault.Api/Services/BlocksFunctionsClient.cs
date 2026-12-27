using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using MrVault.Api.Options;

namespace MrVault.Api.Services;

public sealed record BlocksFunctionResult(
    int StatusCode,
    string ContentType,
    string Body,
    string? RequestId);

/// <summary>
/// Typed HTTP client for calling deployed SELISE Blocks OS Functions at
/// https://os.seliseblocks.com/api/fn/&lt;functionId-or-route&gt;.
/// Preserves zero logging of credentials, salts, passwords, plaintext, or private keys.
/// </summary>
public sealed class BlocksFunctionsClient(
    HttpClient httpClient,
    BlocksTokenProvider tokenProvider,
    IOptions<BlocksOptions> options)
{
    private static readonly int[] BackoffMs = [1500, 2500, 4000, 5000, 6000, 8000, 8000, 8000, 10000, 10000];
    private static readonly TimeSpan MaxWakeWindow = TimeSpan.FromSeconds(90);

    private readonly BlocksOptions _options = options.Value;

    public async Task<BlocksFunctionResult> InvokePostAsync(
        string route,
        string jsonBody,
        string? callerBearerToken,
        bool isIdempotentRead,
        CancellationToken cancellationToken)
    {
        var relativePath = ValidateRelativeRoute(route);
        if (string.IsNullOrWhiteSpace(_options.TenantId))
        {
            throw new InvalidOperationException("Blocks:TenantId must be configured.");
        }

        string bearerToken;
        if (!string.IsNullOrWhiteSpace(callerBearerToken))
        {
            bearerToken = callerBearerToken.Trim();
        }
        else if (tokenProvider.IsConfigured)
        {
            bearerToken = await tokenProvider.GetAccessTokenAsync(cancellationToken);
        }
        else
        {
            return new BlocksFunctionResult(
                StatusCodes.Status401Unauthorized,
                "application/json",
                JsonSerializer.Serialize(new
                {
                    code = "FN_NO_TOKEN",
                    message = "Missing Authorization: Bearer <token> header and Blocks M2M credentials are not configured.",
                    fix = "Forward a signed-in user's Blocks JWT, or configure Blocks:ClientId and Blocks:ClientSecret via dotnet user-secrets.",
                }),
                null);
        }

        var baseUri = _options.GetValidatedFunctionsBaseUri();
        var targetUri = new Uri(baseUri, relativePath);
        var startedAt = DateTimeOffset.UtcNow;
        var maxAttempts = BackoffMs.Length + 1;

        for (var attempt = 1; attempt <= maxAttempts; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, targetUri)
            {
                Content = new StringContent(jsonBody, Encoding.UTF8, "application/json"),
            };
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.TryAddWithoutValidation("x-blocks-key", _options.TenantId);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);

            try
            {
                using var response = await httpClient.SendAsync(request, cancellationToken);
                var body = await response.Content.ReadAsStringAsync(cancellationToken);
                var requestId = response.Headers.TryGetValues("x-request-id", out var vals) ? vals.FirstOrDefault() : null;
                var contentType = response.Content.Headers.ContentType?.ToString() ?? "application/json";

                var canRetry = attempt < maxAttempts && (DateTimeOffset.UtcNow - startedAt) < MaxWakeWindow;
                if (canRetry && ShouldRetryResponse(response.StatusCode, body, isIdempotentRead))
                {
                    var delay = GetRetryDelay(response, attempt);
                    await Task.Delay(delay, cancellationToken);
                    continue;
                }

                return new BlocksFunctionResult((int)response.StatusCode, contentType, body, requestId);
            }
            catch (HttpRequestException) when (isIdempotentRead && attempt < maxAttempts && (DateTimeOffset.UtcNow - startedAt) < MaxWakeWindow)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(BackoffMs[attempt - 1]), cancellationToken);
            }
        }

        return new BlocksFunctionResult(
            StatusCodes.Status504GatewayTimeout,
            "application/json",
            JsonSerializer.Serialize(new
            {
                code = "FN_TIMEOUT",
                message = "Could not reach SELISE Blocks Functions after waiting for wake-up.",
                fix = "Retry shortly; free-plan pods take ~50s to wake from idle sleep.",
            }),
            null);
    }

    private static string ValidateRelativeRoute(string route)
    {
        var trimmed = (route ?? string.Empty).Trim().TrimStart('/');
        if (string.IsNullOrEmpty(trimmed) ||
            trimmed.Contains("://", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            trimmed.Contains("..", StringComparison.Ordinal) ||
            trimmed.Contains('\\'))
        {
            throw new ArgumentException("Invalid Blocks Function route.", nameof(route));
        }
        return $"api/fn/{trimmed}";
    }

    private static bool ShouldRetryResponse(HttpStatusCode status, string body, bool isIdempotentRead)
    {
        if (status == HttpStatusCode.ServiceUnavailable && IsFnWaking(body))
        {
            return true;
        }
        return isIdempotentRead && status is
            HttpStatusCode.BadGateway or
            HttpStatusCode.ServiceUnavailable or
            HttpStatusCode.GatewayTimeout;
    }

    private static bool IsFnWaking(string body)
    {
        if (string.IsNullOrWhiteSpace(body)) return false;
        try
        {
            using var doc = JsonDocument.Parse(body);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("code", out var codeProp) &&
                   string.Equals(codeProp.GetString(), "FN_WAKING", StringComparison.Ordinal);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static TimeSpan GetRetryDelay(HttpResponseMessage response, int attempt)
    {
        var baseDelay = TimeSpan.FromMilliseconds(BackoffMs[Math.Min(attempt - 1, BackoffMs.Length - 1)]);
        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter?.Delta is { } delta && delta > baseDelay)
        {
            return delta > TimeSpan.FromSeconds(30) ? TimeSpan.FromSeconds(30) : delta;
        }
        return baseDelay;
    }
}
