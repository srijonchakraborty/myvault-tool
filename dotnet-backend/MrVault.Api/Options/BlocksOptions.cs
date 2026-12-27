namespace MrVault.Api.Options;

public sealed class BlocksOptions
{
    public const string SectionName = "Blocks";

    public string FunctionsApiUrl { get; set; } = "https://os.seliseblocks.com";
    public string TenantId { get; set; } = "D3624fe80c197453893d2dbc478e8e76d";
    public string TokenEndpointUrl { get; set; } = "https://iam.seliseblocks.com/api/oidc/token";
    public string OidcClientId { get; set; } = "8db01e2d-14dc-4061-bd80-fbd844ed7d14";
    public string ClientId { get; set; } = string.Empty;
    public string ClientSecret { get; set; } = string.Empty;
    public string Scope { get; set; } = "openid profile";
    public int RequestTimeoutSeconds { get; set; } = 120;

    public bool HasClientCredentials =>
        !string.IsNullOrWhiteSpace(ClientId) && !string.IsNullOrWhiteSpace(ClientSecret);

    public Uri GetValidatedFunctionsBaseUri()
    {
        if (!Uri.TryCreate(FunctionsApiUrl.TrimEnd('/') + "/", UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Blocks:FunctionsApiUrl must be a valid HTTPS origin.");
        }
        return uri;
    }

    public Uri GetValidatedTokenEndpointUri()
    {
        if (!Uri.TryCreate(TokenEndpointUrl, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("Blocks:TokenEndpointUrl must be a valid HTTPS URL.");
        }
        return uri;
    }
}
