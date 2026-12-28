<#
.SYNOPSIS
  Calls MrVault.Api endpoints and stores returned token payloads into a gitignored
  Postman environment file (MrVault.Local.secret.postman_environment.json).

.DESCRIPTION
  Supports:
  1. Exchanging a refresh_token or client_credentials at POST /api/auth/token and saving
     the returned bearerToken / refreshToken / tokenExpiresAt into Postman env JSON.
  2. Writing a user bearerToken pasted directly (or from $env:VAULT_BEARER_TOKEN) into the
     local Postman environment file without touching tracked repository templates.
  3. Invoking any allow-listed POST /api/vault/* endpoint using the stored bearerToken.

.EXAMPLE
  # Store a signed-in user token payload into MrVault.Local.secret.postman_environment.json:
  ./dotnet-backend/postman/call-vault-endpoint.ps1 -RefreshToken "<YOUR_REFRESH_TOKEN>" -SavePostmanEnv

.EXAMPLE
  # Fetch M2M token via client_credentials (configured in user-secrets or passed via env vars):
  ./dotnet-backend/postman/call-vault-endpoint.ps1 -GrantType client_credentials -SavePostmanEnv

.EXAMPLE
  # Call any Mr. Vault endpoint using the stored Postman environment token:
  ./dotnet-backend/postman/call-vault-endpoint.ps1 -Route "vault/salt/generate" -BodyJson '{}'
#>
[CmdletBinding()]
param(
  [string]$BaseUrl = "http://localhost:5018",
  [ValidateSet("", "client_credentials", "refresh_token")]
  [string]$GrantType = "",
  [string]$AccessToken = $env:VAULT_BEARER_TOKEN,
  [string]$RefreshToken = $env:VAULT_REFRESH_TOKEN,
  [string]$ClientId = $env:BLOCKS_CLIENT_ID,
  [string]$ClientSecret = $env:BLOCKS_CLIENT_SECRET,
  [string]$OidcClientId = "8db01e2d-14dc-4061-bd80-fbd844ed7d14",
  [string]$Route = "",
  [string]$BodyJson = "{}",
  [switch]$SavePostmanEnv
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$templateEnvPath = Join-Path $scriptDir "MrVault.Local.postman_environment.json"
$secretEnvPath = Join-Path $scriptDir "MrVault.Local.secret.postman_environment.json"
$normalizedBase = $BaseUrl.TrimEnd("/")

function Read-EnvValue([string]$key) {
  $path = if (Test-Path $secretEnvPath) { $secretEnvPath } else { $templateEnvPath }
  if (-not (Test-Path $path)) { return "" }
  $envJson = Get-Content -Raw -Path $path | ConvertFrom-Json
  $match = $envJson.values | Where-Object { $_.key -eq $key } | Select-Object -First 1
  if ($match -and $match.value) { return [string]$match.value }
  return ""
}

function Save-PostmanEnvironment([hashtable]$updates) {
  $sourcePath = if (Test-Path $secretEnvPath) { $secretEnvPath } else { $templateEnvPath }
  $doc = Get-Content -Raw -Path $sourcePath | ConvertFrom-Json
  $doc.name = "Mr. Vault .NET Local (With Stored Tokens)"

  foreach ($entry in $updates.GetEnumerator()) {
    if ($null -eq $entry.Value -or [string]::IsNullOrWhiteSpace([string]$entry.Value)) { continue }
    $existing = $doc.values | Where-Object { $_.key -eq $entry.Key } | Select-Object -First 1
    if ($existing) {
      $existing.value = [string]$entry.Value
    } else {
      $doc.values += [pscustomobject]@{
        key     = [string]$entry.Key
        value   = [string]$entry.Value
        type    = if ($entry.Key -match "Token|Secret") { "secret" } else { "default" }
        enabled = $true
      }
    }
  }

  $doc | ConvertTo-Json -Depth 10 | Set-Content -Path $secretEnvPath -Encoding UTF8
  Write-Host "Saved gitignored Postman environment to $secretEnvPath" -ForegroundColor Green
}

$tokenUpdates = @{ baseUrl = $normalizedBase }
$resolvedBearer = $AccessToken

if (-not [string]::IsNullOrWhiteSpace($GrantType)) {
  if ($GrantType -eq "refresh_token") {
    if ([string]::IsNullOrWhiteSpace($RefreshToken)) {
      $RefreshToken = Read-EnvValue "refreshToken"
    }
    if ([string]::IsNullOrWhiteSpace($RefreshToken)) {
      throw "Provide -RefreshToken or set VAULT_REFRESH_TOKEN for grantType=refresh_token."
    }
    $tokenBody = @{
      grantType    = "refresh_token"
      refreshToken = $RefreshToken
      clientId     = $OidcClientId
      scope        = "openid profile offline_access"
    } | ConvertTo-Json
  } else {
    $bodyObj = @{ grantType = "client_credentials"; forceRefresh = $false }
    if (-not [string]::IsNullOrWhiteSpace($ClientId) -and -not [string]::IsNullOrWhiteSpace($ClientSecret)) {
      $bodyObj.clientId = $ClientId
      $bodyObj.clientSecret = $ClientSecret
    }
    $tokenBody = $bodyObj | ConvertTo-Json
  }

  $tokenResp = Invoke-RestMethod -Method Post -Uri "$normalizedBase/api/auth/token" -ContentType "application/json" -Body $tokenBody
  $data = if ($tokenResp.data) { $tokenResp.data } else { $tokenResp }
  $newAccess = if ($data.access_token) { $data.access_token } elseif ($data.accessToken) { $data.accessToken } else { "" }
  $newRefresh = if ($data.refresh_token) { $data.refresh_token } elseif ($data.refreshToken) { $data.refreshToken } else { "" }
  $expSec = if ($data.expires_in) { [double]$data.expires_in } elseif ($data.expiresIn) { [double]$data.expiresIn } else { 0 }

  if ($newAccess) {
    $resolvedBearer = [string]$newAccess
    $tokenUpdates["bearerToken"] = $resolvedBearer
  }
  if ($newRefresh) {
    $tokenUpdates["refreshToken"] = [string]$newRefresh
  }
  if ($expSec -gt 0) {
    $expiresAtMs = [DateTimeOffset]::UtcNow.AddSeconds($expSec).ToUnixTimeMilliseconds()
    $tokenUpdates["tokenExpiresAt"] = [string]$expiresAtMs
  } elseif ($tokenResp.expiresAtUtc) {
    $parsedExp = [DateTimeOffset]::Parse([string]$tokenResp.expiresAtUtc).ToUnixTimeMilliseconds()
    $tokenUpdates["tokenExpiresAt"] = [string]$parsedExp
  }
  Write-Host ("Token call succeeded. accessTokenPresent=" + [bool]$resolvedBearer) -ForegroundColor Cyan
}

if (-not [string]::IsNullOrWhiteSpace($AccessToken)) {
  $tokenUpdates["bearerToken"] = $AccessToken.Trim()
}
if (-not [string]::IsNullOrWhiteSpace($RefreshToken)) {
  $tokenUpdates["refreshToken"] = $RefreshToken.Trim()
}

if ($SavePostmanEnv -or -not [string]::IsNullOrWhiteSpace($GrantType)) {
  Save-PostmanEnvironment $tokenUpdates
}

if (-not [string]::IsNullOrWhiteSpace($Route)) {
  if ([string]::IsNullOrWhiteSpace($resolvedBearer)) {
    $resolvedBearer = Read-EnvValue "bearerToken"
  }
  $cleanRoute = $Route.Trim().TrimStart("/")
  if (-not $cleanRoute.StartsWith("api/")) {
    $cleanRoute = "api/$cleanRoute"
  }
  $headers = @{}
  if (-not [string]::IsNullOrWhiteSpace($resolvedBearer)) {
    $headers["Authorization"] = "Bearer $resolvedBearer"
  }
  $resp = Invoke-RestMethod -Method Post -Uri "$normalizedBase/$cleanRoute" -Headers $headers -ContentType "application/json" -Body $BodyJson
  $resp | ConvertTo-Json -Depth 12
}
