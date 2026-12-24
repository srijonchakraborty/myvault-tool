#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Deploys Vault (pure static files + in-browser SQLite WASM) to IIS 10.
  No ARR, no Node.js service, and no Scheduled Task are required.
  Backs up the existing deployment before replacing it.
#>
[CmdletBinding()]
param(
  [string]$SiteName = "",
  [string]$AppPath = "",
  [string]$WebRoot = "",
  [string]$BackupRoot = "C:\ProgramData\Vault\backups"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SourceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceDist = Join-Path $SourceRoot "dist"
$AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupDir = Join-Path $BackupRoot $Timestamp

function Write-Step([string]$Message) {
  Write-Host "`n==> $Message" -ForegroundColor Cyan
}

Write-Step "Checking prerequisites"
foreach ($required in @($SourceDist, (Join-Path $SourceDist "vendor\sql-wasm-browser.wasm"), (Join-Path $SourceDist "web.config"))) {
  if (-not (Test-Path $required)) {
    throw "Missing required build output: $required. Run 'npm run build' first."
  }
}
if (-not (Test-Path $AppCmd)) {
  throw "IIS appcmd.exe not found. Enable IIS first."
}
if (-not (Test-Path (Join-Path $env:SystemRoot "System32\inetsrv\rewrite.dll"))) {
  Write-Warning "IIS URL Rewrite module is not installed. The HTTPS redirect rule in web.config requires it."
}

Import-Module WebAdministration

Write-Step "Inspecting existing IIS sites and applications"
$allSites = @(Get-Website)
$allApps = @(Get-WebApplication)

$existingApp = $null
$existingSite = $null
$existingAppSiteName = ""

if ($AppPath) {
  $normApp = "/" + $AppPath.Trim("/")
  $appMatches = @($allApps | Where-Object {
    $parentSite = $_.ItemXPath -replace ".*name='([^']+)'.*", '$1'
    $_.Path -ieq $normApp -and (-not $SiteName -or $parentSite -ieq $SiteName)
  })
  if ($appMatches.Count -eq 1) {
    $existingApp = $appMatches[0]
    $existingAppSiteName = $existingApp.ItemXPath -replace ".*name='([^']+)'.*", '$1'
    $AppPath = $existingApp.Path
  }
} else {
  $appMatches = @($allApps | Where-Object {
    $_.Path -imatch "^/vault$" -or ($_.PhysicalPath -and $_.PhysicalPath -imatch "\\vault\\?$")
  })
  if ($appMatches.Count -eq 1) {
    $existingApp = $appMatches[0]
    $existingAppSiteName = $existingApp.ItemXPath -replace ".*name='([^']+)'.*", '$1'
    $AppPath = $existingApp.Path
  }
}

if (-not $existingApp) {
  if ($SiteName) {
    $existingSite = $allSites | Where-Object { $_.Name -ieq $SiteName } | Select-Object -First 1
  } else {
    $siteMatches = @($allSites | Where-Object {
      $_.Name -imatch "vault" -or ($_.PhysicalPath -and $_.PhysicalPath -imatch "\\vault\\?$")
    })
    if ($siteMatches.Count -eq 1) {
      $existingSite = $siteMatches[0]
      $SiteName = $existingSite.Name
    }
  }
} else {
  $SiteName = $existingAppSiteName
}

if (-not $WebRoot) {
  if ($existingApp -and $existingApp.PhysicalPath) {
    $WebRoot = [Environment]::ExpandEnvironmentVariables($existingApp.PhysicalPath)
  } elseif ($existingSite -and $existingSite.PhysicalPath) {
    $WebRoot = [Environment]::ExpandEnvironmentVariables($existingSite.PhysicalPath)
  } else {
    $WebRoot = "C:\inetpub\wwwroot\vault"
  }
}

$PoolName = if ($existingApp) {
  $existingApp.ApplicationPool
} elseif ($existingSite) {
  $existingSite.ApplicationPool
} else {
  "DefaultAppPool"
}

$targetLabel = if ($existingApp) { "$SiteName$AppPath" } elseif ($existingSite) { $SiteName } else { "Default Web Site/vault ($WebRoot)" }
Write-Host "Target:   $targetLabel"
Write-Host "Web root: $WebRoot"
Write-Host "App pool: $PoolName"

# Back up old files and IIS config before replacing
Write-Step "Backing up existing deployment to $BackupDir"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
if ($existingApp) {
  & $AppCmd list app "$SiteName$AppPath" /config /xml | Set-Content -Path (Join-Path $BackupDir "iis-app.xml") -Encoding UTF8
} elseif ($existingSite) {
  & $AppCmd list site "$SiteName" /config /xml | Set-Content -Path (Join-Path $BackupDir "iis-site.xml") -Encoding UTF8
}
if (Test-Path $WebRoot) {
  $siteFilesBackup = Join-Path $BackupDir "site-files"
  New-Item -ItemType Directory -Path $siteFilesBackup -Force | Out-Null
  Copy-Item -Path (Join-Path $WebRoot "*") -Destination $siteFilesBackup -Recurse -Force
  Write-Host "Backed up old files to $siteFilesBackup"
}

# Safety guard before clearing WebRoot
$resolvedWebRoot = [IO.Path]::GetFullPath($WebRoot).TrimEnd("\")
$driveRoot = [IO.Path]::GetPathRoot($resolvedWebRoot).TrimEnd("\")
$protectedPaths = @(
  $driveRoot,
  [IO.Path]::GetFullPath("C:\inetpub").TrimEnd("\"),
  [IO.Path]::GetFullPath("C:\inetpub\wwwroot").TrimEnd("\"),
  [IO.Path]::GetFullPath($BackupRoot).TrimEnd("\")
)
if ($protectedPaths | Where-Object { $_ -ieq $resolvedWebRoot }) {
  throw "Refusing to clear protected directory: $resolvedWebRoot. Pass an explicit -WebRoot."
}

Write-Step "Copying static files to $WebRoot"
New-Item -ItemType Directory -Path $WebRoot -Force | Out-Null
Get-ChildItem -Path $WebRoot -Force | Remove-Item -Recurse -Force
Copy-Item -Path (Join-Path $SourceDist "*") -Destination $WebRoot -Recurse -Force

# Grant read-only permissions to the app pool
Write-Step "Setting read-only NTFS permissions"
& icacls.exe $WebRoot /inheritance:r /grant:r "BUILTIN\Administrators:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" "IIS AppPool\$PoolName`:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed for $WebRoot (exit $LASTEXITCODE)." }

# If deploying as a brand-new /vault sub-application (not yet registered in IIS)
if (-not $existingApp -and -not $existingSite) {
  $defaultSite = $allSites | Where-Object { $_.Name -ieq "Default Web Site" } | Select-Object -First 1
  if ($defaultSite) {
    $vaultPool = "VaultAppPool"
    if (-not (Test-Path "IIS:\AppPools\$vaultPool")) {
      New-WebAppPool -Name $vaultPool | Out-Null
    }
    Set-ItemProperty -Path "IIS:\AppPools\$vaultPool" -Name "managedRuntimeVersion" -Value ""
    New-WebApplication -Name "vault" -Site "Default Web Site" -PhysicalPath $WebRoot -ApplicationPool $vaultPool | Out-Null
    $PoolName = $vaultPool
    $AppPath = "/vault"
    & icacls.exe $WebRoot /grant:r "IIS AppPool\$PoolName`:(OI)(CI)RX" | Out-Null
  }
}

$verifyUrl = if ($existingApp -or $AppPath) { "https://localhost$($AppPath)/" } else { "https://localhost/vault/" }
Write-Host "`nDeployment complete!" -ForegroundColor Green
Write-Host "  URL:    $verifyUrl"
Write-Host "  Backup: $BackupDir"
Write-Host "  Files:  $WebRoot"
