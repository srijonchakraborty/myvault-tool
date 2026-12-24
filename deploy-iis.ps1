#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Deploys Vault (Node.js backend + SQLite + auth) behind IIS 10 ARR reverse proxy.
  - IIS web root (C:\inetpub\wwwroot\vault) contains ONLY web.config (reverse proxy).
  - App files (server/, dist/, package.json) live in C:\Program Files\Vault.
  - Data (config.json, vault.db, auth.db, backups, logs) lives in C:\ProgramData\Vault.
  - Backend runs as a Scheduled Task (MyVaultBackend) under NT AUTHORITY\SYSTEM.
#>
[CmdletBinding()]
param(
  [string]$SiteName = "",
  [string]$AppPath = "/vault",
  [string]$WebRoot = "",
  [string]$AppInstallDir = "C:\Program Files\Vault",
  [string]$DataDir = "C:\ProgramData\Vault",
  [string]$DbPath = "",
  [string]$TaskName = "MyVaultBackend",
  [string]$ListenHost = "127.0.0.1",
  [int]$ListenPort = 3100,
  [string]$BackupRoot = "C:\ProgramData\Vault\backups"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$SourceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceDist = Join-Path $SourceRoot "dist"
$SourceServer = Join-Path $SourceRoot "server"
$SourceWebConfig = Join-Path $SourceRoot "public\web.config"
$SourcePackageJson = Join-Path $SourceRoot "package.json"
$AppCmd = Join-Path $env:SystemRoot "System32\inetsrv\appcmd.exe"
$RewriteDll = Join-Path $env:SystemRoot "System32\inetsrv\rewrite.dll"
$ArrDll = Join-Path $env:ProgramFiles "IIS\Application Request Routing\requestRouter.dll"
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupDir = Join-Path $BackupRoot $Timestamp

function Write-Step([string]$Message) {
  Write-Host "`n==> $Message" -ForegroundColor Cyan
}

Write-Step "Checking prerequisites"
foreach ($required in @($SourceDist, (Join-Path $SourceDist "index.html"), (Join-Path $SourceDist "app.js"), $SourceServer, (Join-Path $SourceServer "index.mjs"), $SourceWebConfig, $SourcePackageJson)) {
  if (-not (Test-Path $required)) {
    throw "Missing required file: $required. Run 'npm run build' first."
  }
}
$NodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
if (-not $NodeCmd) {
  throw "node.exe not found in PATH. Install Node.js 22.5+ (Node 26 recommended)."
}
$NodeExe = $NodeCmd.Source
if (-not (Test-Path $AppCmd)) {
  throw "IIS appcmd.exe not found. Enable IIS first."
}
if (-not (Test-Path $RewriteDll)) {
  throw "IIS URL Rewrite module (rewrite.dll) is not installed."
}
if (-not (Test-Path $ArrDll)) {
  throw "IIS Application Request Routing (ARR) module is not installed. Run: winget install --id Microsoft.IIS.ApplicationRequestRouting --exact"
}

Import-Module WebAdministration

Write-Step "Inspecting existing IIS sites and applications"
$normApp = "/" + $AppPath.Trim("/")
$allSites = @(Get-Website)
$allApps = @(Get-WebApplication)

$existingApp = $null
$existingAppSiteName = ""
$appMatches = @($allApps | Where-Object {
  $parentSite = $_.ItemXPath -replace ".*name='([^']+)'.*", '$1'
  $_.Path -ieq $normApp -and (-not $SiteName -or $parentSite -ieq $SiteName)
})
if ($appMatches.Count -eq 1) {
  $existingApp = $appMatches[0]
  $existingAppSiteName = $existingApp.ItemXPath -replace ".*name='([^']+)'.*", '$1'
  $SiteName = $existingAppSiteName
  $AppPath = $existingApp.Path
} elseif (-not $SiteName) {
  $SiteName = "Default Web Site"
  $AppPath = $normApp
} else {
  $AppPath = $normApp
}

if (-not $WebRoot) {
  if ($existingApp -and $existingApp.PhysicalPath) {
    $WebRoot = [Environment]::ExpandEnvironmentVariables($existingApp.PhysicalPath)
  } else {
    $WebRoot = "C:\inetpub\wwwroot\vault"
  }
}

$PoolName = if ($existingApp) { $existingApp.ApplicationPool } else { "DefaultAppPool" }
Write-Host "IIS target:  $SiteName$AppPath"
Write-Host "IIS webroot: $WebRoot (reverse-proxy web.config only)"
Write-Host "App dir:     $AppInstallDir"
Write-Host "Data dir:    $DataDir"
Write-Host "App pool:    $PoolName"
Write-Host "Node exe:    $NodeExe"

# Safety guard before clearing directories
$driveRoot = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($WebRoot)).TrimEnd("\")
$protectedPaths = @(
  $driveRoot,
  [IO.Path]::GetFullPath("C:\inetpub").TrimEnd("\"),
  [IO.Path]::GetFullPath("C:\inetpub\wwwroot").TrimEnd("\"),
  [IO.Path]::GetFullPath("C:\Program Files").TrimEnd("\"),
  [IO.Path]::GetFullPath("C:\Program Files (x86)").TrimEnd("\"),
  [IO.Path]::GetFullPath("C:\ProgramData").TrimEnd("\"),
  [IO.Path]::GetFullPath($BackupRoot).TrimEnd("\")
)
foreach ($candidate in @($WebRoot, $AppInstallDir)) {
  $resolved = [IO.Path]::GetFullPath($candidate).TrimEnd("\")
  if ($protectedPaths | Where-Object { $_ -ieq $resolved }) {
    throw "Refusing to clear protected directory: $resolved."
  }
}

Write-Step "Backing up existing deployment to $BackupDir"
New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
if ($existingApp) {
  & $AppCmd list app "$SiteName$AppPath" /config /xml | Set-Content -Path (Join-Path $BackupDir "iis-app.xml") -Encoding UTF8
}
if (Test-Path $WebRoot) {
  $siteFilesBackup = Join-Path $BackupDir "site-files"
  New-Item -ItemType Directory -Path $siteFilesBackup -Force | Out-Null
  Copy-Item -Path (Join-Path $WebRoot "*") -Destination $siteFilesBackup -Recurse -Force -ErrorAction SilentlyContinue
}
$ConfigPath = Join-Path $DataDir "config.json"
$LogDir = Join-Path $DataDir "logs"
$LogPath = Join-Path $LogDir "backend.log"
foreach ($dataFile in @("config.json", "auth.db", "vault.db")) {
  $srcData = Join-Path $DataDir $dataFile
  if (Test-Path $srcData) {
    Copy-Item -Path $srcData -Destination (Join-Path $BackupDir $dataFile) -Force
  }
}

Write-Step "Enabling IIS ARR proxy"
& $AppCmd set config -section:system.webServer/proxy /enabled:"True" /preserveHostHeader:"True" /commit:apphost | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Failed to enable IIS ARR proxy (exit $LASTEXITCODE)."
}

Write-Step "Stopping existing $TaskName task (if running)"
$existingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existingTask) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
}
# Stop only node.exe processes executing our installed server\index.mjs
$targetEntry = Join-Path $AppInstallDir "server\index.mjs"
$procs = @(Get-CimInstance Win32_Process -Filter "Name = 'node.exe'" -ErrorAction SilentlyContinue | Where-Object {
  $_.CommandLine -and $_.CommandLine.ToLowerInvariant().Contains($targetEntry.ToLowerInvariant())
})
foreach ($proc in $procs) {
  Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
}
if ($procs.Count -gt 0) { Start-Sleep -Seconds 1 }

Write-Step "Installing Vault app files to $AppInstallDir"
New-Item -ItemType Directory -Path $AppInstallDir -Force | Out-Null
Get-ChildItem -Path $AppInstallDir -Force | Remove-Item -Recurse -Force
Copy-Item -Path $SourceDist -Destination (Join-Path $AppInstallDir "dist") -Recurse -Force
Copy-Item -Path $SourceServer -Destination (Join-Path $AppInstallDir "server") -Recurse -Force
Copy-Item -Path $SourcePackageJson -Destination (Join-Path $AppInstallDir "package.json") -Force
& icacls.exe $AppInstallDir /inheritance:r /grant:r "BUILTIN\Administrators:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed for $AppInstallDir (exit $LASTEXITCODE)." }

Write-Step "Configuring data directory $DataDir"
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r "BUILTIN\Administrators:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed for $DataDir (exit $LASTEXITCODE)." }

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
if (-not (Test-Path $ConfigPath)) {
  $resolvedDbPath = if ($DbPath) { $DbPath } else { Join-Path $DataDir "vault.db" }
  $configObj = [ordered]@{
    host         = $ListenHost
    port         = $ListenPort
    basePath     = $AppPath
    dataDir      = $DataDir
    dbPath       = $resolvedDbPath
    cookieSecure = $true
  }
  [IO.File]::WriteAllText($ConfigPath, ($configObj | ConvertTo-Json) + "`n", $Utf8NoBom)
  Write-Host "Created config: $ConfigPath (dbPath: $resolvedDbPath)"
} elseif ($DbPath) {
  $existingCfg = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
  $existingCfg.dbPath = $DbPath
  [IO.File]::WriteAllText($ConfigPath, ($existingCfg | ConvertTo-Json) + "`n", $Utf8NoBom)
  Write-Host "Updated dbPath in $ConfigPath to $DbPath"
} else {
  $rawCfg = [IO.File]::ReadAllText($ConfigPath).TrimStart([char]0xFEFF)
  [IO.File]::WriteAllText($ConfigPath, $rawCfg, $Utf8NoBom)
  Write-Host "Preserved existing config: $ConfigPath"
}

Write-Step "Deploying IIS reverse-proxy web.config to $WebRoot"
New-Item -ItemType Directory -Path $WebRoot -Force | Out-Null
Get-ChildItem -Path $WebRoot -Force | Remove-Item -Recurse -Force
Copy-Item -Path $SourceWebConfig -Destination (Join-Path $WebRoot "web.config") -Force
if (-not $existingApp) {
  $vaultPool = "VaultAppPool"
  if (-not (Test-Path "IIS:\AppPools\$vaultPool")) {
    New-WebAppPool -Name $vaultPool | Out-Null
  }
  Set-ItemProperty -Path "IIS:\AppPools\$vaultPool" -Name "managedRuntimeVersion" -Value ""
  New-WebApplication -Name ($AppPath.TrimStart("/")) -Site $SiteName -PhysicalPath $WebRoot -ApplicationPool $vaultPool | Out-Null
  $PoolName = $vaultPool
}
& icacls.exe $WebRoot /inheritance:r /grant:r "BUILTIN\Administrators:(OI)(CI)F" "NT AUTHORITY\SYSTEM:(OI)(CI)F" "IIS AppPool\$PoolName`:(OI)(CI)RX" "NT AUTHORITY\IUSR:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed for $WebRoot (exit $LASTEXITCODE)." }

Write-Step "Registering and starting Scheduled Task '$TaskName'"
$taskArgs = "`"$targetEntry`" --config `"$ConfigPath`" --log `"$LogPath`""
$action = New-ScheduledTaskAction -Execute $NodeExe -Argument $taskArgs -WorkingDirectory $AppInstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -RestartCount 5 `
  -RestartInterval (New-TimeSpan -Minutes 1) `
  -MultipleInstances IgnoreNew

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Step "Waiting for backend health check"
$healthUrl = "http://${ListenHost}:${ListenPort}${AppPath}/api/auth/me"
$healthy = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Milliseconds 500
  try {
    $resp = Invoke-WebRequest -Uri $healthUrl -UseBasicParsing -TimeoutSec 2
    if ($resp.StatusCode -eq 200) {
      $healthy = $true
      break
    }
  } catch {
    # keep polling until ready
  }
}
if (-not $healthy) {
  Write-Warning "Backend did not respond at $healthUrl within 15s. Check log: $LogPath"
  if (Test-Path $LogPath) { Get-Content -Path $LogPath -Tail 20 }
  throw "Backend failed health check."
}

$activeCfg = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
$initPwFile = Join-Path $DataDir "initial-admin-password.txt"

Write-Host "`nDeployment complete!" -ForegroundColor Green
Write-Host "  URL:         https://localhost$AppPath/"
Write-Host "  SQLite path: $($activeCfg.dbPath)"
Write-Host "  Config:      $ConfigPath"
Write-Host "  Auth DB:     $(Join-Path $DataDir 'auth.db')"
Write-Host "  Task:        $TaskName"
Write-Host "  Log:         $LogPath"
Write-Host "  Backup:      $BackupDir"
if (Test-Path $initPwFile) {
  Write-Host "  First login: username 'admin', temporary password in $initPwFile" -ForegroundColor Yellow
}
