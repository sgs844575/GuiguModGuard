param(
    [Parameter(Mandatory = $true)]
    [string]$GameRoot,
    [string]$PackageRoot
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($PackageRoot)) {
    $PackageRoot = Join-Path (Split-Path -Parent $PSScriptRoot) "release\GuiguModGuard-1.0.0-win-x64"
}

$gameExe = Join-Path $GameRoot "guigubahuang.exe"
$loader = Join-Path $GameRoot "MelonLoader\MelonLoader.dll"
if (-not (Test-Path -LiteralPath $gameExe) -or -not (Test-Path -LiteralPath $loader)) {
    throw "Game root or MelonLoader not found: $GameRoot"
}
if (-not (Test-Path -LiteralPath (Join-Path $PackageRoot "GuiguModGuard.Desktop.exe"))) {
    throw "Desktop package not found: $PackageRoot"
}

$desktopTarget = Join-Path $GameRoot "ModGuardDesktop"
$marker = Join-Path $desktopTarget ".modguard-desktop"
if ((Test-Path -LiteralPath $desktopTarget) -and -not (Test-Path -LiteralPath $marker)) {
    throw "Refusing to overwrite an unmanaged directory: $desktopTarget"
}
if (Test-Path -LiteralPath $desktopTarget) {
    $backup = "$desktopTarget.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss-fff')"
    Move-Item -LiteralPath $desktopTarget -Destination $backup
    Write-Host "Existing desktop backed up: $backup"
}
Copy-Item -LiteralPath $PackageRoot -Destination $desktopTarget -Recurse
Set-Content -LiteralPath (Join-Path $desktopTarget ".modguard-desktop") -Value "GuiguModGuard 1.0.0" -Encoding UTF8

$modsDirectory = Join-Path $GameRoot "Mods"
$librariesDirectory = Join-Path $GameRoot "UserLibs"
$runtimeBackup = Join-Path $GameRoot "ModGuardReports\backups"
New-Item -ItemType Directory -Path $modsDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $librariesDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $runtimeBackup -Force | Out-Null
$runtimeSource = Join-Path $PackageRoot "RuntimeMod"
foreach ($source in Get-ChildItem -LiteralPath $runtimeSource -Filter "*.dll" -File) {
    if ($source.Name -ieq "GuiguModGuard.Runtime.dll") {
        $target = Join-Path $modsDirectory $source.Name
    } else {
        $target = Join-Path $librariesDirectory $source.Name
    }
    if (Test-Path -LiteralPath $target) {
        $oldHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
        $newHash = (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
        if ($oldHash -eq $newHash) {
            continue
        }
        $backup = Join-Path $runtimeBackup ("$($source.Name)." + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + ".bak")
        Copy-Item -LiteralPath $target -Destination $backup
        Write-Host "Backed up $($source.Name): $backup"
    }
    Copy-Item -LiteralPath $source.FullName -Destination $target -Force
}

$legacyDirectory = Join-Path $modsDirectory "GuiguModGuard"
if (Test-Path -LiteralPath $legacyDirectory) {
    $legacyBackup = Join-Path $runtimeBackup ("Mods-GuiguModGuard-subfolder-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
    Move-Item -LiteralPath $legacyDirectory -Destination $legacyBackup
    Write-Host "Migrated legacy subfolder installation: $legacyBackup"
}

$reports = Join-Path $GameRoot "ModGuardReports"
New-Item -ItemType Directory -Path $reports -Force | Out-Null
$config = Join-Path $reports "runtime-config.json"
if (-not (Test-Path -LiteralPath $config)) {
    @'
{
  "enableNetworkHooks": true,
  "enableProcessHooks": true,
  "scanSteamWorkshop": true,
  "workshopPath": "",
  "blockHighRiskOnStartup": false,
  "blockProcessStart": false,
  "rescanDebounceMilliseconds": 1800
}
'@ | Set-Content -LiteralPath $config -Encoding UTF8
}

Write-Host ""
Write-Host "Desktop: $desktopTarget\GuiguModGuard.Desktop.exe"
Write-Host "Runtime MOD: $(Join-Path $modsDirectory 'GuiguModGuard.Runtime.dll')"
Write-Host "Reports: $reports"
Write-Host "Installation complete. Start the desktop app before the game for safe-launch and network monitoring."
