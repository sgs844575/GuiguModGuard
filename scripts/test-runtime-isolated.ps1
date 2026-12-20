param(
    [string]$GameRoot = "E:\SteamLibrary\steamapps\common\鬼谷八荒",
    [string]$ProjectRoot = "D:\Projects\DesktopProjects\guigubahuangModDesktop",
    [switch]$KeepStage
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding

if (Get-Process guigubahuang -ErrorAction SilentlyContinue) {
    throw "The real game is running. Close it before the isolated runtime test."
}

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("GuiguModGuardRuntimeTest-" + [guid]::NewGuid().ToString("N"))
$evidence = Join-Path $ProjectRoot "release\runtime-isolated"
New-Item -ItemType Directory -Path $stage -Force | Out-Null
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
Get-ChildItem -LiteralPath $evidence -File | Remove-Item -Force

function Copy-Evidence {
    param([string]$SourceDirectory)
    $reportDirectory = Join-Path $stage "ModGuardReports"
    if (Test-Path -LiteralPath $reportDirectory) {
        Copy-Item -Path (Join-Path $reportDirectory "*.json") -Destination $evidence -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $reportDirectory "*.jsonl") -Destination $evidence -Force -ErrorAction SilentlyContinue
    }
    $log = Join-Path $stage "MelonLoader\Latest.log"
    if (Test-Path -LiteralPath $log) {
        Copy-Item -LiteralPath $log -Destination (Join-Path $evidence "Latest.log") -Force
    }
}

function Read-SharedText {
    param([string]$Path)
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8, $true)
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Wait-ForReport {
    param([string]$Trigger, [int]$TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $report = Get-ChildItem (Join-Path $stage "ModGuardReports") -Filter "*-$Trigger-*.json" -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        if ($report) { return $report.FullName }
        if ($process.HasExited) { throw "Game exited before $Trigger report. See $evidence\Latest.log" }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for $Trigger report."
}

$process = $null
try {
    Write-Host "Stage: $stage"
    foreach ($file in @("guigubahuang.exe", "GameAssembly.dll", "UnityPlayer.dll", "baselib.dll", "version.dll", "NOTICE.txt")) {
        Copy-Item -LiteralPath (Join-Path $GameRoot $file) -Destination (Join-Path $stage $file) -Force
    }

    Copy-Item -LiteralPath (Join-Path $GameRoot "MelonLoader") -Destination (Join-Path $stage "MelonLoader") -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $stage "MelonLoader\Logs") -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $stage "MelonLoader\Latest.log") -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $stage "MelonLoader\GGBH_MOD_LOAD_COMPLETE.txt") -Force -ErrorAction SilentlyContinue

    foreach ($directory in @("UserData", "ModExportData", "YzmModData")) {
        Copy-Item -LiteralPath (Join-Path $GameRoot $directory) -Destination (Join-Path $stage $directory) -Recurse -Force
    }

    New-Item -ItemType Directory -Path (Join-Path $stage "Mods") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stage "Plugins") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $stage "UserLibs") -Force | Out-Null
    $runtimeSource = Join-Path $ProjectRoot "release\GuiguModGuard-1.0.1-win-x64\RuntimeMod"
    foreach ($source in Get-ChildItem -LiteralPath $runtimeSource -Filter "*.dll" -File) {
        if ($source.Name -ieq "GuiguModGuard.Runtime.dll") {
            $target = Join-Path $stage "Mods\$($source.Name)"
        } else {
            $target = Join-Path $stage "UserLibs\$($source.Name)"
        }
        Copy-Item -LiteralPath $source.FullName -Destination $target -Force
    }
    Copy-Item -LiteralPath (Join-Path $ProjectRoot "tools\RuntimeProbeMod\bin\Release\net472\GuiguModGuard.RuntimeProbe.dll") `
        -Destination (Join-Path $stage "Mods\GuiguModGuard.RuntimeProbe.dll") -Force

    $officialBaseMod = Join-Path $GameRoot "Mods\GGBH_MOD.dll"
    if (-not (Test-Path -LiteralPath $officialBaseMod)) {
        throw "Official base MOD not found: $officialBaseMod"
    }
    Copy-Item -LiteralPath $officialBaseMod -Destination (Join-Path $stage "Mods\GGBH_MOD.dll") -Force
    Write-Host "Including official base MOD GGBH_MOD.dll; other MODs may depend on it."

    New-Item -ItemType Junction -Path (Join-Path $stage "guigubahuang_Data") -Target (Join-Path $GameRoot "guigubahuang_Data") | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $stage "Mod") -Target (Join-Path $GameRoot "Mod") | Out-Null

    $stageReports = Join-Path $stage "ModGuardReports"
    New-Item -ItemType Directory -Path $stageReports -Force | Out-Null
    $stageWorkshop = Join-Path $stage "workshop\1468810"
    $workshopItem = Join-Path $stageWorkshop "123456789"
    New-Item -ItemType Directory -Path $workshopItem -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $workshopItem "workshop-mod.txt"), "https://workshop.invalid/startup-probe")
    $configText = @'
{
  "enableNetworkHooks": true,
  "enableProcessHooks": true,
  "scanSteamWorkshop": true,
  "workshopPath": "STAGE_WORKSHOP_PATH",
  "blockHighRiskOnStartup": false,
  "blockProcessStart": false,
  "rescanDebounceMilliseconds": 1800
}
'@
    $configText = $configText.Replace('STAGE_WORKSHOP_PATH', $stageWorkshop.Replace('\', '\\'))
    Set-Content -LiteralPath (Join-Path $stageReports "runtime-config.json") -Value $configText -Encoding UTF8

    $arguments = @("--melonloader.hideconsole", "--melonloader.disablestartscreen", "--melonloader.dab", "--melonloader.agfoffline")
    $process = Start-Process -FilePath (Join-Path $stage "guigubahuang.exe") -ArgumentList $arguments -WorkingDirectory $stage -PassThru
    Write-Host "Game PID: $($process.Id)"

    $startupReport = Wait-ForReport -Trigger "Startup" -TimeoutSeconds 120
    Write-Host "Startup report: $startupReport"
    Start-Sleep -Seconds 5

    $reloadDirectory = Join-Path $stage "Mods\ReloadProbe"
    New-Item -ItemType Directory -Path $reloadDirectory -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $reloadDirectory "reload-probe.txt"), "https://reload.invalid/modguard-reload-probe")
    $reloadWorkshopItem = Join-Path $stageWorkshop "987654321"
    New-Item -ItemType Directory -Path $reloadWorkshopItem -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $reloadWorkshopItem "workshop-mod.txt"), "https://workshop.invalid/reload-probe")
    $reloadReport = Wait-ForReport -Trigger "Reload" -TimeoutSeconds 45
    Write-Host "Reload report: $reloadReport"

    $eventPath = Get-ChildItem (Join-Path $stage "ModGuardReports") -Filter "runtime-events-*.jsonl" -File |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    $deadline = (Get-Date).AddSeconds(20)
    $networkEventFound = $false
    while ((Get-Date) -lt $deadline -and -not $networkEventFound) {
        if ($eventPath) {
            $text = Read-SharedText -Path $eventPath.FullName
            $networkEventFound = ($text.Contains('"eventType":"network_api"') -or $text.Contains('"eventType": "network_api"')) -and $text.Contains("example.invalid")
        }
        if (-not $networkEventFound) { Start-Sleep -Milliseconds 500 }
    }

    $eventText = Read-SharedText -Path $eventPath.FullName
    $hooksInstalledEvent = $eventText.Contains('"eventType":"hook_installed"') -or $eventText.Contains('"eventType": "hook_installed"')
    $logText = Read-SharedText -Path (Join-Path $stage "MelonLoader\Latest.log")
    $startup = [System.IO.File]::ReadAllText($startupReport)
    $reload = [System.IO.File]::ReadAllText($reloadReport)
    $checks = [ordered]@{
        startupReport = Test-Path -LiteralPath $startupReport
        reloadReport = Test-Path -LiteralPath $reloadReport
        startupScannedProbe = $startup.Contains("RuntimeProbe")
        startupScannedWorkshop = $startup.Contains("Workshop 123456789")
        reloadDetectedUrl = $reload.Contains("reload.invalid")
        reloadDetectedWorkshop = $reload.Contains("Workshop 987654321")
        networkHookEvent = $networkEventFound
        hooksInstalledEvent = $hooksInstalledEvent
        officialBaseModLoaded = $logText.Contains("GGBH_MOD")
    }
    $summary = [ordered]@{
        stage = $stage
        processId = $process.Id
        officialBaseModIncluded = $true
        checks = $checks
        passed = $checks.Values -notcontains $false
    }
    [System.IO.File]::WriteAllText((Join-Path $evidence "summary.json"),
        ($summary | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))
    Copy-Evidence
    if (-not $summary.passed) { throw "Isolated runtime verification failed. See $evidence" }
    Write-Host "Isolated runtime verification passed."
}
finally {
    if ($process -and -not $process.HasExited) {
        try { $process.CloseMainWindow() | Out-Null } catch {}
        if (-not $process.WaitForExit(10000)) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Copy-Evidence
    if (-not $KeepStage) {
        cmd.exe /c rmdir (Join-Path $stage "guigubahuang_Data")
        cmd.exe /c rmdir (Join-Path $stage "Mod")
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}
