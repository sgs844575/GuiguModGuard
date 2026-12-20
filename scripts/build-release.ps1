param(
    [string]$GameRoot = "E:\SteamLibrary\steamapps\common\鬼谷八荒",
    [string]$Configuration = "Release"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$Root = Split-Path -Parent $PSScriptRoot
$Solution = Join-Path $Root "GuiguModGuard.slnx"
$ReleaseRoot = Join-Path $Root "release"
$Version = "1.0.0"
$PackageDirectory = Join-Path $ReleaseRoot "GuiguModGuard-$Version-win-x64"
$ArchivePath = Join-Path $ReleaseRoot "GuiguModGuard-$Version-win-x64.zip"

Write-Host "==> Restore"
dotnet restore $Solution
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Build runtime mod and desktop"
dotnet build $Solution -c $Configuration --no-restore --nologo "-p:GameRoot=$GameRoot"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Run tests"
dotnet test (Join-Path $Root "tests\GuiguModGuard.Tests\GuiguModGuard.Tests.csproj") -c $Configuration --no-build --no-restore --nologo
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Publish self-contained desktop"
if (Test-Path $PackageDirectory) {
    Remove-Item -LiteralPath $PackageDirectory -Recurse -Force
}
dotnet publish (Join-Path $Root "src\GuiguModGuard.Desktop\GuiguModGuard.Desktop.csproj") `
    -c $Configuration --no-build --no-restore --nologo -o $PackageDirectory
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Bundle net472 runtime mod"
$RuntimeModDirectory = Join-Path $PackageDirectory "RuntimeMod"
New-Item -ItemType Directory -Path $RuntimeModDirectory -Force | Out-Null
$RuntimeOutput = Join-Path $Root "src\GuiguModGuard.Runtime\bin\$Configuration\net472"
Copy-Item -Path (Join-Path $RuntimeOutput "*.dll") -Destination $RuntimeModDirectory

Copy-Item -LiteralPath (Join-Path $Root "README.md") -Destination $PackageDirectory
Copy-Item -LiteralPath (Join-Path $Root "LICENSE") -Destination $PackageDirectory
Copy-Item -LiteralPath (Join-Path $Root "docs") -Destination $PackageDirectory -Recurse

Write-Host "==> Write checksums"
$checksumLines = Get-ChildItem -LiteralPath $PackageDirectory -Recurse -File |
    Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        $relative = $_.FullName.Substring($PackageDirectory.Length + 1)
        "$hash  $relative"
    }
Set-Content -LiteralPath (Join-Path $PackageDirectory "SHA256SUMS.txt") -Value $checksumLines -Encoding UTF8

if (Test-Path $ArchivePath) {
    Remove-Item -LiteralPath $ArchivePath -Force
}
Compress-Archive -Path $PackageDirectory -DestinationPath $ArchivePath -CompressionLevel Optimal

Write-Host ""
Write-Host "Package: $PackageDirectory"
Write-Host "Archive: $ArchivePath"
Write-Host "Game root used for build references: $GameRoot"
Write-Host "No MOD was executed. The installer places GuiguModGuard.Runtime.dll in Mods and its dependencies in UserLibs."
