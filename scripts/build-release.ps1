param(
    [string]$DotnetPath = "dotnet",
    [string]$OutputDir = "release\Subflow-win-x64",
    [switch]$Ci
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$WinDivertDll = Join-Path $RepoRoot "third_party\WinDivert\WinDivert-2.2.2-A\x64\WinDivert.dll"
if (-not (Test-Path $WinDivertDll)) {
    Write-Host "[1/3] Downloading official WinDivert 2.2.2 signed binaries..."
    $zip = Join-Path $env:TEMP "WinDivert-2.2.2-A.zip"
    Invoke-WebRequest -Uri "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" -OutFile $zip
    $dest = Join-Path $RepoRoot "third_party\WinDivert"
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $zip -DestinationPath $dest -Force
} else {
    Write-Host "[1/3] WinDivert 2.2.2 already present."
}

Write-Host "[2/3] Publishing standalone win-x64 release..."
& $DotnetPath publish -c Release -r win-x64 --self-contained true -o $OutputDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with code $LASTEXITCODE" }

Write-Host "[3/3] Running automated self-tests..."
$Exe = Join-Path $RepoRoot "$OutputDir\Subflow.exe"
$testArgs = @("--selftest")
if ($Ci) { $testArgs += "--ci" }
& $Exe @testArgs | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Self-test failed with code $LASTEXITCODE" }

Write-Host "Release ready at: $(Join-Path $RepoRoot $OutputDir)"
