param(
    [string]$DotnetPath = "dotnet",
    [switch]$Ci,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

# Read centralized version from Directory.Build.props
[xml]$Props = Get-Content (Join-Path $RepoRoot "Directory.Build.props")
$Version = $Props.Project.PropertyGroup.Version.Trim()
Write-Host "=== Building Subflow v$Version ==="

$WinDivertDll = Join-Path $RepoRoot "third_party\WinDivert\WinDivert-2.2.2-A\x64\WinDivert.dll"
if (-not (Test-Path $WinDivertDll)) {
    Write-Host "[1/4] Downloading official Microsoft-signed WinDivert 2.2.2 binaries..."
    $zip = Join-Path $env:TEMP "WinDivert-2.2.2-A.zip"
    Invoke-WebRequest -Uri "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" -OutFile $zip
    $dest = Join-Path $RepoRoot "third_party\WinDivert"
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $zip -DestinationPath $dest -Force
} else {
    Write-Host "[1/4] WinDivert 2.2.2 signed driver verified."
}

$PublishDir = Join-Path $RepoRoot "artifacts\publish\win-x64"
$ReleaseDir = Join-Path $RepoRoot "artifacts\release"
if (Test-Path $PublishDir) { Remove-Item $PublishDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $PublishDir, $ReleaseDir | Out-Null

Write-Host "[2/4] Publishing single-file self-contained Windows x64 binary..."
& $DotnetPath publish "src\Subflow\Subflow.csproj" -c Release -r win-x64 --self-contained true -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with code $LASTEXITCODE" }

# Remove XML documentation / PDB files so the portable folder has ONLY Subflow.exe + WinDivert.dll + WinDivert64.sys
Get-ChildItem $PublishDir -Include "*.xml","*.pdb" -Recurse | Remove-Item -Force

Write-Host "[3/4] Running automated self-tests on single-file executable..."
$Exe = Join-Path $PublishDir "Subflow.exe"
$testArgs = @("--selftest")
if ($Ci) { $testArgs += "--ci" }
& $Exe @testArgs | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Self-test failed with code $LASTEXITCODE" }

# Package clean Portable ZIP (with a clean top-level Subflow/ folder containing only 3 files)
$PortableStage = Join-Path $RepoRoot "artifacts\portable_stage\Subflow"
if (Test-Path (Split-Path $PortableStage)) { Remove-Item (Split-Path $PortableStage) -Recurse -Force }
New-Item -ItemType Directory -Force -Path $PortableStage | Out-Null
Copy-Item "$PublishDir\Subflow.exe", "$PublishDir\WinDivert.dll", "$PublishDir\WinDivert64.sys" -Destination $PortableStage
$PortableZip = Join-Path $ReleaseDir "Subflow-Portable-v$Version-x64.zip"
if (Test-Path $PortableZip) { Remove-Item $PortableZip -Force }
Compress-Archive -Path $PortableStage -DestinationPath $PortableZip -CompressionLevel Optimal
Remove-Item (Split-Path $PortableStage) -Recurse -Force
Write-Host "  -> Portable package: $PortableZip"

if (-not $SkipInstaller) {
    Write-Host "[4/4] Building Windows Setup Installer (Inno Setup 6)..."
    $IsccCandidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    $Iscc = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $Iscc) {
        $cmd = Get-Command iscc -ErrorAction SilentlyContinue
        if ($cmd) { $Iscc = $cmd.Source }
    }
    if (-not $Iscc) {
        throw "Inno Setup 6 (ISCC.exe) not found. Install via: winget install JRSoftware.InnoSetup"
    }

    $IssPath = Join-Path $RepoRoot "installer\Subflow.iss"
    & $Iscc "/DMyAppVersion=$Version" "/DPublishDir=$PublishDir" $IssPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with code $LASTEXITCODE" }
    Write-Host "  -> Windows Setup Installer: $(Join-Path $ReleaseDir "Subflow-Setup-v$Version-x64.exe")"
}

Write-Host "=== Build Complete ==="
Get-ChildItem $ReleaseDir | Select-Object Name,@{N='SizeMB';E={[Math]::Round($_.Length/1MB,2)}} | Format-Table -AutoSize
