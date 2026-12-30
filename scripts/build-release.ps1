param(
    [string]$DotnetPath = "dotnet",
    [switch]$Ci,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

# Pinned SHA-256 digests of official Microsoft-signed WinDivert 2.2.2-A x64 binaries
$ExpectedWinDivertDllSha256 = "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2"
$ExpectedWinDivertSysSha256 = "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2"

[xml]$Props = Get-Content (Join-Path $RepoRoot "Directory.Build.props")
$Version = $Props.Project.PropertyGroup.Version.Trim()
Write-Host "=== Building PidRoute v$Version ==="

$WinDivertDll = Join-Path $RepoRoot "third_party\WinDivert\WinDivert-2.2.2-A\x64\WinDivert.dll"
$WinDivertSys = Join-Path $RepoRoot "third_party\WinDivert\WinDivert-2.2.2-A\x64\WinDivert64.sys"
if (-not (Test-Path $WinDivertDll) -or -not (Test-Path $WinDivertSys)) {
    Write-Host "[1/4] Downloading official Microsoft-signed WinDivert 2.2.2 binaries..."
    $zip = Join-Path $env:TEMP "WinDivert-2.2.2-A.zip"
    Invoke-WebRequest -Uri "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip" -OutFile $zip
    $dest = Join-Path $RepoRoot "third_party\WinDivert"
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $zip -DestinationPath $dest -Force
}

$actualDllHash = (Get-FileHash $WinDivertDll -Algorithm SHA256).Hash.ToUpperInvariant()
$actualSysHash = (Get-FileHash $WinDivertSys -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualDllHash -ne $ExpectedWinDivertDllSha256 -or $actualSysHash -ne $ExpectedWinDivertSysSha256) {
    throw "WinDivert 2.2.2 SHA-256 verification failed! DLL=$actualDllHash SYS=$actualSysHash"
}
Write-Host "[1/4] WinDivert 2.2.2 SHA-256 integrity verified."

$PublishDir = Join-Path $RepoRoot "artifacts\publish\win-x64"
$ReleaseDir = Join-Path $RepoRoot "artifacts\release"
if (Test-Path $PublishDir) { Remove-Item $PublishDir -Recurse -Force }
if (Test-Path $ReleaseDir) { Remove-Item $ReleaseDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $PublishDir, $ReleaseDir | Out-Null

Write-Host "[2/4] Publishing single-file self-contained Windows x64 binary..."
& $DotnetPath publish "src\PidRoute\PidRoute.csproj" -c Release -r win-x64 --self-contained true -o $PublishDir
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with code $LASTEXITCODE" }

Get-ChildItem $PublishDir -Include "*.xml","*.pdb" -Recurse | Remove-Item -Force

Write-Host "[3/4] Running automated regression & self-test suite..."
$Exe = Join-Path $PublishDir "PidRoute.exe"
$testArgs = @("--selftest")
if ($Ci) { $testArgs += "--ci" }
& $Exe @testArgs | Out-Host
if ($LASTEXITCODE -ne 0) { throw "Self-test suite failed with code $LASTEXITCODE" }

$Example = Join-Path $RepoRoot "examples\route-checks.settings.json"
$Report = & $Exe --check-routes --settings $Example | Out-String
if ($LASTEXITCODE -ne 0) { throw "Offline route checks exited with code $LASTEXITCODE" }
$Summary = $Report | ConvertFrom-Json
if ($Summary.total -ne 3 -or $Summary.passed -ne 3 -or $Report -match 'github\.com|git-remote-https|192\.0\.2\.7') {
    throw "Packaged CLI returned an incorrect or unredacted summary."
}
Write-Host "[PASS] Packaged offline route checks (3/3)"

$PortableStage = Join-Path $RepoRoot "artifacts\portable_stage\PidRoute"
if (Test-Path (Split-Path $PortableStage)) { Remove-Item (Split-Path $PortableStage) -Recurse -Force }
New-Item -ItemType Directory -Force -Path $PortableStage | Out-Null
Copy-Item "$PublishDir\PidRoute.exe", "$PublishDir\WinDivert.dll", "$PublishDir\WinDivert64.sys", "$RepoRoot\LICENSE", "$RepoRoot\THIRD_PARTY_NOTICES.md" -Destination $PortableStage
$PortableZip = Join-Path $ReleaseDir "PidRoute-Portable-v$Version-x64.zip"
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

    $IssPath = Join-Path $RepoRoot "installer\PidRoute.iss"
    & $Iscc "/DMyAppVersion=$Version" "/DPublishDir=$PublishDir" $IssPath | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with code $LASTEXITCODE" }
    Write-Host "  -> Windows Setup Installer: $(Join-Path $ReleaseDir "PidRoute-Setup-v$Version-x64.exe")"
}

Write-Host "=== Build Complete ==="
Get-ChildItem $ReleaseDir | Select-Object Name,@{N='SizeMB';E={[Math]::Round($_.Length/1MB,2)}} | Format-Table -AutoSize
