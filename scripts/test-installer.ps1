# Run only in the disposable, elevated windows-latest environment. This script
# is intentionally separate from the normal local build and self-test entrypoints.
$ErrorActionPreference = "Stop"
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or !$env:RUNNER_TEMP) {
    throw "Installer integration tests require a GitHub-hosted Windows runner."
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "The test runner is not already elevated."
}
$registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8B4E3C92-51D4-4E2A-9D40-1C7A8B6F0101}_is1'
if ((Test-Path -LiteralPath $registration) -or (Get-Process -Name PidRoute,Subflow -ErrorAction SilentlyContinue)) {
    throw "Expected a clean Windows runner."
}
$root = Split-Path -Parent $PSScriptRoot
$setup = @(Get-ChildItem (Join-Path $root 'artifacts\release') -Filter 'PidRoute-Setup-*-x64.exe' -File)
if ($setup.Count -ne 1) { throw "Expected one built installer." }
$target = Join-Path $env:RUNNER_TEMP ("PidRoute integration " + [Guid]::NewGuid().ToString("N"))
$exe = Join-Path $target "PidRoute.exe"
$expected = (Get-FileHash -LiteralPath (Join-Path $root "artifacts\publish\win-x64\PidRoute.exe")).Hash
$arguments = @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOCLOSEAPPLICATIONS",
    '/MERGETASKS="!desktopicon,!autostart,!autocheckupdates"', ('/DIR="{0}"' -f $target))

function Invoke-PidRouteSetupCheck([ValidateSet("Fresh","Upgrade","Busy")][string] $Mode) {
    $event = $null
    $marker = $null
    try {
        if ($Mode -ne "Fresh") {
            # Model the old application's public shutdown handshake. We do not
            # start the router, change the firewall or stop any driver.
            $created = $false
            $marker = [Threading.Mutex]::new($false, 'Local\Subflow_SingleInstance_Mutex', [ref]$created)
            if (!$created) { throw "An unexpected application instance exists." }
            $event = [Threading.EventWaitHandle]::new($false, 'AutoReset', 'Local\Subflow_Shutdown_Event', [ref]$created)
            if (!$created) { throw "An unexpected shutdown event exists." }
        }
        $process = Start-Process -FilePath $setup[0].FullName -ArgumentList $arguments -PassThru -WindowStyle Hidden
        if ($event) {
            if (!$event.WaitOne(30000)) { throw "Installer did not request a normal exit." }
            if ($Mode -eq "Upgrade") { $marker.Dispose(); $marker = $null }
        }
        if (!$process.WaitForExit(60000)) { throw "Installer timeout." }
        if ($Mode -eq "Busy") {
            if ($process.ExitCode -ne 7) { throw "Expected a PrepareToInstall refusal, got $($process.ExitCode)." }
        } elseif ($process.ExitCode -ne 0) { throw "Setup failed with $($process.ExitCode)." }
        if ((Get-FileHash -LiteralPath $exe).Hash -ne $expected) { throw "Installed image mismatch." }
        Write-Output "[PASS] Windows installer $Mode"
    }
    finally {
        if ($marker) { $marker.Dispose() }
        if ($event) { $event.Dispose() }
    }
}

Invoke-PidRouteSetupCheck Fresh
# Readers may keep an unchanged shared driver open during an upgrade.
$driver = [IO.File]::OpenRead((Join-Path $target 'WinDivert64.sys'))
try {
    Invoke-PidRouteSetupCheck Upgrade
    Invoke-PidRouteSetupCheck Busy
}
finally { $driver.Dispose() }

$uninstall = Join-Path $target 'unins000.exe'
$process = Start-Process -FilePath $uninstall -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -PassThru -WindowStyle Hidden
if (!$process.WaitForExit(45000) -or $process.ExitCode -ne 0 -or (Test-Path -LiteralPath $exe)) {
    throw "Uninstall did not complete cleanly."
}
Write-Output "[PASS] Windows installer Uninstall"
