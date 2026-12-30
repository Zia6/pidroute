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
$programs = [Environment]::GetFolderPath('CommonPrograms')
$arguments = @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/NOCLOSEAPPLICATIONS",
    '/MERGETASKS="!desktopicon,!autostart,!autocheckupdates"', ('/DIR="{0}"' -f $target))

function Invoke-PidRouteSetupCheck([ValidateSet("Fresh","Upgrade","Busy","Live")][string] $Mode) {
    $event = $null
    $marker = $null
    try {
        if ($Mode -in "Upgrade","Busy") {
            # Model the old application's public shutdown handshake. We do not
            # start the router, change the firewall or stop any driver.
            $created = $false
            $marker = [Threading.Mutex]::new($false, 'Local\Subflow_SingleInstance_Mutex', [ref]$created)
            if (!$created) { throw "An unexpected application instance exists." }
            $event = [Threading.EventWaitHandle]::new($false, 'AutoReset', 'Local\Subflow_Shutdown_Event', [ref]$created)
            if (!$created) { throw "An unexpected shutdown event exists." }
        }
        $params = if ($Mode -eq "Live") { $arguments + @('/AUTOLAUNCH','/KEEPSTOPPED') } else { $arguments }
        $process = Start-Process -FilePath $setup[0].FullName -ArgumentList $params -PassThru -WindowStyle Hidden
        if ($event) {
            if (!$event.WaitOne(30000)) { throw "Installer did not request a normal exit." }
            if ($Mode -eq "Upgrade") { $marker.Dispose(); $marker = $null }
        }
        if (!$process.WaitForExit(60000)) { throw "Installer timeout." }
        if ($Mode -eq "Busy") {
            if ($process.ExitCode -ne 7) { throw "Expected a PrepareToInstall refusal, got $($process.ExitCode)." }
        } elseif ($process.ExitCode -ne 0) { throw "Setup failed with $($process.ExitCode)." }
        if ((Get-FileHash -LiteralPath $exe).Hash -ne $expected) { throw "Installed image mismatch." }
        $links = @(Get-ChildItem -LiteralPath $programs -Filter 'PidRoute - *.lnk' -File)
        if ($links.Count -ne 1) { throw "Expected a single rule management shortcut." }
        $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($links[0].FullName)
        if ($shortcut.TargetPath -ne $exe -or $shortcut.Arguments -ne '--manage') {
            throw "Unexpected start menu management command."
        }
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

# The installed, real desktop must reach its first WebView2 state read without
# starting the network engine. A silent update must restore that paused state.
function Wait-PidRoutePausedWindow([int] $PreviousId = -1) {
    $log = Join-Path ([Environment]::GetFolderPath("LocalApplicationData")) "PidRoute\logs\pidroute.log"
    $deadline = [DateTime]::UtcNow.AddSeconds(35)
    do {
        $candidate = Get-Process -Name PidRoute -ErrorAction SilentlyContinue |
            Where-Object { $_.Id -ne $PreviousId -and $_.Path -eq $exe } | Select-Object -First 1
        if ($candidate -and (Test-Path -LiteralPath $log)) {
            $line = "Desktop ready (PID=$($candidate.Id), Routing=False)"
            if (Select-String -LiteralPath $log -SimpleMatch $line -Quiet) { return $candidate }
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 6 | Out-Host }
    throw "The installed desktop did not become ready in paused mode."
}

$desktop = Start-Process -FilePath $exe -ArgumentList '--manage' -PassThru -WindowStyle Hidden
try {
    if ((Wait-PidRoutePausedWindow).Id -ne $desktop.Id) { throw "Unexpected desktop instance." }
    $settingsPath = Join-Path ([Environment]::GetFolderPath("ApplicationData")) 'PidRoute\settings.json'
    $fresh = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
    if ($fresh.autoStartEngine -ne $false -or $null -eq $fresh.proxies -or
        $fresh.proxies.Count -ne 0 -or $fresh.defaultProxyId -or $fresh.profiles.Count -ne 1) {
        throw "Fresh desktop must start paused with one profile and no assumed proxy."
    }
    $before = (Get-FileHash -LiteralPath $settingsPath).Hash
    $example = Join-Path $root 'examples\route-checks.settings.json'
    $report = & $exe --check-routes --settings $example | Out-String
    if ($LASTEXITCODE -ne 0 -or ($report | ConvertFrom-Json).passed -ne 3 -or $desktop.HasExited -or
        $before -ne (Get-FileHash -LiteralPath $settingsPath).Hash) {
        throw "The installed CLI must finish independently without mutating desktop settings."
    }
    Write-Output "[PASS] Windows installer clean first run and independent CLI"
    $duplicate = Start-Process -FilePath $exe -ArgumentList '--manage' -PassThru -WindowStyle Hidden
    if (!$duplicate.WaitForExit(10000) -or $duplicate.ExitCode -ne 0 -or $desktop.HasExited) {
        throw "Management shortcut did not reuse the running desktop."
    }
    Write-Output "[PASS] Windows installer management window and duplicate"
    Invoke-PidRouteSetupCheck Live
    if (!$desktop.WaitForExit(10000) -or $desktop.ExitCode -ne 0) { throw "Original desktop did not exit cleanly." }
    $desktop = Wait-PidRoutePausedWindow -PreviousId $desktop.Id
    Write-Output "[PASS] Windows installer paused restart"
}
finally {
    if (Get-Process -Name PidRoute -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }) {
        $close = Start-Process -FilePath $exe -ArgumentList '--quit-existing' -PassThru -WindowStyle Hidden
        if (!$close.WaitForExit(10000) -or !$desktop.WaitForExit(15000)) { throw "Desktop shutdown timed out." }
    }
}

$uninstall = Join-Path $target 'unins000.exe'
$process = Start-Process -FilePath $uninstall -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -PassThru -WindowStyle Hidden
if (!$process.WaitForExit(45000) -or $process.ExitCode -ne 0 -or (Test-Path -LiteralPath $exe)) {
    throw "Uninstall did not complete cleanly."
}
if (Get-ChildItem -LiteralPath $programs -Filter 'PidRoute - *.lnk' -File) {
    throw "Rule management shortcut survived uninstall."
}
Write-Output "[PASS] Windows installer Uninstall"
