#ifndef MyAppVersion
  #define MyAppVersion "0.23.0"
#endif

#ifndef PublishDir
  #define PublishDir "..\artifacts\publish\win-x64"
#endif

#define MyAppName "PidRoute"
#define MyAppPublisher "PidRoute Open Source"
#define MyAppURL "https://zia6.github.io/pidroute/"
#define MyAppExeName "PidRoute.exe"
#define WinDivertDllSha256 "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
#define WinDivertSysSha256 "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"

[Setup]
; Keep the AppId GUID so upgrades reuse the existing installation and uninstall log.
AppId={{8B4E3C92-51D4-4E2A-9D40-1C7A8B6F0101}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://github.com/Zia6/pidroute/issues
AppUpdatesURL=https://github.com/Zia6/pidroute/releases
DefaultDirName={autopf}\{#MyAppName}
UsePreviousAppDir=yes
; Keep task names stable and restore prior selections, including during silent upgrades.
UsePreviousTasks=yes
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\artifacts\release
OutputBaseFilename=PidRoute-Setup-v{#MyAppVersion}-x64
SetupIconFile=..\assets\branding\pidroute.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
WizardSizePercent=110
CloseApplications=no
CloseApplicationsFilter=PidRoute.exe,Subflow.exe
RestartApplications=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
chinesesimplified.ManageRules=仅管理规则
english.ManageRules=Manage rules
chinesesimplified.AutoStartTask=登录时在托盘打开 PidRoute（是否开启分流由应用设置决定）
chinesesimplified.StillRunning=PidRoute 尚未正常退出。请从托盘退出 PidRoute 后重试。
english.StillRunning=PidRoute is still running. Exit PidRoute from its tray menu and retry.
english.AutoStartTask=Open PidRoute in the tray at sign-in (routing follows app settings)
chinesesimplified.AutoUpdateTask=启动时自动检查 GitHub 新版本推送
english.AutoUpdateTask=Automatically check GitHub Releases for updates on startup

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autocheckupdates"; Description: "{cm:AutoUpdateTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\PidRoute.exe"; DestDir: "{app}"; Flags: ignoreversion
; Skip rewriting WinDivert64.sys / WinDivert.dll when the exact SHA-256-verified Microsoft-signed driver is already on disk,
; completely preventing Windows kernel driver lock failures during PidRoute app upgrades!
Source: "{#PublishDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion restartreplace uninsrestartdelete; Check: ShouldWriteDriverFile('{app}\WinDivert.dll', '{#WinDivertDllSha256}')
Source: "{#PublishDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion restartreplace uninsrestartdelete; Check: ShouldWriteDriverFile('{app}\WinDivert64.sys', '{#WinDivertSysSha256}')
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; Remove legacy files before [Files]/[Icons] installs their renamed replacements.
Type: files; Name: "{app}\Subflow.exe"
Type: files; Name: "{autoprograms}\Subflow.lnk"
Type: files; Name: "{autodesktop}\Subflow.lnk"

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "Zero-TUN Per-App Transparent Proxy for Windows"
Name: "{autoprograms}\{#MyAppName} - {cm:ManageRules}"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--manage"; Comment: "{cm:ManageRules}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "Zero-TUN Per-App Transparent Proxy for Windows"

[Run]
; Retire legacy OS registrations; UsePreviousTasks preserves the user's autostart selection.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Subflow Autostart"" /F"; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Subflow Local Transparent Relay"""; Flags: runhidden waituntilterminated
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /TN ""PidRoute Autostart"" /TR ""\""{app}\{#MyAppExeName}\"" --relaunch --minimized"" /SC ONLOGON /RL HIGHEST /F"; Tasks: autostart; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Parameters: "--relaunch --enable-update-check"; Tasks: autocheckupdates; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Parameters: "--relaunch"; Tasks: not autocheckupdates; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Keep the original RunOnceId so uninstall skips the stale legacy executable command.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--quit-existing"; Flags: runhidden waituntilterminated; RunOnceId: "StopSubflowDaemon"
; Supersede the old uninstall log entry with a read-only query. Other programs
; can still be using the shared WinDivert service when PidRoute is uninstalled.
Filename: "{sys}\sc.exe"; Parameters: "query WinDivert"; Flags: runhidden waituntilterminated; RunOnceId: "StopWinDivertKernelService"
; Keep the original RunOnceId so this command supersedes stale task-removal log entries.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""PidRoute Autostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveSubflowAutostart"
; Keep the original RunOnceId so this command supersedes stale firewall-removal log entries.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""PidRoute Local Transparent Relay"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveSubflowFirewall"
; Also clean legacy registrations if any survived an earlier upgrade.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Subflow Autostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveLegacyAutostart"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Subflow Local Transparent Relay"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveLegacyFirewall"

[Code]
function ShouldWriteDriverFile(TargetPath, ExpectedSha256Lower: String): Boolean;
var
  ExpandedPath: String;
  ActualHash: String;
begin
  ExpandedPath := ExpandConstant(TargetPath);
  if not FileExists(ExpandedPath) then
  begin
    Result := True;
    Exit;
  end;

  try
    ActualHash := Lowercase(GetSHA256OfFile(ExpandedPath));
    Result := (ActualHash <> ExpectedSha256Lower);
  except
    Result := True;
  end;
end;

function HasCmdLineSwitch(SwitchName: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), SwitchName) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function OpenShutdownEvent(Access: LongWord; Inherit: Boolean; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SignalShutdown(EventHandle: THandle): Boolean;
  external 'SetEvent@kernel32.dll stdcall';
function ReleaseEvent(EventHandle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  EventHandle: THandle;
  I: Integer;
begin
  // Merely opening or cancelling Setup must leave the running app alone.
  // Signal only our app in this session. Do not run a prior binary, kill
  // unrelated processes by name, or stop a system-wide driver.
  Result := '';
  if not CheckForMutexes('Local\Subflow_SingleInstance_Mutex') then Exit;

  for I := 1 to 100 do
  begin
    EventHandle := OpenShutdownEvent(2, False, 'Local\Subflow_Shutdown_Event');
    if EventHandle <> 0 then
    begin
      SignalShutdown(EventHandle);
      ReleaseEvent(EventHandle);
    end;
    Sleep(100);
    if not CheckForMutexes('Local\Subflow_SingleInstance_Mutex') then Exit;
  end;
  Result := CustomMessage('StillRunning');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  // Relaunch PidRoute automatically after silent 1-click in-app self-upgrade
  if (CurStep = ssPostInstall) and WizardSilent() and HasCmdLineSwitch('/AUTOLAUNCH') then
  begin
    if HasCmdLineSwitch('/KEEPSTOPPED') then
      Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--relaunch --keep-stopped', '', SW_SHOWNORMAL, ewNoWait, ResultCode)
    else
      Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--relaunch --autostart', '', SW_SHOWNORMAL, ewNoWait, ResultCode);
  end;
end;
