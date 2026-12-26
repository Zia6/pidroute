#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif

#ifndef PublishDir
  #define PublishDir "..\artifacts\publish\win-x64"
#endif

#define MyAppName "Subflow"
#define MyAppPublisher "Subflow Open Source"
#define MyAppURL "https://zia6.github.io/subflow/"
#define MyAppExeName "Subflow.exe"

[Setup]
AppId={{8B4E3C92-51D4-4E2A-9D40-1C7A8B6F0101}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} v{#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL=https://github.com/Zia6/subflow/issues
AppUpdatesURL=https://github.com/Zia6/subflow/releases
DefaultDirName={autopf}\{#MyAppName}
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\artifacts\release
OutputBaseFilename=Subflow-Setup-v{#MyAppVersion}-x64
SetupIconFile=..\assets\branding\subflow.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
WizardSizePercent=110
CloseApplications=force
RestartApplications=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "Languages\ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
chinesesimplified.AutoStartTask=开机自动在后台托盘启动 Subflow（免 UAC 弹窗）
english.AutoStartTask=Start Subflow minimized in system tray on Windows sign-in

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\Subflow.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PublishDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PublishDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "Zero-TUN Per-App Transparent Proxy for Windows"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "Zero-TUN Per-App Transparent Proxy for Windows"

[Run]
Filename: "schtasks.exe"; Parameters: "/Create /TN ""Subflow Autostart"" /TR ""\""{app}\{#MyAppExeName}\"" --relaunch --minimized --autostart"" /SC ONLOGON /RL HIGHEST /F"; Tasks: autostart; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Parameters: "--relaunch --autostart"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--quit-existing"; Flags: runhidden waituntilterminated; RunOnceId: "StopSubflowDaemon"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""Subflow Autostart"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveSubflowAutostart"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Subflow Local Transparent Relay"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveSubflowFirewall"

[Code]
function InitializeSetup(): Boolean;
var
  ResultCode: Integer;
begin
  // Gracefully shut down any running Subflow instance before replacing files
  if FileExists(ExpandConstant('{autopf}\{#MyAppName}\{#MyAppExeName}')) then
  begin
    Exec(ExpandConstant('{autopf}\{#MyAppName}\{#MyAppExeName}'), '--quit-existing', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(400);
  end;
  Result := True;
end;
