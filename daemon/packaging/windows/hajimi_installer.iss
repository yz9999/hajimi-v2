; Inno Setup Script for Hajimi Desktop (Windows x64)
; Automatically bundles Flutter UI + Pure-Rust 18-Protocol Core + Windows SCM Daemon + Wintun

#define MyAppName "Hajimi Desktop"
#define MyAppVersion "0.5.0"
#define MyAppPublisher "Hajimi Open Source"
#define MyAppExeName "hajimi_desktop_ui.exe"

[Setup]
AppId={{8D4F69C2-1A71-4B99-9E5A-CA7F5018A2B1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Hajimi
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\..\release-installer
OutputBaseFilename=Hajimi-Desktop-Setup-x64
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\..\..\release-bundle\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\hajimi-daemon.exe"; Parameters: "--install-service"; StatusMsg: "Registering Hajimi Windows Privilege & Wintun Service..."; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\hajimi-daemon.exe"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallHajimiService"
