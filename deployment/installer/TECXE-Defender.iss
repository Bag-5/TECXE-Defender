; TECXE-Defender desktop installer - Inno Setup 6
; Output: C:\Users\Bag-5\Downloads\TECXE-Defender-Setup-0.1.0.exe
; Ships the desktop console; services are installed separately with
; deployment\windows\install-services.ps1. Does NOT bundle secrets.

#define MyAppName "TECXE-Defender"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "TECXE"
#define MyAppExeName "tecxe-defender-desktop.exe"
#define RepoRoot "C:\Users\Bag-5\Desktop\TECXE-Defender"

[Setup]
AppId={{8E4B2F61-TECX-EDEF-0001-000000000001}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\TECXE-Defender
DefaultGroupName=TECXE-Defender
DisableProgramGroupPage=yes
OutputDir=C:\Users\Bag-5\Downloads
OutputBaseFilename=TECXE-Defender-Setup-{#MyAppVersion}
SetupIconFile={#RepoRoot}\docs\brand\icon.ico
WizardImageFile={#RepoRoot}\docs\brand\installer-banner.bmp
WizardSmallImageFile={#RepoRoot}\docs\brand\installer-small.bmp
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion=0.1.0
VersionInfoDescription=TECXE-Defender desktop console installer

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "startupicon"; Description: "Start TECXE-Defender at Windows login"; GroupDescription: "Additional shortcuts:"

[Files]
Source: "{#RepoRoot}\desktop\tauri\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\docs\brand\icon.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\TECXE-Defender"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\TECXE-Defender"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{autostartup}\TECXE-Defender"; Filename: "{app}\{#MyAppExeName}"; Tasks: startupicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch TECXE-Defender"; Flags: nowait postinstall shellexec skipifsilent

[UninstallRun]
; The uninstaller removes the desktop app only; services and data are managed
; by uninstall-services.ps1 so evidence and configuration are never lost.
