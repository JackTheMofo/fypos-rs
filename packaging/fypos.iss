; Minimal Inno Setup script for packaging FYPOS as FYPOS-Setup.exe.
; Build on Windows with: iscc packaging\fypos.iss

#define AppName "FYPOS"
#define AppVersion "1.0.0"
#define AppPublisher "FYPOS"
#define DaemonExe "fypos-daemon.exe"
#define UiExe "fypos-ui.exe"

[Setup]
AppId={{8F6D6E4A-2B9A-4D7E-A7B8-3F0F9A1C5D2E}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
OutputBaseFilename=FYPOS-Setup
Compression=lzma2
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=..\crates\fypos-ui\assets\fypos.ico
UninstallDisplayIcon={app}\{#UiExe}

[Files]
Source: "..\target\release\{#DaemonExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\{#UiExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\specs\decoys.toml"; DestDir: "{app}\specs"; Flags: ignoreversion
Source: "..\specs\whitelist.toml"; DestDir: "{app}\specs"; Flags: ignoreversion
Source: "..\crates\fypos-ui\assets\fypos.ico"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\FYPOS"
Name: "{commonappdata}\FYPOS\quarantine"

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#UiExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#UiExe}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "schtasks.exe"; Parameters: "/Create /TN ""FYPOS"" /SC ONLOGON /RL HIGHEST /TR ""\""{app}\{#DaemonExe}\"" --daemon"" /F"; Flags: runhidden waituntilterminated; StatusMsg: "Registering FYPOS elevated startup task..."
Filename: "{app}\{#UiExe}"; Description: "Launch FYPOS"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""FYPOS"" /F"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "stop FYPOS"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "delete FYPOS"; Flags: runhidden waituntilterminated
