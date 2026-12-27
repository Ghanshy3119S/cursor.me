; Inno Setup 6 installer script for cursor.me (Early Beta)
; Outputs cursor.me-Setup.exe directly at project root (no nested subfolder!).

#define MyAppName "cursor.me"
#define MyAppVersion "1.0.0-beta.1"
#define MyAppPublisher "ghanshyamnishad.me"
#define MyAppURL "https://ghanshyamnishad.me/tools/cursor.me"
#define MyAppExeName "cursor.me.exe"
#ifndef MyAppExeSource
  #define MyAppExeSource "..\cursor.me.exe"
#endif

[Setup]
AppId={{8D6E1B4E-3A2C-4E1A-9C7D-5B2F1E8A4C90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion} (Early Beta)
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL=https://github.com/Ghanshy3119S/cursor.me/releases
AppCopyright=Copyright (c) 2026 ghanshyamnishad.me. All rights reserved.
VersionInfoVersion=1.0.0.1
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=cursor.me Setup — Living Cursor Security (Early Beta)
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion=1.0.0.1
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoCopyright=Copyright (c) 2026 ghanshyamnishad.me. All rights reserved.
LicenseFile=..\LICENSE_TERMS.txt
InfoAfterFile=..\CHANGELOG.md
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..
OutputBaseFilename=cursor.me-Setup
SetupIconFile=..\cursor_me\cursor_me.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "installtheme"; Description: "Auto-install MacOS Pack cursor theme (credits: jimmyxd2, antiden, mac-cursors.netlify.app)"; GroupDescription: "Cursor theme:"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Additional icons:"; Flags: checkedonce
Name: "startup"; Description: "Start cursor.me silently in the tray on Windows sign-in"; GroupDescription: "Startup:"

[Files]
Source: "{#MyAppExeSource}"; DestDir: "{app}"; DestName: "{#MyAppExeName}"; Flags: ignoreversion
Source: "..\LICENSE_TERMS.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\macos_cursors\*"; DestDir: "{app}\themes\MacOS-Pack"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Terms & Conditions"; Filename: "{app}\LICENSE_TERMS.txt"
Name: "{group}\Third-Party Credits"; Filename: "{app}\THIRD_PARTY_NOTICES.txt"
Name: "{group}\Install MacOS Pack Cursors"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-theme"
Name: "{group}\Restore Previous Cursors"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--restore-theme"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{commonstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--tray"; Tasks: startup

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--install-theme"; Flags: runhidden waituntilterminated; Tasks: installtheme
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName} ({#MyAppVersion})"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--restore-theme"; Flags: runhidden; RunOnceId: "RestorePreviousCursorTheme"
