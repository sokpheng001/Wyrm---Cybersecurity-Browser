;------------------------------------------------------------------------------
; Wyrm — installer/windows.iss
; Part of Wyrm, the privacy & security browser by ByKh R&D Group (https://bykh.org)
; Copyright (c) 2023-present ByKh R&D Group. Licensed under the MIT License (see LICENSE).
; Authors: Oda, Kwan, Kim, Lida, Naly, Buri
;------------------------------------------------------------------------------
; Inno Setup script: builds dist\Wyrm-Setup-<version>.exe from the PyInstaller folder.
;   "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" installer\windows.iss
#define AppName "Wyrm Browser"
#define AppVersion "0.2.0"
#define AppPublisher "HackPi"
#define AppExe "Wyrm.exe"

[Setup]
AppId={{6E2B1C55-8F3A-4C2E-9B7D-4A1F0D9E7C31}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppCopyright=Copyright (c) 2023-{#GetDateTimeString('yyyy', '', '')} {#AppPublisher}
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Setup
VersionInfoCopyright=Copyright (c) 2023-{#GetDateTimeString('yyyy', '', '')} {#AppPublisher}
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppVersion}
DefaultDirName={autopf}\HackPi\Wyrm Browser
DefaultGroupName=HackPi
DisableProgramGroupPage=yes
; install per-user without admin rights by default; the user can choose all-users in the dialog
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=Wyrm-Setup-{#AppVersion}
SetupIconFile=..\wyrm\assets\icon.ico
UninstallDisplayIcon={app}\{#AppExe}
; Tuned for FAST in-app updates, not the smallest download. The silent update extracts the whole app tree
; (browser + the optional ~480 MB ProjectDiscovery tools) on every build, and that extraction is the "Updating…"
; wait the user sees after clicking Update. ultra64 + solid is the slowest to decompress; lzma2/normal with a
; non-solid archive extracts markedly faster (each file is independent — no decoding the whole solid block first)
; for a modestly larger installer. Routine updates pre-download in the background, so the extra bytes are unfelt
; while the shorter install is. Touches only how the installer is packed — not the self-update/relaunch logic.
Compression=lzma2/normal
SolidCompression=no
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

; SEC-2: lock down the install tree so non-admins get Read & Execute only — no Write/Modify. This stops DLL
; planting / exe replacement (local privilege escalation / persistence) when installed to an all-users or a
; custom directory that would otherwise inherit permissive drive ACLs. The permissions are inherited by
; _internal (Qt DLLs + QtWebEngineProcess.exe). Applied when the installer runs elevated; a per-user install
; lands under the user's own profile, which is already private to that user. Verified on upgrade (re-applied).
[Dirs]
Name: "{app}"; Permissions: admins-full system-full users-readexec

; The ProjectDiscovery tools are optional (ticked by default): some antivirus products label security tools
; such as naabu/nuclei "HackTool", so users can still install the browser without them. Silent updates keep
; whatever the user chose last time (Inno remembers the selected components).
[Types]
Name: "full"; Description: "Full installation (browser + security tools)"
Name: "compact"; Description: "Browser only"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Components]
Name: "main"; Description: "Wyrm Browser"; Types: full compact custom; Flags: fixed
Name: "tools"; Description: "ProjectDiscovery security tools (nuclei, katana, subfinder, httpx, naabu, ...) — about 480 MB"; Types: full

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\Wyrm\*"; DestDir: "{app}"; Excludes: "\_internal\wyrm\bin"; Components: main; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\Wyrm\_internal\wyrm\bin\*"; DestDir: "{app}\_internal\wyrm\bin"; Components: tools; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

[InstallDelete]
; "Browser only" chosen on an update: remove tools installed earlier
Type: filesandordirs; Name: "{app}\_internal\wyrm\bin"; Components: not tools

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var rc: Integer;
begin
  // In-app update "Restart now" runs Setup silently with /RELAUNCH, to start the new version. Doing the relaunch
  // here with ShellExec is more reliable than a [Run] nowait entry, which did not start the app on some machines
  // (the browser updated but never reopened). ewNoWait so Setup doesn't wait on the browser. ("Later" installs on
  // close WITHOUT /RELAUNCH, so nothing starts here.)
  if (CurStep = ssPostInstall) and WizardSilent and (Pos('/RELAUNCH', Uppercase(GetCmdTail)) > 0) then
    ShellExec('open', ExpandConstant('{app}\{#AppExe}'), '', ExpandConstant('{app}'), SW_SHOWNORMAL, ewNoWait, rc);
end;
