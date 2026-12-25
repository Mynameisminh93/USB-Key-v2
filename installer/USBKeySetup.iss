; Inno Setup Script for USB-Key Security System v2.1
; Produces dist/installer/USB-Key-Setup.exe

#define MyAppName "USB-Key Security System"
#define MyAppVersion "2.1.0"
#define MyAppPublisher "USB-Key Project"
#define MyAppExeName "USB-Key.exe"
#define MyDashboardExeName "USB-Key-Dashboard.exe"
#define MyConfigExeName "USB-Key-Config.exe"

[Setup]
AppId={{8F5E3B9A-6C4D-4F11-B839-22A4C70A91E2}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\USB-Key
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir=..\dist\installer
OutputBaseFilename=USB-Key-Setup
SetupIconFile=..\icon.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "Start USB-Key monitor automatically when Windows starts"; GroupDescription: "Startup Options:"
Name: "winservice"; Description: "Register hardened Windows Service (requires Admin privileges)"; GroupDescription: "Hardening Options:"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\{#MyDashboardExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\{#MyConfigExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\USB-Key Dashboard"; Filename: "{app}\{#MyDashboardExeName}"; IconFilename: "{app}\icon.ico"
Name: "{group}\USB-Key Background Monitor"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\icon.ico"
Name: "{group}\USB-Key CLI Configuration"; Filename: "{app}\{#MyConfigExeName}"; IconFilename: "{app}\icon.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\USB-Key Dashboard"; Filename: "{app}\{#MyDashboardExeName}"; IconFilename: "{app}\icon.ico"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "USBKeySecurity"; ValueData: """{app}\{#MyAppExeName}"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "sc.exe"; Parameters: "create USBKeySecurityService binPath= ""\""{app}\{#MyAppExeName}\"" --headless"" start= auto DisplayName= ""USB-Key Security Service"""; Flags: runhidden; Tasks: winservice
Filename: "{app}\{#MyDashboardExeName}"; Description: "Launch USB-Key Dashboard now"; Flags: nowait postinstall skipifsilent

[Code]
procedure CurStepChanged(CurStep: TSetupStep);
var
  ErrorCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    if (not FileExists('C:\Program Files\VeraCrypt\VeraCrypt.exe')) and
       (not FileExists('C:\Program Files (x86)\VeraCrypt\VeraCrypt.exe')) then
    begin
      if MsgBox('VeraCrypt was not detected on this PC. VeraCrypt is required for 256-character encrypted USB containers. Open the VeraCrypt GitHub releases page now?', mbConfirmation, MB_YESNO) = IDYES then
      begin
        ShellExec('open', 'https://github.com/veracrypt/VeraCrypt/releases', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
      end;
    end;
  end;
end;
