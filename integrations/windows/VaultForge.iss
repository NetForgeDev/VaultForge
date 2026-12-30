#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{8D6E4A2F-5C31-4B9E-A8C2-7F1B9D3E6A40}
AppName=VaultForge
AppVersion={#AppVersion}
AppPublisher=NetForgeDev
AppPublisherURL=https://github.com/NetForgeDev/VaultForge
AppSupportURL=https://github.com/NetForgeDev/VaultForge/issues
AppUpdatesURL=https://github.com/NetForgeDev/VaultForge/releases
DefaultDirName={localappdata}\Programs\VaultForge
DefaultGroupName=VaultForge
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\dist
OutputBaseFilename=VaultForge-{#AppVersion}-windows-x86_64-setup
SetupIconFile=..\..\assets\vaultforge-app.ico
UninstallDisplayIcon={app}\VaultForge.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\..\LICENSE
CloseApplications=yes
CloseApplicationsFilter=VaultForge.exe
RestartApplications=yes

[Tasks]
Name: "contextmenu"; Description: "Add VaultForge to the right-click context menu and register .vfg files"; GroupDescription: "Windows Integration:"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\..\target\release\VaultForge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\*"; DestDir: "{app}\assets"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\VaultForge"; Filename: "{app}\VaultForge.exe"
Name: "{autodesktop}\VaultForge"; Filename: "{app}\VaultForge.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\VaultForge.exe"; Parameters: "--register"; Tasks: contextmenu; Flags: runhidden waituntilterminated
Filename: "{app}\VaultForge.exe"; Description: "Launch VaultForge"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\VaultForge.exe"; Parameters: "--unregister"; RunOnceId: "UnregisterShell"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  { Request graceful close first so active in-place jobs can flush checkpoints before forced kill. }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM VaultForge.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(800);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM VaultForge.exe /F /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
  Result := '';
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
  ExePath: String;
begin
  Result := True;
  ExePath := ExpandConstant('{app}\VaultForge.exe');
  if FileExists(ExePath) and Exec(ExePath, '--check-locked', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    if ResultCode = 2 then
    begin
      Result := MsgBox(
        'VaultForge still tracks locked items (including any NTFS-protected folders).' + #13#10 +
        'They will remain safely locked on disk and can be unlocked later by reinstalling VaultForge.' + #13#10#13#10 +
        'Continue uninstalling anyway?',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    end;
  end;
end;