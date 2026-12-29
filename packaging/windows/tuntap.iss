; The setup program of Windows, for Inno Setup 6.6 or newer. tools/package gives
; Version, Arch (as Go names it), From (the folder of the files), Out and Name.
;
; It puts the files into the folder "tuntap" of Program Files, the one place where
; "tuntap install" takes them, and runs that. Before the files go it runs "tuntap
; uninstall". The state (%ProgramData%\tuntap) and the .cx files that somebody put
; into the folder stay, as they do with that command.

; An older one guards the files that the setup unpacks for itself less well.
#if Ver < 0x06060000
#error tuntap needs Inno Setup 6.6 or newer
#endif

[Setup]
; What Windows knows the program by: it never changes, or an update would be
; another program.
AppId={{6E0B6E2C-4B0D-4C1E-9A55-7D1F2B9C3A48}
AppName=CX TUNTAP
AppVersion={#Version}
AppVerName=CX TUNTAP {#Version}
AppPublisher=Skycoin
AppPublisherURL=https://github.com/skycoin/skycoin-cx-tuntap
VersionInfoVersion={#Version}
DefaultDirName={autopf}\tuntap
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
MinVersion=10.0
; The driver of the adapter is one of the machine: a program for another one runs
; on Windows for ARM, but has no driver there.
#if Arch == "amd64"
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
#elif Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#elif Arch == "386"
ArchitecturesAllowed=x86os
#else
#error This is no architecture of tuntap
#endif
; The window holds the program open. The setup asks to close it: this is the name
; by which a second window finds the first (Wails, of instanceID in
; internal/desktop/app.go).
AppMutex=wails-app-skycoin.tuntap-gui-sim
; The service holds it open too, and is stopped below.
CloseApplications=no
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\tuntap.exe
OutputDir={#Out}
OutputBaseFilename={#Name}

[Files]
Source: "{#From}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

#if Arch != "386"
; The program for 32 bit has no window.
[Icons]
Name: "{autoprograms}\CX TUNTAP"; Filename: "{app}\tuntap.exe"
#endif

[Code]
var
  Stopped: Boolean;  { the service ran, and the setup stopped it }
  Failed: Boolean;   { "tuntap install" did not go well }

{ Tuntap runs the program with one command. Result is '' when it went well, and
  what the program said when it did not. }
function Tuntap(Command: String): String;
var
  Code, I: Integer;
  Output: TExecOutput;
begin
  Result := '';
  if not ExecAndCaptureOutput(ExpandConstant('{app}\tuntap.exe'), Command, '',
      SW_SHOWNORMAL, ewWaitUntilTerminated, Code, Output) then
    Result := SysErrorMessage(Code)
  else if Code <> 0 then begin
    for I := 0 to GetArrayLength(Output.StdErr) - 1 do
      Result := Result + Output.StdErr[I] + #13#10;
    if Result = '' then
      Result := 'It ended with the code ' + IntToStr(Code) + '.';
  end;
  if Result <> '' then
    Log('tuntap ' + Command + ': ' + Result);
end;

{ ServiceIs says whether the service is in the state, as sc.exe names it. }
function ServiceIs(State: String): Boolean;
var
  Code, I: Integer;
  Output: TExecOutput;
begin
  Result := False;
  if ExecAndCaptureOutput(ExpandConstant('{sys}\sc.exe'), 'query tuntap', '',
      SW_SHOWNORMAL, ewWaitUntilTerminated, Code, Output) then
    for I := 0 to GetArrayLength(Output.StdOut) - 1 do
      if Pos(State, Output.StdOut[I]) > 0 then
        Result := True;
end;

{ The service of a version before holds its files open: it is stopped. "net stop"
  waits for the end of it. The kill switch, when it is on, stays on meanwhile. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if ServiceIs('RUNNING') then begin
    Exec(ExpandConstant('{sys}\net.exe'), 'stop tuntap', '', SW_HIDE, ewWaitUntilTerminated, Code);
    if ServiceIs('STOPPED') then
      Stopped := True
    else
      Result := 'The service "tuntap" runs, and could not be stopped. Stop it, and start the setup again.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Said: String;
begin
  if CurStep = ssPostInstall then begin
    WizardForm.StatusLabel.Caption := 'Starting the service...';
    Said := Tuntap('install');
    Failed := Said <> '';
    if Failed then
      SuppressibleMsgBox('The files are in place, but the service was not installed:' + #13#10 + #13#10 + Said,
        mbCriticalError, MB_OK, IDOK);
  end;
end;

{ A setup that asks nobody says by its code that the service is not there. }
function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if Failed then
    Result := 100;
end;

{ A setup that ends before it is through starts the service that it stopped. }
procedure DeinitializeSetup;
var
  Code: Integer;
begin
  if Stopped and ServiceIs('STOPPED') then
    Exec(ExpandConstant('{sys}\net.exe'), 'start tuntap', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

{ The service goes before its program. When it cannot, the program stays: it is
  what can take the service away. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Said: String;
begin
  if CurUninstallStep = usUninstall then begin
    Said := Tuntap('uninstall');
    if Said <> '' then begin
      SuppressibleMsgBox('The service could not be taken away, so nothing was removed:' + #13#10 + #13#10 + Said,
        mbCriticalError, MB_OK, IDOK);
      Abort;
    end;
  end;
end;
