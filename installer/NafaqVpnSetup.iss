; Nafaq VPN Windows 11 Installer (Inno Setup 6+)
; Compile with: ISCC.exe installer\NafaqVpnSetup.iss

[Setup]
AppName=Nafaq VPN
AppVersion=1.0.0
AppPublisher=Nafaq Networks
DefaultDirName={autopf}\NafaqVPN
DefaultGroupName=Nafaq VPN
MinVersion=10.0.22000
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=NafaqVpn-Win11-Setup-x64
Compression=lzma2/ultra64
SolidCompression=yes
UninstallDisplayIcon={app}\client\NafaqVpn.Client.exe

[Files]
; Unprivileged WPF Client
Source: "..\publish\client\*"; DestDir: "{app}\client"; Flags: ignoreversion recursesubdirs createallsubdirs
; Elevated Windows Service + signed wireguard.dll
Source: "..\publish\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Nafaq VPN"; Filename: "{app}\client\NafaqVpn.Client.exe"
Name: "{autodesktop}\Nafaq VPN"; Filename: "{app}\client\NafaqVpn.Client.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "إنشاء اختصار على سطح المكتب / Create desktop shortcut"; GroupDescription: "Additional:"
Name: "autostart"; Description: "التشغيل مع بدء Windows / Launch on Windows startup"; GroupDescription: "Additional:"

[Registry]
Root: HKCU; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NafaqVpnClient"; ValueData: """{app}\client\NafaqVpn.Client.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Create locked-down ProgramData directory for DPAPI key store
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""New-Item -ItemType Directory -Force -Path '$env:ProgramData\NafaqVpn' | Out-Null; icacls '$env:ProgramData\NafaqVpn' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'"""; Flags: runhidden waituntilterminated
; Register and start elevated Windows Service
Filename: "sc.exe"; Parameters: "create NafaqVpnService binPath= ""{app}\service\NafaqVpn.Service.exe"" start= auto obj= LocalSystem DisplayName= ""Nafaq VPN Tunnel Service"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure NafaqVpnService reset= 60 actions= restart/3000/restart/5000/restart/10000"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start NafaqVpnService"; Flags: runhidden waituntilterminated
; Launch unprivileged UI
Filename: "{app}\client\NafaqVpn.Client.exe"; Description: "تشغيل نَفَق VPN / Launch Nafaq VPN"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM NafaqVpn.Client.exe /F"; Flags: runhidden; RunOnceId: "KillClient"
Filename: "sc.exe"; Parameters: "stop NafaqVpnService"; Flags: runhidden waituntilterminated; RunOnceId: "StopSvc"
Filename: "sc.exe"; Parameters: "delete NafaqVpnService"; Flags: runhidden waituntilterminated; RunOnceId: "DelSvc"
