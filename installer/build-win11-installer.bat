@echo off
setlocal enabledelayedexpansion
echo === Nafaq VPN - Windows 11 Installer Builder ===

where dotnet >nul 2>nul
if errorlevel 1 (
  echo [ERROR] .NET 8 SDK not found. Install from https://dotnet.microsoft.com/download/dotnet/8.0
  pause
  exit /b 1
)

if not exist "native\wireguard.dll" (
  echo [ERROR] Missing native\wireguard.dll
  echo Download the official signed WireGuardNT zip from https://www.wireguard.com/embedding/
  echo Copy wireguard.dll (amd64) to native\wireguard.dll and run this script again.
  pause
  exit /b 1
)

echo [1/3] Publishing unprivileged WPF Client (Windows 11 x64)...
dotnet publish src\NafaqVpn.Client -c Release -r win-x64 --self-contained -o publish\client
if errorlevel 1 goto :fail

echo [2/3] Publishing elevated Windows Service (Windows 11 x64)...
dotnet publish src\NafaqVpn.Service -c Release -r win-x64 --self-contained -o publish\service
if errorlevel 1 goto :fail
copy /y native\wireguard.dll publish\service\wireguard.dll >nul

echo [3/3] Compiling Inno Setup installer...
set "ISCC=ISCC.exe"
where ISCC.exe >nul 2>nul
if errorlevel 1 set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" (
  echo [ERROR] Inno Setup 6 not found. Install from https://jrsoftware.org/isdl.php
  pause
  exit /b 1
)

"%ISCC%" installer\NafaqVpnSetup.iss
if errorlevel 1 goto :fail

echo.
echo [DONE] Installer created at: installer\Output\NafaqVpn-Win11-Setup-x64.exe
pause
exit /b 0

:fail
echo [FAILED] Build error occurred.
pause
exit /b 1
