@echo off
rem Installs this FileSecure bundle (with its own Java runtime) for the current user: no administrator rights needed.
setlocal
set "DEST=%LOCALAPPDATA%\FileSecure"
"%~dp0runtime\bin\java.exe" -version >nul 2>nul || goto wrongbundle
if exist "%DEST%\runtime" rmdir /s /q "%DEST%\runtime" || goto failed
if not exist "%DEST%" mkdir "%DEST%" || goto failed
xcopy "%~dp0*" "%DEST%\" /e /i /q /y >nul || goto failed
echo Installed %DEST%\secure.bat
echo.
echo Add this folder to your PATH (Settings, "Edit environment variables for your account"):
echo     %DEST%
echo If an older FileSecure is on your PATH (C:\FileSecure), remove that entry.
exit /b 0

:wrongbundle
echo The Java runtime in this folder does not run on this computer. Is this the Windows x64 bundle?
exit /b 1

:failed
echo Could not copy the files to %DEST%.
exit /b 1
