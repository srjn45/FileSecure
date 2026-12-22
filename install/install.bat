@echo off
rem Installs FileSecure 4 for the current user: no administrator rights needed.
setlocal
set "DEST=%LOCALAPPDATA%\FileSecure"
if not exist "%DEST%" mkdir "%DEST%"
copy /y "%~dp0secure.jar" "%DEST%\secure.jar" >nul || goto failed
copy /y "%~dp0secure.bat" "%DEST%\secure.bat" >nul || goto failed
echo Installed %DEST%\secure.bat
where java >nul 2>nul || echo Warning: java was not found. FileSecure needs Java 8 or later.
echo.
echo Add this folder to your PATH (Settings, "Edit environment variables for your account"):
echo     %DEST%
echo If an older FileSecure is on your PATH (C:\FileSecure), remove that entry.
exit /b 0

:failed
echo Could not copy the files to %DEST%.
exit /b 1
