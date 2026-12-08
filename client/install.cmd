@echo off
rem Installs the ODNS client: right-click this file and choose "Run as administrator".
setlocal
net session >nul 2>&1
if errorlevel 1 (
    echo Please right-click install.cmd and choose "Run as administrator".
    pause
    exit /b 1
)
cd /d "%~dp0"
if not exist odns-stub.exe (
    echo odns-stub.exe is missing from this folder. Extract the whole zip first.
    pause
    exit /b 1
)
if not exist root.pub (
    echo root.pub is missing from this folder. Extract the whole zip first.
    pause
    exit /b 1
)
if exist "%ProgramFiles%\ODNS\odns-stub.exe" (
    echo Removing the previous version...
    "%ProgramFiles%\ODNS\odns-stub.exe" uninstall >nul 2>&1
)
if not exist "%ProgramFiles%\ODNS" mkdir "%ProgramFiles%\ODNS"
copy /y odns-stub.exe "%ProgramFiles%\ODNS\" >nul
if errorlevel 1 (
    echo Could not copy odns-stub.exe to "%ProgramFiles%\ODNS".
    pause
    exit /b 1
)
if not exist "%ProgramData%\ODNS" mkdir "%ProgramData%\ODNS"
copy /y root.pub "%ProgramData%\ODNS\root.pub" >nul
if not exist "%ProgramData%\ODNS\config.json" (
    > "%ProgramData%\ODNS\config.json" echo {"zone": "odns.jorgegayoso.com"}
)

echo Testing an ODNS lookup before changing anything...
"%ProgramFiles%\ODNS\odns-stub.exe" lookup example.com A
if errorlevel 1 (
    echo.
    echo The test lookup failed, so nothing was changed. Disconnect any VPN and try again.
    pause
    exit /b 1
)
"%ProgramFiles%\ODNS\odns-stub.exe" install
if errorlevel 1 (
    pause
    exit /b 1
)
echo.
echo ODNS is installed and starts with Windows.
echo In Chrome, open chrome://settings/security and make sure "Use secure DNS" is off
echo or set to "With your current service provider".
echo To remove ODNS, run uninstall.cmd as administrator.
pause
