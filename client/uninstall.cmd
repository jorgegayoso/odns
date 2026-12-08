@echo off
rem Removes the ODNS client and restores your DNS settings. Run as administrator.
setlocal
net session >nul 2>&1
if errorlevel 1 (
    echo Please right-click uninstall.cmd and choose "Run as administrator".
    pause
    exit /b 1
)
if exist "%ProgramFiles%\ODNS\odns-stub.exe" (
    "%ProgramFiles%\ODNS\odns-stub.exe" uninstall
    del /q "%ProgramFiles%\ODNS\odns-stub.exe"
)
echo ODNS removed; your DNS settings are back to what they were.
pause
