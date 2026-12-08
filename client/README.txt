ODNS client for Windows
=======================

Hides the names of the websites you look up from your internet provider.
Your provider sees only encrypted lookups; the ODNS server, run by Jorge
Gayoso, sees the names but not who asked.

Install:   right-click install.cmd, "Run as administrator"
Remove:    right-click uninstall.cmd, "Run as administrator"

If Windows shows "Windows protected your PC", click "More info", then
"Run anyway": the program is not code-signed.

While a VPN is connected, the VPN's DNS is used instead of ODNS.
Lookups stop working if the ODNS server is down; to get normal DNS for
30 minutes, run in an administrator Command Prompt:
    "%ProgramFiles%\ODNS\odns-stub" pause 30m

Source and details: https://github.com/jorgegayoso/odns
