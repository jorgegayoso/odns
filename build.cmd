@echo off
rem Builds the Windows tools (dist\windows) and the server tools (dist\linux).
setlocal
set CGO_ENABLED=0
echo Running tests...
go test ./... || exit /b 1
set GOARCH=amd64
set GOOS=windows
go build -trimpath -o dist/windows/ ./cmd/odns-stub ./cmd/odns-keytool || exit /b 1
set GOOS=linux
go build -trimpath -o dist/linux/ ./cmd/odns-server ./cmd/odns-keytool || exit /b 1
copy /y deploy\* dist\linux\ >nul
echo.
echo Built dist\windows (stub, keytool) and dist\linux (server, keytool, deploy files).
