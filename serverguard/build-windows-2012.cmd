@echo off
REM ---------------------------------------------------------------------------
REM Build ServerGuard for Windows Server 2012 / 2012 R2 (also runs on 2016-2025)
REM
REM Go 1.20.x is the LAST Go version that supports Windows Server 2012/2012 R2.
REM 1. Install Go 1.20.14 from https://go.dev/dl/  (go1.20.14.windows-amd64.msi)
REM 2. Open a command prompt in this folder and run:  build-windows-2012.cmd
REM ---------------------------------------------------------------------------
go version | findstr /C:"go1.20" >nul
if errorlevel 1 (
  echo ERROR: Go 1.20.x is required for Windows Server 2012 support. Current version:
  go version
  exit /b 1
)
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
go build -trimpath -ldflags "-s -w" -o serverguard-2012.exe .
if errorlevel 1 exit /b 1
echo Built serverguard-2012.exe
