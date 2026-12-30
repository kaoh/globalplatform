@echo off
setlocal
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if /i "%~1"=="--help" (
    "%ps%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-examples.ps1" -Help
) else (
    "%ps%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-examples.ps1" %*
)
exit /b %errorlevel%
