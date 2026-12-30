@echo off
setlocal
set "gitroot=%ProgramFiles%\Git"
if not exist "%gitroot%\bin\bash.exe" set "gitroot=%LocalAppData%\Programs\Git"
if not exist "%gitroot%\bin\bash.exe" (
    echo Install Git for Windows to run the Bash examples. 1>&2
    exit /b 1
)
pushd "%~dp0" || exit /b 1
set "PATH=%gitroot%\usr\bin;%gitroot%\mingw64\bin;%PATH%"
if not defined GPSHELL3_BIN set "GPSHELL3_BIN=../../../bin/gpshell3.exe"
"%gitroot%\bin\bash.exe" ./run-examples.sh %*
set "suite_status=%ERRORLEVEL%"
popd
exit /b %suite_status%
