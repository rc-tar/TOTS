@echo off
setlocal
pushd "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" goto fail
".venv\Scripts\python.exe" -u release_tools.py validate 2>&1
set "rc=%errorlevel%"
popd
exit /b %rc%
:fail
popd
exit /b 1
