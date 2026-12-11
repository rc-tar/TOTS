@echo off
setlocal
pushd "%~dp0" || exit /b 1
if exist ".venv\Scripts\python.exe" goto venv
python windows_candidate_development.py %*
goto done
:venv
".venv\Scripts\python.exe" windows_candidate_development.py %*
:done
set "rc=%errorlevel%"
popd
exit /b %rc%
