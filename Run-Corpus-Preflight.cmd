@echo off
setlocal
pushd "%~dp0" || exit /b 1
if exist ".venv\Scripts\python.exe" goto venv
python corpus_preflight_windows.py %*
goto done
:venv
".venv\Scripts\python.exe" corpus_preflight_windows.py %*
:done
set "rc=%errorlevel%"
popd
exit /b %rc%
