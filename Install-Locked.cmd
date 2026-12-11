@echo off
setlocal
pushd "%~dp0" || exit /b 1
python release_tools.py install %*
set "rc=%errorlevel%"
popd
exit /b %rc%
