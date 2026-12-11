@echo off
setlocal
call "%~dp0Run-TOTS.cmd" --audit-only %*
exit /b %errorlevel%
