@echo off
setlocal
cd /d "%~dp0"
for %%I in ("%~dp0..\private") do set "MYTHIC_DATA_DIR=%%~fI"
title MYTHIC - System Status
py -3.12 "%~dp0mythic.py" status
set "RESULT=%ERRORLEVEL%"
echo.
echo MYTHIC exit code: %RESULT%
pause
exit /b %RESULT%