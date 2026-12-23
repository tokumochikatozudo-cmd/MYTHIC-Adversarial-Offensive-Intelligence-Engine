@echo off
setlocal
cd /d "%~dp0"
for %%I in ("%~dp0..\private") do set "MYTHIC_DATA_DIR=%%~fI"
title MYTHIC - Operator Console
py -3.12 "%~dp0mythic.py" agent
set "RESULT=%ERRORLEVEL%"
echo.
echo MYTHIC interactive red-team agent console is active.
echo See README.md for the current operator manual and command catalog.
pause
exit /b %RESULT%