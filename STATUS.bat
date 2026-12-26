@echo off
setlocal
cd /d "%~dp0"
for %%I in ("%~dp0..\private") do set "MYTHIC_DATA_DIR=%%~fI"
set "MYTHIC_PYTHON=%~dp0OpenMythos\.venv\Scripts\python.exe"
if not exist "%MYTHIC_PYTHON%" (
  echo MYTHIC's validated Python 3.12 environment was not found:
  echo %MYTHIC_PYTHON%
  echo Repair it using the setup instructions in README.md.
  exit /b 2
)
title MYTHIC - System Status
"%MYTHIC_PYTHON%" "%~dp0mythic.py" status
set "RESULT=%ERRORLEVEL%"
echo.
echo MYTHIC system status check exited with code %RESULT%.
echo See README.md for the current operator manual and command catalog.
pause
exit /b %RESULT%
