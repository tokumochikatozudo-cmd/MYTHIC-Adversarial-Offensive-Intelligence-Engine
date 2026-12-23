@echo off
setlocal
cd /d "%~dp0"
for %%I in ("%~dp0..\private") do set "MYTHIC_DATA_DIR=%%~fI"
title MYTHIC - Legacy Session Notes
py -3.12 "%~dp0debrief.py" %*
pause