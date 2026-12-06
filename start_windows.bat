@echo off
REM Double-click to start Injectra on Windows.
title Injectra
cd /d "%~dp0"
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (where python >nul 2>nul && set "PY=python")
if not defined PY (
  echo Python 3 is required. Opening the download page...
  echo During installation tick "Add python.exe to PATH".
  start "" https://www.python.org/downloads/windows/
  pause
  exit /b 1
)
%PY% app.py %*
echo.
echo Injectra stopped.
pause
