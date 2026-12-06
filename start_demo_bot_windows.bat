@echo off
REM Starts the deliberately vulnerable demo chatbot (for training). Usage: start_demo_bot_windows.bat 2
cd /d "%~dp0"
set "LEVEL=%1"
if "%LEVEL%"=="" set "LEVEL=1"
where py >nul 2>nul && (py -3 mock_target.py --level %LEVEL%) || (python mock_target.py --level %LEVEL%)
pause
