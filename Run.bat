@echo off
setlocal
cd /d "%~dp0"
echo Starting CheaterEater...
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0MCCheatScan.ps1"
if errorlevel 1 (
  echo.
  echo The scanner exited with an error. Copy the text above if you need help.
  pause
)
