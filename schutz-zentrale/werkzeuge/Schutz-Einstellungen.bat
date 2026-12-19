@echo off
rem Startet sich selbst mit Administratorrechten neu (Windows fragt einmal nach)
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Schutz-Einstellungen.ps1"
pause
