@echo off
rem Startet die Schutz-Zentrale ohne Konsolenfenster.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Schutz-Zentrale.ps1"
