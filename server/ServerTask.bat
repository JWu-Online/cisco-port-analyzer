@echo off
setlocal EnableExtensions
rem Scheduled collection: ServerTask.bat <status|macs|nightly|inactive|config>. Task Scheduler runs this.
cd /d "%~dp0.."
".venv\Scripts\python.exe" -m server collect %1
exit /b %errorlevel%
