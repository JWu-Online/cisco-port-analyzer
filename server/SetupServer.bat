@echo off
setlocal EnableExtensions
cd /d "%~dp0.."
title Port Analyzer server setup

rem ---------------------------------------------------------------------
rem  Sets up the Port Analyzer server on this Windows Server VM: the
rem  scheduled collections, the website (IIS) and the read-only share.
rem  Safe to run again. "SetupServer.bat /remove" takes the server away
rem  and keeps the logs. Work PCs don't need this: use RunAnalyzer.bat.
rem ---------------------------------------------------------------------

net session >nul 2>&1
if errorlevel 1 goto :not_admin

powershell -ExecutionPolicy Bypass -File server\setup.ps1 %*
set "RESULT=%errorlevel%"
echo.
pause
exit /b %RESULT%

:not_admin
echo.
echo   This needs administrator rights. Right-click SetupServer.bat (in the server
echo   folder) and choose "Run as administrator".
echo.
pause
exit /b 1
