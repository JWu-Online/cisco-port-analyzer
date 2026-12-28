@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Update Switch Multitool

rem Pulls the newest version from GitHub. Your data folder (switch list,
rem settings, reports) is never touched by updates.

where git >nul 2>&1
if errorlevel 1 goto :no_git
if not exist ".git" goto :not_cloned

git pull --ff-only
if errorlevel 1 goto :fail
rem Don't change anything above this line: git replaces this file while it runs, and Windows carries on from the
rem same place in the new one.

rem Scheduled tasks made before the batch files moved out of this folder still look for them here. The daily scan's
rem task is pointed at tools\TrackDevices.bat; the server's tasks can't be changed without signing in as the account,
rem so they get a small hidden file that passes them on.
if exist ".venv\Scripts\python.exe" ".venv\Scripts\python.exe" src\tracker.py --fix-schedule 2>nul
if not exist "data\server\installed.json" goto :moved
if not exist "ServerTask.bat" (echo @"%%~dp0server\ServerTask.bat" %%*)>ServerTask.bat
attrib +h ServerTask.bat
:moved
rem What Python left behind where the app's files used to be (it makes these by itself)
if exist "__pycache__" rd /s /q "__pycache__"
echo.
echo   Up to date. Start the app with RunAnalyzer.bat.
echo   New libraries, if any, install the next time it starts.
echo.
if exist "data\server\installed.json" goto :server
pause
exit /b 0

rem On the server VM (server\SetupServer.bat wrote data\server\installed.json):
rem new libraries, restart the website, bring the scheduled tasks in line.
:server
net session >nul 2>&1
if errorlevel 1 goto :server_not_admin
echo   Updating the Port Analyzer server too...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt pywin32
if errorlevel 1 goto :server_fail
copy /y requirements.txt ".venv\requirements.installed" >nul
"%windir%\System32\inetsrv\appcmd.exe" recycle apppool "Port Analyzer server"
if errorlevel 1 echo   The website didn't restart; it runs the new code when IIS next starts it.
".venv\Scripts\python.exe" -m server tasks sync
if errorlevel 1 goto :server_fail
echo.
echo   Server updated. Collections pick up the new code on their next run.
echo.
pause
exit /b 0

:server_not_admin
echo   This computer also runs the Port Analyzer server: run as administrator to update the server too
echo   (right-click update.bat and choose "Run as administrator").
echo.
pause
exit /b 1

:server_fail
echo.
echo   The server update didn't finish. Read the messages above, then run
echo   update.bat again as administrator.
echo.
pause
exit /b 1

:no_git
echo.
echo   Git isn't installed. Either install it from https://git-scm.com/download/win
echo   or download the newest ZIP from the GitHub page and copy your "data" folder
echo   into it.
echo.
pause
exit /b 1

:not_cloned
echo.
echo   This copy was downloaded as a ZIP, so it can't update itself.
echo   Download the newest ZIP from the GitHub page and copy your "data" folder
echo   into it.
echo.
pause
exit /b 1

:fail
echo.
echo   The update didn't apply. If you edited any app files, git won't overwrite
echo   them. Ask whoever maintains the repo, or download a fresh copy.
echo.
pause
exit /b 1
