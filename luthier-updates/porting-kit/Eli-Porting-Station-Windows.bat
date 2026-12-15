@echo off
title Eli's Porting Station
cd /d "%~dp0"
rem SINGLE INSTANCE: if already running, open ONE window to it and stop.
powershell -NoProfile -Command "try{Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8791/api/version|Out-Null;exit 0}catch{exit 1}" >nul 2>nul
if %errorlevel%==0 goto openwindow
if not exist runtime\platform-tools\adb.exe (
  where adb >nul 2>nul || (
    echo Downloading ADB ^(Google platform-tools, one time^)...
    powershell -NoProfile -Command "Invoke-WebRequest -UseBasicParsing https://dl.google.com/android/repository/platform-tools-latest-windows.zip -OutFile $env:TEMP\platform-tools.zip; Expand-Archive -Force $env:TEMP\platform-tools.zip runtime"
    echo ADB ready.
  )
)
where pythonw >nul 2>nul && set PY=pythonw || (where python >nul 2>nul && set PY=python || set PY=py)
start "" /min %PY% portkit.py serve --port 8791
for /l %%i in (1,1,20) do (
  powershell -NoProfile -Command "try{Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://127.0.0.1:8791/api/version|Out-Null;exit 0}catch{exit 1}" >nul 2>nul
  if not errorlevel 1 goto openwindow
  timeout /t 1 /nobreak >nul
)
:openwindow
where msedge >nul 2>nul && start "" msedge --app=http://127.0.0.1:8791 --window-size=1180,900 && goto :eof
where chrome >nul 2>nul && start "" chrome --app=http://127.0.0.1:8791 --window-size=1180,900 && goto :eof
start "" http://127.0.0.1:8791
