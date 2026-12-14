@echo off
title Forever Repairs - Windows to Mac Porting Kit
cd /d "%~dp0"
rem Clear any STALE old PortKit server on 8791 (stuck-version bug)
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":8791" ^| findstr LISTENING') do taskkill /PID %%p /F >nul 2>nul
where python >nul 2>nul && set PY=python || set PY=py
start "PortKit server" /min %PY% portkit.py serve --port 8791
timeout /t 3 /nobreak >nul
where msedge >nul 2>nul && start "" msedge --app=http://127.0.0.1:8791 --window-size=1180,900 && goto :eof
where chrome >nul 2>nul && start "" chrome --app=http://127.0.0.1:8791 --window-size=1180,900 && goto :eof
start "" http://127.0.0.1:8791
