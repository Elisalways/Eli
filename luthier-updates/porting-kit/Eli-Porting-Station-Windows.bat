@echo off
rem Eli's Porting Station - hidden launcher: shell disappears instantly,
rem install/setup progress shows INSIDE the app, not in console windows.
if not "%~1"=="hidden" (powershell -NoProfile -WindowStyle Hidden -Command "Start-Process -WindowStyle Hidden -FilePath '%~f0' -ArgumentList hidden" >nul 2>nul & exit /b)
cd /d "%~dp0"
where pythonw >nul 2>nul && set PY=pythonw || (where python >nul 2>nul && set PY=python || set PY=py)
start "" /min %PY% portkit.py serve --port 8791 --open
