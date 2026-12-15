@echo off
title Stop Eli's Porting Station duplicates
echo Killing ONLY Eli's Porting Station servers (portkit.py / port 8791)...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'portkit\.py.*serve' } | ForEach-Object { Write-Host ('kill pid '+$_.ProcessId); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":8791" ^| findstr LISTENING') do taskkill /PID %%p /F >nul 2>nul
if exist ".portkit-single-instance.lock" del ".portkit-single-instance.lock"
echo Done. Close any extra browser windows, then open Eli-Porting-Station-Windows.bat ONCE.
pause
