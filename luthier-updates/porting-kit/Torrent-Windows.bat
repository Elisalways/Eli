@echo off
title PortKit - BUILD Mac app first, then torrent + seed
cd /d "%~dp0"
where python >nul 2>nul && set PY=python || set PY=py
if "%~1"=="" (
  echo Drag the WHOLE game folder onto Torrent-Windows.bat
  echo or paste its full path below ^(Copy as path is fine^).
  set /p GAMEPATH=Game folder path: 
) else (
  set "GAMEPATH=%~1"
)
echo Step 1/2: BUILDING the finished Mac .app here on Windows (whole game inside it).
echo Step 2/2: torrenting that finished app + uTorrent/qBittorrent opens SEEDING.
echo Leave it open until the Mac hits 100%%.
%PY% portkit.py torrent "%GAMEPATH%"
echo.
echo Mac: paste magnet into uTorrent/qBittorrent, save to Downloads\PortKit-Incoming, wait 100%%,
echo then double-click Launch ^<Game^>.command in the downloaded folder. Ready app - Mac builds nothing.
echo DHT + Peer Exchange + Local Peer Discovery ON, listening port 6881 both sides.
pause
