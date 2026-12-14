@echo off
title PortKit Torrent - make magnet + seed
cd /d "%~dp0"
where python >nul 2>nul && set PY=python || set PY=py
if "%~1"=="" (
  echo Drag the WHOLE game folder onto Torrent-Windows.bat
  echo or paste its full path below ^(Copy as path is fine^).
  set /p GAMEPATH=Game folder path: 
) else (
  set "GAMEPATH=%~1"
)
echo Hashing every piece of the whole folder - progress shows below.
echo Then uTorrent/qBittorrent opens SEEDING. Leave it open until the Mac hits 100%%.
%PY% portkit.py torrent "%GAMEPATH%"
echo.
echo Mac: paste the magnet above into uTorrent/qBittorrent, save to Downloads\PortKit-Incoming.
echo DHT + Peer Exchange + Local Peer Discovery ON, listening port 6881 both sides.
pause
