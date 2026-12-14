#!/bin/bash
cd "$(dirname "$0")"
if [ -z "$1" ]; then
  echo "Drag the WHOLE game folder onto Torrent-Mac.command, or paste its full path:"
  read -r GAMEPATH
else
  GAMEPATH="$1"
fi
python3 portkit.py torrent "$GAMEPATH"
echo
echo "Finished Mac app built first, then torrented. Other machine: paste magnet into uTorrent/qBittorrent, wait 100%, open Launch <Game>.command."
read -r -p "Press Enter to close"
