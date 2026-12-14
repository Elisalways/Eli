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
echo "Other machine: paste the magnet into uTorrent/qBittorrent."
read -r -p "Press Enter to close"
