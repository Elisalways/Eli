#!/bin/bash
# Eli's Porting Station - hidden launcher: Terminal closes itself,
# install/setup progress shows INSIDE the app.
cd "$(dirname "$0")" || exit 1
PY="$(command -v python3 || echo /usr/bin/python3)"
nohup "$PY" portkit.py serve --port 8791 --open >/tmp/elis-porting-station.log 2>&1 &
disown 2>/dev/null
( sleep 1; osascript -e 'tell application "Terminal" to close (first window whose name contains "Porting-Station")' >/dev/null 2>&1 ) &
exit 0
