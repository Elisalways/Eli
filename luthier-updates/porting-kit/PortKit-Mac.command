#!/bin/bash
# PortKit Mac launcher v1.6.1 — STAYS OPEN in Dock.
# Old launcher ran server as a child and waited; if the child died the
# app bounced once and vanished with no window and no message.
# Now: browser opens when server answers, then we exec python so the
# Dock dot IS PortKit (Quit from Dock stops it). Crash -> log + dialog.
cd "$(dirname "$0")" || exit 1
LOG="$HOME/Library/Logs/PortKit.log"; mkdir -p "$(dirname "$LOG")"
PY="$(command -v python3 || echo /usr/bin/python3)"
if [ ! -x "$PY" ]; then
  osascript -e 'display dialog "PortKit needs Python 3. Install it from python.org, then open PortKit again." with title "PortKit" buttons {"OK"}' >/dev/null 2>&1
  exit 1
fi
# clear stale server holding the port (old code in memory)
for pid in $(lsof -ti tcp:8791 2>/dev/null); do kill "$pid" 2>/dev/null; done
sleep 1
for pid in $(lsof -ti tcp:8791 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
# open the app window (browser) as soon as the server answers
( for i in $(seq 1 60); do
    curl -s --max-time 1 http://127.0.0.1:8791/api/version >/dev/null 2>&1 && break
    sleep 0.5
  done
  open "http://127.0.0.1:8791/?t=$(date +%s)" ) &
echo "$(date) PortKit v1.6.1 starting ($PY)" >> "$LOG"
exec "$PY" portkit.py serve --port 8791 >> "$LOG" 2>&1
