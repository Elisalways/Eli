#!/bin/bash
# PortKit v1.10.0 — double-click to repair the game app already on this
# Mac (cannot-be-opened / access-privileges / Wine-not-installed).
# No Homebrew, no Xcode, no re-downloading the game.
cd "$(dirname "$0")"
chmod +x Fix-My-Game.py portkit.py 2>/dev/null || true
python3 Fix-My-Game.py "$@"
code=$?
if [ $code -ne 0 ]; then
  echo ""
  echo "Fix failed (code $code). Log: ~/Library/Logs/PortKit-Repair.log"
  echo "Press Return to close."
  read -r _
fi
exit $code
