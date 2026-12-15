#!/bin/bash
cd "$(dirname "$0")" || exit 1
pkill -f "portkit.py serve" 2>/dev/null; sleep 1; pkill -9 -f "portkit.py serve" 2>/dev/null
rm -f .portkit-single-instance.lock
echo "Duplicates killed. Open Eli-Porting-Station-Mac.command ONCE."
read -p "Press Enter…"
