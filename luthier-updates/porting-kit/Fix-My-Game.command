#!/bin/bash
# PortKit v1.13.0 manual diagnose+repair (auto-runs inside built apps on first launch).
cd "$(dirname "$0")"
caffeinate -dimsu python3 Fix-My-Game.py "$@"
echo Done. Logs: ~/Library/Logs/PortKit-Repair.log; read -r _
