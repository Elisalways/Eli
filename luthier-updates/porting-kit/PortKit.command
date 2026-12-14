#!/bin/bash
cd "$(dirname "$0")"
echo "Forever Repairs — Windows to Mac Porting Kit"
echo "Drag the Windows .exe / app folder here, then press Enter:"
read -r TARGET
TARGET="${TARGET%\"}"; TARGET="${TARGET#\"}"; TARGET="${TARGET% }"; TARGET="${TARGET# }"
python3 portkit.py analyze "$TARGET"
echo
echo "Build a double-clickable .app wrapper? Type app name, or press Enter to skip:"
read -r NAME
if [ -n "$NAME" ]; then
  echo "Route [wine/crossover/gptk] (Enter = wine):"; read -r ROUTE
  python3 portkit.py build "$TARGET" --name "$NAME" --route "${ROUTE:-wine}" --profile profiles/game-dx11.json
fi
echo "Done. Press Enter to close."; read -r _
