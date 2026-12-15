#!/bin/bash
cd "$(dirname "$0")" || exit 1
if curl -s --max-time 2 http://127.0.0.1:8791/api/version >/dev/null 2>&1; then
  open "http://127.0.0.1:8791"; exit 0
fi
PY="$(command -v python3 || echo /usr/bin/python3)"
( for i in $(seq 1 40); do curl -s --max-time 1 http://127.0.0.1:8791/api/version >/dev/null 2>&1 && break; sleep 0.5; done
  open "http://127.0.0.1:8791" ) &
exec "$PY" portkit.py serve --port 8791
