#!/usr/bin/env bash
# Injectra launcher for macOS / Linux
cd "$(dirname "$0")" || exit 1
if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else
  echo "Python 3.10+ is required. macOS: install it from https://www.python.org/downloads/ or run: brew install python"
  exit 1
fi
exec "$PY" app.py "$@"
