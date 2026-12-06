#!/usr/bin/env bash
# Double-click this file in Finder to start Injectra on macOS.
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  osascript -e 'display dialog "Injectra needs Python 3. Install it from python.org, then double-click start_mac.command again." buttons {"OK"} with icon caution' >/dev/null 2>&1
  open "https://www.python.org/downloads/macos/"
  exit 1
fi
python3 app.py "$@"
echo
read -r -p "Injectra stopped. Press Enter to close this window..."
