#!/usr/bin/env bash
# Launch Brave (or any Chromium browser via TABWIRE_BROWSER_BIN) with Direct CDP enabled (:9222).
set -euo pipefail
PORT="${TABWIRE_CDP_PORT:-9222}"
PROFILE_DIR="${TABWIRE_PROFILE_DIR:-$HOME/.tabwire/cdp-profile}"
BROWSER_BIN="${TABWIRE_BROWSER_BIN:-/Applications/Brave Browser.app/Contents/MacOS/Brave Browser}"
mkdir -p "$PROFILE_DIR"
exec "$BROWSER_BIN" \
  --remote-debugging-port="$PORT" \
  --user-data-dir="$PROFILE_DIR" \
  --no-first-run \
  --no-default-browser-check \
  "$@"
