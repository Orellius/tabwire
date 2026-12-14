#!/usr/bin/env bash
LOG="$HOME/.tabwire/native-host.log"
mkdir -p "$HOME/.tabwire"
chmod 700 "$HOME/.tabwire" 2>/dev/null || true
exec "$HOME/.tabwire/bin/tabwire" --native-host "$@" 2>>"$LOG"
