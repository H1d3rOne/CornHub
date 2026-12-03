#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BIN="${BIN:-cornhub}"
CONFIG="${CONFIG:-config.yaml}"

if [[ ! -x "$BIN" ]]; then
  echo "Executable not found or not executable: $BIN" >&2
  exit 1
fi

if [[ ! -f "$CONFIG" ]]; then
  echo "Missing config file: $CONFIG" >&2
  exit 1
fi

has_config=0
for arg in "$@"; do
  if [[ "$arg" == "--config" || "$arg" == --config=* ]]; then
    has_config=1
    break
  fi
done

if [[ "$has_config" -eq 0 ]]; then
  echo "Starting $BIN --config $CONFIG $*"
  exec "./$BIN" --config "$CONFIG" "$@"
fi

echo "Starting $BIN $*"
exec "./$BIN" "$@"
