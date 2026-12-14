#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Install Python 3.10 or later." >&2; exit 1; }
if [ "$(uname -s)" = Darwin ]; then exec python3 -IB deploy/evaluation/machine.py "$@"; fi
exec python3 -IB deploy/evaluation/start.py "$@"
