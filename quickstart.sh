#!/bin/sh
set -eu
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Install Python 3.10 or later." >&2; exit 1; }
exec python3 -IB deploy/evaluation/start.py "$@"
