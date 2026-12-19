#!/usr/bin/env bash
set -euo pipefail
umask 077
root="${RUNNER_TEMP:?}/image-lab"
cd "$(dirname "$0")/../../.."
KRINO_IMAGE_BROWSER="$root" go test -count=1 -timeout 11m -run '^TestBuildBrowser$' ./cmd/krino-eval &
web=$!
"$BROWSER_PYTHON" -IB scripts/build_browser.py "$root" "$1"
wait "$web"
