#!/usr/bin/env bash
# A disposable key tests only the transfer protocol. No production signer.
set -euo pipefail
umask 077
[[ $# == 2 && -d "$1" && -d "$2" && "$1" != "$2" ]]
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
openssl genpkey -algorithm Ed25519 -out "$lab/test"
openssl pkey -in "$lab/test" -pubout -out "$lab/public"
python3 -B scripts/offline_feeds.py prepare "$1" >/dev/null
openssl pkeyutl -sign -inkey "$lab/test" -rawin -in "$1/krino-feeds.json" -out "$1/krino-feeds.json.sig"
python3 -B scripts/offline_feeds.py initialize "$2" --source "$1" --key "$lab/public" > "$lab/installed"
python3 -B scripts/offline_feeds.py active "$2" --key "$lab/public" > "$lab/readback"
cmp "$lab/installed" "$lab/readback"
cat "$lab/readback"
