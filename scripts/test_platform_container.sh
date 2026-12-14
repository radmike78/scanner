#!/usr/bin/env bash
# Run only against the disposable peer-auth test cluster. No registry access.
set -euo pipefail
umask 077
[[ $(id -u) != 0 && $# == 2 && "$1" == /tmp/krino-pg.*/socket && "$2" =~ ^[0-9]+$ ]]
tmp=$(mktemp -d)
cleanup() {
  if [[ -f "$tmp/loaded" ]]; then docker image rm "$image" >/dev/null; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp"/{one,two,config}
python3 -B scripts/platform_image.py build "$tmp/one" | tee "$tmp/build.log"
python3 -B scripts/platform_image.py build "$tmp/two" >"$tmp/second.log"
diff -qr "$tmp/one" "$tmp/two"
CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$tmp/cli" ./cmd/krino
python3 -IB scripts/check_inventory.py "$tmp/cli" "$tmp/one" "$(awk '/^OCI manifest /{print $3}' "$tmp/build.log")"
image=$(awk '/^Image config /{print $3}' "$tmp/build.log")
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker load -i "$tmp/one/krino-platform.oci.tar"
  touch "$tmp/loaded"
fi
[[ $(docker image inspect --format '{{.Config.User}}' "$image") == "65532:65532" ]]
printf '{"host":"/socket","database":"platform","port":%d,"user":"work_a"}\n' "$2" >"$tmp/config/db.json"
run() {
  timeout 45s docker run --rm --pull=never --network=none --read-only --cap-drop=ALL \
    --security-opt=no-new-privileges --user "$(id -u):$(id -g)" --cpus=0.5 --memory=512m --pids-limit=32 \
    --mount "type=bind,src=$1,dst=/socket,readonly" --mount "type=bind,src=$tmp/config,dst=/run/krino,readonly" \
    "$image" "${@:2}"
}
run "$1" ready --config /run/krino/db.json --role worker
if run "$1" ready --config /run/krino/db.json --role console 2>"$tmp/error"; then exit 1; fi
run "$1" worker --config /run/krino/db.json --cpu 500 --memory 256 --once
echo "Reproducible OCI archive and limited worker process verified"
