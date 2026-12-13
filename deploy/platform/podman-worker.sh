#!/usr/bin/env bash
# The dedicated network must already restrict egress to the database.
set -euo pipefail
[[ $# == 2 && "$1" =~ ^sha256:[a-f0-9]{64}$ && ! "$1" =~ ^sha256:0{64}$ ]] || exit 2
[[ $(id -u) != 0 && $(podman info --format '{{.Host.Security.Rootless}}') == true ]]
[[ $(podman info --format '{{.Host.CgroupsVersion}}') == v2 ]]
[[ "$2" =~ ^/[a-zA-Z0-9_./-]+$ && -d "$2" && ! -L "$2" && -O "$2" && $(stat -c %a "$2") == 700 ]]
for file in db.json ca.pem password; do
  path="$2/$file"
  [[ -f "$path" && ! -L "$path" && -O "$path" && $(stat -c %a "$path") =~ ^[46]00$ ]]
done
podman network exists krino-postgres
[[ $(podman image inspect "$1" --format '{{.Id}}') == "${1#sha256:}" ]]
exec podman run --rm --pull=never --name krino-assessment-worker --network krino-postgres \
  --userns=keep-id --user "$(id -u):$(id -g)" --read-only --read-only-tmpfs=false \
  --security-opt=no-new-privileges --cap-drop=ALL --cpus=0.5 --memory=512m --pids-limit=32 \
  --stop-timeout=30 --health-cmd='["/krino-platform","ready","--config","/run/krino/db.json","--role","worker"]' \
  --health-interval=30s --health-timeout=8s \
  -v "$2:/run/krino:ro,Z" "$1" worker --config /run/krino/db.json --cpu 500 --memory 256
