#!/usr/bin/env bash
# Build only from a temporary context containing the static worker and Containerfile.
set -euo pipefail
umask 077
runtime=${1:-podman}
case "$runtime" in
  podman)
    [[ $(id -u) != 0 && $(podman info --format '{{.Host.Security.Rootless}}') == true ]] ||
      { echo 'Rootless Podman required' >&2; exit 1; }
    [[ $(podman info --format '{{.Host.CgroupsVersion}}') == v2 ]] ||
      { echo 'Rootless cgroup v2 delegation required' >&2; exit 1; }
    ;;
  docker) ;;
  *) echo 'Expected podman or docker' >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
tag=localhost/krino-integrity-test:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')
cleanup() {
  if [[ -s "$tmp/image-id" ]]; then
    "$runtime" image rm "$tag" >/dev/null || echo 'Test image cleanup failed' >&2
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/build"
cp deploy/integrity/Containerfile "$tmp/build/"
CGO_ENABLED=0 go build -trimpath -o "$tmp/build/krino-integrity" ./cmd/krino-integrity
chmod 0555 "$tmp/build/krino-integrity"
"$runtime" build --network=none --pull=false --iidfile "$tmp/image-id" -t "$tag" \
  -f "$tmp/build/Containerfile" "$tmp/build"
export KRINO_INTEGRITY_RUNTIME="$runtime"
KRINO_INTEGRITY_IMAGE=$(cat "$tmp/image-id")
export KRINO_INTEGRITY_IMAGE
go test -count=1 -v -timeout 150s ./cmd/krino-integrity -run '^TestContainerWorker$'
